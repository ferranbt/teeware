//! NVIDIA's attestation services: where the reference values of a GPU's firmware and driver
//! come from, and where it is asked whether a certificate is revoked.

use base64::prelude::*;
use der::{Decode, Encode};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use x509_cert::Certificate;
use x509_ocsp::{
    builder::OcspRequestBuilder, BasicOcspResponse, CertStatus, OcspResponse, Request,
};

const RIM_URL: &str = "https://rim.attestation.nvidia.com/v1/rim";
const OCSP_URL: &str = "https://ocsp.ndis.nvidia.com";

/// A client of NVIDIA's services. [`NvidiaClient::default`] is over the network as is;
/// [`NvidiaClient::new`] takes a client with middleware, to answer from somewhere else.
pub struct NvidiaClient {
    client: ClientWithMiddleware,
}

impl Default for NvidiaClient {
    fn default() -> Self {
        Self::new(ClientBuilder::new(reqwest::Client::new()).build())
    }
}

/// A reference integrity manifest: what NVIDIA says a firmware or a driver measures as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rim {
    /// Which, as `NV_GPU_DRIVER_GH100_535.104.05`.
    pub id: String,
    /// How `document` is written: `TCG` is signed XML, `CORIM` signed CBOR.
    pub format: String,
    /// The manifest, signed by NVIDIA: the signature is for who uses it to check.
    pub document: Vec<u8>,
}

/// What NVIDIA's responder says of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

/// The answer to whether a certificate is revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateStatus {
    /// What `response` says. The response's signature is not checked here: it is for who
    /// relies on the status to check, as with any other collateral.
    pub status: Status,
    /// The OCSP response, DER, signed by NVIDIA's responder.
    pub response: Vec<u8>,
}

impl NvidiaClient {
    pub fn new(client: ClientWithMiddleware) -> Self {
        Self { client }
    }

    /// The manifest `id`, as the service has it: it is the one asked for, and whole.
    pub async fn get_rim(&self, id: &str) -> eyre::Result<Rim> {
        let response = self.client.get(format!("{RIM_URL}/{id}")).send().await?;
        let answer = response.error_for_status()?.bytes().await?;
        let answer: serde_json::Value = serde_json::from_slice(&answer)?;
        let field = |name| {
            answer[name]
                .as_str()
                .ok_or_else(|| eyre::eyre!("no {name}"))
        };
        let document = BASE64_STANDARD.decode(field("rim")?)?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &document);
        let digest: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        eyre::ensure!(
            field("id")? == id,
            "the service answered with another manifest"
        );
        eyre::ensure!(field("sha256")? == digest, "the manifest is not whole");
        Ok(Rim {
            id: id.into(),
            format: field("rim_format")?.into(),
            document,
        })
    }

    /// Asks NVIDIA's responder whether `certificate` is revoked. Both are DER, and `issuer`
    /// is the certificate of who issued it.
    // shortcut: no nonce in the request, so an answer can be an older one of the responder's;
    // send one when what relies on the status needs it fresher than its `thisUpdate`.
    pub async fn get_certificate_status(
        &self,
        certificate: &[u8],
        issuer: &[u8],
    ) -> eyre::Result<CertificateStatus> {
        let (certificate, issuer) = (
            Certificate::from_der(certificate)?,
            Certificate::from_der(issuer)?,
        );
        let asked = Request::from_cert::<sha1::Sha1>(&issuer, &certificate)
            .map_err(|error| eyre::eyre!("{error}"))?;
        let request = OcspRequestBuilder::default()
            .with_request(asked.clone())
            .build();
        // As a GET, the request is the end of the address, in base64.
        let request: String = BASE64_STANDARD
            .encode(request.to_der()?)
            .bytes()
            .map(|byte| match byte {
                byte if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
                byte => format!("%{byte:02X}"),
            })
            .collect();
        let request = self.client.get(format!("{OCSP_URL}/{request}"));
        let response = request
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?
            .to_vec();

        let bytes = OcspResponse::from_der(&response)?.response_bytes;
        let bytes = bytes.ok_or_else(|| eyre::eyre!("the responder did not answer"))?;
        let basic = BasicOcspResponse::from_der(bytes.response.as_bytes())?;
        let mut answers = basic.tbs_response_data.responses.iter();
        let answer = answers.find(|answer| answer.cert_id == asked.req_cert);
        let status = match answer.map(|answer| &answer.cert_status) {
            Some(CertStatus::Good(_)) => Status::Good,
            Some(CertStatus::Revoked(_)) => Status::Revoked,
            Some(CertStatus::Unknown(_)) => Status::Unknown,
            None => {
                return Err(eyre::eyre!(
                    "the responder answered for another certificate"
                ))
            }
        };
        Ok(CertificateStatus { status, response })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_test_support::{new_test_http_client, testdata_dir};

    // These run against NVIDIA's services: see the README.

    /// The manifest of a driver for the H100, which is there to stay.
    const DRIVER: &str = "NV_GPU_DRIVER_GH100_535.104.05";

    #[tokio::test]
    async fn a_manifest_is_fetched() -> eyre::Result<()> {
        let client = NvidiaClient::new(new_test_http_client(&testdata_dir!("")));
        let rim = client.get_rim(DRIVER).await?;
        assert_eq!(rim.format, "TCG");
        assert!(rim.document.starts_with(b"<SoftwareIdentity"));
        Ok(())
    }

    #[tokio::test]
    async fn a_certificate_is_not_revoked() -> eyre::Result<()> {
        let client = NvidiaClient::new(new_test_http_client(&testdata_dir!("")));
        // A manifest holds the certificates of who signed it, the signer first: reading a
        // manifest is the verifier's, this is only to have certificates of NVIDIA's.
        let rim = String::from_utf8(client.get_rim(DRIVER).await?.document)?;
        let mut certificates = rim.split("X509Certificate>").skip(1).step_by(2);
        let mut next = || {
            let certificate = certificates.next().and_then(|text| text.split('<').next());
            let certificate: String = certificate.unwrap_or_default().split_whitespace().collect();
            eyre::Ok(BASE64_STANDARD.decode(certificate)?)
        };
        let (signer, issuer) = (next()?, next()?);

        let answer = client.get_certificate_status(&signer, &issuer).await?;
        assert_eq!(answer.status, Status::Good);
        assert!(!answer.response.is_empty());
        Ok(())
    }
}
