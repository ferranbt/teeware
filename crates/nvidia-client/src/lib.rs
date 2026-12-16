//! NVIDIA's attestation services: where the reference values of a GPU's firmware and driver
//! come from, and where it is asked whether a certificate is revoked.

use base64::prelude::*;
use der::{Decode, Encode};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use serde::Deserialize;
use serde_with::{base64::Base64, hex::Hex, serde_as};
use teeware_nvidia_verifier::{Certificate, CertificateStatus, Manifest};
use x509_ocsp::{builder::OcspRequestBuilder, Request};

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

/// What the service of manifests answers with.
#[serde_as]
#[derive(Deserialize)]
struct RimAnswer {
    id: String,
    #[serde_as(as = "Base64")]
    rim: Vec<u8>,
    #[serde_as(as = "Hex")]
    sha256: Vec<u8>,
}

impl NvidiaClient {
    pub fn new(client: ClientWithMiddleware) -> Self {
        Self { client }
    }

    /// The manifest `id`, as the service has it: it is the one asked for, and whole.
    pub async fn get_rim(&self, id: &str) -> eyre::Result<Manifest> {
        let response = self.client.get(format!("{RIM_URL}/{id}")).send().await?;
        let answer = response.error_for_status()?.bytes().await?;
        let answer: RimAnswer = serde_json::from_slice(&answer)?;
        eyre::ensure!(
            answer.id == id,
            "the service answered with another manifest"
        );
        let digest = ring::digest::digest(&ring::digest::SHA256, &answer.rim);
        eyre::ensure!(
            digest.as_ref() == answer.sha256,
            "the manifest is not whole"
        );
        Ok(Manifest::parse(&answer.rim)?)
    }

    /// Asks NVIDIA's responder whether `certificate` is revoked. `issuer` is the certificate
    /// of who issued it.
    // shortcut: no nonce in the request, so an answer can be an older one of the responder's;
    // send one when what relies on the status needs it fresher than its `thisUpdate`.
    pub async fn get_certificate_status(
        &self,
        certificate: &Certificate,
        issuer: &Certificate,
    ) -> eyre::Result<CertificateStatus> {
        let (certificate, issuer) = (
            x509_cert::Certificate::from_der(certificate.as_der())?,
            x509_cert::Certificate::from_der(issuer.as_der())?,
        );
        let asked = Request::from_cert::<sha1::Sha1>(&issuer, &certificate)
            .map_err(|error| eyre::eyre!("{error}"))?;
        let request = OcspRequestBuilder::default().with_request(asked).build();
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

        Ok(CertificateStatus::parse(&response)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_test_support::{new_test_http_client, testdata_dir};

    /// The manifest of a driver for the H100.
    const DRIVER: &str = "NV_GPU_DRIVER_GH100_535.104.05";

    macro_rules! new_test_client {
        () => {
            NvidiaClient::new(new_test_http_client(&testdata_dir!("")))
        };
    }

    #[tokio::test]
    async fn a_manifest_is_fetched() -> eyre::Result<()> {
        let client = new_test_client!();
        let rim = client.get_rim(DRIVER).await?;

        assert!(!rim.version().is_empty());
        assert!(!rim.measurements().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_certificate_is_not_revoked() -> eyre::Result<()> {
        let client = new_test_client!();
        // A manifest holds the certificates of who signed it: this is to have some of NVIDIA's.
        let rim = client.get_rim(DRIVER).await?;
        let (signer, issuer) = (&rim.certificates()[0], &rim.certificates()[1]);

        let answer = client.get_certificate_status(signer, issuer).await?;
        assert_eq!(answer.status, teeware_nvidia_verifier::Status::Good);
        Ok(())
    }
}
