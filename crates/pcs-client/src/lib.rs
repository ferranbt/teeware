use std::fmt::Display;

use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};

const ENCLAVE_IDENTITY_ISSUER_CHAIN_HEADER: &str = "SGX-Enclave-Identity-Issuer-Chain";
const TCB_INFO_ISSUER_CHAIN_HEADER: &str = "TCB-Info-Issuer-Chain";
const ROOT_CA_CRL_URL: &str =
    "https://certificates.trustedservices.intel.com:443/IntelSGXRootCA.der";

/// A client of Intel's service. [`PCSClient::default`] is over the network as is;
/// [`PCSClient::new`] takes a client with middleware, to answer from somewhere else.
pub struct PCSClient {
    client: ClientWithMiddleware,
}

impl Default for PCSClient {
    fn default() -> Self {
        Self::new(ClientBuilder::new(reqwest::Client::new()).build())
    }
}

/// Signed JSON as Intel's service hands it out: TCB info, or an enclave's identity.
#[derive(Debug, Clone)]
pub struct Signed {
    /// The response's body: what is signed, and its signature.
    pub body: Vec<u8>,
    /// The certificates of the key that signed it, up to Intel's root (PEM).
    pub issuer_chain: Vec<u8>,
}

#[derive(Debug)]
pub enum CaType {
    Platform,
    Processor,
}

impl Display for CaType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CaType::Platform => write!(f, "platform"),
            CaType::Processor => write!(f, "processor"),
        }
    }
}

impl PCSClient {
    pub fn new(client: ClientWithMiddleware) -> Self {
        Self { client }
    }

    async fn get(&self, url: &str) -> eyre::Result<reqwest::Response> {
        Ok(self.client.get(url).send().await?.error_for_status()?)
    }

    /// The TCB info for a family of TDX platforms: `fmspc` is the family, six bytes in hex,
    /// from the platform's certificate.
    pub async fn get_tdx_tcb_info(&self, fmspc: &str) -> eyre::Result<Signed> {
        let url =
            format!("https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc={fmspc}");
        self.signed(&url, TCB_INFO_ISSUER_CHAIN_HEADER).await
    }

    /// The identity of the quoting enclave for TDX.
    pub async fn get_tdx_qe_identity(&self) -> eyre::Result<Signed> {
        let url = "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity";
        self.signed(url, ENCLAVE_IDENTITY_ISSUER_CHAIN_HEADER).await
    }

    /// Everything Intel publishes that `quote` is checked against, for
    /// [`teeware_dcap::Quote::verify`].
    pub async fn get_tdx_collateral(
        &self,
        quote: &teeware_dcap::Quote,
    ) -> eyre::Result<teeware_dcap::Collateral> {
        let fmspc: String = quote.fmspc()?.iter().map(|b| format!("{b:02X}")).collect();
        let ca = match quote.pck_ca()? {
            teeware_dcap::PckCa::Platform => CaType::Platform,
            teeware_dcap::PckCa::Processor => CaType::Processor,
        };
        let tcb_info = self.get_tdx_tcb_info(&fmspc).await?;
        let qe_identity = self.get_tdx_qe_identity().await?;
        Ok(teeware_dcap::Collateral {
            tcb_info: tcb_info.body,
            tcb_info_issuer_chain: tcb_info.issuer_chain,
            qe_identity: qe_identity.body,
            qe_identity_issuer_chain: qe_identity.issuer_chain,
            pck_crl: self.get_pck_clr(ca).await?,
            root_crl: self.get_root_ca_crl().await?,
        })
    }

    /// The revocation list of Intel's root, DER.
    pub async fn get_root_ca_crl(&self) -> eyre::Result<Vec<u8>> {
        Ok(self.get(ROOT_CA_CRL_URL).await?.bytes().await?.to_vec())
    }

    /// The revocation list of the authority that issues platforms' certificates, DER.
    pub async fn get_pck_clr(&self, ca_type: CaType) -> eyre::Result<Vec<u8>> {
        let url = format!(
            "https://api.trustedservices.intel.com:443/sgx/certification/v4/pckcrl?ca={ca_type}&encoding=der"
        );
        Ok(self.get(&url).await?.bytes().await?.to_vec())
    }

    /// Fetches signed JSON, and its issuer chain from the header `issuer_chain`.
    async fn signed(&self, url: &str, issuer_chain: &str) -> eyre::Result<Signed> {
        let response = self.get(url).await?;
        let issuer_chain = response
            .headers()
            .get(issuer_chain)
            .ok_or(eyre::eyre!("Issuer chain header not found"))?
            .to_str()?;
        let issuer_chain = urlencoding::decode(issuer_chain)?.into_owned().into_bytes();
        let body = response.bytes().await?.to_vec();
        Ok(Signed { body, issuer_chain })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_test_support::{new_test_http_client, test_now, testdata_dir};
    use x509_parser::prelude::FromDer;

    // These run on a Confidential VM (TDX) and against Intel's service: see the README.

    /// A quote verifies with the collateral fetched for it.
    #[tokio::test]
    async fn get_tdx_collateral() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let quote = teeware_tsm_configfs::new_test_tsm_client(&dir)?.get_report([0x42; 64])?;
        let quote = teeware_dcap::Quote::parse(&quote)?;
        let client = PCSClient::new(new_test_http_client(&dir));
        let collateral = client.get_tdx_collateral(&quote).await?;
        quote.verify(&collateral, test_now(&dir)?)?;
        Ok(())
    }

    #[tokio::test]
    async fn get_crls() -> eyre::Result<()> {
        let parse = |crl: Vec<u8>| {
            x509_parser::revocation_list::CertificateRevocationList::from_der(&crl).map(|_| ())
        };
        let client = PCSClient::new(new_test_http_client(&testdata_dir!()));
        parse(client.get_root_ca_crl().await?)?;
        parse(client.get_pck_clr(CaType::Platform).await?)?;
        parse(client.get_pck_clr(CaType::Processor).await?)?;
        Ok(())
    }
}
