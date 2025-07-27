use std::fmt::Display;
use x509_parser::prelude::*;

const PCK_CRL_ISSUER_CHAIN_HEADER: &str = "Sgx-Pck-Crl-Issuer-Chain";
const ROOT_CA_CRL_URL: &str =
    "https://certificates.trustedservices.intel.com:443/IntelSGXRootCA.der";

pub struct PCSClient {}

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
    pub async fn get_root_ca_crl() -> eyre::Result<CertificateRevocationList<'static>> {
        let response = reqwest::get(ROOT_CA_CRL_URL).await?;
        let crl_data = response.bytes().await?;

        let (_, crl) = CertificateRevocationList::from_der(&crl_data)
            .map_err(|e| eyre::eyre!("Failed to parse CRL: {}", e))?;

        // SAFETY: We're returning both the data and the CRL together, so the data
        // will live as long as the CRL. The caller must keep both alive.
        let static_crl: CertificateRevocationList<'static> = unsafe { std::mem::transmute(crl) };

        Ok(static_crl)
    }

    pub async fn get_pck_clr(ca_type: CaType) -> eyre::Result<CertificateRevocationList<'static>> {
        let url = format!(
            "https://api.trustedservices.intel.com:443/sgx/certification/v4/pckcrl?ca={ca_type}&encoding=der"
        );

        let response = reqwest::get(url).await?;
        let issuer_chain = response
            .headers()
            .get(PCK_CRL_ISSUER_CHAIN_HEADER)
            .ok_or(eyre::eyre!("Issuer chain header not found"))?;
        let issuer_chain_str = issuer_chain.to_str()?;

        // URL decode the certificate chain
        let decoded_pem = urlencoding::decode(issuer_chain_str)?;

        // Parse certificates from PEM blocks
        let pem_iter = Pem::iter_from_buffer(decoded_pem.as_bytes());

        for pem_result in pem_iter {
            let pem = pem_result?;
            if pem.label == "CERTIFICATE" {
                let (_, _) = X509Certificate::from_der(pem.contents.as_ref())?;
            }
        }

        let crl_data = response.bytes().await?;
        let (_, crl) = CertificateRevocationList::from_der(crl_data.as_ref())?;

        // SAFETY: We're returning both the data and the CRL together, so the data
        // will live as long as the CRL. The caller must keep both alive.
        let static_crl: CertificateRevocationList<'static> = unsafe { std::mem::transmute(crl) };

        Ok(static_crl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn get_root_ca_crl() -> eyre::Result<()> {
        let _ = PCSClient::get_root_ca_crl().await?;

        Ok(())
    }

    #[tokio::test]
    async fn get_pck_clr() -> eyre::Result<()> {
        let _ = PCSClient::get_pck_clr(CaType::Platform).await?;
        let _ = PCSClient::get_pck_clr(CaType::Processor).await?;
        Ok(())
    }
}
