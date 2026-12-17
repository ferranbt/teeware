//! AMD's Key Distribution Service: where the certificates of an SEV-SNP report come from
//! when the host does not hand them over with it.

use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use teeware_sev_snp::{Certificates, Report};

// shortcut: Milan only, as the verifier; the family comes from the report's CPUID fields
// (version 3 on) once there is another to test on.
const MILAN: &str = "https://kdsintf.amd.com/vcek/v1/Milan";

/// A client of AMD's service. [`KdsClient::default`] is over the network as is;
/// [`KdsClient::new`] takes a client with middleware, to answer from somewhere else.
pub struct KdsClient {
    client: ClientWithMiddleware,
}

impl Default for KdsClient {
    fn default() -> Self {
        Self::new(ClientBuilder::new(reqwest::Client::new()).build())
    }
}

impl KdsClient {
    pub fn new(client: ClientWithMiddleware) -> Self {
        Self { client }
    }

    async fn get(&self, url: &str) -> eyre::Result<Vec<u8>> {
        let response = self.client.get(url).send().await?.error_for_status()?;
        Ok(response.bytes().await?.to_vec())
    }

    /// The certificates `report` is verified with, for
    /// [`teeware_sev_snp::Report::verify`]: that of the key of its chip at its versions,
    /// and those of AMD above it. Not for a report signed with a cloud's key (VLEK), as on
    /// AWS: AMD gives that certificate to the cloud alone, and the host hands it over.
    pub async fn get_certificates(&self, report: &Report) -> eyre::Result<Certificates> {
        let chip: String = report.chip_id.iter().map(|b| format!("{b:02x}")).collect();
        let tcb = report.reported_tcb;
        let vcek = format!(
            "{MILAN}/{chip}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
            tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
        );
        let vcek = self.get(&vcek).await?;
        // The family's certificate, then the root, PEM.
        let chain = self.get(&format!("{MILAN}/cert_chain")).await?;
        let mut chain = x509_parser::pem::Pem::iter_from_buffer(&chain);
        let mut next = || {
            eyre::Ok(
                chain
                    .next()
                    .ok_or_else(|| eyre::eyre!("a chain of two"))??,
            )
        };
        Ok(Certificates {
            signer: vcek,
            ask: next()?.contents,
            ark: next()?.contents,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_test_support::{new_test_http_client, test_now, testdata_dir};

    // This runs on a Confidential VM (SEV-SNP) and against AMD's service: see the README.

    /// A report verifies with the certificates fetched for it.
    #[tokio::test]
    async fn get_certificates() -> eyre::Result<()> {
        let dir = testdata_dir!("gcp-sev-snp");
        let report = teeware_tsm_configfs::new_test_tsm_client(&dir)?.get_report([0x42; 64])?;
        let report = Report::parse(&report)?;
        let client = KdsClient::new(new_test_http_client(&dir));
        let certificates = client.get_certificates(&report).await?;
        report.verify(&certificates, test_now(&dir)?)?;
        Ok(())
    }
}
