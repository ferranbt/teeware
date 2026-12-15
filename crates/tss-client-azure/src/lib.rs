//! Azure's vTPM, for [`teeware_tss_client`].
//!
//! Every Trusted Launch or confidential VM has an attestation key (AK) that Microsoft
//! certifies. The vTPM keeps the key, at a handle of its own, and its certificate, in an NV
//! index. A quote signed by that key, with the certificate, shows that the PCRs are those
//! of a VM on Azure:
//!
//! ```no_run
//! use teeware_tss_client::{attest, CertificateClient, DeviceTransport, TssClient};
//! use teeware_tss_client_azure::{Ak, AK_ROOT};
//!
//! # async fn example() -> Result<(), teeware_tss_client_azure::Error> {
//! let mut client = TssClient::new(DeviceTransport::default());
//! let attestation = attest(&mut client, &Ak, b"a nonce", &[0, 7])?;
//! let chain = CertificateClient::default().chain(&attestation.ak_certificate).await?;
//! attestation.verify(&chain, AK_ROOT)?;
//! # Ok(())
//! # }
//! ```

use base64::prelude::*;
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
pub use teeware_tss_client::Error;
use teeware_tss_client::{
    handles, nv_certificate, Platform, PrimaryKey, Result, Transport, TssClient,
};

/// The root of the certificates Microsoft issues for attestation keys ("Azure Virtual TPM
/// Root Certificate Authority 2023"), DER.
pub const AK_ROOT: &[u8] = include_bytes!("fixtures/ak_root.crt");

/// Where the vTPM keeps the attestation key: RSA 2048, signing with RSASSA and SHA-256.
pub const AK_HANDLE: u32 = 0x8100_0003;

/// The NV index of the key's certificate (DER).
pub const AK_CERTIFICATE_INDEX: u32 = 0x01c1_01d0;

/// The attestation key of a VM on Azure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ak;

impl Platform for Ak {
    /// The key is in the vTPM for good: there is nothing to load, and nothing to flush.
    fn load_ak<T: Transport>(&self, client: &mut TssClient<T>) -> Result<PrimaryKey> {
        let public = client.read_public(AK_HANDLE)?;
        let handle = AK_HANDLE;
        Ok(PrimaryKey { handle, public })
    }

    fn ak_certificate<T: Transport>(&self, client: &mut TssClient<T>) -> Result<Vec<u8>> {
        nv_certificate(client, AK_CERTIFICATE_INDEX)
    }
}

/// The NV index where the firmware keeps the hardware's report of the VM.
pub const HARDWARE_REPORT_INDEX: u32 = 0x0140_0001;

/// The report of the VM by its hardware, as the firmware took it at boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareReport {
    /// Under SEV-SNP, the attestation report, to verify with AMD's certificates. Under TDX,
    /// the report of the trust domain, which the host makes a quote of: see [`QuoteClient`].
    /// Its report data starts with the SHA-256 of `runtime_data`, which is how the report is
    /// of this vTPM.
    pub report: Vec<u8>,
    /// What the firmware had the report made for, JSON: the public part of the vTPM's
    /// attestation key (`HCLAkPub`) among others.
    pub runtime_data: Vec<u8>,
}

impl HardwareReport {
    /// Checks that the report is of the vTPM whose attestation key is `ak_public`, as in an
    /// [`teeware_tss_client::Attestation`]: `report_data` is that of the report, once it is
    /// verified.
    pub fn verify(&self, report_data: &[u8; 64], ak_public: &[u8]) -> Result<()> {
        let digest = ring::digest::digest(&ring::digest::SHA256, &self.runtime_data);
        if report_data[..32] != *digest.as_ref() {
            return Err(Error::Verify(
                "the report is not for this runtime data".into(),
            ));
        }
        let not_read = || Error::Decode("the runtime data names no attestation key".into());
        let data: serde_json::Value =
            serde_json::from_slice(&self.runtime_data).map_err(|_| not_read())?;
        let keys = data["keys"].as_array().ok_or_else(not_read)?;
        let key = keys
            .iter()
            .find(|key| key["kid"] == "HCLAkPub")
            .ok_or_else(not_read)?;
        let modulus = key["n"].as_str().ok_or_else(not_read)?;
        let modulus = BASE64_URL_SAFE_NO_PAD
            .decode(modulus)
            .map_err(|_| not_read())?;
        // The public part of an RSA key ends with its modulus, after its size.
        let unique = [&(modulus.len() as u16).to_be_bytes()[..], &modulus].concat();
        if modulus.len() < 256 || !ak_public.ends_with(&unique) {
            return Err(Error::Verify(
                "the report is of another attestation key".into(),
            ));
        }
        Ok(())
    }
}

/// A client of the host's service that makes a quote of a trust domain's report, which only
/// answers inside the VM. [`QuoteClient::default`] is over the network as is;
/// [`QuoteClient::new`] takes a client with middleware.
pub struct QuoteClient {
    client: ClientWithMiddleware,
}

impl Default for QuoteClient {
    fn default() -> Self {
        Self::new(ClientBuilder::new(reqwest::Client::new()).build())
    }
}

impl QuoteClient {
    pub fn new(client: ClientWithMiddleware) -> Self {
        Self { client }
    }

    /// The TDX quote of `report`, a [`HardwareReport::report`]: to verify as any quote, with
    /// Intel's collateral.
    pub async fn quote(&self, report: &[u8]) -> Result<Vec<u8>> {
        let not_made =
            |error: &dyn std::fmt::Display| Error::Transport(format!("no quote: {error}"));
        let request = serde_json::json!({ "report": BASE64_URL_SAFE_NO_PAD.encode(report) });
        let request = self
            .client
            .post("http://169.254.169.254/acc/tdquote")
            .json(&request);
        let response = request.send().await.map_err(|error| not_made(&error))?;
        let response = response
            .error_for_status()
            .map_err(|error| not_made(&error))?;
        let answer: serde_json::Value = response.json().await.map_err(|error| not_made(&error))?;
        let quote = answer["quote"]
            .as_str()
            .ok_or_else(|| not_made(&"none in the answer"))?;
        BASE64_URL_SAFE_NO_PAD
            .decode(quote)
            .map_err(|error| not_made(&error))
    }
}

/// Reads the hardware's report from the vTPM.
pub fn hardware_report<T: Transport>(client: &mut TssClient<T>) -> Result<HardwareReport> {
    const HEADER: usize = 32;
    // The report has this much room, whatever its size.
    const REPORT: usize = 1184;
    const SEV_SNP: u32 = 2;
    const TDX: u32 = 4;
    let index = client.nv_read(handles::OWNER, HARDWARE_REPORT_INDEX)?;
    let u32_at = |at: usize| {
        let bytes = index
            .get(at..at + 4)
            .ok_or(Error::Decode("the report is cut short".into()))?;
        Ok::<_, Error>(u32::from_le_bytes(bytes.try_into().unwrap()))
    };
    // After the report: a header of five numbers, the third what the report is, the last
    // the size of what follows.
    let data = HEADER + REPORT + 20;
    let size = match (index.get(..4), u32_at(data - 12)?) {
        (Some(b"HCLA"), SEV_SNP) => REPORT,
        (Some(b"HCLA"), TDX) => 1024,
        _ => return Err(Error::Decode("not a report of the firmware".into())),
    };
    let runtime_data = index.get(data..data.saturating_add(u32_at(data - 4)? as usize));
    let runtime_data = runtime_data.ok_or(Error::Decode("the report is cut short".into()))?;
    Ok(HardwareReport {
        report: index[HEADER..HEADER + size].to_vec(),
        runtime_data: runtime_data.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_tss_client::{
        algorithms, attest, new_test_tss_client, testdata_dir, CertificateClient, Signature,
    };

    // These run on the vTPM of a confidential VM on Azure: see the README.

    #[test]
    fn an_attestation_verifies() -> eyre::Result<()> {
        let dir = testdata_dir!("azure-sev-snp");
        let qualifying_data = [0x42; 32];
        let pcrs = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 14, 16, 23];

        let mut client = new_test_tss_client(&dir)?;
        let attestation = attest(&mut client, &Ak, &qualifying_data, &pcrs)?;
        let http = CertificateClient::new(teeware_test_support::new_test_http_client(&dir));
        let chain = http.chain(&attestation.ak_certificate);
        let chain = tokio::runtime::Runtime::new()?.block_on(chain)?;
        attestation.verify(&chain, AK_ROOT)?;

        // It is for the data asked, of the PCRs asked, by an RSA key.
        assert_eq!(attestation.quote.extra_data.0, qualifying_data);
        let indices: Vec<u32> = attestation.pcrs.iter().map(|(pcr, _)| *pcr).collect();
        assert_eq!(indices, pcrs);
        // A machine that booted measured its firmware.
        assert_ne!(attestation.pcrs[0].1, [0; 32]);
        assert!(matches!(attestation.signature, Signature::Rsassa { .. }));
        assert_eq!(attestation.ak_public[..2], algorithms::RSA.to_be_bytes());

        // Not a quote that differs in one bit, not other PCR values or fewer, and not up to
        // another root.
        let mut other = attestation.clone();
        other.quote_bytes[20] ^= 1;
        assert!(other.verify(&chain, AK_ROOT).is_err());
        let mut other = attestation.clone();
        other.pcrs[3].1[0] ^= 1;
        assert!(other.verify(&chain, AK_ROOT).is_err());
        let mut fewer = attestation.clone();
        fewer.pcrs.pop();
        assert!(fewer.verify(&chain, AK_ROOT).is_err());
        assert!(attestation.verify(&chain, &chain[1]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn the_hardware_report_verifies() -> eyre::Result<()> {
        let dir = testdata_dir!("azure-sev-snp");
        let mut client = new_test_tss_client(&dir)?;
        let hardware = hardware_report(&mut client)?;
        let ak_public = Ak.load_ak(&mut client)?.public;
        let report = teeware_sev_snp::Report::parse(&hardware.report)?;
        let http = teeware_test_support::new_test_http_client(&dir);
        let certificates = teeware_kds_client::KdsClient::new(http)
            .get_certificates(&report)
            .await?;
        report.verify(&certificates, teeware_test_support::test_now(&dir)?)?;

        // The report is of this vTPM: not of other runtime data, and not of another key.
        hardware.verify(&report.report_data, &ak_public)?;
        let mut other = report.report_data;
        other[0] ^= 1;
        assert!(hardware.verify(&other, &ak_public).is_err());
        let mut other = ak_public.clone();
        *other.last_mut().unwrap() ^= 1;
        assert!(hardware.verify(&report.report_data, &other).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn the_hardware_report_verifies_under_tdx() -> eyre::Result<()> {
        let dir = testdata_dir!("azure-tdx");
        let mut client = new_test_tss_client(&dir)?;
        let hardware = hardware_report(&mut client)?;
        let ak_public = Ak.load_ak(&mut client)?.public;

        // The host makes a quote of the report, which verifies as any other.
        let host = QuoteClient::new(teeware_test_support::new_test_tee_http_client(&dir));
        let quote = teeware_dcap::Quote::parse(&host.quote(&hardware.report).await?)?;
        let intel = teeware_test_support::new_test_http_client(&dir);
        let intel = teeware_pcs_client::PCSClient::new(intel);
        let collateral = intel.get_tdx_collateral(&quote).await?;
        quote.verify(&collateral, teeware_test_support::test_now(&dir)?)?;

        // And it is of this vTPM.
        hardware.verify(&quote.report.report_data, &ak_public)?;
        Ok(())
    }
}
