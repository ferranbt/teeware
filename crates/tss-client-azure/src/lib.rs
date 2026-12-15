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

pub use teeware_tss_client::Error;
use teeware_tss_client::{nv_certificate, Platform, PrimaryKey, Result, Transport, TssClient};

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
}
