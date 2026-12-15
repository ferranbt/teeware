//! Google Compute Engine's vTPM, for [`teeware_tss_client`].
//!
//! Every Shielded or Confidential VM has an attestation key (AK) that Google certifies. The
//! vTPM keeps, in NV indices, the template that recreates the key and its certificate, for
//! RSA and for ECC. A quote signed by that key, with the certificate, shows that the PCRs
//! are those of a VM on Compute Engine:
//!
//! ```no_run
//! use teeware_tss_client::{attest, DeviceTransport, TssClient};
//! use teeware_tss_client_gcp::{AkAlgorithm, AK_ROOT};
//!
//! let mut client = TssClient::new(DeviceTransport::default());
//! let attestation = attest(&mut client, &AkAlgorithm::Ecc, b"a nonce", &[0, 7])?;
//! attestation.verify(&attestation.certificate_chain()?, AK_ROOT)?;
//! # Ok::<(), teeware_tss_client_gcp::Error>(())
//! ```

pub use teeware_tss_client::Error;
use teeware_tss_client::{handles, Platform, PrimaryKey, Result, Transport, TssClient};
use x509_parser::der_parser::parse_der;
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::{FromDer, X509Certificate};

/// The root of the certificates Google issues for attestation keys ("EK/AK CA Root"), DER.
pub const AK_ROOT: &[u8] = include_bytes!("fixtures/ak_root.crt");

/// Which of the VM's two attestation keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AkAlgorithm {
    /// RSA 2048, signing with RSASSA and SHA-256.
    Rsa,
    /// NIST P-256, signing with ECDSA and SHA-256.
    Ecc,
}

impl AkAlgorithm {
    /// The NV index of the key's certificate (DER).
    pub fn certificate_index(self) -> u32 {
        match self {
            Self::Rsa => 0x01c1_0000,
            Self::Ecc => 0x01c1_0002,
        }
    }

    /// The NV index of the key's template (a `TPMT_PUBLIC`).
    pub fn template_index(self) -> u32 {
        match self {
            Self::Rsa => 0x01c1_0001,
            Self::Ecc => 0x01c1_0003,
        }
    }
}

impl Platform for AkAlgorithm {
    /// The primary key of the endorsement hierarchy that the template in NV describes.
    fn load_ak<T: Transport>(&self, client: &mut TssClient<T>) -> Result<PrimaryKey> {
        let template = client.nv_read(handles::OWNER, self.template_index())?;
        client.create_primary(handles::ENDORSEMENT, &template)
    }

    fn ak_certificate<T: Transport>(&self, client: &mut TssClient<T>) -> Result<Vec<u8>> {
        let mut certificate = client.nv_read(handles::OWNER, self.certificate_index())?;
        // The index may be larger than the certificate: keep the certificate it starts with.
        let (rest, _) = X509Certificate::from_der(&certificate).map_err(Error::certificate)?;
        let length = certificate.len() - rest.len();
        certificate.truncate(length);
        Ok(certificate)
    }
}

/// The VM an attestation key belongs to, as Google wrote it in the key's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub zone: String,
    pub project_number: u64,
    pub project_id: String,
    pub instance_id: u64,
    pub instance_name: String,
}

/// The certificate extension that holds an [`Instance`].
const INSTANCE_EXTENSION: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 21];

impl Instance {
    /// What an attestation key's certificate (DER) says of the VM. It is Google's word once
    /// the certificate is verified: [`teeware_tss_client::Attestation::verify`] with [`AK_ROOT`].
    pub fn of(certificate: &[u8]) -> Result<Self> {
        Self::read(certificate).map_err(Error::certificate)
    }

    fn read(certificate: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
        let (_, certificate) = X509Certificate::from_der(certificate)?;
        let oid = Oid::from(INSTANCE_EXTENSION).map_err(|_| "not an OID")?;
        let extension = certificate
            .extensions()
            .iter()
            .find(|extension| extension.oid == oid)
            .ok_or("the certificate does not say which VM it is for")?;
        // A sequence: zone, project number, project id, instance id, instance name.
        let (_, fields) = parse_der(extension.value)?;
        let fields = fields.as_sequence()?;
        if fields.len() < 5 {
            return Err(format!("the certificate's VM has {} fields", fields.len()).into());
        }
        let text = |i: usize| {
            Ok::<_, Box<dyn std::error::Error>>(
                std::str::from_utf8(fields[i].as_slice()?)?.to_string(),
            )
        };
        Ok(Self {
            zone: text(0)?,
            project_number: fields[1].as_u64()?,
            project_id: text(2)?,
            instance_id: fields[3].as_u64()?,
            instance_name: text(4)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_tss_client::{
        algorithms, attest, certificate_chain, new_test_tss_client, testdata_dir, verify_chain,
        Signature,
    };

    // These run on the vTPM of a Confidential VM (TDX): see the README.

    /// What the quotes are for, and of.
    const QUALIFYING_DATA: [u8; 32] = [0x42; 32];
    const PCRS: [u32; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 14, 16, 23];

    /// The key a certificate is for.
    fn key_of(certificate: &[u8]) -> Vec<u8> {
        let (_, certificate) = X509Certificate::from_der(certificate).unwrap();
        certificate.public_key().subject_public_key.data.to_vec()
    }

    /// What [`certificate_chain`] fetches with, for a test whose fixture is the folder `dir`.
    fn fetch(dir: &str) -> impl Fn(&str) -> eyre::Result<Vec<u8>> {
        let client = teeware_test_support::new_test_http_client(dir);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        move |url| {
            runtime.block_on(async {
                let response = client.get(url).send().await?.error_for_status()?;
                Ok(response.bytes().await?.to_vec())
            })
        }
    }

    fn an_attestation_verifies(dir: &str, algorithm: AkAlgorithm) -> eyre::Result<()> {
        let mut client = new_test_tss_client(dir)?;
        let attestation = attest(&mut client, &algorithm, &QUALIFYING_DATA, &PCRS)?;
        let chain = certificate_chain(&attestation.ak_certificate, fetch(dir))?;
        attestation.verify(&chain, AK_ROOT)?;

        // It is for the data asked, of the PCRs asked, by the kind of key asked.
        assert_eq!(attestation.quote.extra_data.0, QUALIFYING_DATA);
        let indices: Vec<u32> = attestation.pcrs.iter().map(|(pcr, _)| *pcr).collect();
        assert_eq!(indices, PCRS);
        // A machine that booted measured its firmware.
        assert_ne!(attestation.pcrs[0].1, [0; 32]);
        match (algorithm, &attestation.signature) {
            (AkAlgorithm::Rsa, Signature::Rsassa { .. }) => {
                assert_eq!(attestation.ak_public[..2], algorithms::RSA.to_be_bytes())
            }
            (AkAlgorithm::Ecc, Signature::Ecdsa { .. }) => {
                assert_eq!(attestation.ak_public[..2], algorithms::ECC.to_be_bytes())
            }
            (_, signature) => {
                return Err(eyre::eyre!("not the signature of that key: {signature:?}"))
            }
        }

        // Not a quote that differs in one bit, not other PCR values or fewer, and not
        // signed by another key.
        let mut other = attestation.clone();
        other.quote_bytes[20] ^= 1;
        assert!(other.verify(&chain, AK_ROOT).is_err());
        let mut other = attestation.clone();
        other.pcrs[3].1[0] ^= 1;
        assert!(other.verify(&chain, AK_ROOT).is_err());
        let mut fewer = attestation.clone();
        fewer.pcrs.pop();
        assert!(fewer.verify(&chain, AK_ROOT).is_err());
        assert!(attestation.verify_signature(&key_of(&chain[1])).is_err());
        Ok(())
    }

    #[test]
    fn an_rsa_attestation_verifies() -> eyre::Result<()> {
        an_attestation_verifies(&testdata_dir!(), AkAlgorithm::Rsa)
    }

    #[test]
    fn an_ecc_attestation_verifies() -> eyre::Result<()> {
        an_attestation_verifies(&testdata_dir!(), AkAlgorithm::Ecc)
    }

    #[test]
    fn the_certificate_says_which_vm() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        let instance = Instance::of(&AkAlgorithm::Ecc.ak_certificate(&mut client)?)?;
        assert!(!instance.zone.is_empty() && !instance.project_id.is_empty());
        assert!(!instance.instance_name.is_empty());
        assert!(instance.project_number != 0 && instance.instance_id != 0);
        Ok(())
    }

    #[test]
    fn a_chain_ends_at_googles_root() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let leaf = AkAlgorithm::Rsa.ak_certificate(&mut new_test_tss_client(&dir)?)?;
        let chain = certificate_chain(&leaf, fetch(&dir))?;
        assert_eq!(verify_chain(&chain, AK_ROOT)?, key_of(&leaf));

        // Not without the root, not out of order, and not with a certificate changed.
        assert!(verify_chain(&chain[..2], AK_ROOT).is_err());
        let disordered = [chain[1].clone(), chain[0].clone(), chain[2].clone()];
        assert!(verify_chain(&disordered, AK_ROOT).is_err());
        let mut changed = chain.clone();
        changed[1][300] ^= 1;
        assert!(verify_chain(&changed, AK_ROOT).is_err());
        Ok(())
    }

    #[test]
    fn the_chain_goes_up_to_the_root() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let leaf = AkAlgorithm::Rsa.ak_certificate(&mut new_test_tss_client(&dir)?)?;
        // The certificate, one of Google's above it, and the root.
        let chain = certificate_chain(&leaf, fetch(&dir))?;
        assert_eq!(chain.len(), 3);
        assert_eq!((&chain[0], &chain[2][..]), (&leaf, AK_ROOT));

        // A fetch that fails fails the chain, and so does a chain that never ends. The root
        // names no issuer: nothing is fetched for it.
        let nothing = |url: &str| Err(eyre::eyre!("no network for {url}"));
        assert!(certificate_chain(&leaf, nothing).is_err());
        assert_eq!(certificate_chain(AK_ROOT, nothing)?, [AK_ROOT]);
        let again = |_: &str| Ok::<_, Error>(chain[1].clone());
        assert!(certificate_chain(&leaf, again).is_err());
        Ok(())
    }
}
