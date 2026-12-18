//! TLS with a TEE: the server's certificate carries the evidence of the TEE that holds its
//! key, and the client checks it in the handshake.
//!
//! The evidence is made for the certificate: its report data is the hash of the
//! certificate's key, dates and name ([`binding`]), so it proves nothing in another one.
//! It comes with all that checking it needs, so the client asks nobody.
//!
//! ```no_run
//! # async fn example() -> Result<(), teeware_attested_tls::Error> {
//! use std::sync::Arc;
//! use std::time::Duration;
//! use teeware_attested_tls::{AttestedCertificate, AttestedVerifier, KernelReport, Policy};
//!
//! // In the TEE.
//! let hour = Duration::from_secs(3600);
//! let certificate = AttestedCertificate::issue("tee.example", hour, &KernelReport::new()?).await?;
//! let server = certificate.server_config()?;
//!
//! // The client: which TEEs it talks to is its own to say.
//! let client = Arc::new(AttestedVerifier::new(Policy {
//!     mr_td: Some([0; 48]),
//!     ..Policy::default()
//! }))
//! .client_config()?;
//! # Ok(())
//! # }
//! ```

mod types;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::digest::{digest, SHA512};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use teeware_dcap::Quote;
use teeware_pcs_client::PCSClient;
use teeware_tsm_configfs::{Fs, LocalFs, Provider, TsmClient, TsmError};
use teeware_tss_client::{DeviceTransport, Transport, TssClient};
use tokio::sync::watch;

pub use rcgen::KeyPair;
pub use types::{Certificate, Evidence, Policy, Verified, Written};

// shortcut: an arc of 2.25, where anyone may take one, and not of a registered
// organisation; change it if teeware gets a number of its own.
const EVIDENCE_OID: &[u64] = &[2, 25, 4903712660318845171];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the certificate cannot be made: {0}")]
    Issue(#[from] rcgen::Error),
    #[error("the dates of the certificate cannot be written: {0}")]
    Dates(#[from] time::error::ComponentRange),
    #[error("the TEE gives no evidence: {0}")]
    Kernel(#[from] TsmError),
    #[error("Intel's collateral cannot be fetched: {0}")]
    Collateral(String),
    #[error("not a certificate: {0}")]
    NotACertificate(String),
    #[error("the certificate has no name")]
    NoName,
    #[error("the certificate carries no evidence")]
    NoEvidence,
    #[error("the certificate is not valid now")]
    NotValidNow,
    #[error("not the evidence of a TEE: {0}")]
    Evidence(#[from] postcard::Error),
    #[error("the evidence is of another certificate")]
    Binding,
    #[error("the TEE is not one that is accepted")]
    NotAccepted,
    #[error(transparent)]
    Tdx(#[from] teeware_dcap::Error),
    #[error("the platform is revoked")]
    Revoked,
    #[error(transparent)]
    SevSnp(#[from] teeware_sev_snp::Error),
    #[error(transparent)]
    Nitro(#[from] teeware_nitro::Error),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

// ring, as the rest of the workspace: rustls deprecates it for having no post-quantum
// key exchange, which its other provider has at the price of a C library to build.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// What the evidence in a certificate is of: the hash of the certificate's key
/// (`SubjectPublicKeyInfo`), the seconds its validity starts and ends at, and its name.
pub fn binding(key: &[u8], not_before: u64, not_after: u64, name: &str) -> [u8; 64] {
    let dates = [not_before.to_be_bytes(), not_after.to_be_bytes()].concat();
    let hash = digest(&SHA512, &[key, &dates, name.as_bytes()].concat());
    hash.as_ref().try_into().unwrap()
}

/// How a TEE gives evidence of itself.
#[allow(async_fn_in_trait)]
pub trait Attester {
    /// Evidence made for `report_data`.
    async fn attest(&self, report_data: [u8; 64]) -> Result<Written>;
}

/// The evidence the kernel gives (`configfs-tsm`): a TDX quote or an SEV-SNP report,
/// whichever the machine is. On AWS, with the document of the instance's NitroTPM.
pub struct KernelReport<F: Fs = LocalFs, T: Transport = DeviceTransport> {
    pub tsm: TsmClient<F>,
    /// Where Intel's collateral of a TDX quote is fetched.
    pub pcs: PCSClient,
    /// The NitroTPM, on an AWS instance that has one.
    pub nitro: Option<Mutex<TssClient<T>>>,
}

impl KernelReport {
    pub fn new() -> Result<Self> {
        const TPM: &str = "/dev/tpmrm0";
        // Other clouds' TPMs give no such document.
        let vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").unwrap_or_default();
        let nitro = match vendor.trim() == "Amazon EC2" && std::path::Path::new(TPM).exists() {
            true => Some(DeviceTransport::open(TPM).map_err(teeware_nitro::Error::from)?),
            false => None,
        };
        Ok(Self {
            tsm: TsmClient::new()?,
            pcs: PCSClient::default(),
            nitro: nitro.map(|tpm| Mutex::new(TssClient::new(tpm))),
        })
    }
}

impl<F: Fs, T: Transport> Attester for KernelReport<F, T> {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Written> {
        let report = self.tsm.get_report(report_data)?;
        match self.tsm.get_provider()? {
            Provider::Tdx => {
                let collateral = self.pcs.get_tdx_collateral(&Quote::parse(&report)?).await;
                Ok(Written::Tdx {
                    quote: report,
                    collateral: collateral.map_err(|error| Error::Collateral(error.to_string()))?,
                })
            }
            Provider::SevSnp => Ok(Written::SevSnp {
                report,
                certificates: self.tsm.get_auxiliary()?,
                nitro: match &self.nitro {
                    Some(tpm) => {
                        let mut tpm = tpm.lock().unwrap_or_else(|e| e.into_inner());
                        Some(teeware_nitro::attest(&mut tpm, &report_data, None)?)
                    }
                    None => None,
                },
            }),
        }
    }
}

/// A key and its self-signed certificate, which carries the evidence of the TEE the key
/// is in.
pub struct AttestedCertificate {
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    /// Until when clients accept it: the end of its validity, or of its evidence's.
    pub expires: SystemTime,
}

impl AttestedCertificate {
    /// A certificate for `name` with a new key, valid from now for `validity`.
    pub async fn issue(name: &str, validity: Duration, attester: &impl Attester) -> Result<Self> {
        let key = KeyPair::generate()?;
        let now = SystemTime::now();
        Self::issue_with(&key, name, now, now + validity, attester).await
    }

    /// A certificate for `name` and `key`, valid from `not_before` to `not_after`, to the
    /// second.
    pub async fn issue_with(
        key: &KeyPair,
        name: &str,
        not_before: SystemTime,
        not_after: SystemTime,
        attester: &impl Attester,
    ) -> Result<Self> {
        let seconds = |at: SystemTime| at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let date = |at| time::OffsetDateTime::from_unix_timestamp(seconds(at) as i64);

        let report_data = binding(
            &key.public_key_der(),
            seconds(not_before),
            seconds(not_after),
            name,
        );
        let written = attester.attest(report_data).await?;
        let evidence = postcard::to_allocvec(&written)?;
        let expires = Evidence::try_from(written)?.expires()?;

        let mut params = rcgen::CertificateParams::new(vec![name.to_string()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.not_before = date(not_before)?;
        params.not_after = date(not_after)?;
        let extension = rcgen::CustomExtension::from_oid_content(EVIDENCE_OID, evidence);
        params.custom_extensions.push(extension);
        let certificate = params.self_signed(key)?;

        Ok(Self {
            certificate: certificate.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            expires: expires.map_or(not_after, |expires| expires.min(not_after)),
        })
    }

    /// For a server that presents the certificate.
    pub fn server_config(&self) -> Result<ServerConfig> {
        Ok(ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![self.certificate.clone()], self.key.clone_key())?)
    }

    /// A server configuration whose certificate is renewed: one for `name` is issued now, and
    /// another at half of what the last is good for, or a minute after a renewal fails. The
    /// receiver holds the current one; the future renews for as long as it is run.
    pub async fn renewing<'a>(
        name: &str,
        validity: Duration,
        attester: &'a impl Attester,
    ) -> Result<(
        watch::Receiver<Arc<ServerConfig>>,
        impl Future<Output = ()> + 'a,
    )> {
        const RETRY: Duration = Duration::from_secs(60);
        async fn issue(
            name: &str,
            validity: Duration,
            attester: &impl Attester,
        ) -> Result<(Arc<ServerConfig>, Duration)> {
            let certificate = AttestedCertificate::issue(name, validity, attester).await?;
            let left = certificate.expires.duration_since(SystemTime::now());
            let wait = (left.unwrap_or_default() / 2).max(RETRY);
            Ok((Arc::new(certificate.server_config()?), wait))
        }

        let (first, mut wait) = issue(name, validity, attester).await?;
        let (renewed, config) = watch::channel(first);
        let name = name.to_string();
        let renew = async move {
            loop {
                tokio::time::sleep(wait).await;
                wait = match issue(&name, validity, attester).await {
                    Ok((config, wait)) => {
                        renewed.send_replace(config);
                        wait
                    }
                    Err(error) => {
                        tracing::warn!("the certificate is not renewed: {error}");
                        RETRY
                    }
                };
            }
        };
        Ok((config, renew))
    }
}

/// Accepts the certificate of a server if it carries evidence that is genuine, made for
/// that certificate, and of a TEE the policy accepts.
#[derive(Debug)]
pub struct AttestedVerifier {
    policy: Policy,
    provider: Arc<CryptoProvider>,
    accepted: Mutex<Option<Verified>>,
}

impl AttestedVerifier {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            provider: provider(),
            accepted: Mutex::new(None),
        }
    }

    /// For a client that connects to such servers only.
    pub fn client_config(self: Arc<Self>) -> Result<ClientConfig> {
        Ok(ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(self)
            .with_no_client_auth())
    }

    /// The evidence of the last server that was accepted: what it says beyond the policy.
    pub fn accepted(&self) -> Option<Verified> {
        self.accepted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Checks `certificate` at `now`, apart from its name.
    pub fn verify(&self, certificate: &[u8], now: SystemTime) -> Result<Verified> {
        let certificate = Certificate::parse(certificate)?;
        let seconds = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
        if !(certificate.not_before..=certificate.not_after).contains(&seconds) {
            return Err(Error::NotValidNow);
        }
        let report_data = binding(
            &certificate.key,
            certificate.not_before as u64,
            certificate.not_after as u64,
            &certificate.name,
        );
        let verified = certificate.evidence.verify(&report_data, now)?;
        if !self.policy.accepts(&verified) {
            return Err(Error::NotAccepted);
        }
        Ok(verified)
    }
}

impl ServerCertVerifier for AttestedVerifier {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        rustls::client::verify_server_name(&ParsedCertificate::try_from(certificate)?, name)?;
        let verified = self
            .verify(certificate, UNIX_EPOCH + Duration::from_secs(now.as_secs()))
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        *self.accepted.lock().unwrap_or_else(|e| e.into_inner()) = Some(verified);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("only TLS 1.3 is spoken".into()))
    }

    // That the server holds the certificate's key.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use rustls::time_provider::TimeProvider;
    use rustls::{ClientConnection, ServerConnection};
    const HOUR: Duration = Duration::from_secs(3600);
    const NAME: &str = "tee.test";

    #[derive(Debug)]
    struct At(SystemTime);

    impl TimeProvider for At {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(
                self.0.duration_since(UNIX_EPOCH).unwrap(),
            ))
        }
    }

    /// A handshake, in memory, of a client that verifies at `now` with a server.
    fn connect(
        certificate: &AttestedCertificate,
        verifier: AttestedVerifier,
        name: &str,
        now: SystemTime,
    ) -> eyre::Result<Arc<AttestedVerifier>> {
        let verifier = Arc::new(verifier);
        let config =
            ClientConfig::builder_with_details(verifier.provider.clone(), Arc::new(At(now)))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(verifier.clone())
                .with_no_client_auth();
        let mut client = ClientConnection::new(Arc::new(config), name.to_string().try_into()?)?;
        let mut server = ServerConnection::new(Arc::new(certificate.server_config()?))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut sent = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut sent)?;
            }
            let mut sent = &sent[..];
            while !sent.is_empty() {
                server.read_tls(&mut sent)?;
                server.process_new_packets()?;
            }
            let mut sent = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut sent)?;
            }
            let mut sent = &sent[..];
            while !sent.is_empty() {
                client.read_tls(&mut sent)?;
                client.process_new_packets()?;
            }
        }
        Ok(verifier)
    }

    fn anyone() -> AttestedVerifier {
        AttestedVerifier::new(Policy::default())
    }

    #[tokio::test]
    async fn a_certificate_without_evidence_is_refused() -> eyre::Result<()> {
        let now = SystemTime::now();
        let key = KeyPair::generate()?;
        let certificate = |params: rcgen::CertificateParams| -> eyre::Result<_> {
            Ok(AttestedCertificate {
                certificate: params.self_signed(&key)?.der().clone(),
                key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                expires: now + HOUR,
            })
        };
        let mut params = rcgen::CertificateParams::new(vec![NAME.to_string()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, NAME);
        let plain = certificate(params.clone())?;
        assert!(connect(&plain, anyone(), NAME, now).is_err());

        // What is in the place of the evidence is not evidence.
        let extension = rcgen::CustomExtension::from_oid_content(EVIDENCE_OID, vec![0xff; 8]);
        params.custom_extensions.push(extension);
        let garbage = certificate(params)?;
        assert!(matches!(
            anyone().verify(&garbage.certificate, now),
            Err(Error::Evidence(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a_tee_is_connected_to() -> eyre::Result<()> {
        use teeware_test_support::{
            new_test_http_client, test_now, test_platform, test_tee, testdata_dir,
        };
        use teeware_tss_client::new_test_tss_client;

        let dir = testdata_dir!();
        let now = test_now(&dir)?;
        // The key is kept with what was recorded for it: the evidence is of that key.
        let path = format!("{dir}/key.pem");
        if test_tee().is_some() {
            std::fs::write(&path, KeyPair::generate()?.serialize_pem())?;
        }
        let key = KeyPair::from_pem(&std::fs::read_to_string(path)?)?;
        let attester = KernelReport {
            tsm: teeware_tsm_configfs::new_test_tsm_client(&dir)?,
            pcs: PCSClient::new(new_test_http_client(&dir)),
            nitro: match test_platform().starts_with("aws") {
                true => Some(Mutex::new(new_test_tss_client(&dir)?)),
                false => None,
            },
        };
        let certificate =
            AttestedCertificate::issue_with(&key, NAME, now, now + HOUR, &attester).await?;

        // Only a TEE that measures what this one does is accepted.
        let read = Certificate::parse(&certificate.certificate)?;
        let policy = match &read.evidence {
            Evidence::Tdx { quote, .. } => Policy {
                mr_td: Some(quote.report.mr_td),
                rtmrs: quote.report.rtmrs.map(Some),
                ..Policy::default()
            },
            Evidence::SevSnp { report, nitro, .. } => Policy {
                measurement: Some(report.measurement),
                pcrs: nitro.iter().flat_map(|document| &document.pcrs).try_fold(
                    BTreeMap::new(),
                    |mut pcrs, (pcr, value)| {
                        pcrs.insert(*pcr, value[..].try_into()?);
                        eyre::Ok(pcrs)
                    },
                )?,
                ..Policy::default()
            },
        };
        let accepted = || AttestedVerifier::new(policy.clone());
        let verifier = connect(&certificate, accepted(), NAME, now)?;
        assert!(verifier.accepted().is_some());

        // Another name, a time out of its dates.
        assert!(connect(&certificate, accepted(), "other.test", now).is_err());
        assert!(connect(&certificate, accepted(), NAME, now + 2 * HOUR).is_err());
        let refused = accepted().verify(&certificate.certificate, now + 2 * HOUR);
        assert!(matches!(refused, Err(Error::NotValidNow)));

        // A policy of nothing, of another measurement, and of the other kind of TEE too.
        let mut other = policy.clone();
        for value in [&mut other.mr_td, &mut other.measurement] {
            *value = value.map(|mut value| {
                value[0] ^= 1;
                value
            });
        }
        let both = Policy {
            mr_td: policy.mr_td.or(Some([0; 48])),
            measurement: policy.measurement.or(Some([0; 48])),
            ..policy.clone()
        };
        // A PCR that is another, or that the TEE does not say.
        let mut pcr = policy.clone();
        pcr.pcrs.entry(4).or_insert([0; 48])[0] ^= 1;
        for policy in [Policy::default(), other, both, pcr] {
            let refused =
                AttestedVerifier::new(policy.clone()).verify(&certificate.certificate, now);
            assert!(matches!(refused, Err(Error::NotAccepted)), "{policy:?}");
            assert!(connect(&certificate, AttestedVerifier::new(policy), NAME, now).is_err());
        }

        // The same evidence in a certificate of another key, of the same name and dates.
        let (_, parsed) = x509_parser::parse_x509_certificate(&certificate.certificate)?;
        let evidence = parsed.extensions().last().unwrap().value.to_vec();
        let mut params = rcgen::CertificateParams::new(vec![NAME.to_string()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, NAME);
        params.not_before = time::OffsetDateTime::from_unix_timestamp(read.not_before)?;
        params.not_after = time::OffsetDateTime::from_unix_timestamp(read.not_after)?;
        let extension = rcgen::CustomExtension::from_oid_content(EVIDENCE_OID, evidence.clone());
        params.custom_extensions.push(extension);
        let stolen = params.self_signed(&KeyPair::generate()?)?;
        let refused = accepted().verify(stolen.der(), now);
        assert!(matches!(refused, Err(Error::Binding)));

        // Renewed at half of its validity: another certificate takes the first one's place.
        let replayed = Replayed(postcard::from_bytes(&evidence)?);
        tokio::time::pause();
        let (mut config, renew) = AttestedCertificate::renewing(NAME, 2 * HOUR, &replayed).await?;
        let first = config.borrow().clone();
        tokio::select! {
            () = renew => {}
            changed = config.changed() => changed?,
        }
        assert!(!Arc::ptr_eq(&first, &config.borrow()));
        Ok(())
    }

    /// Gives the same evidence whatever it is asked for.
    struct Replayed(Written);

    impl Attester for Replayed {
        async fn attest(&self, _: [u8; 64]) -> Result<Written> {
            Ok(self.0.clone())
        }
    }
}
