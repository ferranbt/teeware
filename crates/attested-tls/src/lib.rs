//! TLS with a TEE: the server's certificate carries the evidence of the TEE that holds its
//! key, and the client checks it in the handshake.
//!
//! The evidence is made for the certificate: its report data is the hash of the
//! certificate's key, dates and name ([`binding`]), so it proves nothing in another one.
//! It comes with all that checking it needs, so the client asks nobody.
//!
//! ```no_run
//! # async fn example() -> Result<(), teeware_attested_tls::Error> {
//! use std::time::Duration;
//! use teeware_attested_tls::{AttestedCertificate, AttestedVerifier, KernelReport, Verified};
//!
//! // In the TEE.
//! let hour = Duration::from_secs(3600);
//! let certificate = AttestedCertificate::issue("tee.example", hour, &KernelReport::new()?).await?;
//! let server = certificate.server_config()?;
//!
//! // The client: which TEEs it talks to is its own to say.
//! let client = AttestedVerifier::new(|verified: &Verified| match verified {
//!     Verified::Tdx { report, .. } => report.mr_td == [0; 48],
//!     _ => false,
//! })
//! .client_config()?;
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::digest::{digest, SHA512};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use teeware_dcap::{Collateral, Quote, TcbStatus};
use teeware_pcs_client::PCSClient;
use teeware_tsm_configfs::{Fs, LocalFs, TsmClient};
use x509_parser::prelude::{FromDer, X509Certificate};

pub use rcgen::KeyPair;

// shortcut: an arc of 2.25, where anyone may take one, and not of a registered
// organisation; change it if teeware gets a number of its own.
const EVIDENCE_OID: &[u64] = &[2, 25, 4903712660318845171];
const EVIDENCE_OID_TEXT: &str = "2.25.4903712660318845171";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the certificate cannot be made: {0}")]
    Issue(String),
    #[error("the TEE gives no evidence: {0}")]
    Attester(String),
    #[error("not the certificate of a TEE: {0}")]
    Certificate(String),
    #[error("not the evidence of a TEE: {0}")]
    Evidence(String),
    #[error("the evidence is of another certificate")]
    Binding,
    #[error(transparent)]
    Tdx(#[from] teeware_dcap::Error),
    #[error("the platform is revoked")]
    Revoked,
    #[error(transparent)]
    SevSnp(#[from] teeware_sev_snp::Error),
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

/// What a TEE gives to prove what it is, with all that checking it needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Evidence {
    /// A TDX quote, and what Intel publishes that it is checked against.
    Tdx {
        quote: Vec<u8>,
        collateral: Collateral,
    },
    /// An SEV-SNP report, and the table of its certificates as the kernel gives it.
    SevSnp {
        report: Vec<u8>,
        certificates: Vec<u8>,
    },
    #[cfg(test)]
    Fake { report_data: Vec<u8> },
}

/// Evidence that was checked: it is genuine, and of the certificate it came in.
#[derive(Debug, Clone)]
pub enum Verified {
    Tdx {
        report: Box<teeware_dcap::TdReport>,
        tcb: teeware_dcap::Tcb,
    },
    SevSnp(Box<teeware_sev_snp::Report>),
    #[cfg(test)]
    Fake,
}

impl Evidence {
    /// Checks that the evidence is genuine at `now` and made for `report_data`.
    pub fn verify(&self, report_data: &[u8; 64], now: SystemTime) -> Result<Verified> {
        let (verified, of) = match self {
            Evidence::Tdx { quote, collateral } => {
                let quote = Quote::parse(quote)?;
                let tcb = quote.verify(collateral, now)?;
                quote.verify_td_attributes()?;
                if tcb.status == TcbStatus::Revoked {
                    return Err(Error::Revoked);
                }
                let of = quote.report.report_data;
                (
                    Verified::Tdx {
                        report: Box::new(quote.report),
                        tcb,
                    },
                    of,
                )
            }
            Evidence::SevSnp {
                report,
                certificates,
            } => {
                let report = teeware_sev_snp::Report::parse(report)?;
                let certificates = teeware_sev_snp::Certificates::parse_table(certificates)?;
                report.verify(&certificates, now)?;
                let of = report.report_data;
                (Verified::SevSnp(Box::new(report)), of)
            }
            #[cfg(test)]
            Evidence::Fake { report_data } => {
                let of = report_data
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Binding)?;
                (Verified::Fake, of)
            }
        };
        if &of != report_data {
            return Err(Error::Binding);
        }
        Ok(verified)
    }
}

/// How a TEE gives evidence of itself.
#[allow(async_fn_in_trait)]
pub trait Attester {
    /// Evidence made for `report_data`.
    async fn attest(&self, report_data: [u8; 64]) -> Result<Evidence>;
}

/// The evidence the kernel gives (`configfs-tsm`): a TDX quote or an SEV-SNP report,
/// whichever the machine is.
pub struct KernelReport<F: Fs = LocalFs> {
    pub tsm: TsmClient<F>,
    /// Where Intel's collateral of a TDX quote is fetched.
    pub pcs: PCSClient,
}

impl KernelReport {
    pub fn new() -> Result<Self> {
        let tsm = TsmClient::new().map_err(|e| Error::Attester(e.to_string()))?;
        Ok(Self {
            tsm,
            pcs: PCSClient::default(),
        })
    }
}

impl<F: Fs> Attester for KernelReport<F> {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Evidence> {
        let failed = |e: &dyn std::fmt::Display| Error::Attester(e.to_string());
        let report = self.tsm.get_report(report_data).map_err(|e| failed(&e))?;
        match self.tsm.get_provider().map_err(|e| failed(&e))?.as_str() {
            "tdx_guest" => {
                let quote = Quote::parse(&report)?;
                let collateral = self.pcs.get_tdx_collateral(&quote).await;
                Ok(Evidence::Tdx {
                    quote: report,
                    collateral: collateral.map_err(|e| failed(&e))?,
                })
            }
            "sev_guest" => {
                let certificates = self.tsm.get_auxiliary().map_err(|e| failed(&e))?;
                Ok(Evidence::SevSnp {
                    report,
                    certificates,
                })
            }
            other => Err(Error::Attester(format!(
                "{other} is not a TEE that is known"
            ))),
        }
    }
}

/// A key and its self-signed certificate, which carries the evidence of the TEE the key
/// is in.
pub struct AttestedCertificate {
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

impl AttestedCertificate {
    /// A certificate for `name` with a new key, valid from now for `validity`.
    pub async fn issue(name: &str, validity: Duration, attester: &impl Attester) -> Result<Self> {
        let key = KeyPair::generate().map_err(|e| Error::Issue(e.to_string()))?;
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
        let failed = |e: &dyn std::fmt::Display| Error::Issue(e.to_string());
        let seconds = |at: SystemTime| at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let date = |at| time::OffsetDateTime::from_unix_timestamp(seconds(at) as i64);

        let report_data = binding(
            &key.public_key_der(),
            seconds(not_before),
            seconds(not_after),
            name,
        );
        let evidence =
            postcard::to_allocvec(&attester.attest(report_data).await?).map_err(|e| failed(&e))?;

        let mut params =
            rcgen::CertificateParams::new(vec![name.to_string()]).map_err(|e| failed(&e))?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.not_before = date(not_before).map_err(|e| failed(&e))?;
        params.not_after = date(not_after).map_err(|e| failed(&e))?;
        let extension = rcgen::CustomExtension::from_oid_content(EVIDENCE_OID, evidence);
        params.custom_extensions.push(extension);
        let certificate = params.self_signed(key).map_err(|e| failed(&e))?;

        Ok(Self {
            certificate: certificate.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        })
    }

    /// For a server that presents the certificate.
    pub fn server_config(&self) -> Result<ServerConfig> {
        Ok(ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![self.certificate.clone()], self.key.clone_key())?)
    }
}

/// Which TEEs a client talks to, of those whose evidence is genuine: by their measurements,
/// say.
pub trait Policy: Send + Sync {
    fn accepts(&self, verified: &Verified) -> bool;
}

impl<F: Fn(&Verified) -> bool + Send + Sync> Policy for F {
    fn accepts(&self, verified: &Verified) -> bool {
        self(verified)
    }
}

/// Accepts the certificate of a server if it carries evidence that is genuine, made for
/// that certificate, and of a TEE the policy accepts.
pub struct AttestedVerifier {
    policy: Box<dyn Policy>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for AttestedVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttestedVerifier")
    }
}

impl AttestedVerifier {
    pub fn new(policy: impl Policy + 'static) -> Self {
        Self {
            policy: Box::new(policy),
            provider: provider(),
        }
    }

    /// For a client that connects to such servers only.
    pub fn client_config(self) -> Result<ClientConfig> {
        Ok(ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(self))
            .with_no_client_auth())
    }

    /// Checks `certificate` at `now`, apart from its name.
    pub fn verify(&self, certificate: &[u8], now: SystemTime) -> Result<Verified> {
        let malformed = |e: &dyn std::fmt::Display| Error::Certificate(e.to_string());
        let (_, parsed) = X509Certificate::from_der(certificate).map_err(|e| malformed(&e))?;
        let (not_before, not_after) = (parsed.validity().not_before, parsed.validity().not_after);
        let seconds = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
        if seconds < not_before.timestamp() || seconds > not_after.timestamp() {
            return Err(Error::Certificate("it is not valid now".into()));
        }
        let name = parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|name| name.as_str().ok());
        let name = name.ok_or_else(|| Error::Certificate("it has no name".into()))?;
        let extension = parsed
            .extensions()
            .iter()
            .find(|extension| extension.oid.to_id_string() == EVIDENCE_OID_TEXT)
            .ok_or_else(|| Error::Certificate("it carries no evidence".into()))?;
        let evidence: Evidence =
            postcard::from_bytes(extension.value).map_err(|e| Error::Evidence(e.to_string()))?;

        let report_data = binding(
            parsed.public_key().raw,
            not_before.timestamp() as u64,
            not_after.timestamp() as u64,
            name,
        );
        let verified = evidence.verify(&report_data, now)?;
        if !self.policy.accepts(&verified) {
            return Err(Error::Certificate(
                "its TEE is not one that is accepted".into(),
            ));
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
        self.verify(certificate, UNIX_EPOCH + Duration::from_secs(now.as_secs()))
            .map_err(|e| rustls::Error::General(e.to_string()))?;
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
    use rustls::time_provider::TimeProvider;
    use rustls::{ClientConnection, ServerConnection};
    use std::sync::atomic::{AtomicBool, Ordering};

    const HOUR: Duration = Duration::from_secs(3600);
    const NAME: &str = "tee.test";

    /// A TEE whose evidence is what it was asked for, or for something else.
    struct Fake(Option<[u8; 64]>);

    impl Attester for Fake {
        async fn attest(&self, report_data: [u8; 64]) -> Result<Evidence> {
            Ok(Evidence::Fake {
                report_data: self.0.unwrap_or(report_data).to_vec(),
            })
        }
    }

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
    ) -> eyre::Result<()> {
        let config =
            ClientConfig::builder_with_details(verifier.provider.clone(), Arc::new(At(now)))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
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
        Ok(())
    }

    fn anyone() -> AttestedVerifier {
        AttestedVerifier::new(|_: &Verified| true)
    }

    #[tokio::test]
    async fn a_connection_needs_evidence_of_its_certificate() -> eyre::Result<()> {
        let now = SystemTime::now();
        let certificate = AttestedCertificate::issue(NAME, HOUR, &Fake(None)).await?;

        let asked = Arc::new(AtomicBool::new(false));
        let seen = asked.clone();
        let policy = move |verified: &Verified| {
            seen.store(true, Ordering::Relaxed);
            matches!(verified, Verified::Fake)
        };
        connect(&certificate, AttestedVerifier::new(policy), NAME, now)?;
        assert!(asked.load(Ordering::Relaxed));

        // Another name, a time out of its dates, a TEE that is not accepted.
        assert!(connect(&certificate, anyone(), "other.test", now).is_err());
        assert!(connect(&certificate, anyone(), NAME, now + 2 * HOUR).is_err());
        assert!(connect(&certificate, anyone(), NAME, now - HOUR).is_err());
        let nobody = AttestedVerifier::new(|_: &Verified| false);
        assert!(connect(&certificate, nobody, NAME, now).is_err());

        // Evidence of something else.
        let other = AttestedCertificate::issue(NAME, HOUR, &Fake(Some([1; 64]))).await?;
        assert!(connect(&other, anyone(), NAME, now).is_err());
        assert!(matches!(
            anyone().verify(&other.certificate, now),
            Err(Error::Binding)
        ));

        // The same evidence in a certificate of another key: of the same dates and name.
        let seconds = |at: SystemTime| at.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let (key, start) = (
            KeyPair::generate()?,
            UNIX_EPOCH + Duration::from_secs(seconds(now)),
        );
        let genuine = binding(
            &key.public_key_der(),
            seconds(start),
            seconds(start + HOUR),
            NAME,
        );
        let thief = KeyPair::generate()?;
        let stolen = AttestedCertificate::issue_with(
            &thief,
            NAME,
            start,
            start + HOUR,
            &Fake(Some(genuine)),
        )
        .await?;
        assert!(matches!(
            anyone().verify(&stolen.certificate, now),
            Err(Error::Binding)
        ));
        let own =
            AttestedCertificate::issue_with(&key, NAME, start, start + HOUR, &Fake(Some(genuine)))
                .await?;
        anyone().verify(&own.certificate, now)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_certificate_without_evidence_is_refused() -> eyre::Result<()> {
        let now = SystemTime::now();
        let key = KeyPair::generate()?;
        let certificate = |params: rcgen::CertificateParams| -> eyre::Result<_> {
            Ok(AttestedCertificate {
                certificate: params.self_signed(&key)?.der().clone(),
                key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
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
        use teeware_test_support::{new_test_http_client, test_now, test_tee, testdata_dir};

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
        };
        let certificate =
            AttestedCertificate::issue_with(&key, NAME, now, now + HOUR, &attester).await?;

        // It booted: what it measured is not nothing.
        let policy = |verified: &Verified| match verified {
            Verified::Tdx { report, .. } => report.mr_td != [0; 48],
            Verified::SevSnp(report) => report.measurement != [0; 48],
            Verified::Fake => false,
        };
        connect(&certificate, AttestedVerifier::new(policy), NAME, now)?;
        assert!(connect(&certificate, anyone(), "other.test", now).is_err());
        assert!(connect(&certificate, anyone(), NAME, now + 2 * HOUR).is_err());
        Ok(())
    }
}
