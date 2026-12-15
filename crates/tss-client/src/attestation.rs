//! An attestation by a TPM: a quote signed by an attestation key that whoever runs the
//! machine certifies, with what a verifier needs beside it.

use std::collections::BTreeMap;
use std::sync::Mutex;

use reqwest_middleware::{ClientBuilder, ClientWithMiddleware, Middleware, Next};

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256};
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

use crate::primitives::algorithms;
use crate::{ensure, Attest, Error, PrimaryKey, Result, Signature, Transport, TssClient};

/// Where a machine runs, for what differs from one infrastructure to another: where its TPM
/// keeps the attestation key and the key's certificate.
pub trait Platform {
    /// The machine's attestation key, loaded if the TPM does not keep it. A handle that was
    /// loaded is to be flushed when done.
    fn load_ak<T: Transport>(&self, client: &mut TssClient<T>) -> Result<PrimaryKey>;

    /// The certificate the platform issued for the attestation key, DER.
    fn ak_certificate<T: Transport>(&self, client: &mut TssClient<T>) -> Result<Vec<u8>>;
}

/// A quote by a machine's attestation key, decoded, with what a verifier needs beside it.
#[derive(Debug, Clone)]
pub struct Attestation {
    /// The quote: what it is for, the clock, which PCRs and their digest.
    pub quote: Attest,
    /// The quote as the TPM signed it (`TPMS_ATTEST`).
    pub quote_bytes: Vec<u8>,
    pub signature: Signature,
    /// The signature as the TPM gave it (`TPMT_SIGNATURE`).
    pub signature_bytes: Vec<u8>,
    /// The quoted PCRs' values in the SHA-256 bank, by ascending index.
    pub pcrs: Vec<(u32, [u8; 32])>,
    /// The attestation key's public area (`TPMT_PUBLIC`).
    pub ak_public: Vec<u8>,
    /// Its certificate, DER.
    pub ak_certificate: Vec<u8>,
}

/// Quotes `pcrs` of the SHA-256 bank with the machine's attestation key. `qualifying_data` is
/// what the quote is for: a nonce, or a hash.
pub fn attest<T: Transport>(
    client: &mut TssClient<T>,
    platform: &impl Platform,
    qualifying_data: &[u8],
    pcrs: &[u32],
) -> Result<Attestation> {
    let key = platform.load_ak(client)?;
    let quoted = client
        .pcr_read(algorithms::SHA256, pcrs)
        .and_then(|values| {
            let quote = client.quote(key.handle, qualifying_data, algorithms::SHA256, pcrs)?;
            Ok((values, quote))
        });
    // Whatever happened, a key that was loaded does not stay so: a transient handle starts
    // with 0x80. One the TPM keeps stays.
    if key.handle >> 24 == 0x80 {
        client.flush_context(key.handle)?;
    }
    let (values, quote) = quoted?;
    let mut pcrs = Vec::new();
    for (pcr, value) in values {
        let value = value
            .try_into()
            .map_err(|_| Error::Decode(format!("PCR {pcr} is not 32 bytes")))?;
        pcrs.push((pcr, value));
    }
    Ok(Attestation {
        quote: Attest::parse(&quote.attest)?,
        quote_bytes: quote.attest,
        signature: Signature::parse(&quote.signature)?,
        signature_bytes: quote.signature,
        pcrs,
        ak_public: key.public,
        ak_certificate: platform.ak_certificate(client)?,
    })
}

impl Attestation {
    /// Checks that this is the attestation of a machine of the platform whose root
    /// certificate is `root` (DER), given the certificates of [`CertificateClient::chain`]:
    ///
    /// - the chain starts at the attestation key's certificate, ends at `root`, and each
    ///   certificate is signed by the next and valid today;
    /// - the quote is signed by the key the first certificate is for;
    /// - the quote is of [`Self::pcrs`]: those PCRs, with those values.
    ///
    /// What the quote is for (`quote.extra_data`) and which machine it is (what the
    /// certificate says) are for the caller to judge. Both are covered by what is checked
    /// here.
    pub fn verify(&self, chain: &[Vec<u8>], root: &[u8]) -> Result<()> {
        ensure!(
            chain.first() == Some(&self.ak_certificate),
            Verify,
            "the chain does not start at the attestation key's certificate"
        );
        let key = verify_chain(chain, root)?;
        self.verify_signature(&key)?;
        self.verify_pcrs()?;
        // What was decoded beside the bytes is what the bytes say.
        ensure!(
            self.quote == Attest::parse(&self.quote_bytes)?,
            Verify,
            "not the quote that was signed"
        );
        Ok(())
    }

    /// The quote's signature, by `key`: a certificate's subject public key.
    pub fn verify_signature(&self, key: &[u8]) -> Result<()> {
        let invalid = |_| Error::Verify("the quote is not signed by the attestation key".into());
        match Signature::parse(&self.signature_bytes)? {
            Signature::Rsassa {
                hash: algorithms::SHA256,
                signature,
            } => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key)
                .verify(&self.quote_bytes, &signature.0)
                .map_err(invalid),
            Signature::Ecdsa {
                hash: algorithms::SHA256,
                r,
                s,
            } => {
                let (r, s) = (r.0, s.0);
                ensure!(
                    r.len() <= 32 && s.len() <= 32,
                    Verify,
                    "not a P-256 signature"
                );
                // Each half as 32 bytes.
                let mut signature = [0; 64];
                signature[32 - r.len()..32].copy_from_slice(&r);
                signature[64 - s.len()..].copy_from_slice(&s);
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key)
                    .verify(&self.quote_bytes, &signature)
                    .map_err(invalid)
            }
            other => Err(Error::Verify(format!(
                "a signature that cannot be checked: {other:?}"
            ))),
        }
    }

    /// The quote's digest is the hash of the PCR values, and its selection their indices.
    pub fn verify_pcrs(&self) -> Result<()> {
        let quote = Attest::parse(&self.quote_bytes)?;
        let indices: Vec<u32> = self.pcrs.iter().map(|(pcr, _)| *pcr).collect();
        let selected = match &quote.pcr_selections[..] {
            [selection] if selection.algorithm == algorithms::SHA256 => &selection.pcrs,
            _ => return Err(Error::Verify("the quote is not of one SHA-256 bank".into())),
        };
        ensure!(
            *selected == indices,
            Verify,
            "the quote is of PCRs {selected:?}, not {indices:?}"
        );
        let values: Vec<u8> = self.pcrs.iter().flat_map(|(_, value)| *value).collect();
        let digest = ring::digest::digest(&ring::digest::SHA256, &values);
        ensure!(
            quote.pcr_digest.0 == digest.as_ref(),
            Verify,
            "the quote is of other PCR values"
        );
        Ok(())
    }
}

/// The middleware of a [`CertificateClient`] by default: what was fetched, by its address, is
/// answered from here the next time. A fetch that fails keeps nothing, and is made again.
#[derive(Default)]
struct Cache(Mutex<BTreeMap<String, Vec<u8>>>);

#[async_trait::async_trait]
impl Middleware for Cache {
    async fn handle(
        &self,
        request: reqwest::Request,
        extensions: &mut http::Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<reqwest::Response> {
        let url = request.url().to_string();
        let kept = self.0.lock().unwrap().get(&url).cloned();
        let body = match kept {
            Some(body) => body,
            // Not under the lock: a fetch can take long, and two at once only fetch twice.
            None => {
                let response = next.run(request, extensions).await?.error_for_status()?;
                let body = response.bytes().await?.to_vec();
                self.0.lock().unwrap().insert(url, body.clone());
                body
            }
        };
        Ok(http::Response::new(body).into())
    }
}

/// The certificate that the NV index `index` holds, DER, read as the owner. An index may be
/// larger than its certificate: what is after it is left out.
pub fn nv_certificate<T: Transport>(client: &mut TssClient<T>, index: u32) -> Result<Vec<u8>> {
    let mut certificate = client.nv_read(crate::primitives::handles::OWNER, index)?;
    let (rest, _) = X509Certificate::from_der(&certificate).map_err(Error::certificate)?;
    let length = certificate.len() - rest.len();
    certificate.truncate(length);
    Ok(certificate)
}

/// Checks a chain of certificates (DER) up to `root`, and returns the public key the first
/// one is for.
pub fn verify_chain(chain: &[Vec<u8>], root: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        chain.last().map(Vec::as_slice) == Some(root),
        Certificate,
        "the chain does not end at the platform's root"
    );
    let mut certificates = Vec::new();
    for certificate in chain {
        certificates.push(
            X509Certificate::from_der(certificate)
                .map_err(Error::certificate)?
                .1,
        );
    }
    for (i, certificate) in certificates.iter().enumerate() {
        ensure!(
            certificate.validity().is_valid(),
            Certificate,
            "certificate {i} of the chain is not valid today"
        );
        // The last one, the root, signs itself.
        let issuer = certificates.get(i + 1).unwrap_or(certificate);
        certificate
            .verify_signature(Some(issuer.public_key()))
            .map_err(|_| {
                Error::Certificate(format!(
                    "certificate {i} of the chain is not signed by the next"
                ))
            })?;
    }
    Ok(certificates[0]
        .public_key()
        .subject_public_key
        .data
        .to_vec())
}

/// A chain is the leaf, one or two intermediates and a root: more is a loop.
const LONGEST_CHAIN: usize = 4;

/// Fetches the certificates above an attestation key's, from where each certificate says
/// its issuer's is.
pub struct CertificateClient {
    client: ClientWithMiddleware,
}

impl Default for CertificateClient {
    /// One that keeps what it fetched, by where it came from, for as long as it lives: only
    /// its first chain for a platform's issuers makes requests.
    fn default() -> Self {
        let client = ClientBuilder::new(reqwest::Client::new());
        Self::new(client.with(Cache::default()).build())
    }
}

impl CertificateClient {
    /// One that fetches with `client`, and whatever middleware it has.
    pub fn new(client: ClientWithMiddleware) -> Self {
        Self { client }
    }

    /// The certificate `leaf`, an attestation key's, and those of its issuers up to the
    /// platform's root, DER, in that order.
    pub async fn chain(&self, leaf: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut chain = vec![leaf.to_vec()];
        while let Some(url) = issuer_url(&chain[chain.len() - 1])? {
            ensure!(
                chain.len() < LONGEST_CHAIN,
                Certificate,
                "the certificate chain does not end"
            );
            let response = self.client.get(url).send().await;
            let response = response.map_err(Error::certificate)?.error_for_status();
            let fetched = response.map_err(Error::certificate)?.bytes().await;
            let fetched = fetched.map_err(Error::certificate)?;
            // Some platforms serve it as PEM.
            chain.push(match x509_parser::pem::parse_x509_pem(&fetched) {
                Ok((_, pem)) => pem.contents,
                Err(_) => fetched.to_vec(),
            });
        }
        Ok(chain)
    }
}

/// Where a certificate says its issuer's certificate is, if it does: a root does not.
fn issuer_url(certificate: &[u8]) -> Result<Option<String>> {
    let (_, certificate) = X509Certificate::from_der(certificate).map_err(Error::certificate)?;
    for extension in certificate.extensions() {
        if let ParsedExtension::AuthorityInfoAccess(access) = extension.parsed_extension() {
            for description in &access.accessdescs {
                // id-ad-caIssuers
                let issuers = description.access_method.to_id_string() == "1.3.6.1.5.5.7.48.2";
                if let (true, GeneralName::URI(url)) = (issuers, &description.access_location) {
                    return Ok(Some(url.to_string()));
                }
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Answers a request with its address, but one to `down`, and counts them.
    struct Fake(Arc<AtomicUsize>);

    #[async_trait::async_trait]
    impl Middleware for Fake {
        async fn handle(
            &self,
            request: reqwest::Request,
            _: &mut http::Extensions,
            _: Next<'_>,
        ) -> reqwest_middleware::Result<reqwest::Response> {
            self.0.fetch_add(1, Ordering::Relaxed);
            let status = match request.url().host_str() {
                Some("down") => 503,
                _ => 200,
            };
            let response = http::Response::builder().status(status);
            let response = response.body(request.url().to_string());
            Ok(response.unwrap().into())
        }
    }

    #[test]
    fn what_was_fetched_is_not_fetched_again() -> eyre::Result<()> {
        let fetches = Arc::new(AtomicUsize::new(0));
        let client = ClientBuilder::new(reqwest::Client::new())
            .with(Cache::default())
            .with(Fake(fetches.clone()))
            .build();
        let runtime = tokio::runtime::Runtime::new()?;
        let fetch = |url: &str| {
            runtime.block_on(async { eyre::Ok(client.get(url).send().await?.text().await?) })
        };

        assert_eq!(fetch("http://a/")?, "http://a/");
        assert_eq!(fetch("http://a/")?, "http://a/");
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
        // Each address is its own.
        assert_eq!(fetch("http://b/")?, "http://b/");
        assert_eq!(fetches.load(Ordering::Relaxed), 2);
        // A failure is not kept.
        assert!(fetch("http://down/").is_err());
        assert!(fetch("http://down/").is_err());
        assert_eq!(fetches.load(Ordering::Relaxed), 4);
        Ok(())
    }
}
