//! An attestation by a TPM: a quote signed by an attestation key that whoever runs the
//! machine certifies, with what a verifier needs beside it.

use std::collections::BTreeMap;
use std::sync::Mutex;

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256};
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

use crate::primitives::algorithms;
use crate::{ensure, Attest, Error, PrimaryKey, Result, Signature, Transport, TssClient};

/// Where a machine runs, for what differs from one infrastructure to another: where its TPM
/// keeps the attestation key and the key's certificate.
pub trait Platform {
    /// Loads the machine's attestation key. Its handle is to be flushed when done.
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
    // Whatever happened, the key does not stay loaded.
    client.flush_context(key.handle)?;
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
    /// The attestation key's certificate and those of its issuers up to the platform's root,
    /// DER, in that order. The issuers' are fetched from where each certificate says its
    /// issuer's is: this makes HTTP requests, and blocks.
    ///
    /// What is fetched is kept for as long as the process runs, by where it came from: only
    /// the first call for a platform's issuers makes requests.
    pub fn certificate_chain(&self) -> Result<Vec<Vec<u8>>> {
        certificate_chain(&self.ak_certificate, |url| {
            cached(&FETCHED, url, |url| {
                let response = reqwest::blocking::get(url)?.error_for_status()?;
                Ok::<_, reqwest::Error>(response.bytes()?.to_vec())
            })
        })
    }

    /// Checks that this is the attestation of a machine of the platform whose root
    /// certificate is `root` (DER), given the certificates of [`Self::certificate_chain`]:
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

/// The certificates [`Attestation::certificate_chain`] fetched, by their address.
static FETCHED: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());

/// What is at `url`: from `cache`, or from `fetch` and then kept there. A fetch that fails
/// keeps nothing, and is made again the next time.
fn cached<E>(
    cache: &Mutex<BTreeMap<String, Vec<u8>>>,
    url: &str,
    fetch: impl FnOnce(&str) -> Result<Vec<u8>, E>,
) -> Result<Vec<u8>, E> {
    if let Some(kept) = cache.lock().unwrap().get(url) {
        return Ok(kept.clone());
    }
    // Not under the lock: a fetch can take long, and two at once only fetch twice.
    let fetched = fetch(url)?;
    cache.lock().unwrap().insert(url.into(), fetched.clone());
    Ok(fetched)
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

/// A chain is the leaf, an intermediate and a root: more is a loop.
const LONGEST_CHAIN: usize = 4;

/// The certificate `leaf` and those of its issuers up to a root, DER, in that order: `fetch`
/// gets each from the address the certificate below it names.
pub fn certificate_chain<E: std::fmt::Display>(
    leaf: &[u8],
    fetch: impl Fn(&str) -> Result<Vec<u8>, E>,
) -> Result<Vec<Vec<u8>>> {
    let mut chain = vec![leaf.to_vec()];
    while let Some(url) = issuer_url(&chain[chain.len() - 1])? {
        ensure!(
            chain.len() < LONGEST_CHAIN,
            Certificate,
            "the certificate chain does not end"
        );
        chain.push(fetch(&url).map_err(Error::certificate)?);
    }
    Ok(chain)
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
    use std::cell::Cell;

    #[test]
    fn what_was_fetched_is_not_fetched_again() {
        let cache = Mutex::new(BTreeMap::new());
        let fetches = Cell::new(0);
        let fetch = |url: &str| {
            fetches.set(fetches.get() + 1);
            if url == "down" {
                return Err("no answer");
            }
            Ok(url.as_bytes().to_vec())
        };

        assert_eq!(cached(&cache, "a", fetch), Ok(b"a".to_vec()));
        assert_eq!(cached(&cache, "a", fetch), Ok(b"a".to_vec()));
        assert_eq!(fetches.get(), 1);
        // Each address is its own.
        assert_eq!(cached(&cache, "b", fetch), Ok(b"b".to_vec()));
        assert_eq!(fetches.get(), 2);
        // A failure is not kept.
        assert_eq!(cached(&cache, "down", fetch), Err("no answer"));
        assert_eq!(cached(&cache, "down", fetch), Err("no answer"));
        assert_eq!(fetches.get(), 4);
    }
}
