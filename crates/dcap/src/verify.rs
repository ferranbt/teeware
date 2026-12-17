//! Is a quote genuine: three signatures, from Intel's root down to the quote.

use std::time::{SystemTime, UNIX_EPOCH};

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

use crate::{Error, Quote};

/// The root of the certificates Intel issues for platforms ("Intel SGX Root CA"), DER.
pub const INTEL_SGX_ROOT_CA: &[u8] = include_bytes!("fixtures/intel_sgx_root_ca.der");

impl Quote {
    /// Checks that the quote was signed by a quoting enclave on a platform whose key Intel
    /// certified:
    ///
    /// - the quote's certificates start at the platform's key (PCK), end at
    ///   [`INTEL_SGX_ROOT_CA`], and each is issued by the next, a certificate authority, and
    ///   valid at `now`;
    /// - the quoting enclave's report is signed by the platform's key;
    /// - that report is for the attestation key: it holds the key's hash;
    /// - the quote, header and report, is signed by the attestation key.
    ///
    /// This does not say the platform is up to date, that none of the certificates was
    /// revoked, or that the quoting enclave is Intel's: those need Intel's collateral. What
    /// the measurements and the report data should be is for the caller to judge.
    pub fn verify_signature(&self, now: SystemTime) -> Result<(), Error> {
        let pck = verify_chain(&self.signature.pck_certificates, now)?;

        let data = &self.signature;
        verify(&pck, &data.qe_report.signed, &data.qe_report_signature)
            .map_err(|()| Error::QeReportSignature)?;

        // The report's data is the hash of the attestation key and the authentication data,
        // then zeros.
        let hash = Sha256::digest([&data.attestation_key[..], &data.qe_auth_data].concat());
        let (hashed, rest) = data.qe_report.report_data.split_at(32);
        if hashed != hash.as_slice() || rest != [0; 32] {
            return Err(Error::QeReportData);
        }

        // An uncompressed point: 4, then x and y.
        let attestation_key = [&[4][..], &data.attestation_key].concat();
        verify(&attestation_key, &self.signed, &data.signature).map_err(|()| Error::QuoteSignature)
    }
}

/// An ECDSA signature with P-256 and SHA-256, `r` and `s`, by the point `key`.
pub(crate) fn verify(key: &[u8], message: &[u8], signature: &[u8; 64]) -> Result<(), ()> {
    let signature = Signature::from_slice(signature).map_err(|_| ())?;
    verify_with(key, message, &signature)
}

/// The same, with the signature as certificates and revocation lists carry it: DER.
pub(crate) fn verify_der(key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), ()> {
    let signature = Signature::from_der(signature).map_err(|_| ())?;
    verify_with(key, message, &signature)
}

fn verify_with(key: &[u8], message: &[u8], signature: &Signature) -> Result<(), ()> {
    VerifyingKey::from_sec1_bytes(key)
        .map_err(|_| ())?
        .verify(message, signature)
        .map_err(|_| ())
}

/// The longest chain Intel issues: a key, the authority that certified it, the root.
const MAX_CHAIN: usize = 3;

/// Checks a chain of certificates up to [`INTEL_SGX_ROOT_CA`], at `now`, and returns the
/// public key the first one is for.
pub(crate) fn verify_chain(chain: &[Vec<u8>], now: SystemTime) -> Result<Vec<u8>, Error> {
    if chain.len() > MAX_CHAIN {
        return Err(Error::TooManyCertificates);
    }
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64);
    let now =
        ASN1Time::from_timestamp(now).map_err(|error| Error::Certificate(error.to_string()))?;
    match chain.last() {
        None => return Err(Error::NoCertificates),
        Some(root) if root != INTEL_SGX_ROOT_CA => return Err(Error::UntrustedRoot),
        Some(_) => {}
    }
    let mut certificates = Vec::new();
    for certificate in chain {
        let (_, certificate) = X509Certificate::from_der(certificate)
            .map_err(|error| Error::Certificate(error.to_string()))?;
        certificates.push(certificate);
    }
    for (i, certificate) in certificates.iter().enumerate() {
        if !certificate.validity().is_valid_at(now) {
            return Err(Error::CertificateNotValid(i));
        }
        // The last one, the root, signs itself.
        let issuer = certificates.get(i + 1).unwrap_or(certificate);
        // A key Intel certified for a platform must not pass for one of Intel's authorities.
        if certificate.issuer().as_raw() != issuer.subject().as_raw() || !issuer.is_ca() {
            return Err(Error::CertificateIssuer(i));
        }
        verify_der(
            &issuer.public_key().subject_public_key.data,
            certificate.tbs_certificate.as_ref(),
            &certificate.signature_value.data,
        )
        .map_err(|()| Error::CertificateSignature(i))?;
    }
    Ok(certificates[0]
        .public_key()
        .subject_public_key
        .data
        .to_vec())
}
