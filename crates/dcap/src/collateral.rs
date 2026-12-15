//! What Intel publishes for verifiers (collateral): JSON, signed by Intel's TCB signing key.

use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::value::RawValue;
use x509_parser::pem::Pem;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::revocation::revoked;
use crate::verify::{verify, verify_chain};
use crate::Error;

/// The name of the certificate Intel signs collateral with.
const SIGNER: &str = "Intel SGX TCB Signing";

/// Checks collateral as Intel's service hands it out, and returns what was signed: `body`
/// is `{"<field>": ..., "signature": "<hex>"}` and `issuer_chain` the certificates of the
/// key that signed it (PEM).
///
/// - the certificates start at Intel's TCB signing certificate, end at
///   [`crate::INTEL_SGX_ROOT_CA`], and each is issued by the next and valid at `now`;
/// - what is in `field` is signed by the first.
pub(crate) fn signed<'a>(
    body: &'a [u8],
    field: &str,
    issuer_chain: &[u8],
    now: SystemTime,
) -> Result<&'a str, Error> {
    // As Intel wrote it: that is what is signed.
    #[derive(Deserialize)]
    struct Body<'a>(#[serde(borrow)] std::collections::BTreeMap<&'a str, &'a RawValue>);
    let Body(body) = serde_json::from_slice(body).map_err(read)?;
    let content = body
        .get(field)
        .ok_or_else(|| Error::Collateral(format!("it has no {field}")))?
        .get();
    let signature: [u8; 64] = body
        .get("signature")
        .and_then(|signature| serde_json::from_str::<&str>(signature.get()).ok())
        .and_then(hex)
        .and_then(|signature| signature.try_into().ok())
        .ok_or_else(|| Error::Collateral("its signature is not 64 bytes in hex".into()))?;

    let mut chain = Vec::new();
    for pem in Pem::iter_from_buffer(issuer_chain) {
        chain.push(
            pem.map_err(|error| Error::Certificate(error.to_string()))?
                .contents,
        );
    }
    let key = verify_chain(&chain, now)?;
    // Intel's root certifies platforms too: only this certificate of its may sign.
    let (_, signer) = X509Certificate::from_der(&chain[0])
        .map_err(|error| Error::Certificate(error.to_string()))?;
    let mut names = signer.subject().iter_common_name();
    if names.next().and_then(|name| name.as_str().ok()) != Some(SIGNER) {
        return Err(Error::CollateralSigner);
    }
    verify(&key, content.as_bytes(), &signature).map_err(|()| Error::CollateralSignature)?;
    Ok(content)
}

/// Checks that Intel did not take back the certificate that signed collateral: the first of
/// `issuer_chain` (PEM), against the revocation list of Intel's root (DER), which must be
/// signed by the root and current at `now`.
pub(crate) fn signer_not_revoked(
    issuer_chain: &[u8],
    root_crl: &[u8],
    now: SystemTime,
) -> Result<(), Error> {
    let signer = Pem::iter_from_buffer(issuer_chain)
        .next()
        .ok_or(Error::NoCertificates)?
        .map_err(|error| Error::Certificate(error.to_string()))?;
    let (_, certificate) = X509Certificate::from_der(&signer.contents)
        .map_err(|error| Error::Certificate(error.to_string()))?;
    if revoked(
        root_crl,
        crate::INTEL_SGX_ROOT_CA,
        certificate.raw_serial(),
        now,
        0,
    )? {
        return Err(Error::CollateralSignerRevoked);
    }
    Ok(())
}

/// Checks that collateral is current at `now`: issued, and its next update not yet due.
pub(crate) fn current(
    issue_date: DateTime<Utc>,
    next_update: DateTime<Utc>,
    now: SystemTime,
) -> Result<(), Error> {
    let now = DateTime::<Utc>::from(now);
    if now < issue_date || now > next_update {
        return Err(Error::CollateralNotCurrent);
    }
    Ok(())
}

pub(crate) fn read(error: impl std::fmt::Display) -> Error {
    Error::Collateral(error.to_string())
}

pub(crate) fn hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}
