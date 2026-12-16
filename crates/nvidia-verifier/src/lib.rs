//! Verification of the evidence of an NVIDIA GPU: the report of its firmware that the GPU
//! signs, and the certificates of the key it signs with, as `teeware-nvml` takes them.
//!
//! [`verify`] checks that the certificates lead to NVIDIA's root, that the GPU's key signed
//! the report and is of the firmware the report names, that the report is the answer to the nonce it was asked with, and that what
//! it measured is what NVIDIA's reference manifests say of that driver and that VBIOS. The
//! manifests are those [`Report::driver_manifest`] and [`Report::vbios_manifest`] name, as
//! `teeware-nvidia-client` fetches them, and they are to be signed by NVIDIA.
//!
//! No certificate may be revoked, of the GPU's or of who signed a manifest: NVIDIA's
//! responder is to say so of each that [`certificates`] lists (OCSP), in an answer that it
//! signed and that holds at the time of the check.
//!
//! ```no_run
//! # fn main() -> Result<(), teeware_nvidia_verifier::Error> {
//! # use teeware_nvidia_verifier::{Evidence, Manifest};
//! # let (evidence, nonce, driver, vbios): (Evidence, [u8; 32], Manifest, Manifest) = todo!();
//! use teeware_nvidia_verifier::{certificates, verify, Collateral};
//!
//! // One answer of NVIDIA's responder for each of these.
//! let asked = certificates(&evidence, &driver, &vbios)?;
//! # let statuses: Vec<teeware_nvidia_verifier::CertificateStatus> = todo!();
//! let collateral = Collateral { driver: &driver, vbios: &vbios, statuses: &statuses };
//! let report = verify(&evidence, &nonce, &collateral, std::time::SystemTime::now())?;
//! # Ok(())
//! # }
//! ```
//!

mod types;

use ring::{
    digest::{self, digest, SHA384},
    signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED},
};
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use serde_with::{base64::Base64, hex::Hex, serde_as};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use types::SoftwareIdentity;
pub use types::{Manifest, Report};
use ua_cryptography_xml_c14n::{canonicalize, Algorithm};
use x509_ocsp::{BasicOcspResponse, CertStatus, OcspResponse, OcspResponseStatus};
use x509_parser::{
    der_parser::{asn1_rs::BitString, parse_der},
    pem::Pem,
    prelude::*,
};

/// NVIDIA's root of the certificates of its devices, as its own verifier ships it.
const DEVICE_ROOT: &[u8] = include_bytes!("fixtures/nvidia_device_identity_ca.der");

/// NVIDIA's root of the certificates it signs manifests with, as its own verifier ships it.
const MANIFEST_ROOT: &[u8] = include_bytes!("fixtures/nvidia_corim_signing_root_ca.der");

/// How NVIDIA signs a manifest (XML Signature): the names of what it is written by.
const SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const CANONICAL: &str = "http://www.w3.org/2006/12/xml-c14n11";
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const SHA384_DIGEST: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";

/// The size of the nonce a report is asked with.
pub const NONCE_SIZE: usize = 32;

/// Where the certificate of a GPU has the firmware its key is of (TCG DICE `TcbInfo`).
const FIRMWARE_OID: &str = "2.23.133.5.4.1";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("not a report of a GPU")]
    NotAReport,
    #[error("not the certificates of a GPU: {0}")]
    Certificates(String),
    #[error("the certificates do not end in NVIDIA's root")]
    UntrustedRoot,
    #[error("the certificate {0} is not valid at that time")]
    CertificateNotValid(usize),
    #[error("the certificate {0} is not issued by the one after it")]
    CertificateIssuer(usize),
    #[error("the certificate {0} is not signed by the one after it")]
    CertificateSignature(usize),
    #[error("not an answer of a responder on a certificate")]
    NotAStatus,
    #[error("the certificate of {0} is revoked, or NVIDIA does not say that it is not")]
    Revoked(String),
    #[error("the GPU's key is of another firmware than the report names")]
    Firmware,
    #[error("the report is not signed by the GPU's key")]
    ReportSignature,
    #[error("the report is the answer to another nonce")]
    Nonce,
    #[error("a GPU of the architecture {0} is not known")]
    Architecture(String),
    #[error("not a reference manifest: {0}")]
    NotAManifest(String),
    #[error("the manifest is not signed by NVIDIA: {0}")]
    ManifestSignature(String),
    #[error("the manifest is of the version {manifest}, the GPU has {gpu}")]
    ManifestVersion { manifest: String, gpu: String },
    #[error("both manifests say what the measurement {0} is")]
    ManifestConflict(u32),
    #[error("the measurements {0:?} are not what the manifests say")]
    Measurements(Vec<u32>),
}

/// What a GPU gives to prove what it is, in the fields of NVIDIA's own tools: as JSON it is
/// what they write and read.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// The GPU's architecture, such as `HOPPER`.
    pub arch: String,
    /// The nonce the report was asked with.
    #[serde_as(as = "Hex")]
    pub nonce: [u8; NONCE_SIZE],
    /// The report the GPU signed.
    #[serde_as(as = "Base64")]
    #[serde(rename = "evidence")]
    pub report: Vec<u8>,
    /// The certificates of the key that signed it, as PEM, the GPU's first.
    #[serde_as(as = "Base64")]
    #[serde(rename = "certificate")]
    pub certificates: Vec<u8>,
}

/// What NVIDIA's services give to check the evidence of a GPU with.
#[derive(Debug, Clone, Copy)]
pub struct Collateral<'a> {
    /// The reference manifest of the driver, [`Report::driver_manifest`].
    pub driver: &'a Manifest,
    /// That of the VBIOS: [`Report::vbios_manifest`].
    pub vbios: &'a Manifest,
    /// The answers of NVIDIA's responder on whether a certificate is revoked, in any order:
    /// one for each of [`certificates`].
    pub statuses: &'a [CertificateStatus],
}

/// What a responder says of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

/// An answer of NVIDIA's responder on whether a certificate is revoked (OCSP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateStatus {
    /// What it says.
    pub status: Status,
    /// The answer as the responder signed it, DER. [`verify`] reads it again from this, and
    /// relies on nothing else here.
    pub document: Vec<u8>,
}

impl CertificateStatus {
    /// Reads an answer. Its signature is not checked here, nor which certificate it is of:
    /// [`verify`] does.
    pub fn parse(document: &[u8]) -> Result<Self, Error> {
        let answer = answer(document).ok_or(Error::NotAStatus)?;
        let mut statuses = answer.tbs_response_data.responses.iter();
        let status = match statuses.next().map(|single| &single.cert_status) {
            Some(CertStatus::Good(_)) => Status::Good,
            Some(CertStatus::Revoked(_)) => Status::Revoked,
            _ => Status::Unknown,
        };
        Ok(Self {
            status,
            document: document.to_vec(),
        })
    }
}

/// What a responder answers with, if it did: `document` is all of what it sent.
fn answer(document: &[u8]) -> Option<BasicOcspResponse> {
    use der::Decode;

    let response = OcspResponse::from_der(document).ok()?;
    let answered = response.response_status == OcspResponseStatus::Successful;
    let bytes = response.response_bytes.filter(|_| answered)?;
    BasicOcspResponse::from_der(bytes.response.as_bytes()).ok()
}

/// The certificates that are not to be revoked, each with that of its issuer, DER: those
/// that lead to the GPU's, and those of who signed each manifest.
pub fn certificates(
    evidence: &Evidence,
    driver: &Manifest,
    vbios: &Manifest,
) -> Result<Vec<[Vec<u8>; 2]>, Error> {
    // The GPU's own is made by its firmware at each start: no one can say that it is revoked.
    let gpu = gpu_certificates(evidence)?.split_off(1);
    let chains = [&gpu, &driver.certificates, &vbios.certificates];
    let pairs = chains.iter().flat_map(|chain| chain.windows(2));
    Ok(pairs
        .map(|pair| [pair[0].clone(), pair[1].clone()])
        .collect())
}

pub(crate) fn not_a_manifest(error: &dyn std::fmt::Display) -> Error {
    Error::NotAManifest(error.to_string())
}

/// The certificates of the key a GPU signs with, DER, its own first.
fn gpu_certificates(evidence: &Evidence) -> Result<Vec<Vec<u8>>, Error> {
    let pems: Result<Vec<Pem>, _> = Pem::iter_from_buffer(&evidence.certificates).collect();
    let pems = pems.map_err(|error| Error::Certificates(error.to_string()))?;
    Ok(pems.into_iter().map(|pem| pem.contents).collect())
}

/// Checks the evidence of a GPU that was asked with `nonce`, at the time `now`, and gives
/// its report: see the top of this crate for what is checked, and what is not.
pub fn verify(
    evidence: &Evidence,
    nonce: &[u8; NONCE_SIZE],
    collateral: &Collateral,
    now: SystemTime,
) -> Result<Report, Error> {
    let statuses = collateral.statuses;
    let certificates = gpu_certificates(evidence)?;
    let key = verify_chain(&certificates, DEVICE_ROOT, 1, statuses, now)?;
    let report = Report::parse(&evidence.report)?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, key)
        .verify(&report.signed, &report.signature)
        .map_err(|_| Error::ReportSignature)?;
    if &report.nonce != nonce {
        return Err(Error::Nonce);
    }
    if firmware(&certificates[0])? != report.firmware {
        return Err(Error::Firmware);
    }
    // Only what leads to the manifests is taken from the evidence unsigned.
    report.driver_manifest(&evidence.arch)?;

    let driver = signed(collateral.driver, &report.driver_version, statuses, now)?;
    let vbios = signed(collateral.vbios, &report.vbios_version, statuses, now)?;
    if let Some(index) = driver.keys().find(|index| vbios.contains_key(index)) {
        return Err(Error::ManifestConflict(*index));
    }
    let mut wrong = Vec::new();
    for (index, values) in driver.iter().chain(&vbios) {
        let measured = report.measurements.get(index);
        let checked = *index != 35 || report.video_decoder;
        if checked && !measured.is_some_and(|measured| values.contains(measured)) {
            wrong.push(*index);
        }
    }
    if !wrong.is_empty() {
        wrong.sort();
        return Err(Error::Measurements(wrong));
    }
    Ok(report)
}

/// The key of the first of `certificates`, DER, each of which the next is to have issued,
/// up to `root`, and none of which is revoked, as one of `statuses` is to say of each from
/// the one at `revocable` on.
fn verify_chain(
    certificates: &[Vec<u8>],
    root: &[u8],
    revocable: usize,
    statuses: &[CertificateStatus],
    now: SystemTime,
) -> Result<Vec<u8>, Error> {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let now = ASN1Time::from_timestamp(since.as_secs() as i64)
        .map_err(|error| Error::Certificates(error.to_string()))?;
    if certificates.last().map(|last| &last[..]) != Some(root) {
        return Err(Error::UntrustedRoot);
    }
    let mut chain = Vec::new();
    for certificate in certificates {
        let (_, certificate) = X509Certificate::from_der(certificate)
            .map_err(|error| Error::Certificates(error.to_string()))?;
        chain.push(certificate);
    }
    for (i, certificate) in chain.iter().enumerate() {
        if !certificate.validity().is_valid_at(now) {
            return Err(Error::CertificateNotValid(i));
        }
        // The last one, the root, signs itself.
        let issuer = chain.get(i + 1).unwrap_or(certificate);
        if certificate.issuer().as_raw() != issuer.subject().as_raw() || !issuer.is_ca() {
            return Err(Error::CertificateIssuer(i));
        }
        certificate
            .verify_signature(Some(issuer.public_key()))
            .map_err(|_| Error::CertificateSignature(i))?;
        // The root is what is trusted: there is no one to say that it is revoked.
        let good = |status: &CertificateStatus| is_good(status, certificate, issuer, since, now);
        if (revocable..chain.len() - 1).contains(&i) && !statuses.iter().any(good) {
            return Err(Error::Revoked(certificate.subject().to_string()));
        }
    }
    Ok(chain[0].public_key().subject_public_key.data.to_vec())
}

/// Whether `status`, an answer of a responder (OCSP), says at the time `now` that
/// `certificate` is not revoked, signed by its `issuer` or by whom the issuer has do so.
fn is_good(
    status: &CertificateStatus,
    certificate: &X509Certificate,
    issuer: &X509Certificate,
    since: Duration,
    now: ASN1Time,
) -> bool {
    use der::Encode;

    let Some(basic) = answer(&status.document) else {
        return false;
    };

    // The answer for this certificate: of its serial number, and of its issuer by the hash
    // of its name and of its key.
    let key = &issuer.public_key().subject_public_key.data;
    let good = basic.tbs_response_data.responses.iter().any(|single| {
        let hash = match single.cert_id.hash_algorithm.oid.to_string().as_str() {
            "1.3.14.3.2.26" => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            "2.16.840.1.101.3.4.2.1" => &digest::SHA256,
            _ => return false,
        };
        let until = single.next_update.map(|until| until.0.to_unix_duration());
        single.cert_id.serial_number.as_bytes() == certificate.raw_serial()
            && single.cert_id.issuer_name_hash.as_bytes()
                == digest::digest(hash, issuer.subject().as_raw()).as_ref()
            && single.cert_id.issuer_key_hash.as_bytes() == digest::digest(hash, key).as_ref()
            && matches!(single.cert_status, CertStatus::Good(_))
            && single.this_update.0.to_unix_duration() <= since
            && until.is_none_or(|until| since <= until)
    });

    // Who signed it: the issuer, or one that the issuer made a responder, whose certificate
    // comes with the answer.
    let signed = (|| {
        let data = basic.tbs_response_data.to_der().ok()?;
        let algorithm = basic.signature_algorithm.to_der().ok()?;
        let (_, algorithm) = AlgorithmIdentifier::from_der(&algorithm).ok()?;
        let signature = BitString::new(0, basic.signature.raw_bytes());
        let by = |key: &SubjectPublicKeyInfo| {
            x509_parser::verify::verify_signature(key, &algorithm, &signature, &data).is_ok()
        };
        let responders = basic.certs.iter().flatten().flat_map(Encode::to_der);
        let responders: Vec<Vec<u8>> = responders.collect();
        let responder = |responder: &Vec<u8>| {
            let Ok((_, responder)) = X509Certificate::from_der(responder) else {
                return false;
            };
            let usage = responder.extended_key_usage().ok().flatten();
            responder.issuer().as_raw() == issuer.subject().as_raw()
                && responder
                    .verify_signature(Some(issuer.public_key()))
                    .is_ok()
                && responder.validity().is_valid_at(now)
                && usage.is_some_and(|usage| usage.value.ocsp_signing)
                && by(responder.public_key())
        };
        Some(by(issuer.public_key()) || responders.iter().any(responder))
    })();
    good && signed == Some(true)
}

/// The firmware the key of a GPU's `certificate` is of: the hash that ends what it says of
/// the device, which is its version, the key before this one, and the firmware.
fn firmware(certificate: &[u8]) -> Result<Vec<u8>, Error> {
    let not = || Error::Certificates("the GPU's does not say what firmware it is of".into());
    let (_, certificate) = X509Certificate::from_der(certificate).map_err(|_| not())?;
    let mut extensions = certificate.extensions().iter();
    let device = extensions.find(|extension| extension.oid.to_id_string() == FIRMWARE_OID);
    let (_, device) = parse_der(device.ok_or_else(not)?.value).map_err(|_| not())?;
    let firmware = device.as_sequence().ok().and_then(|device| device.last());
    let hash = firmware.and_then(|firmware| firmware.as_sequence().ok()?.last());
    Ok(hash
        .and_then(|hash| hash.as_slice().ok())
        .ok_or_else(not)?
        .to_vec())
}

/// The part `name` of an XML Signature, in `of`.
fn part<'a, 'input>(of: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    let mut parts = of.children();
    parts.find(|part| part.has_tag_name((SIGNATURE, name)))
}

/// The measurements of `manifest`, read from its document: it is to be of `version`, and
/// signed by NVIDIA, whole, with the key of the first of the certificates it holds, which
/// are to lead to NVIDIA's root.
fn signed(
    manifest: &Manifest,
    version: &str,
    statuses: &[CertificateStatus],
    now: SystemTime,
) -> Result<BTreeMap<u32, Vec<Vec<u8>>>, Error> {
    let not = |why: &str| Error::ManifestSignature(why.to_string());
    let text = std::str::from_utf8(&manifest.document).map_err(|error| not_a_manifest(&error))?;
    let SoftwareIdentity { signature, .. } =
        quick_xml::de::from_str(text).map_err(|error| not_a_manifest(&error))?;

    // The signature is to be of the whole manifest but itself, in the one way NVIDIA signs.
    let reference = &signature.signed.reference;
    let transforms = reference.transforms.transforms.iter();
    let transforms: Vec<_> = transforms
        .map(|transform| &transform.algorithm[..])
        .collect();
    if signature.signed.canonical.algorithm != CANONICAL
        || signature.signed.signature.algorithm != ECDSA_SHA384
        || reference.digest.algorithm != SHA384_DIGEST
        || !reference.uri.is_empty()
        || transforms != [ENVELOPED, CANONICAL]
    {
        return Err(not("it is not signed as NVIDIA does"));
    }

    // What is hashed and what is signed are as the canonical form of XML writes them: that
    // of 1.1 is what 1.0 writes but for attributes of the `xml:` namespace of an element
    // that is written without its parents, and the root has them all here.
    let document = Document::parse(text).map_err(|error| not_a_manifest(&error))?;
    let node = part(document.root_element(), "Signature");
    let info = node.and_then(|node| part(node, "SignedInfo"));
    let info = info.ok_or_else(|| not("it has none"))?;
    let whole = canonicalize(document.root(), Algorithm::Inclusive, &[], node);
    if digest(&SHA384, &whole).as_ref() != reference.value.0 {
        return Err(not("it is of another manifest"));
    }
    let certificates = signature.key.data.certificates;
    let certificates: Vec<_> = certificates.into_iter().map(|der| der.0).collect();
    let key = verify_chain(&certificates, MANIFEST_ROOT, 0, statuses, now);
    let key = key.map_err(|error| match error {
        Error::Revoked(_) => error,
        other => not(&other.to_string()),
    })?;
    let info = canonicalize(info, Algorithm::Inclusive, &[], None);
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, key)
        .verify(&info, &signature.value.0)
        .map_err(|_| not("the signature is not of the key"))?;

    let manifest = Manifest::parse(&manifest.document)?;
    if !manifest.version.eq_ignore_ascii_case(version) {
        return Err(Error::ManifestVersion {
            manifest: manifest.version,
            gpu: version.to_string(),
        });
    }
    Ok(manifest.measurements)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_is_written_as_nvidias_tools_do() {
        let evidence = Evidence {
            arch: "HOPPER".into(),
            nonce: [0xab; NONCE_SIZE],
            report: b"a report".to_vec(),
            certificates: b"certificates".to_vec(),
        };
        let json = serde_json::to_value(&evidence).unwrap();
        for field in ["arch", "nonce", "evidence", "certificate"] {
            assert!(json[field].is_string(), "{field}");
        }
        assert_eq!(serde_json::from_value::<Evidence>(json).unwrap(), evidence);
        assert!(serde_json::from_str::<Evidence>(r#"{"arch": "HOPPER"}"#).is_err());
    }

    #[test]
    fn what_is_not_evidence_is_refused() {
        let manifest = Manifest::default();
        let manifests = Collateral {
            driver: &manifest,
            vbios: &manifest,
            statuses: &[],
        };
        let evidence = Evidence {
            arch: "HOPPER".into(),
            nonce: [0; NONCE_SIZE],
            report: vec![0; 200],
            certificates: Vec::new(),
        };
        let refused = verify(&evidence, &evidence.nonce, &manifests, SystemTime::now());
        assert_eq!(refused, Err(Error::UntrustedRoot));
        assert!(matches!(
            Report::parse(&evidence.report),
            Err(Error::NotAReport)
        ));
        assert!(Manifest::parse(b"<a/>").is_err());
    }
}
