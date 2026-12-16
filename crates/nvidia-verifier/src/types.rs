//! The types of what is verified, and how each is written.

use base64::prelude::*;
use binrw::{binread, helpers::until_eof, io::TakeSeekExt, BinRead};
use der::{Decode, Encode};
use ring::{
    digest,
    signature::{UnparsedPublicKey, ECDSA_P384_SHA384_ASN1},
};
use roxmltree::Document;
use serde::{Deserialize, Serialize};
use serde_with::{base64::Base64, hex::Hex, serde_as, DisplayFromStr};
use std::{collections::BTreeMap, io::Cursor, time::Duration};
use ua_cryptography_xml_c14n::{canonicalize, Algorithm};
use x509_ocsp::{BasicOcspResponse, CertStatus, OcspResponse, OcspResponseStatus, SingleResponse};
use x509_parser::{
    pem::Pem,
    prelude::{ASN1Time, FromDer, SubjectPublicKeyInfo, X509Certificate},
};

use crate::{not_a_manifest, Error, NONCE_SIZE};

/// The architecture of a GPU, written as NVIDIA's tools do: `HOPPER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Architecture {
    Ampere,
    Hopper,
    Blackwell,
    Rubin,
}

/// What a GPU gives to prove what it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Written", into = "Written")]
pub struct Evidence {
    pub arch: Architecture,
    /// The nonce the report was asked with.
    pub nonce: [u8; NONCE_SIZE],
    /// The report the GPU signed.
    pub report: Report,
    /// The certificates of the key that signed it, the GPU's first.
    pub certificates: Vec<Certificate>,
}

/// Evidence as the driver gives it, in the fields of NVIDIA's own tools: as JSON it is what
/// they write and read.
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Written {
    pub arch: Architecture,
    #[serde_as(as = "Hex")]
    pub nonce: [u8; NONCE_SIZE],
    /// The report.
    #[serde_as(as = "Base64")]
    pub evidence: Vec<u8>,
    /// The certificates, as PEM.
    #[serde_as(as = "Base64")]
    pub certificate: Vec<u8>,
}

impl TryFrom<Written> for Evidence {
    type Error = Error;

    fn try_from(written: Written) -> Result<Self, Error> {
        let pems: Result<Vec<Pem>, _> = Pem::iter_from_buffer(&written.certificate).collect();
        let pems = pems.map_err(|error| Error::Certificates(error.to_string()))?;
        let certificates: Result<_, _> = pems
            .iter()
            .map(|pem| Certificate::parse(&pem.contents))
            .collect();
        Ok(Self {
            arch: written.arch,
            nonce: written.nonce,
            report: Report::parse(&written.evidence)?,
            certificates: certificates?,
        })
    }
}

impl From<Evidence> for Written {
    fn from(evidence: Evidence) -> Self {
        let pem = |certificate: &Certificate| {
            der::pem::encode_string(
                "CERTIFICATE",
                der::pem::LineEnding::LF,
                certificate.as_der(),
            )
            .expect("a label of PEM")
        };
        Self {
            arch: evidence.arch,
            nonce: evidence.nonce,
            evidence: evidence.report.to_bytes(),
            certificate: evidence
                .certificates
                .iter()
                .map(pem)
                .collect::<String>()
                .into_bytes(),
        }
    }
}

/// What NVIDIA's services give to check the evidence of a GPU with.
#[derive(Debug, Clone, Copy)]
pub struct Collateral<'a> {
    /// The reference manifest of the driver, [`Report::driver_manifest`].
    pub driver: &'a Manifest,
    /// That of the VBIOS: [`Report::vbios_manifest`].
    pub vbios: &'a Manifest,
    /// The answers of NVIDIA's responder on whether a certificate is revoked, in any order:
    /// one for each of [`crate::certificates`].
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
    /// What it says of each certificate it is of.
    responses: Vec<SingleResponse>,
    /// What the responder signed, and its signature.
    signed: Vec<u8>,
    signature: Vec<u8>,
    /// The certificates it sent of who signed.
    responders: Vec<Certificate>,
}

impl CertificateStatus {
    /// Reads an answer. Its signature is not checked here, nor which certificate it is of:
    /// [`crate::verify`] does.
    pub fn parse(document: &[u8]) -> Result<Self, Error> {
        let response = OcspResponse::from_der(document).map_err(|_| Error::NotAStatus)?;
        let answered = response.response_status == OcspResponseStatus::Successful;
        let bytes = response.response_bytes.filter(|_| answered);
        let bytes = bytes.ok_or(Error::NotAStatus)?;
        let answer = BasicOcspResponse::from_der(bytes.response.as_bytes())
            .map_err(|_| Error::NotAStatus)?;
        // NVIDIA signs all it signs with ECDSA P-384 and SHA-384.
        if answer.signature_algorithm.oid.to_string() != ECDSA_WITH_SHA384 {
            return Err(Error::NotAStatus);
        }
        // The decoder keeps neither as it was written: both are written again, once.
        let mut responders = Vec::new();
        for responder in answer.certs.iter().flatten() {
            let responder = responder.to_der().map_err(|_| Error::NotAStatus)?;
            responders.push(Certificate::parse(&responder)?);
        }
        let data = answer.tbs_response_data;
        let signed = data.to_der().map_err(|_| Error::NotAStatus)?;
        let status = match data.responses.first().map(|single| &single.cert_status) {
            Some(CertStatus::Good(_)) => Status::Good,
            Some(CertStatus::Revoked(_)) => Status::Revoked,
            _ => Status::Unknown,
        };
        Ok(Self {
            status,
            responses: data.responses,
            signed,
            signature: answer.signature.raw_bytes().to_vec(),
            responders,
        })
    }

    /// Whether it says, at the time `now`, that `certificate` is not revoked, signed by its
    /// `issuer` or by whom the issuer has do so.
    pub(crate) fn vouches_for(
        &self,
        certificate: &X509Certificate,
        issuer: &X509Certificate,
        since: Duration,
        now: ASN1Time,
    ) -> bool {
        // The answer for this certificate: of its serial number, and of its issuer by the hash
        // of its name and of its key.
        let key = &issuer.public_key().subject_public_key.data;
        let good = self.responses.iter().any(|single| {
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

        // Who signed it: the issuer, or one that the issuer made a responder, whose
        // certificate comes with the answer.
        let by = |key: &SubjectPublicKeyInfo| {
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &key.subject_public_key.data)
                .verify(&self.signed, &self.signature)
                .is_ok()
        };
        let responder = |responder: &Certificate| {
            let responder = responder.view();
            let usage = responder.extended_key_usage().ok().flatten();
            responder.issuer().as_raw() == issuer.subject().as_raw()
                && responder
                    .verify_signature(Some(issuer.public_key()))
                    .is_ok()
                && responder.validity().is_valid_at(now)
                && usage.is_some_and(|usage| usage.value.ocsp_signing)
                && by(responder.public_key())
        };
        good && (by(issuer.public_key()) || self.responders.iter().any(responder))
    }
}

/// An X.509 certificate, checked to be one when it is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate(Vec<u8>);

impl Certificate {
    pub fn parse(der: &[u8]) -> Result<Self, Error> {
        X509Certificate::from_der(der).map_err(|error| Error::Certificates(error.to_string()))?;
        Ok(Self(der.to_vec()))
    }

    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// Its fields. The decoder's borrow what it reads, so they are read at each use.
    pub(crate) fn view(&self) -> X509Certificate<'_> {
        let (_, certificate) = X509Certificate::from_der(&self.0).expect("parse read it");
        certificate
    }
}

/// How NVIDIA signs a manifest (XML Signature): the names of what it is written by.
const SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const CANONICAL: &str = "http://www.w3.org/2006/12/xml-c14n11";
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const SHA384_DIGEST: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";

/// A reference manifest of NVIDIA: what it says a driver or a VBIOS measures as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    version: String,
    measurements: BTreeMap<u32, Vec<Vec<u8>>>,
    certificates: Vec<Certificate>,
    /// What NVIDIA signed, which holds the hash of the rest, and its signature.
    pub(crate) signed: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    document: Vec<u8>,
}

impl Manifest {
    /// Reads a manifest, which is to be signed as NVIDIA does. Whose the signature is is not
    /// checked here: [`crate::verify`] does.
    pub fn parse(document: &[u8]) -> Result<Self, Error> {
        let not = |why: &str| Error::ManifestSignature(why.to_string());
        let text = std::str::from_utf8(document).map_err(|error| not_a_manifest(&error))?;
        let identity: SoftwareIdentity =
            quick_xml::de::from_str(text).map_err(|error| not_a_manifest(&error))?;
        let mut measurements = BTreeMap::new();
        for resource in identity.payload.resources {
            if resource.active == "True" {
                let value = |n| hex::decode(resource.attributes.get(&format!("@Hash{n}"))?).ok();
                let values: Option<Vec<_>> = (0..resource.alternatives).map(value).collect();
                let values = values.ok_or_else(|| not_a_manifest(&"a measurement has no value"))?;
                measurements.insert(resource.index, values);
            }
        }
        let signature = identity.signature;
        let certificates = signature.key.data.certificates.iter();
        let certificates: Result<Vec<_>, _> =
            certificates.map(|der| Certificate::parse(&der.0)).collect();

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
        let tree = Document::parse(text).map_err(|error| not_a_manifest(&error))?;
        let node = |name| {
            let mut nodes = tree.descendants();
            nodes.find(|node| node.has_tag_name((SIGNATURE, name)))
        };
        let info = node("SignedInfo").ok_or_else(|| not("it has none"))?;
        let whole = canonicalize(tree.root(), Algorithm::Inclusive, &[], node("Signature"));
        if digest::digest(&digest::SHA384, &whole).as_ref() != reference.value.0 {
            return Err(not("it is of another manifest"));
        }
        Ok(Self {
            version: identity.meta.version,
            measurements,
            certificates: certificates?,
            signed: canonicalize(info, Algorithm::Inclusive, &[], None),
            signature: signature.value.0,
            document: document.to_vec(),
        })
    }

    /// The version of what it is of, such as `620.70.10`.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The measurements that are to be checked, by number: the values each may have.
    pub fn measurements(&self) -> &BTreeMap<u32, Vec<Vec<u8>>> {
        &self.measurements
    }

    /// The certificates of who signed it, the signer's first.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// As it was read, XML.
    pub fn document(&self) -> &[u8] {
        &self.document
    }
}

/// A manifest as it is written (a TCG reference integrity manifest, XML): only what is read
/// of it.
#[derive(Deserialize)]
pub(crate) struct SoftwareIdentity {
    #[serde(rename = "Meta")]
    pub(crate) meta: Meta,
    #[serde(rename = "Payload")]
    pub(crate) payload: Payload,
    #[serde(rename = "Signature")]
    pub(crate) signature: Signature,
}

#[derive(Deserialize)]
pub(crate) struct Meta {
    #[serde(rename = "@colloquialVersion")]
    pub(crate) version: String,
}

#[derive(Deserialize)]
pub(crate) struct Payload {
    #[serde(rename = "Resource", default)]
    pub(crate) resources: Vec<Resource>,
}

/// A measurement: whether it is to be checked, and the values it may have, which are the
/// attributes `Hash0`, `Hash1` and so on, as many as `alternatives`.
#[serde_as]
#[derive(Deserialize)]
pub(crate) struct Resource {
    #[serde(rename = "@index")]
    #[serde_as(as = "DisplayFromStr")]
    pub(crate) index: u32,
    #[serde(rename = "@active")]
    pub(crate) active: String,
    #[serde(rename = "@alternatives")]
    #[serde_as(as = "DisplayFromStr")]
    pub(crate) alternatives: usize,
    #[serde(flatten)]
    pub(crate) attributes: BTreeMap<String, String>,
}

/// The signature of NVIDIA on a manifest (XML Signature).
#[derive(Deserialize)]
pub(crate) struct Signature {
    #[serde(rename = "SignedInfo")]
    pub(crate) signed: SignedInfo,
    #[serde(rename = "SignatureValue")]
    pub(crate) value: Wrapped,
    #[serde(rename = "KeyInfo")]
    pub(crate) key: KeyInfo,
}

#[derive(Deserialize)]
pub(crate) struct SignedInfo {
    #[serde(rename = "CanonicalizationMethod")]
    pub(crate) canonical: Method,
    #[serde(rename = "SignatureMethod")]
    pub(crate) signature: Method,
    #[serde(rename = "Reference")]
    pub(crate) reference: Reference,
}

#[derive(Deserialize)]
pub(crate) struct Method {
    #[serde(rename = "@Algorithm")]
    pub(crate) algorithm: String,
}

#[derive(Deserialize)]
pub(crate) struct Reference {
    #[serde(rename = "@URI")]
    pub(crate) uri: String,
    #[serde(rename = "Transforms")]
    pub(crate) transforms: Transforms,
    #[serde(rename = "DigestMethod")]
    pub(crate) digest: Method,
    #[serde(rename = "DigestValue")]
    pub(crate) value: Wrapped,
}

#[derive(Deserialize)]
pub(crate) struct Transforms {
    #[serde(rename = "Transform")]
    pub(crate) transforms: Vec<Method>,
}

#[derive(Deserialize)]
pub(crate) struct KeyInfo {
    #[serde(rename = "X509Data")]
    pub(crate) data: X509Data,
}

#[derive(Deserialize)]
pub(crate) struct X509Data {
    #[serde(rename = "X509Certificate")]
    pub(crate) certificates: Vec<Wrapped>,
}

/// Base64 as XML has it: over several lines.
#[derive(Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct Wrapped(pub(crate) Vec<u8>);

impl TryFrom<String> for Wrapped {
    type Error = base64::DecodeError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let text: String = text.split_whitespace().collect();
        BASE64_STANDARD.decode(text).map(Self)
    }
}

/// The fields of what the report says of the GPU (`OPAQUE_FIELD_ID_*`).
const DRIVER_VERSION: u16 = 3;
const VBIOS_VERSION: u16 = 6;
const NVDEC0_STATUS: u16 = 11;
const CHIP_SKU: u16 = 15;
const PROJECT: u16 = 17;
const PROJECT_SKU: u16 = 18;
const FIRMWARE: u16 = 20;

const SIGNATURE_SIZE: usize = 96;

/// How NVIDIA's responder signs: `ecdsa-with-SHA384`.
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

/// The report of a GPU: the answer of its firmware to a request for its measurements, which it
/// signs with the request. As it is written (SPDM 1.1, little-endian): `GET_MEASUREMENTS`,
/// then `MEASUREMENTS`.
#[binread]
#[br(little)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The nonce it was asked with.
    // The request: its version, code and two parameters, the nonce, the slot of the key.
    #[br(pad_before = 4, pad_after = 1)]
    pub nonce: [u8; NONCE_SIZE],

    // The answer: the same four bytes, how many measurements, and their size in three bytes.
    #[br(temp, pad_before = 4, pad_after = 3)]
    count: u8,
    /// What the GPU measured of its firmware and of the driver, by the number a manifest
    /// gives each, from 0.
    #[br(count = count, map = |blocks: Vec<Block>| blocks.into_iter().map(|block| (block.index, block.value)).collect())]
    pub measurements: BTreeMap<u32, Vec<u8>>,

    // A nonce of the GPU's own, then what it says of itself.
    #[br(temp, pad_before = NONCE_SIZE)]
    size: u16,
    #[br(temp, map_stream = |stream| stream.take_seek(size.into()))]
    description: Description,

    /// The version of the driver, such as `620.70.10`.
    #[br(try_calc = description.text(DRIVER_VERSION))]
    pub driver_version: String,
    /// The version of the VBIOS, such as `96.00.db.00.02`.
    #[br(try_calc = description.vbios_version())]
    pub vbios_version: String,
    /// The board, which with the version of the VBIOS names its manifest.
    #[br(try_calc = description.text(PROJECT))]
    pub project: String,
    #[br(try_calc = description.text(PROJECT_SKU))]
    pub project_sku: String,
    #[br(try_calc = description.text(CHIP_SKU))]
    pub chip_sku: String,
    /// The firmware that runs the GPU, as a hash: the GPU's key is of it.
    #[br(try_calc = description.bytes(FIRMWARE).map(<[u8]>::to_vec))]
    pub firmware: Vec<u8>,
    /// Whether the video decoder is on: the measurement 35 is of it, and is checked only then.
    #[br(try_calc = description.video_decoder())]
    pub video_decoder: bool,

    /// The GPU's signature, and what it signed: the request and the answer before it.
    pub(crate) signature: [u8; SIGNATURE_SIZE],
    #[br(default)]
    pub(crate) signed: Vec<u8>,
}

impl Report {
    pub fn parse(report: &[u8]) -> Result<Self, Error> {
        let mut bytes = Cursor::new(report);
        let mut read = Self::read(&mut bytes).map_err(|_| Error::NotAReport)?;
        read.signed = report[..bytes.position() as usize - SIGNATURE_SIZE].to_vec();
        Ok(read)
    }

    /// As it was read.
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.signed[..], &self.signature].concat()
    }

    /// The name of the manifest of its driver, for a GPU of the architecture `arch`.
    pub fn driver_manifest(&self, arch: Architecture) -> Result<String, Error> {
        match arch {
            Architecture::Hopper => Ok(format!("NV_GPU_DRIVER_GH100_{}", self.driver_version)),
            other => Err(Error::Architecture(other)),
        }
    }

    /// The name of the manifest of its VBIOS.
    pub fn vbios_manifest(&self) -> String {
        let (project, sku, chip) = (&self.project, &self.project_sku, &self.chip_sku);
        let version = self.vbios_version.replace('.', "").to_uppercase();
        format!("NV_GPU_VBIOS_{project}_{sku}_{chip}_{version}")
    }
}

/// One measurement: its number, from 1 (a manifest numbers them from 0), then the
/// specification it is written by, its size and, as that one (DMTF) says, what it is of.
#[binread]
#[br(little)]
struct Block {
    #[br(try_map = |index: u8| u32::from(index).checked_sub(1).ok_or(Error::NotAReport))]
    index: u32,
    #[br(temp, pad_before = 4)]
    size: u16,
    #[br(count = size)]
    value: Vec<u8>,
}

/// What the GPU says of itself, which is NVIDIA's own: fields, after a header in the drivers
/// that have one.
#[binread]
#[br(little)]
struct Description {
    #[br(temp, try)]
    header: Option<Header>,
    #[br(parse_with = until_eof, args(header.is_some()))]
    fields: Vec<Field>,
}

#[derive(BinRead)]
#[br(little, magic = b"NVDAOD")]
struct Header {
    #[br(pad_after = 4)]
    _profile: u16,
}

/// A field: its number, the type of its value where there is a header, and its value.
#[binread]
#[br(little, import(typed: bool))]
struct Field {
    number: u16,
    #[br(temp, pad_before = if typed { 2 } else { 0 })]
    size: u16,
    #[br(count = size)]
    value: Vec<u8>,
}

impl Description {
    fn bytes(&self, number: u16) -> Result<&[u8], Error> {
        let field = self.fields.iter().find(|field| field.number == number);
        Ok(&field.ok_or(Error::NotAReport)?.value)
    }

    fn text(&self, number: u16) -> Result<String, Error> {
        let text = String::from_utf8_lossy(self.bytes(number)?);
        Ok(text.trim_end_matches('\0').to_string())
    }

    /// As it is written, such as `96.00.db.00.02`: its fourth byte to its first, then its fifth.
    fn vbios_version(&self) -> Result<String, Error> {
        match self.bytes(VBIOS_VERSION)? {
            [a, b, c, d, e, ..] => Ok(format!("{d:02x}.{c:02x}.{b:02x}.{a:02x}.{e:02x}")),
            _ => Err(Error::NotAReport),
        }
    }

    fn video_decoder(&self) -> Result<bool, Error> {
        match self.bytes(NVDEC0_STATUS)? {
            [0xaa, ..] => Ok(true),
            [0x55, ..] => Ok(false),
            _ => Err(Error::NotAReport),
        }
    }
}
