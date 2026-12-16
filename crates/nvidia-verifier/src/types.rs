//! The types of what is verified, and how each is written.

use base64::prelude::*;
use binrw::{binread, helpers::until_eof, io::TakeSeekExt, BinRead};
use serde::Deserialize;
use serde_with::{serde_as, DisplayFromStr};
use std::{collections::BTreeMap, io::Cursor};

use crate::{not_a_manifest, Error, NONCE_SIZE};

/// A reference manifest of NVIDIA: what it says a driver or a VBIOS measures as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    /// The version of what it is of, such as `620.70.10`.
    pub version: String,
    /// The measurements that are to be checked, by number: the values each may have.
    pub measurements: BTreeMap<u32, Vec<Vec<u8>>>,
    /// The certificates of who signed it, DER, the signer's first.
    pub certificates: Vec<Vec<u8>>,
    /// The manifest as NVIDIA signed it, XML. [`verify`] reads it again from this, and
    /// relies on nothing else here.
    pub document: Vec<u8>,
}

impl Manifest {
    /// Reads a manifest. Its signature is not checked here: [`verify`] does.
    pub fn parse(document: &[u8]) -> Result<Self, Error> {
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
        let certificates = identity.signature.key.data.certificates;
        Ok(Self {
            version: identity.meta.version,
            measurements,
            certificates: certificates.into_iter().map(|der| der.0).collect(),
            document: document.to_vec(),
        })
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

    /// The name of the manifest of its driver, for a GPU of the architecture `arch`, as
    /// [`crate::Evidence::arch`] has it.
    pub fn driver_manifest(&self, arch: &str) -> Result<String, Error> {
        match arch {
            "HOPPER" => Ok(format!("NV_GPU_DRIVER_GH100_{}", self.driver_version)),
            other => Err(Error::Architecture(other.to_string())),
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
