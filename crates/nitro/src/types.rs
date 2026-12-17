//! What is said to the Nitro hypervisor, and what it answers.

use std::collections::BTreeMap;

use coset::{CborSerializable, CoseSign1, TaggedCborSerializable};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::Error;

/// What is asked of the Nitro Secure Module, CBOR.
#[derive(Debug, Serialize)]
pub(crate) enum Request {
    Attestation {
        user_data: Option<ByteBuf>,
        nonce: Option<ByteBuf>,
        public_key: Option<ByteBuf>,
    },
}

/// What it answers, CBOR.
#[derive(Debug, Deserialize)]
pub(crate) enum Response {
    Attestation { document: ByteBuf },
    Error(String),
}

/// The hash the PCRs are of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Digest {
    SHA384,
}

/// An attestation document as it is read. Nothing of it is checked until
/// [`Document::verify`].
#[derive(Debug, Clone, Deserialize)]
pub struct Document {
    /// Which instance it is of, and which module of it.
    pub module_id: String,
    /// When it was made, in milliseconds since 1970.
    pub timestamp: u64,
    pub digest: Digest,
    /// The PCRs of the instance's NitroTPM. A Nitro Enclave's document names its own
    /// otherwise, and is not one of these.
    #[serde(rename = "nitrotpm_pcrs")]
    pub pcrs: BTreeMap<u32, ByteBuf>,
    /// The three that whoever asked for the document chose.
    pub public_key: Option<ByteBuf>,
    pub user_data: Option<ByteBuf>,
    pub nonce: Option<ByteBuf>,
    /// Of the key that signed it, and those above it from the root down, DER.
    pub(crate) certificate: ByteBuf,
    pub(crate) cabundle: Vec<ByteBuf>,
    /// The document as it was signed.
    #[serde(skip)]
    pub(crate) signed: CoseSign1,
}

impl Document {
    /// Reads a document as [`crate::attest`] gives it: a `COSE_Sign1`, tagged or not.
    pub fn parse(document: &[u8]) -> Result<Self, Error> {
        let signed = CoseSign1::from_slice(document)
            .or_else(|_| CoseSign1::from_tagged_slice(document))
            .map_err(|error| Error::NotADocument(error.to_string()))?;
        let payload = signed.payload.as_deref().unwrap_or_default();
        let read: Self = ciborium::from_reader(payload)
            .map_err(|error| Error::NotADocument(error.to_string()))?;
        Ok(Self { signed, ..read })
    }
}
