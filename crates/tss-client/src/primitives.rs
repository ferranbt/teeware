use teeware_tss_serde::{Tpm2b, Tpm2bOf, TssDeserialize, TssError, TssSerialize};

use crate::PcrSelection;

pub mod commands {
    pub const NV_UNDEFINE_SPACE: u32 = 0x00000122;
    pub const NV_DEFINE_SPACE: u32 = 0x0000012A;
    pub const CREATE_PRIMARY: u32 = 0x00000131;
    pub const NV_WRITE: u32 = 0x00000137;
    pub const DICTIONARY_ATTACK_LOCK_RESET: u32 = 0x00000139;
    pub const PCR_RESET: u32 = 0x0000013D;
    pub const READ_PUBLIC: u32 = 0x00000173;
    pub const STARTUP: u32 = 0x00000144;
    pub const NV_READ: u32 = 0x0000014E;
    pub const QUOTE: u32 = 0x00000158;
    pub const FLUSH_CONTEXT: u32 = 0x00000165;
    pub const NV_READ_PUBLIC: u32 = 0x00000169;
    pub const GET_CAPABILITY: u32 = 0x0000017A;
    pub const READ_PCR: u32 = 0x0000017E;
    pub const PCR_EXTEND: u32 = 0x00000182;
}

/// Algorithm identifiers (`TPM_ALG_ID`).
pub mod algorithms {
    pub const RSA: u16 = 0x0001;
    pub const SHA1: u16 = 0x0004;
    pub const SHA256: u16 = 0x000B;
    pub const SHA384: u16 = 0x000C;
    pub const NULL: u16 = 0x0010;
    pub const RSASSA: u16 = 0x0014;
    pub const RSAPSS: u16 = 0x0016;
    pub const ECDSA: u16 = 0x0018;
    pub const ECC: u16 = 0x0023;
}

/// Permanent handles (`TPM_RH`).
pub mod handles {
    pub const OWNER: u32 = 0x40000001;
    /// The session that authorizes with a password.
    pub const PASSWORD_SESSION: u32 = 0x40000009;
    pub const LOCKOUT: u32 = 0x4000000A;
    pub const ENDORSEMENT: u32 = 0x4000000B;
    pub const PLATFORM: u32 = 0x4000000C;
}

pub mod capabilities {
    pub const TPM_PROPERTIES: u32 = 0x00000006;
    pub const COMMANDS: u32 = 0x00000002;
    pub const HANDLES_TRANSIENT: u32 = 0x00000001;
}

pub mod properties {
    pub const FAMILY_INDICATOR: u32 = 0x00000100;
    pub const LEVEL: u32 = 0x00000101;
    pub const REVISION: u32 = 0x00000102;
    pub const MANUFACTURER: u32 = 0x00000105;
}

pub mod tags {
    pub const NULL: u16 = 0x8000;
    pub const NO_SESSIONS: u16 = 0x8001;
    pub const SESSIONS: u16 = 0x8002;
    pub const ATTES_CERTIFY: u16 = 0x8017;
    pub const ATTES_QUOTE: u16 = 0x8018;
    pub const ATTES_CREATION: u16 = 0x801a;
    pub const AUTH_SECRET: u16 = 0x8023;
    pub const HASH_CHECK: u16 = 0x8024;
}

pub mod startup_type {
    pub const CLEAR: u16 = 0;
    pub const STATE: u16 = 1;
}

#[derive(TssSerialize)]
pub struct StartupCommand {
    pub startup_type: u16,
}

#[derive(TssSerialize)]
pub struct CommandHeader {
    pub tag: u16,
    pub length: u32,
    pub command_code: u32,
}

#[derive(TssSerialize)]
pub struct GetCapabilityCommand {
    pub capability: u32,
    pub property: u32,
    pub property_count: u32,
}

//mod response_codes {
//    const SUCCESS: u32 = 0x00000000;
//    const RETRY: u32 = 0x0000922;
//}

#[derive(TssDeserialize, Debug)]
pub struct ResponseHeader {
    pub tag: u16,
    pub size: u32,
    pub response_code: u32,
}

pub struct RawResponse {
    pub bytes: Vec<u8>,
}

impl TssDeserialize for RawResponse {
    fn from_tss_reader(reader: &mut teeware_tss_serde::TssReader) -> Result<Self, TssError> {
        let bytes = Vec::from_tss_reader(reader)?;
        Ok(RawResponse { bytes })
    }
}

pub struct Empty {}

impl TssDeserialize for Empty {
    fn from_tss_reader(reader: &mut teeware_tss_serde::TssReader) -> Result<Self, TssError> {
        if reader.remaining() != 0 {
            return Err(TssError::InvalidFormat);
        }
        Ok(Self {})
    }
}

#[derive(Debug)]
pub enum Capabilities {
    Handles(Vec<u32>),
    TaggedProperties(Vec<TaggedProperty>),
}

#[derive(Debug)]
pub struct CapabilitiesResponse {
    pub capabilities: Capabilities,
    pub more_data: bool,
}

#[derive(Debug, TssDeserialize)]
pub struct TaggedProperty {
    pub tag: u32,
    pub value: u32,
}

impl TssDeserialize for CapabilitiesResponse {
    fn from_tss_reader(reader: &mut teeware_tss_serde::TssReader) -> Result<Self, TssError> {
        let more_data = bool::from_tss_reader(reader)?;
        let capability = u32::from_tss_reader(reader)?;

        let capabilities = match capability {
            1 => Capabilities::Handles(Vec::from_tss_reader(reader)?),
            6 => Capabilities::TaggedProperties(Vec::from_tss_reader(reader)?),
            _ => {
                panic!("Not implemented");
            }
        };

        Ok(CapabilitiesResponse {
            capabilities,
            more_data,
        })
    }
}

/// A session that authorizes a command (`TPMS_AUTH_COMMAND`).
#[derive(Debug, Clone, TssSerialize)]
pub struct AuthCommand {
    pub session: u32,
    pub nonce: Tpm2b,
    pub attributes: u8,
    pub auth: Tpm2b,
}

impl AuthCommand {
    /// The password session, with an empty password.
    pub fn empty_password() -> Self {
        Self {
            session: handles::PASSWORD_SESSION,
            nonce: Tpm2b::default(),
            attributes: 0,
            auth: Tpm2b::default(),
        }
    }
}

/// A digest and the algorithm that made it (`TPMT_HA`). The algorithm gives the size.
#[derive(Debug, Clone)]
pub struct TaggedDigest {
    pub algorithm: u16,
    pub digest: Vec<u8>,
}

impl TssSerialize for TaggedDigest {
    fn to_tss_bytes(&self) -> Vec<u8> {
        [&self.algorithm.to_be_bytes()[..], &self.digest].concat()
    }
}

/// What `TPM2_PCR_Read` answers.
#[derive(Debug, TssDeserialize)]
pub struct PcrReadResponse {
    pub update_counter: u32,
    /// Those of the PCRs asked that were read.
    pub selection: Vec<PcrSelection>,
    /// Their values, in the selection's order.
    pub digests: Vec<Tpm2b>,
}

/// The public area of an NV index (`TPMS_NV_PUBLIC`).
#[derive(Debug, Clone, TssSerialize, TssDeserialize)]
pub struct NvPublic {
    pub index: u32,
    pub name_algorithm: u16,
    pub attributes: u32,
    pub auth_policy: Tpm2b,
    pub data_size: u16,
}

/// What `TPM2_NV_ReadPublic` answers.
#[derive(Debug, TssDeserialize)]
pub struct NvReadPublicResponse {
    pub public: Tpm2bOf<NvPublic>,
    pub name: Tpm2b,
}

/// What `TPM2_ReadPublic` answers.
#[derive(Debug, TssDeserialize)]
pub struct ReadPublicResponse {
    /// The public area (`TPMT_PUBLIC`).
    pub public: Tpm2b,
    pub name: Tpm2b,
    pub qualified_name: Tpm2b,
}

/// The parameters of `TPM2_NV_Read`.
#[derive(Debug, TssSerialize)]
pub struct NvReadParameters {
    pub size: u16,
    pub offset: u16,
}

/// The parameters of `TPM2_NV_Write`.
#[derive(Debug, TssSerialize)]
pub struct NvWriteParameters {
    pub data: Tpm2b,
    pub offset: u16,
}

/// The parameters of `TPM2_NV_DefineSpace`.
#[derive(Debug, TssSerialize)]
pub struct NvDefineSpaceParameters {
    pub auth: Tpm2b,
    pub public: Tpm2bOf<NvPublic>,
}

/// What a new key is given beside its public area (`TPMS_SENSITIVE_CREATE`).
#[derive(Debug, Default, TssSerialize)]
pub struct SensitiveCreate {
    pub user_auth: Tpm2b,
    pub data: Tpm2b,
}

/// The parameters of `TPM2_CreatePrimary`.
#[derive(Debug, TssSerialize)]
pub struct CreatePrimaryParameters {
    pub sensitive: Tpm2bOf<SensitiveCreate>,
    /// A `TPMT_PUBLIC`, encoded: see [`Public`].
    pub public: Tpm2b,
    pub outside_info: Tpm2b,
    pub creation_pcr: Vec<PcrSelection>,
}

/// The parameters of `TPM2_Quote`.
#[derive(Debug, TssSerialize)]
pub struct QuoteParameters {
    pub qualifying_data: Tpm2b,
    pub scheme: Scheme,
    pub pcrs: Vec<PcrSelection>,
}

/// What `TPM2_Quote` answers, as the TPM encoded it.
#[derive(Debug, Clone)]
pub struct Quote {
    /// What was signed: a `TPMS_ATTEST`. See [`crate::Attest`].
    pub attest: Vec<u8>,
    /// A `TPMT_SIGNATURE`. See [`crate::Signature`].
    pub signature: Vec<u8>,
}

impl TssDeserialize for Quote {
    fn from_tss_reader(reader: &mut teeware_tss_serde::TssReader) -> Result<Self, TssError> {
        Ok(Self {
            attest: Tpm2b::from_tss_reader(reader)?.0,
            signature: reader.read_bytes(reader.remaining())?,
        })
    }
}

/// A signing scheme and its hash (`TPMT_SIG_SCHEME`, `TPMT_RSA_SCHEME`). `Null` is the key's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TssSerialize, TssDeserialize)]
#[tss(selector = u16)]
pub enum Scheme {
    #[tss(selector = algorithms::NULL)]
    Null,
    #[tss(selector = algorithms::RSASSA)]
    Rsassa(u16),
    #[tss(selector = algorithms::RSAPSS)]
    Rsapss(u16),
    #[tss(selector = algorithms::ECDSA)]
    Ecdsa(u16),
}

/// The symmetric algorithm that protects a key's children (`TPMT_SYM_DEF_OBJECT`): none, for
/// a key that has no children.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TssSerialize, TssDeserialize)]
#[tss(selector = u16)]
pub enum Symmetric {
    #[tss(selector = algorithms::NULL)]
    Null,
}

/// A key's public area (`TPMT_PUBLIC`): as a template, the key to create.
#[derive(Debug, Clone, PartialEq, Eq, TssSerialize, TssDeserialize)]
#[tss(selector = u16)]
pub enum Public {
    #[tss(selector = algorithms::RSA)]
    Rsa {
        name_algorithm: u16,
        /// `TPMA_OBJECT`.
        attributes: u32,
        auth_policy: Tpm2b,
        symmetric: Symmetric,
        scheme: Scheme,
        key_bits: u16,
        /// Zero is the default, 65537.
        exponent: u32,
        /// The modulus: empty in a template, for the TPM to choose the key.
        modulus: Tpm2b,
    },
}
