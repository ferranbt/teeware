//! Why a TPM command, or an attestation, failed.

use std::fmt::Display;

/// What can go wrong with a TPM and what it attests.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The TPM answered with a response code other than success (`TPM_RC`).
    #[error("the TPM answered with response code {0:#010x}")]
    Tpm(u32),
    /// The command did not reach the TPM, or no answer came back.
    #[error("the TPM cannot be reached: {0}")]
    Transport(String),
    /// Not a TPM structure: what the TPM answered, or what it was to be asked.
    #[error("not a valid TPM structure: {0}")]
    Decode(String),
    /// The attestation is not what it says it is.
    #[error("the attestation does not verify: {0}")]
    Verify(String),
    /// A certificate cannot be read, fetched or chained to its root.
    #[error("certificate: {0}")]
    Certificate(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn transport(error: impl Display) -> Self {
        Self::Transport(error.to_string())
    }

    pub fn certificate(error: impl Display) -> Self {
        Self::Certificate(error.to_string())
    }
}

impl From<teeware_tss_serde::TssError> for Error {
    fn from(error: teeware_tss_serde::TssError) -> Self {
        Self::Decode(error.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::transport(error)
    }
}

impl From<teeware_test_support::ProxyError> for Error {
    fn from(error: teeware_test_support::ProxyError) -> Self {
        Self::transport(error)
    }
}

/// Returns the error `Error::$variant` with a formatted message unless `$condition` holds.
macro_rules! ensure {
    ($condition:expr, $variant:ident, $($message:tt)*) => {
        if !$condition {
            return Err($crate::Error::$variant(format!($($message)*)));
        }
    };
}
pub(crate) use ensure;
