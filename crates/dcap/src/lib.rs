//! Intel's DCAP attestation: reading a quote and checking that it is genuine.
//!
//! - [`Quote::parse`] decodes a TDX quote.
//! - [`Quote::verify`] checks it against what Intel publishes ([`Collateral`]): that Intel's
//!   quoting enclave signed it on a platform whose key Intel certified, that none of the
//!   certificates was revoked, and where the platform stands ([`Tcb`]).

mod primitives;

mod error;
pub use error::Error;

mod quote;
pub use quote::{EnclaveReport, Header, Quote, SignatureData, TdReport};

mod collateral;
mod pck;
mod qe_identity;
pub use qe_identity::QeIdentity;
mod revocation;
pub use revocation::PckCa;
mod tcb;
mod verdict;
pub use primitives::tcb_info::TcbStatus;
pub use tcb::{Tcb, TcbInfo};
pub use verdict::Collateral;
mod verify;
pub use verify::INTEL_SGX_ROOT_CA;
