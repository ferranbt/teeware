//! A TPM 2.0 client: the commands an attestation needs, over a transport.
//!
//! - [`TssClient`] builds commands and parses responses.
//! - [`Transport`] carries them: [`DeviceTransport`] to a TPM device of this machine,
//!   [`SshTransport`] to that of another, [`TcpTransport`] to the reference simulator, and
//!   [`Replay`] from a recorded transcript.
//! - [`attest`] takes an [`Attestation`] with the attestation key of a [`Platform`], which is
//!   what differs from one infrastructure to another: `tss-client-gcp` is Google's.

mod error;
pub(crate) use error::ensure;
pub use error::{Error, Result};

mod primitives;
pub use primitives::*;

mod transport;
pub use teeware_test_support::{test_tee, testdata_dir};
pub use transport::*;

mod attest;
pub use attest::{Attest, PcrSelection, Signature};

mod client;
pub use client::*;

mod attestation;
pub use attestation::*;
