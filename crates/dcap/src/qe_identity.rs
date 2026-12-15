//! Is the quoting enclave Intel's, and up to date: its report against the identity Intel
//! publishes for it.

use std::time::SystemTime;

use chrono::SecondsFormat;

use crate::collateral::{self, hex};
use crate::primitives::identity::EnclaveIdentity;
use crate::{Error, Quote, Tcb};

/// Intel's identity of the quoting enclave for TDX, verified.
#[derive(Debug)]
pub struct QeIdentity(EnclaveIdentity);

impl QeIdentity {
    /// Checks an identity as Intel's service hands it out: `identity` is the response's body
    /// and `issuer_chain` its `SGX-Enclave-Identity-Issuer-Chain` header, URL-decoded (PEM).
    ///
    /// - the certificates start at Intel's TCB signing certificate, end at
    ///   [`crate::INTEL_SGX_ROOT_CA`], and each is issued by the next and valid at `now`;
    /// - the identity is signed by the first;
    /// - it is the TDX quoting enclave's, and current at `now`: issued, and its next update
    ///   not yet due.
    pub fn verify(identity: &[u8], issuer_chain: &[u8], now: SystemTime) -> Result<Self, Error> {
        let identity = collateral::signed(identity, "enclaveIdentity", issuer_chain, now)?;
        let identity: EnclaveIdentity = serde_json::from_str(identity).map_err(collateral::read)?;
        if identity.id != "TD_QE" || identity.version != 2 {
            return Err(Error::Collateral(
                "it is not a version 2 identity of the TDX quoting enclave".into(),
            ));
        }
        collateral::current(identity.issue_date, identity.next_update, now)?;
        Ok(Self(identity))
    }
}

impl Quote {
    /// Where the enclave that signed the quote stands, by Intel's identity of the quoting
    /// enclave. For a quote that passed [`Quote::verify_signature`]: this reads the
    /// enclave's report without checking it.
    ///
    /// The enclave must be signed by the identity's signer, be its product, and have the
    /// attributes it asks for. It is then at the newest level whose version is not above its
    /// own.
    pub fn qe_tcb(&self, identity: &QeIdentity) -> Result<Tcb, Error> {
        let identity = &identity.0;
        let report = &self.signature.qe_report;
        let read = |text: &str| hex(text).ok_or(Error::QeIdentity("the identity's hex"));

        if read(&identity.mrsigner)? != report.mr_signer {
            return Err(Error::QeIdentity("its signer"));
        }
        if identity.isvprodid != report.isv_prod_id {
            return Err(Error::QeIdentity("its product"));
        }
        let masked = |own: &[u8], expected: &str, mask: &str| {
            let (expected, mask) = (read(expected)?, read(mask)?);
            Ok(expected.len() == own.len()
                && mask.len() == own.len()
                && (0..own.len()).all(|i| own[i] & mask[i] == expected[i]))
        };
        if !masked(
            &report.misc_select,
            &identity.miscselect,
            &identity.miscselect_mask,
        )? {
            return Err(Error::QeIdentity("its MISCSELECT"));
        }
        if !masked(
            &report.attributes,
            &identity.attributes,
            &identity.attributes_mask,
        )? {
            return Err(Error::QeIdentity("its attributes"));
        }

        let level = identity
            .tcb_levels
            .iter()
            .find(|level| level.tcb.isvsvn <= report.isv_svn)
            .ok_or(Error::QeIdentity("its version is older than every level"))?;
        Ok(Tcb {
            status: level.tcb_status,
            date: level.tcb_date.to_rfc3339_opts(SecondsFormat::Secs, true),
            advisory_ids: level.advisory_ids.clone().unwrap_or_default(),
        })
    }
}
