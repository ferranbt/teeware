//! Everything at once: is a quote genuine, by Intel's word today.

use std::time::SystemTime;

use crate::collateral::signer_not_revoked;
use crate::{Error, QeIdentity, Quote, Tcb, TcbInfo, TcbStatus};

/// What Intel publishes that a quote is checked against, as its service hands it out.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Collateral {
    /// The TCB info for the platform's family ([`Quote::fmspc`]): the response's body.
    pub tcb_info: Vec<u8>,
    /// Its `TCB-Info-Issuer-Chain` header, URL-decoded (PEM).
    pub tcb_info_issuer_chain: Vec<u8>,
    /// The identity of the quoting enclave for TDX: the response's body.
    pub qe_identity: Vec<u8>,
    /// Its `SGX-Enclave-Identity-Issuer-Chain` header, URL-decoded (PEM).
    pub qe_identity_issuer_chain: Vec<u8>,
    /// The revocation list of the authority that issued the platform's certificate
    /// ([`Quote::pck_ca`]), DER.
    pub pck_crl: Vec<u8>,
    /// The revocation list of Intel's root, DER.
    pub root_crl: Vec<u8>,
}

impl Quote {
    /// Checks the quote against Intel's collateral, all of which must be current at `now`:
    ///
    /// - it is signed, up to Intel's root ([`Quote::verify_signature`]);
    /// - its trust domain is not one the host can look into ([`Quote::verify_td_attributes`]);
    /// - none of its certificates was revoked ([`Quote::verify_not_revoked`]), nor those that
    ///   signed the collateral;
    /// - the quoting enclave is Intel's ([`Quote::qe_tcb`]);
    /// - the platform is one the TCB info knows ([`Quote::tcb`]), and neither was revoked.
    ///
    /// A quote that passes is genuine. Whether its platform is recent enough is in the
    /// [`Tcb`] returned, the platform's with the quoting enclave's taken in, and for the
    /// caller to judge, as are the measurements and the report data.
    pub fn verify(&self, collateral: &Collateral, now: SystemTime) -> Result<Tcb, Error> {
        self.verify_signature(now)?;
        self.verify_td_attributes()?;
        self.verify_not_revoked(&collateral.pck_crl, &collateral.root_crl, now)?;

        let identity = QeIdentity::verify(
            &collateral.qe_identity,
            &collateral.qe_identity_issuer_chain,
            now,
        )?;
        let tcb_info =
            TcbInfo::verify(&collateral.tcb_info, &collateral.tcb_info_issuer_chain, now)?;
        for issuer_chain in [
            &collateral.qe_identity_issuer_chain,
            &collateral.tcb_info_issuer_chain,
        ] {
            signer_not_revoked(issuer_chain, &collateral.root_crl, now)?;
        }

        let quoting_enclave = self.qe_tcb(&identity)?;
        let mut tcb = self.tcb(&tcb_info)?;
        tcb.lower(quoting_enclave.status, &quoting_enclave.advisory_ids);
        if tcb.status == TcbStatus::Revoked {
            return Err(Error::TcbRevoked);
        }
        Ok(tcb)
    }

    /// Checks that the trust domain is one to trust, by its attributes: it is not under
    /// debug or profiling (the host could read its memory), it cannot be migrated, and the
    /// host cannot make it fault on its own memory (`SEPT_VE_DISABLE`).
    pub fn verify_td_attributes(&self) -> Result<(), Error> {
        let attributes = u64::from_le_bytes(self.report.td_attributes);
        // TUD, bits 0 to 7: any of them makes the trust domain untrusted.
        if attributes & 0xff != 0 {
            return Err(Error::TdAttributes("it is under debug"));
        }
        if attributes & (1 << 29) != 0 {
            return Err(Error::TdAttributes("it can be migrated"));
        }
        if attributes & (1 << 28) == 0 {
            return Err(Error::TdAttributes("SEPT_VE_DISABLE is not set"));
        }
        Ok(())
    }
}
