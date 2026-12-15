//! Is the platform up to date: its versions against the levels Intel publishes for its
//! family (TCB info).

use std::time::SystemTime;

use chrono::{DateTime, Utc};

use crate::collateral::{self, hex};
use crate::pck::Platform;
use crate::primitives::tcb_info::TcbInfoData;
use crate::{Error, Quote, TcbStatus};

/// Intel's TCB info for one family of TDX platforms, verified.
#[derive(Debug, Clone)]
pub struct TcbInfo(TcbInfoData);

/// Where a platform stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tcb {
    pub status: TcbStatus,
    /// The date of the level the platform is at.
    pub date: String,
    /// Intel's advisories that the platform is open to.
    pub advisory_ids: Vec<String>,
}

impl Tcb {
    /// Takes in where a part of the platform stands, the TDX module or the quoting enclave:
    /// one that is outdated or revoked lowers the status, and its advisories are added.
    pub(crate) fn lower(&mut self, status: TcbStatus, advisory_ids: &[String]) {
        use TcbStatus::*;
        self.status = match (status, self.status) {
            (Revoked, _) | (_, Revoked) => Revoked,
            (OutOfDate, UpToDate | SWHardeningNeeded) => OutOfDate,
            (OutOfDate, ConfigurationNeeded | ConfigurationAndSWHardeningNeeded) => {
                OutOfDateConfigurationNeeded
            }
            (_, status) => status,
        };
        for advisory in advisory_ids {
            if !self.advisory_ids.contains(advisory) {
                self.advisory_ids.push(advisory.clone());
            }
        }
    }
}

impl TcbInfo {
    /// Checks TCB info as Intel's service hands it out: `tcb_info` is the response's body and
    /// `issuer_chain` its `TCB-Info-Issuer-Chain` header, URL-decoded (PEM).
    ///
    /// - the certificates start at Intel's TCB signing certificate, end at
    ///   [`crate::INTEL_SGX_ROOT_CA`], and each is issued by the next and valid at `now`;
    /// - the TCB info is signed by the first;
    /// - it is for TDX, and current at `now`: issued, and its next update not yet due.
    pub fn verify(tcb_info: &[u8], issuer_chain: &[u8], now: SystemTime) -> Result<Self, Error> {
        let info = collateral::signed(tcb_info, "tcbInfo", issuer_chain, now)?;
        let info: TcbInfoData = serde_json::from_str(info).map_err(collateral::read)?;
        if info.id.as_deref() != Some("TDX") || info.version != 3 {
            return Err(Error::Collateral(
                "it is not version 3 TCB info, for TDX".into(),
            ));
        }
        let date = |date: &str| {
            DateTime::parse_from_rfc3339(date)
                .map(DateTime::<Utc>::from)
                .map_err(collateral::read)
        };
        collateral::current(date(&info.issue_date)?, date(&info.next_update)?, now)?;
        Ok(Self(info))
    }
}

impl Quote {
    /// The family of the quote's platform (FMSPC), from its certificate: which TCB info is
    /// about it.
    pub fn fmspc(&self) -> Result<[u8; 6], Error> {
        let certificate = self.signature.pck_certificates.first();
        Ok(Platform::parse(certificate.ok_or(Error::NoCertificates)?)?.fmspc)
    }

    /// Where the quote's platform stands, by Intel's TCB info for its family. For a quote
    /// that passed [`Quote::verify_signature`]: this reads its certificate and its report
    /// without checking them.
    ///
    /// The platform is at the newest level none of whose versions is above its own: the
    /// CPU's and the PCE's, from its certificate, and the TDX module's, from the report. The
    /// TDX module is then looked up by its major version, and an outdated or revoked module
    /// lowers the status. The module must also be signed and configured as the TCB info says.
    pub fn tcb(&self, info: &TcbInfo) -> Result<Tcb, Error> {
        let info = &info.0;
        let platform = Platform::parse(
            self.signature
                .pck_certificates
                .first()
                .ok_or(Error::NoCertificates)?,
        )?;
        if hex(&info.fmspc).as_deref() != Some(&platform.fmspc)
            || hex(&info.pce_id).as_deref() != Some(&platform.pce_id)
        {
            return Err(Error::TcbInfoPlatform);
        }

        // The report's versions: the TDX module's minor and major, then the rest. With a
        // major version the module is judged apart, below.
        let svn = &self.report.tee_tcb_svn;
        let (module_svn, module_major) = (svn[0], svn[1]);
        let rest = if module_major == 0 { 0 } else { 2 };
        let level = info
            .tcb_levels
            .iter()
            .find(|level| {
                let tcb = &level.tcb;
                let (sgx, tdx) = (&tcb.sgxtcbcomponents, &tcb.tdxtcbcomponents);
                sgx.len() == 16
                    && tdx.len() == 16
                    && sgx
                        .iter()
                        .zip(platform.cpu_svn)
                        .all(|(c, own)| c.svn <= own)
                    && tcb.pcesvn <= platform.pce_svn as u32
                    && tdx[rest..]
                        .iter()
                        .zip(&svn[rest..])
                        .all(|(c, own)| c.svn <= *own)
            })
            .ok_or(Error::TcbLevelNotFound)?;
        let mut tcb = Tcb {
            status: level.tcb_status,
            date: level.tcb_date.clone(),
            advisory_ids: level.advisory_ids.clone(),
        };

        let (mrsigner, attributes, mask) = if module_major == 0 {
            let module = info
                .tdx_module
                .as_ref()
                .ok_or(Error::TdxModule("the TCB info has none"))?;
            (
                &module.mrsigner,
                &module.attributes,
                &module.attributes_mask,
            )
        } else {
            let id = format!("TDX_{module_major:02X}");
            let module = info
                .tdx_module_identities
                .iter()
                .find(|module| module.id == id)
                .ok_or(Error::TdxModule("its major version"))?;
            let level = module
                .tcb_levels
                .iter()
                .find(|level| level.tcb.isvsvn <= module_svn)
                .ok_or(Error::TdxModule("its version is older than every level"))?;
            tcb.lower(level.tcb_status, &level.advisory_ids);
            (
                &module.mrsigner,
                &module.attributes,
                &module.attributes_mask,
            )
        };

        let read = |hex_bytes: &str| hex(hex_bytes).ok_or(Error::TdxModule("the TCB info's hex"));
        if read(mrsigner)? != self.report.mr_signer_seam {
            return Err(Error::TdxModule("its signer"));
        }
        let (attributes, mask) = (read(attributes)?, read(mask)?);
        let own = self.report.seam_attributes;
        if attributes.len() != own.len()
            || mask.len() != own.len()
            || (0..own.len()).any(|i| own[i] & mask[i] != attributes[i])
        {
            return Err(Error::TdxModule("its attributes"));
        }
        Ok(tcb)
    }
}
