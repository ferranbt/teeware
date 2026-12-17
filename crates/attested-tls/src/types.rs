//! The types of attested TLS, and how each is written.

use std::collections::BTreeMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use teeware_dcap::{Collateral, Quote, Tcb, TcbStatus, TdReport};
use teeware_nitro::Document;
use teeware_sev_snp::{Certificates, Report};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{Error, Result, EVIDENCE_OID};

/// Evidence as it travels in a certificate: what the TEE gives, with all that checking it
/// needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Written {
    /// A TDX quote, and what Intel publishes that it is checked against.
    Tdx {
        quote: Vec<u8>,
        collateral: Collateral,
    },
    /// An SEV-SNP report, the table of its certificates as the kernel gives it, and on AWS
    /// the document of the instance's NitroTPM, if it has one.
    SevSnp {
        report: Vec<u8>,
        certificates: Vec<u8>,
        nitro: Option<Vec<u8>>,
    },
}

/// What a TEE gives to prove what it is.
#[derive(Debug, Clone)]
pub enum Evidence {
    Tdx {
        quote: Box<Quote>,
        collateral: Collateral,
    },
    SevSnp {
        report: Box<Report>,
        certificates: Certificates,
        nitro: Option<Box<Document>>,
    },
}

impl TryFrom<Written> for Evidence {
    type Error = Error;

    fn try_from(written: Written) -> Result<Self> {
        Ok(match written {
            Written::Tdx { quote, collateral } => Evidence::Tdx {
                quote: Box::new(Quote::parse(&quote)?),
                collateral,
            },
            Written::SevSnp {
                report,
                certificates,
                nitro,
            } => Evidence::SevSnp {
                report: Box::new(Report::parse(&report)?),
                certificates: Certificates::parse_table(&certificates)?,
                nitro: match nitro {
                    Some(document) => Some(Box::new(Document::parse(&document)?)),
                    None => None,
                },
            },
        })
    }
}

/// Evidence that was checked: it is genuine, and of the certificate it came in.
#[derive(Debug, Clone)]
pub enum Verified {
    Tdx {
        report: Box<TdReport>,
        tcb: Tcb,
    },
    SevSnp {
        report: Box<Report>,
        nitro: Option<Box<Document>>,
    },
}

impl Evidence {
    /// Checks that the evidence is genuine at `now` and made for `report_data`.
    pub fn verify(&self, report_data: &[u8; 64], now: SystemTime) -> Result<Verified> {
        let (verified, of) = match self {
            Evidence::Tdx { quote, collateral } => {
                let tcb = quote.verify(collateral, now)?;
                quote.verify_td_attributes()?;
                if tcb.status == TcbStatus::Revoked {
                    return Err(Error::Revoked);
                }
                let report = Box::new(quote.report.clone());
                (Verified::Tdx { report, tcb }, quote.report.report_data)
            }
            Evidence::SevSnp {
                report,
                certificates,
                nitro,
            } => {
                report.verify(certificates, now)?;
                // Made for what the report is, which is checked below: that is its nonce.
                if let Some(document) = nitro {
                    document.verify(&report.report_data, now)?;
                }
                let (report, nitro) = (report.clone(), nitro.clone());
                let of = report.report_data;
                (Verified::SevSnp { report, nitro }, of)
            }
        };
        if &of != report_data {
            return Err(Error::Binding);
        }
        Ok(verified)
    }

    /// When it stops verifying, where that is sooner than a certificate's own dates: AWS's
    /// documents last some hours.
    pub fn expires(&self) -> Result<Option<SystemTime>> {
        Ok(match self {
            Evidence::SevSnp {
                nitro: Some(document),
                ..
            } => Some(document.expires()?),
            _ => None,
        })
    }
}

/// The certificate of a server, as it is read: what its evidence is to be of, and the
/// evidence. Its own key signed it, so whoever holds that key put the evidence there; nothing
/// else of it is checked yet.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub name: String,
    /// The seconds its validity starts and ends at.
    pub not_before: i64,
    pub not_after: i64,
    /// Its key (`SubjectPublicKeyInfo`).
    pub key: Vec<u8>,
    pub evidence: Evidence,
}

impl Certificate {
    pub fn parse(der: &[u8]) -> Result<Self> {
        let (_, parsed) = X509Certificate::from_der(der)
            .map_err(|error| Error::NotACertificate(error.to_string()))?;
        parsed
            .verify_signature(None)
            .map_err(|_| Error::NotACertificate("its own key did not sign it".into()))?;
        let mut names = parsed.subject().iter_common_name();
        let name = names.next().and_then(|name| name.as_str().ok());
        let mut extensions = parsed.extensions().iter();
        let extension = extensions.find(|extension| {
            let arcs = extension.oid.iter();
            arcs.is_some_and(|arcs| arcs.eq(EVIDENCE_OID.iter().copied()))
        });
        let written: Written = postcard::from_bytes(extension.ok_or(Error::NoEvidence)?.value)?;
        Ok(Self {
            name: name.ok_or(Error::NoName)?.to_string(),
            not_before: parsed.validity().not_before.timestamp(),
            not_after: parsed.validity().not_after.timestamp(),
            key: parsed.public_key().raw.to_vec(),
            evidence: written.try_into()?,
        })
    }
}

/// Which TEEs a client talks to, of those whose evidence is genuine: all that is set is to
/// be what the TEE measures, and one that sets nothing accepts none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Of a TDX domain: what it was built from, and its four runtime registers.
    pub mr_td: Option<[u8; 48]>,
    pub rtmrs: [Option<[u8; 48]>; 4],
    /// Of an SEV-SNP guest.
    pub measurement: Option<[u8; 48]>,
    /// PCRs of the NitroTPM of an AWS instance, which is an SEV-SNP guest too. There
    /// `measurement` is of the firmware alone: what was booted is in these.
    pub pcrs: BTreeMap<u32, [u8; 48]>,
}

impl Policy {
    pub fn accepts(&self, verified: &Verified) -> bool {
        let expected = [&self.mr_td].into_iter().chain(&self.rtmrs);
        match verified {
            Verified::Tdx { report, .. } => {
                let measured = [&report.mr_td].into_iter().chain(&report.rtmrs);
                let holds = |(expected, measured): (&Option<[u8; 48]>, _)| {
                    expected
                        .as_ref()
                        .is_none_or(|expected| expected == measured)
                };
                self.measurement.is_none()
                    && self.pcrs.is_empty()
                    && expected.clone().any(Option::is_some)
                    && expected.zip(measured).all(holds)
            }
            Verified::SevSnp { report, nitro } => {
                let pcr = |pcr| nitro.as_ref()?.pcrs.get(pcr).map(|value| &value[..]);
                expected.clone().all(Option::is_none)
                    && (self.measurement.is_some() || !self.pcrs.is_empty())
                    && self.measurement.is_none_or(|m| m == report.measurement)
                    && self.pcrs.iter().all(|(i, value)| pcr(i) == Some(value))
            }
        }
    }
}
