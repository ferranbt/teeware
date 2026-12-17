//! Verification of AMD SEV-SNP attestation reports.
//!
//! A guest under SEV-SNP asks the processor's firmware for a report: what the guest was
//! launched from, the policy it runs under, the versions of the firmware, and 64 bytes of
//! the guest's own. The firmware signs it with a key of that chip at those versions (the
//! VCEK), which AMD certifies: AMD's root (ARK) signs the key of the processor family
//! (ASK), which signs the VCEK's certificate. A cloud may have its chips sign with a key of
//! its own instead (the VLEK), which AMD certifies the same way, as AWS does.
//!
//! ```no_run
//! use teeware_sev_snp::{Certificates, Report};
//!
//! # let (report, table): (Vec<u8>, Vec<u8>) = todo!();
//! let report = Report::parse(&report)?;
//! // The certificates as the kernel hands them over, next to the report.
//! report.verify(&Certificates::parse_table(&table)?, std::time::SystemTime::now())?;
//! // The rest is the verifier's to judge: `report.measurement`, `report.report_data`,
//! // `report.reported_tcb`.
//! # Ok::<(), teeware_sev_snp::Error>(())
//! ```

use std::time::{SystemTime, UNIX_EPOCH};

use p384::ecdsa::signature::Verifier;
use rsa::pkcs1::DecodeRsaPublicKey;
use sha2::Sha384;
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

/// AMD's root for the Milan family of processors (ARK), DER.
pub const ARK_MILAN: &[u8] = include_bytes!("fixtures/ark_milan.der");

/// What signs the keys of clouds (VLEK) for that family (ASVK), DER.
const ASVK_MILAN: &[u8] = include_bytes!("fixtures/asvk_milan.der");

/// Why a report was not read, or does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("not an SEV-SNP report: {0}")]
    NotAReport(&'static str),
    #[error("the certificate table is cut short, or has no {0}")]
    CertificateTable(&'static str),
    #[error("the {0} is not a certificate")]
    NotACertificate(&'static str),
    #[error("the root is not one of AMD's")]
    UnknownRoot,
    #[error("the {0} is not valid at that time")]
    NotValid(&'static str),
    #[error("the {0} is not signed by the {1}")]
    NotSigned(&'static str, &'static str),
    #[error("the signing key is of another {0} than the report says")]
    OtherSigner(&'static str),
    #[error("the report is signed by neither a chip's key nor a cloud's")]
    UnknownSigner,
    #[error("the guest can be debugged")]
    Debug,
}

/// The versions of what a guest trusts under it (`TCB_VERSION`), as Milan and Genoa
/// processors say them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

/// An attestation report (`ATTESTATION_REPORT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub version: u32,
    pub guest_svn: u32,
    /// What the guest's owner allowed (`GUEST_POLICY`).
    pub policy: u64,
    /// The privilege level that asked for the report.
    pub vmpl: u32,
    /// What the guest asked to have in the report.
    pub report_data: [u8; 64],
    /// What the guest was launched from.
    pub measurement: [u8; 48],
    /// What the host gave at launch.
    pub host_data: [u8; 32],
    /// The versions the report is signed for.
    pub reported_tcb: Tcb,
    /// Which guest, for as long as it runs (`REPORT_ID`).
    pub report_id: [u8; 32],
    /// Which chip.
    pub chip_id: [u8; 64],
    /// Which key signed it (`SIGNING_KEY`): 0 is the VCEK, 1 the VLEK.
    signing_key: u32,
    /// What is signed, and the signature: r then s, big-endian.
    signed: Vec<u8>,
    signature: Vec<u8>,
}

impl Report {
    /// Reads a report as the firmware gives it, or the kernel from
    /// `/sys/kernel/config/tsm/report`.
    pub fn parse(report: &[u8]) -> Result<Self, Error> {
        const SIGNED: usize = 0x2a0;
        const SIZE: usize = 0x4a0;
        if report.len() != SIZE {
            return Err(Error::NotAReport("it is not 1184 bytes"));
        }
        let u32_at = |at: usize| u32::from_le_bytes(report[at..at + 4].try_into().unwrap());
        // shortcut: the versions and the signature of Milan and Genoa; Turin says its
        // versions otherwise, to read when one is there to test on.
        if !(2..=5).contains(&u32_at(0)) || u32_at(0x34) != 1 {
            return Err(Error::NotAReport("its version or signature is not known"));
        }
        let tcb = &report[0x180..0x188];
        // The signature's numbers are little-endian, in 72 bytes each.
        let number = |at: usize| report[at..at + 48].iter().rev().copied();
        Ok(Self {
            version: u32_at(0),
            guest_svn: u32_at(4),
            policy: u64::from_le_bytes(report[8..16].try_into().unwrap()),
            vmpl: u32_at(0x30),
            report_data: report[0x50..0x90].try_into().unwrap(),
            measurement: report[0x90..0xc0].try_into().unwrap(),
            host_data: report[0xc0..0xe0].try_into().unwrap(),
            reported_tcb: Tcb {
                bootloader: tcb[0],
                tee: tcb[1],
                snp: tcb[6],
                microcode: tcb[7],
            },
            report_id: report[0x140..0x160].try_into().unwrap(),
            chip_id: report[0x1a0..0x1e0].try_into().unwrap(),
            signing_key: (u32_at(0x48) >> 2) & 0b111,
            signed: report[..SIGNED].to_vec(),
            signature: number(SIGNED).chain(number(SIGNED + 72)).collect(),
        })
    }

    /// What the chip signed: the report as it was read, without its signature. For who
    /// verifies elsewhere what was verified here, as a zkVM's program does for a contract.
    pub fn signed(&self) -> &[u8] {
        &self.signed
    }

    /// Checks that this is the report of a guest on a genuine AMD processor, one that
    /// cannot be debugged, at the time `now`:
    ///
    /// - the root is AMD's, it signed the family's certificate, which signed that of the
    ///   signing key, and
    ///   all are valid at `now`;
    /// - the signing key is of the versions the report says, and of its chip unless it is a
    ///   cloud's, and signed the report;
    /// - the guest's policy does not allow debugging.
    ///
    /// What the guest was launched from, what it put in the report and whether the versions
    /// are recent enough are for the caller to judge.
    pub fn verify(&self, certificates: &Certificates, now: SystemTime) -> Result<(), Error> {
        if certificates.ark != ARK_MILAN {
            return Err(Error::UnknownRoot);
        }
        let ark = certificate(&certificates.ark, "ARK", now)?;
        let ask = certificate(&certificates.ask, "ASK", now)?;
        let signer = certificate(&certificates.signer, "signing key", now)?;
        signed_by(&ask, &ark).map_err(|_| Error::NotSigned("ASK", "ARK"))?;
        signed_by(&signer, &ask).map_err(|_| Error::NotSigned("signing key", "ASK"))?;

        // What AMD wrote in the certificate of the key: the chip, and each version.
        let said = |oid: &str| {
            let mut extensions = signer.extensions().iter();
            let extension = extensions.find(|extension| extension.oid.to_id_string() == oid);
            extension.map(|extension| extension.value)
        };
        let chip = match self.signing_key {
            0 => Some(&self.chip_id[..]),
            // A cloud's key is of no one chip, and its certificate names none.
            1 => None,
            _ => return Err(Error::UnknownSigner),
        };
        if said("1.3.6.1.4.1.3704.1.4") != chip {
            return Err(Error::OtherSigner("chip"));
        }
        let tcb = self.reported_tcb;
        for (oid, version) in [
            ("1.3.6.1.4.1.3704.1.3.1", tcb.bootloader),
            ("1.3.6.1.4.1.3704.1.3.2", tcb.tee),
            ("1.3.6.1.4.1.3704.1.3.3", tcb.snp),
            ("1.3.6.1.4.1.3704.1.3.8", tcb.microcode),
        ] {
            // An integer, DER: its last byte is the version.
            if said(oid).and_then(|value| value.last()) != Some(&version) {
                return Err(Error::OtherSigner("version"));
            }
        }

        // ECDSA on P-384 with SHA-384.
        let not_signed = Error::NotSigned("report", "signing key");
        let key = &signer.public_key().subject_public_key.data;
        let key =
            p384::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| not_signed.clone())?;
        let signature =
            p384::ecdsa::Signature::from_slice(&self.signature).map_err(|_| not_signed.clone())?;
        key.verify(&self.signed, &signature)
            .map_err(|_| not_signed)?;

        // Bit 19 of the policy: debugging is allowed.
        if self.policy & (1 << 19) != 0 {
            return Err(Error::Debug);
        }
        Ok(())
    }
}

/// The certificates a report is verified with, DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificates {
    /// Of the key that signs reports: of one chip (VCEK) or one cloud (VLEK), at one set of
    /// versions.
    pub signer: Vec<u8>,
    /// Of the key of the processor family, which signs those (ASK, or ASVK for a VLEK).
    pub ask: Vec<u8>,
    /// AMD's root for the family.
    pub ark: Vec<u8>,
}

impl Certificates {
    /// Reads the table the host gives a guest with its report: what the kernel has in
    /// `auxblob`, next to the report. Each entry is what it is, a GUID, and where.
    ///
    /// With a cloud's key (VLEK) the host gives no more than that key's certificate: the two
    /// above it are this crate's own.
    pub fn parse_table(table: &[u8]) -> Result<Self, Error> {
        const VCEK: [u8; 16] = [
            0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8,
            0xac, 0xcd,
        ];
        const VLEK: [u8; 16] = [
            0xa8, 0x07, 0x4b, 0xc2, 0xa2, 0x5a, 0x48, 0x3e, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0,
            0xb8, 0xa1,
        ];
        const ASK: [u8; 16] = [
            0x4a, 0xb7, 0xb3, 0x79, 0xbb, 0xac, 0x4f, 0xe4, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27,
            0xc7, 0x82,
        ];
        const ARK: [u8; 16] = [
            0xc0, 0xb4, 0x06, 0xa4, 0xa8, 0x03, 0x49, 0x52, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c,
            0xd0, 0xae,
        ];
        let find = |guid: [u8; 16], what| {
            // The table ends at an entry that is all zeros.
            let entries = table
                .chunks_exact(24)
                .take_while(|entry| entry[..16] != [0; 16]);
            for entry in entries.filter(|entry| entry[..16] == guid) {
                let start = u32::from_le_bytes(entry[16..20].try_into().unwrap()) as usize;
                let size = u32::from_le_bytes(entry[20..24].try_into().unwrap()) as usize;
                if let Some(found) = table.get(start..start.saturating_add(size)) {
                    return Ok(found.to_vec());
                }
            }
            Err(Error::CertificateTable(what))
        };
        // First: the firmware signs with the cloud's key wherever there is one.
        if let Ok(signer) = find(VLEK, "VLEK") {
            return Ok(Self {
                signer,
                ask: ASVK_MILAN.to_vec(),
                ark: ARK_MILAN.to_vec(),
            });
        }
        Ok(Self {
            signer: find(VCEK, "VCEK")?,
            ask: find(ASK, "ASK")?,
            ark: find(ARK, "ARK")?,
        })
    }
}

/// The certificate `der`, if it is valid at `now`. `what` names it, for the error.
fn certificate<'a>(
    der: &'a [u8],
    what: &'static str,
    now: SystemTime,
) -> Result<X509Certificate<'a>, Error> {
    let (_, certificate) =
        X509Certificate::from_der(der).map_err(|_| Error::NotACertificate(what))?;
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    let now = ASN1Time::from_timestamp(seconds as i64).map_err(|_| Error::NotValid(what))?;
    match certificate.validity().is_valid_at(now) {
        true => Ok(certificate),
        false => Err(Error::NotValid(what)),
    }
}

/// Whether `issuer`'s key signed `certificate`: AMD's sign with RSA-PSS and SHA-384.
fn signed_by(certificate: &X509Certificate, issuer: &X509Certificate) -> Result<(), ()> {
    let key = &issuer.public_key().subject_public_key.data;
    let key = rsa::RsaPublicKey::from_pkcs1_der(key).map_err(|_| ())?;
    let signature = &certificate.signature_value.data;
    let signature = rsa::pss::Signature::try_from(&signature[..]).map_err(|_| ())?;
    rsa::pss::VerifyingKey::<Sha384>::new(key)
        .verify(certificate.tbs_certificate.as_ref(), &signature)
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use teeware_test_support::{test_now, testdata_dir};
    use teeware_tsm_configfs::new_test_tsm_client;

    // These run on a Confidential VM (SEV-SNP): see the README.

    /// A report of the VM for `data`, the certificates the host gives with it, and when.
    fn taken(dir: &str, data: [u8; 64]) -> eyre::Result<(Vec<u8>, Certificates, SystemTime)> {
        let client = new_test_tsm_client(dir)?;
        let report = client.get_report(data)?;
        let certificates = Certificates::parse_table(&client.get_auxiliary()?)?;
        Ok((report, certificates, test_now(dir)?))
    }

    #[test]
    fn a_report_verifies() -> eyre::Result<()> {
        let dir = testdata_dir!("gcp-sev-snp");
        let (bytes, certificates, now) = taken(&dir, [0x42; 64])?;
        let report = Report::parse(&bytes)?;
        report.verify(&certificates, now)?;

        // It is for what was asked, of a guest that was launched from something.
        assert_eq!(report.report_data, [0x42; 64]);
        assert_ne!(report.measurement, [0; 48]);
        assert_ne!(report.report_id, [0; 32]);
        // What was signed is the report up to its signature.
        assert_eq!(report.signed(), &bytes[..0x2a0]);

        // Not a report that differs in one bit, wherever it is.
        for at in [0x08, 0x50, 0x90, 0x180, 0x1a0, 0x2a0] {
            let mut other = bytes.clone();
            other[at] ^= 1;
            assert!(
                Report::parse(&other)?.verify(&certificates, now).is_err(),
                "{at:#x}"
            );
        }
        // Not once the certificates are past, and not before them.
        let century = Duration::from_secs(100 * 365 * 24 * 3600);
        assert_eq!(
            report.verify(&certificates, now + century),
            Err(Error::NotValid("ARK"))
        );
        assert_eq!(
            report.verify(&certificates, UNIX_EPOCH),
            Err(Error::NotValid("ARK"))
        );
        // Not up to another root, and not with a link of the chain missing.
        let mut other = certificates.clone();
        other.ark = other.ask.clone();
        assert_eq!(report.verify(&other, now), Err(Error::UnknownRoot));
        let mut other = certificates.clone();
        other.ask = other.ark.clone();
        assert_eq!(
            report.verify(&other, now),
            Err(Error::NotSigned("signing key", "ASK"))
        );
        Ok(())
    }

    #[test]
    fn what_is_not_a_report_is_refused() -> eyre::Result<()> {
        let (bytes, _, _) = taken(&testdata_dir!("gcp-sev-snp"), [0; 64])?;
        assert!(matches!(
            Report::parse(&bytes[..1000]),
            Err(Error::NotAReport(_))
        ));
        let mut other = bytes.clone();
        other[0] = 9;
        assert!(matches!(Report::parse(&other), Err(Error::NotAReport(_))));
        assert_eq!(
            Certificates::parse_table(&[0; 48]),
            Err(Error::CertificateTable("VCEK"))
        );
        Ok(())
    }
}
