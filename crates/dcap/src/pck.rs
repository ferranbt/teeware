//! What a platform's certificate (PCK) says of the platform: Intel's SGX extension.

use x509_parser::prelude::{FromDer, X509Certificate};

use crate::Error;

/// The extension, `1.2.840.113741.1.13.1`.
const SGX_EXTENSION: &str = "1.2.840.113741.1.13.1";
/// The same as it is encoded: what the identifiers inside the extension start with.
const PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01];
const TCB: u8 = 2;
const PCE_ID: u8 = 3;
const FMSPC: u8 = 4;
/// Inside the TCB, after the sixteen components of the CPU's version.
const PCE_SVN: u8 = 17;

const SEQUENCE: u8 = 0x30;
const OBJECT_IDENTIFIER: u8 = 0x06;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;

/// The platform a certificate was issued for, and the versions it had then.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Platform {
    /// The family of the platform: which TCB info is about it.
    pub fmspc: [u8; 6],
    pub pce_id: [u8; 2],
    pub cpu_svn: [u8; 16],
    pub pce_svn: u16,
}

impl Platform {
    pub(crate) fn parse(certificate: &[u8]) -> Result<Self, Error> {
        let (_, certificate) = X509Certificate::from_der(certificate)
            .map_err(|error| Error::Certificate(error.to_string()))?;
        let extension = certificate
            .extensions()
            .iter()
            .find(|extension| extension.oid.to_id_string() == SGX_EXTENSION)
            .ok_or(Error::PckExtension("SGX extension"))?;
        let (_, entries, _) = element(extension.value)
            .filter(|(tag, ..)| *tag == SEQUENCE)
            .ok_or(Error::PckExtension("SGX extension"))?;

        let fmspc = entry(entries, PREFIX, FMSPC, OCTET_STRING)
            .and_then(|value| value.try_into().ok())
            .ok_or(Error::PckExtension("FMSPC"))?;
        let pce_id = entry(entries, PREFIX, PCE_ID, OCTET_STRING)
            .and_then(|value| value.try_into().ok())
            .ok_or(Error::PckExtension("PCE id"))?;

        let tcb = entry(entries, PREFIX, TCB, SEQUENCE).ok_or(Error::PckExtension("TCB"))?;
        let within = [PREFIX, &[TCB]].concat();
        let version = |number: u8| entry(tcb, &within, number, INTEGER).and_then(integer);
        let mut cpu_svn = [0; 16];
        for (i, component) in cpu_svn.iter_mut().enumerate() {
            *component = version(i as u8 + 1)
                .and_then(|svn| svn.try_into().ok())
                .ok_or(Error::PckExtension("CPU version"))?;
        }
        let pce_svn = version(PCE_SVN).ok_or(Error::PckExtension("PCE version"))?;

        Ok(Self {
            fmspc,
            pce_id,
            cpu_svn,
            pce_svn,
        })
    }
}

/// One DER element: its tag, its contents and what follows it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        // The length is in the next one or two bytes: nothing here is longer.
        let size = (first & 0x7f) as usize;
        if !(1..=2).contains(&size) || rest.len() < size {
            return None;
        }
        let (length, rest) = rest.split_at(size);
        let length = length
            .iter()
            .fold(0, |length, byte| length << 8 | *byte as usize);
        (length, rest)
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

/// In `entries`, each a `SEQUENCE { identifier, value }`, the value of the entry whose
/// identifier is `prefix` and then `number`, if it has the tag `tag`.
fn entry<'a>(mut entries: &'a [u8], prefix: &[u8], number: u8, tag: u8) -> Option<&'a [u8]> {
    while !entries.is_empty() {
        let (sequence, contents, rest) = element(entries)?;
        entries = rest;
        if sequence != SEQUENCE {
            return None;
        }
        let (identifier_tag, identifier, value) = element(contents)?;
        if identifier_tag != OBJECT_IDENTIFIER {
            return None;
        }
        if identifier.strip_prefix(prefix) == Some(&[number]) {
            let (value_tag, value, _) = element(value)?;
            return (value_tag == tag).then_some(value);
        }
    }
    None
}

/// A small non-negative integer.
fn integer(value: &[u8]) -> Option<u16> {
    let value = match value {
        [0, rest @ ..] if !rest.is_empty() => rest,
        value => value,
    };
    match value {
        [low] => Some(*low as u16),
        [high, low] => Some(u16::from_be_bytes([*high, *low])),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Quote;

    #[test]
    fn a_certificate_says_which_platform() -> eyre::Result<()> {
        let client =
            teeware_tsm_configfs::new_test_tsm_client(&teeware_test_support::testdata_dir!())?;
        let quote = Quote::parse(&client.get_report([0x42; 64])?)?;
        Platform::parse(&quote.signature.pck_certificates[0])?;

        // Intel's root is no platform's certificate.
        assert_eq!(
            Platform::parse(&quote.signature.pck_certificates[2]),
            Err(Error::PckExtension("SGX extension"))
        );
        Ok(())
    }

    #[test]
    fn integers() {
        assert_eq!(integer(&[0]), Some(0));
        assert_eq!(integer(&[13]), Some(13));
        assert_eq!(integer(&[0, 0x80]), Some(0x80));
        assert_eq!(integer(&[1, 2]), Some(0x102));
        assert_eq!(integer(&[1, 2, 3]), None);
        assert_eq!(integer(&[]), None);
    }
}
