//! A quote of a real trust domain: a Confidential VM (TDX), asked for a quote through the
//! kernel. See `support`.

use teeware_dcap::{Error, Quote, INTEL_SGX_ROOT_CA};
use teeware_test_support::testdata_dir;

mod support;

/// Where the parts of a quote start.
const REPORT: usize = 48;
const SIGNATURE_DATA: usize = REPORT + 584 + 4;
const ATTESTATION_KEY: usize = SIGNATURE_DATA + 64;
const QE_REPORT: usize = ATTESTATION_KEY + 64 + 6;

#[test]
fn a_quote_is_decoded() -> eyre::Result<()> {
    let bytes = support::quote(&testdata_dir!())?;
    let quote = Quote::parse(&bytes)?;
    assert_eq!(quote.header.version, 4);
    assert_eq!(quote.header.tee_type, 0x81);
    // Intel's quoting enclave.
    assert_eq!(
        quote.header.qe_vendor_id,
        *b"\x93\x9a\x72\x33\xf7\x9c\x4c\xa9\x94\x0a\x0d\xb3\x95\x7f\x06\x07"
    );

    assert_eq!(quote.report.report_data, support::REPORT_DATA);
    // Not a domain that can be debugged.
    assert_eq!(quote.report.td_attributes[0] & 1, 0);
    // It booted: its firmware and what the firmware loaded were measured.
    assert_ne!(quote.report.mr_td, [0; 48]);
    assert_ne!(quote.report.rtmrs[0], [0; 48]);
    assert_ne!(quote.report.rtmrs[1], [0; 48]);

    // The platform's certificate, its issuer's and Intel's root.
    let certificates = &quote.signature.pck_certificates;
    assert_eq!(certificates.len(), 3);
    assert_eq!(certificates[2], INTEL_SGX_ROOT_CA);

    // The padding after a quote is not part of it.
    let end = bytes.iter().rposition(|byte| *byte != 0).unwrap() + 1;
    assert_eq!(Quote::parse(&bytes[..end])?, quote);
    Ok(())
}

#[test]
fn a_genuine_quote_is_signed() -> eyre::Result<()> {
    let dir = testdata_dir!();
    Ok(Quote::parse(&support::quote(&dir)?)?.verify_signature(support::taken(&dir)?)?)
}

#[test]
fn a_changed_quote_does_not_verify() -> eyre::Result<()> {
    let dir = testdata_dir!();
    let (bytes, now) = (support::quote(&dir)?, support::taken(&dir)?);
    // The quote with one bit changed at `position`, verified.
    let changed = |position: usize| {
        let mut quote = bytes.clone();
        quote[position] ^= 1;
        Quote::parse(&quote)?.verify_signature(now)
    };
    // The report data, a measurement, the header.
    assert_eq!(changed(REPORT + 520), Err(Error::QuoteSignature));
    assert_eq!(changed(REPORT + 136), Err(Error::QuoteSignature));
    assert_eq!(changed(30), Err(Error::QuoteSignature));
    // The signature itself.
    assert_eq!(changed(SIGNATURE_DATA), Err(Error::QuoteSignature));
    // Another attestation key is not the one the quoting enclave vouched for.
    assert_eq!(changed(ATTESTATION_KEY), Err(Error::QeReportData));
    // The quoting enclave's report, and its signature.
    assert_eq!(changed(QE_REPORT + 64), Err(Error::QeReportSignature));
    assert_eq!(changed(QE_REPORT + 384), Err(Error::QeReportSignature));
    Ok(())
}

#[test]
fn only_intels_root_is_trusted() -> eyre::Result<()> {
    let dir = testdata_dir!();
    let (genuine, now) = (Quote::parse(&support::quote(&dir)?)?, support::taken(&dir)?);

    // Without the root, and without any certificate.
    let mut quote = genuine.clone();
    quote.signature.pck_certificates.pop();
    assert_eq!(quote.verify_signature(now), Err(Error::UntrustedRoot));
    quote.signature.pck_certificates.clear();
    assert_eq!(quote.verify_signature(now), Err(Error::NoCertificates));

    // A certificate that is not issued by the next.
    let mut quote = genuine.clone();
    quote.signature.pck_certificates.remove(1);
    assert_eq!(
        quote.verify_signature(now),
        Err(Error::CertificateIssuer(0))
    );

    // A platform's certificate is not an authority's, whatever it signed.
    let mut quote = genuine.clone();
    let pck = quote.signature.pck_certificates[0].clone();
    quote.signature.pck_certificates[1] = pck.clone();
    assert_eq!(
        quote.verify_signature(now),
        Err(Error::CertificateIssuer(0))
    );
    // Nor is there room for one more certificate.
    let mut quote = genuine.clone();
    quote.signature.pck_certificates.insert(0, pck);
    assert_eq!(quote.verify_signature(now), Err(Error::TooManyCertificates));

    // The certificates are judged at the time given, not today.
    assert_eq!(
        genuine.verify_signature(std::time::UNIX_EPOCH),
        Err(Error::CertificateNotValid(0))
    );
    Ok(())
}

#[test]
fn what_is_not_a_tdx_quote_is_refused() -> eyre::Result<()> {
    let bytes = support::quote(&testdata_dir!())?;
    assert_eq!(Quote::parse(&bytes[..100]), Err(Error::Truncated("report")));
    assert_eq!(
        Quote::parse(&bytes[..700]),
        Err(Error::Truncated("signature data"))
    );

    let with = |position: usize, value: u8| {
        let mut quote = bytes.clone();
        quote[position] = value;
        Quote::parse(&quote)
    };
    assert_eq!(with(0, 3), Err(Error::UnsupportedVersion(3)));
    assert_eq!(with(2, 3), Err(Error::UnsupportedKeyType(3)));
    // An SGX quote.
    assert_eq!(with(4, 0), Err(Error::UnsupportedTeeType(0)));
    // Not Intel's quoting enclave.
    assert_eq!(with(12, 0), Err(Error::UnsupportedQeVendor));
    Ok(())
}
