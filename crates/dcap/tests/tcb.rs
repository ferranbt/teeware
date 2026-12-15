//! The platform of a quote against Intel's TCB info for its family, as Intel's service handed
//! it out when the quote was taken. See `support`.

use teeware_dcap::{Error, Quote, TcbInfo, TcbStatus};
use teeware_test_support::testdata_dir;

mod support;
use support::{Recorded, QUARTER};

fn tcb_info(recorded: &Recorded) -> Result<TcbInfo, Error> {
    let collateral = &recorded.collateral;
    TcbInfo::verify(
        &collateral.tcb_info,
        &collateral.tcb_info_issuer_chain,
        recorded.now,
    )
}

#[test]
fn the_platform_is_one_intel_knows() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let quote = Quote::parse(&recorded.quote)?;
    quote.verify_signature(recorded.now)?;
    let tcb = quote.tcb(&tcb_info(&recorded)?)?;
    assert_ne!(tcb.status, TcbStatus::Revoked);
    Ok(())
}

#[test]
fn an_older_platform_is_not_up_to_date() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let info = tcb_info(&recorded)?;

    // TDX firmware older than every level.
    let mut quote = Quote::parse(&recorded.quote)?;
    quote.report.tee_tcb_svn[2] = 0;
    assert_eq!(quote.tcb(&info), Err(Error::TcbLevelNotFound));

    // The oldest TDX module, on a platform that is otherwise as it was.
    let mut quote = Quote::parse(&recorded.quote)?;
    quote.report.tee_tcb_svn[0] = 0;
    assert!(!matches!(quote.tcb(&info), Ok(tcb) if tcb.status == TcbStatus::UpToDate));
    Ok(())
}

#[test]
fn the_tdx_module_must_be_a_known_one() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let info = tcb_info(&recorded)?;

    let mut quote = Quote::parse(&recorded.quote)?;
    quote.report.tee_tcb_svn[1] = 0xff;
    assert_eq!(quote.tcb(&info), Err(Error::TdxModule("its major version")));

    let mut quote = Quote::parse(&recorded.quote)?;
    quote.report.mr_signer_seam[0] ^= 1;
    assert_eq!(quote.tcb(&info), Err(Error::TdxModule("its signer")));

    let mut quote = Quote::parse(&recorded.quote)?;
    quote.report.seam_attributes[0] ^= 1;
    assert_eq!(quote.tcb(&info), Err(Error::TdxModule("its attributes")));
    Ok(())
}

#[test]
fn tcb_info_must_be_intels_and_current() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let (collateral, now) = (&recorded.collateral, recorded.now);
    let (tcb_info, issuer_chain) = (&collateral.tcb_info, &collateral.tcb_info_issuer_chain);
    let verify = |tcb_info: &[u8], chain: &[u8], now| TcbInfo::verify(tcb_info, chain, now).err();

    // Changed after Intel signed it.
    let text = std::str::from_utf8(tcb_info)?;
    let changed = text.replacen("\"TDX\"", "\"TDY\"", 1);
    assert_ne!(changed, text);
    assert_eq!(
        verify(changed.as_bytes(), issuer_chain, now),
        Some(Error::CollateralSignature)
    );

    // Signed by Intel's root itself, which is not the TCB signing certificate.
    let chain = std::str::from_utf8(issuer_chain)?;
    let root = &chain[chain.rfind("-----BEGIN").unwrap()..];
    assert_eq!(
        verify(tcb_info, root.as_bytes(), now),
        Some(Error::CollateralSigner)
    );
    assert_eq!(verify(tcb_info, b"", now), Some(Error::NoCertificates));

    // Before it was issued, and after its next update was due.
    assert_eq!(
        verify(tcb_info, issuer_chain, now - QUARTER),
        Some(Error::CollateralNotCurrent)
    );
    assert_eq!(
        verify(tcb_info, issuer_chain, now + QUARTER),
        Some(Error::CollateralNotCurrent)
    );
    assert_eq!(verify(tcb_info, issuer_chain, now), None);
    Ok(())
}

#[test]
fn only_a_platforms_certificate_says_its_versions() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let mut quote = Quote::parse(&recorded.quote)?;
    // The quote's other certificates are not a platform's.
    quote.signature.pck_certificates.remove(0);
    assert_eq!(
        quote.tcb(&tcb_info(&recorded)?),
        Err(Error::PckExtension("SGX extension"))
    );
    Ok(())
}
