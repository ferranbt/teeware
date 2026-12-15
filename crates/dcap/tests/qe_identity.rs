//! The enclave that signed a quote against Intel's identity of the TDX quoting enclave, as
//! Intel's service handed it out when the quote was taken. See `support`.

use teeware_dcap::{Error, QeIdentity, Quote, TcbStatus};
use teeware_test_support::testdata_dir;

mod support;
use support::{Recorded, QUARTER};

fn identity(recorded: &Recorded) -> Result<QeIdentity, Error> {
    let collateral = &recorded.collateral;
    QeIdentity::verify(
        &collateral.qe_identity,
        &collateral.qe_identity_issuer_chain,
        recorded.now,
    )
}

#[test]
fn the_quoting_enclave_is_intels() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let quote = Quote::parse(&recorded.quote)?;
    quote.verify_signature(recorded.now)?;
    let tcb = quote.qe_tcb(&identity(&recorded)?)?;
    assert_ne!(tcb.status, TcbStatus::Revoked);
    Ok(())
}

#[test]
fn another_enclave_is_refused() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let identity = identity(&recorded)?;
    let refused = |change: fn(&mut teeware_dcap::EnclaveReport)| {
        let mut quote = Quote::parse(&recorded.quote).unwrap();
        change(&mut quote.signature.qe_report);
        quote.qe_tcb(&identity).err()
    };
    assert_eq!(
        refused(|report| report.mr_signer[0] ^= 1),
        Some(Error::QeIdentity("its signer"))
    );
    assert_eq!(
        refused(|report| report.isv_prod_id += 1),
        Some(Error::QeIdentity("its product"))
    );
    assert_eq!(
        refused(|report| report.misc_select[0] ^= 1),
        Some(Error::QeIdentity("its MISCSELECT"))
    );
    // An enclave that can be debugged.
    assert_eq!(
        refused(|report| report.attributes[0] |= 2),
        Some(Error::QeIdentity("its attributes"))
    );
    assert_eq!(
        refused(|report| report.isv_svn = 0),
        Some(Error::QeIdentity("its version is older than every level"))
    );
    Ok(())
}

#[test]
fn an_identity_must_be_intels_and_current() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let (collateral, now) = (&recorded.collateral, recorded.now);
    let chain = &collateral.qe_identity_issuer_chain;
    let verify = |identity: &[u8], now| QeIdentity::verify(identity, chain, now).err();

    // Changed after Intel signed it.
    let text = std::str::from_utf8(&collateral.qe_identity)?;
    let changed = text.replacen("TD_QE", "TD_QF", 1);
    assert_ne!(changed, text);
    assert_eq!(
        verify(changed.as_bytes(), now),
        Some(Error::CollateralSignature)
    );
    // Signed by Intel, but not an identity.
    assert!(matches!(
        verify(&collateral.tcb_info, now),
        Some(Error::Collateral(_))
    ));
    // Before it was issued, and after its next update was due.
    let identity = &collateral.qe_identity;
    assert_eq!(
        verify(identity, now - QUARTER),
        Some(Error::CollateralNotCurrent)
    );
    assert_eq!(
        verify(identity, now + QUARTER),
        Some(Error::CollateralNotCurrent)
    );
    assert_eq!(verify(identity, now), None);
    Ok(())
}
