//! A quote against everything Intel published for it when it was taken, at once. See
//! `support`.

use teeware_dcap::{Collateral, Error, Quote, TcbStatus};
use teeware_test_support::testdata_dir;

mod support;
use support::QUARTER;

#[test]
fn a_quote_verifies_with_its_collateral() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let tcb = Quote::parse(&recorded.quote)?.verify(&recorded.collateral, recorded.now)?;
    assert_ne!(tcb.status, TcbStatus::Revoked);
    Ok(())
}

#[test]
fn each_part_must_hold() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let now = recorded.now;
    let quote = Quote::parse(&recorded.quote)?;
    let refused = |change: fn(&mut Collateral)| {
        let mut collateral = recorded.collateral.clone();
        change(&mut collateral);
        quote.verify(&collateral, now).err()
    };
    // Each list in the other's place.
    assert_eq!(
        refused(|c| c.pck_crl = c.root_crl.clone()),
        Some(Error::CrlSignature(0))
    );
    assert_eq!(
        refused(|c| c.root_crl = c.pck_crl.clone()),
        Some(Error::CrlSignature(1))
    );
    // The identity and the TCB info in each other's place.
    assert!(matches!(
        refused(|c| c.qe_identity = c.tcb_info.clone()),
        Some(Error::Collateral(_))
    ));
    assert!(matches!(
        refused(|c| c.tcb_info = c.qe_identity.clone()),
        Some(Error::Collateral(_))
    ));
    assert_eq!(
        refused(|c| c.tcb_info_issuer_chain.clear()),
        Some(Error::NoCertificates)
    );

    // A quote that is not genuine is refused before any of that.
    let mut changed = recorded.quote.clone();
    changed[48 + 520] ^= 1;
    assert_eq!(
        Quote::parse(&changed)?.verify(&recorded.collateral, now),
        Err(Error::QuoteSignature)
    );
    // And all of the collateral must be current.
    assert_eq!(
        quote.verify(&recorded.collateral, now + QUARTER),
        Err(Error::CrlNotCurrent(0))
    );
    Ok(())
}

#[test]
fn a_trust_domain_the_host_can_look_into_is_refused() -> eyre::Result<()> {
    let quote = Quote::parse(&support::quote(&testdata_dir!())?)?;
    assert_eq!(quote.verify_td_attributes(), Ok(()));
    let with = |change: fn(&mut [u8; 8])| {
        let mut quote = quote.clone();
        change(&mut quote.report.td_attributes);
        quote.verify_td_attributes().is_err()
    };
    // Debug, migration, and without SEPT_VE_DISABLE.
    assert!(with(|attributes| attributes[0] |= 1));
    assert!(with(|attributes| attributes[3] |= 0x20));
    assert!(with(|attributes| attributes[3] &= !0x10));
    Ok(())
}
