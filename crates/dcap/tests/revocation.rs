//! The certificates of a quote against Intel's revocation lists, as Intel's service handed
//! them out when the quote was taken: its root's, and that of the authority that issued the
//! platform's certificate. See `support`.

use teeware_dcap::{Error, Quote};
use teeware_test_support::testdata_dir;

mod support;
use support::QUARTER;

#[test]
fn the_certificates_are_not_revoked() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let quote = Quote::parse(&recorded.quote)?;
    quote.verify_signature(recorded.now)?;
    quote.pck_ca()?;
    let collateral = &recorded.collateral;
    quote.verify_not_revoked(&collateral.pck_crl, &collateral.root_crl, recorded.now)?;
    Ok(())
}

#[test]
fn a_list_must_be_the_issuers_and_current() -> eyre::Result<()> {
    let recorded = support::recorded(&testdata_dir!())?;
    let quote = Quote::parse(&recorded.quote)?;
    let (pck_crl, root_crl) = (&recorded.collateral.pck_crl, &recorded.collateral.root_crl);
    let now = recorded.now;

    // Each list in the other's place: signed by Intel, but not by the certificate above.
    assert_eq!(
        quote.verify_not_revoked(root_crl, root_crl, now),
        Err(Error::CrlSignature(0))
    );
    assert_eq!(
        quote.verify_not_revoked(pck_crl, pck_crl, now),
        Err(Error::CrlSignature(1))
    );

    // A changed list.
    let mut changed = pck_crl.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(
        quote.verify_not_revoked(&changed, root_crl, now),
        Err(Error::CrlSignature(0))
    );
    assert!(matches!(
        quote.verify_not_revoked(&pck_crl[..100], root_crl, now),
        Err(Error::Crl(_))
    ));

    // Before the platforms' list was issued, and after its next update was due.
    assert_eq!(
        quote.verify_not_revoked(pck_crl, root_crl, now - QUARTER),
        Err(Error::CrlNotCurrent(0))
    );
    assert_eq!(
        quote.verify_not_revoked(pck_crl, root_crl, now + QUARTER),
        Err(Error::CrlNotCurrent(0))
    );
    Ok(())
}
