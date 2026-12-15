//! What dcap's tests verify: a quote of a real trust domain and what Intel published for it
//! then. Each test has its own, in `testdata/gcp-tdx/<the test's name>`.
//!
//! With `TEEWARE_TEE=user@host` (see the README) the quote is a new one of that machine, taken
//! with `tsm-configfs`, the collateral is fetched from Intel with `pcs-client`, and both are
//! written there. Without it they are read from there: the quote by `tsm-configfs`'s test
//! client, the collateral by `test-support`'s HTTP client.
#![allow(dead_code)]

use std::time::{Duration, SystemTime};

use teeware_dcap::{Collateral, Quote};
use teeware_pcs_client::PCSClient;

/// What the quotes are asked to be of.
pub const REPORT_DATA: [u8; 64] = [0x42; 64];

/// Longer than any collateral is current, and shorter than any certificate is valid.
pub const QUARTER: Duration = Duration::from_secs(90 * 24 * 3600);

pub struct Recorded {
    /// As the kernel hands it out.
    pub quote: Vec<u8>,
    pub collateral: Collateral,
    /// When the collateral was fetched: it is current then, and not for long after.
    pub now: SystemTime,
}

/// The test's quote alone.
pub fn quote(dir: &str) -> eyre::Result<Vec<u8>> {
    let client = teeware_tsm_configfs::new_test_tsm_client(dir)?;
    Ok(client.get_report(REPORT_DATA)?)
}

/// When the test's quote was taken: its certificates are valid then.
pub fn taken(dir: &str) -> eyre::Result<SystemTime> {
    Ok(teeware_test_support::test_now(dir)?)
}

/// The test's quote and collateral.
pub fn recorded(dir: &str) -> eyre::Result<Recorded> {
    let quote = quote(dir)?;
    let client = PCSClient::new(teeware_test_support::new_test_http_client(dir));
    let collateral = tokio::runtime::Runtime::new()?
        .block_on(client.get_tdx_collateral(&Quote::parse(&quote)?))?;
    Ok(Recorded {
        quote,
        collateral,
        now: taken(dir)?,
    })
}
