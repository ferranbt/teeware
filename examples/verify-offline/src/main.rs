//! Checks a quote kept in a folder, with no TEE and no network. See the README of this
//! example.

use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use teeware_dcap::{Collateral, Quote};

fn main() -> eyre::Result<()> {
    let folder = std::env::args()
        .nth(1)
        .ok_or_else(|| eyre::eyre!("usage: verify-offline <folder>"))?;
    let read = |name: &str| std::fs::read(Path::new(&folder).join(name));

    let quote = Quote::parse(&read("quote.bin")?)?;
    let collateral = Collateral {
        tcb_info: read("tcb_info.json")?,
        tcb_info_issuer_chain: read("tcb_info_issuer_chain.pem")?,
        qe_identity: read("qe_identity.json")?,
        qe_identity_issuer_chain: read("qe_identity_issuer_chain.pem")?,
        pck_crl: read("pck.crl")?,
        root_crl: read("root.crl")?,
    };
    // At the time the quote was taken: what Intel publishes is current for a month only.
    let taken: u64 = String::from_utf8(read("taken-at.txt")?)?.trim().parse()?;

    // Intel's quoting enclave signed it on a platform Intel certified, nothing was revoked,
    // and the domain cannot be debugged.
    let tcb = quote.verify(&collateral, UNIX_EPOCH + Duration::from_secs(taken))?;
    quote.verify_td_attributes()?;

    println!("genuine, at {taken} (seconds since 1970)");
    println!("platform: {:?}, as of {}", tcb.status, tcb.date);
    println!(
        "for:    {}",
        String::from_utf8_lossy(&quote.report.report_data).trim_end_matches('\0')
    );
    println!("MRTD:   {}", hex(&quote.report.mr_td));
    for (register, value) in quote.report.rtmrs.iter().enumerate() {
        println!("RTMR {register}: {}", hex(value));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
