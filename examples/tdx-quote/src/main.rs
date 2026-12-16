//! Takes a quote of the trust domain this runs in, and checks it as a verifier would. See
//! the README of this example.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use teeware_dcap::Quote;
use teeware_pcs_client::PCSClient;
use teeware_tsm_configfs::TsmClient;

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let mut arguments = std::env::args().skip(1);
    // What the quote is for: a verifier's nonce, or the hash of a key the domain holds.
    let message = arguments
        .next()
        .unwrap_or("a nonce from the verifier".into());
    eyre::ensure!(message.len() <= 64, "the message is longer than 64 bytes");
    let mut report_data = [0; 64];
    report_data[..message.len()].copy_from_slice(message.as_bytes());

    // In the domain: the quote, from the kernel.
    let bytes = TsmClient::new()?.get_report(report_data)?;

    // Anywhere: what Intel publishes for the platform, and the quote checked against it.
    let quote = Quote::parse(&bytes)?;
    let collateral = PCSClient::default().get_tdx_collateral(&quote).await?;
    let now = SystemTime::now();
    let tcb = quote.verify(&collateral, now)?;
    quote.verify_td_attributes()?;
    // The rest is the verifier's to judge: that the quote is for its message, where the
    // platform stands, and what the domain booted.
    eyre::ensure!(
        quote.report.report_data == report_data,
        "not for this message"
    );
    println!("platform: {:?}, as of {}", tcb.status, tcb.date);
    println!("MRTD:   {}", hex(&quote.report.mr_td));
    for (register, value) in quote.report.rtmrs.iter().enumerate() {
        println!("RTMR {register}: {}", hex(value));
    }

    // Kept for `verify-offline`, if a folder is given.
    if let Some(folder) = arguments.next() {
        let folder = Path::new(&folder);
        std::fs::create_dir_all(folder)?;
        let taken = now.duration_since(UNIX_EPOCH)?.as_secs().to_string();
        for (name, contents) in [
            ("quote.bin", &bytes),
            ("tcb_info.json", &collateral.tcb_info),
            (
                "tcb_info_issuer_chain.pem",
                &collateral.tcb_info_issuer_chain,
            ),
            ("qe_identity.json", &collateral.qe_identity),
            (
                "qe_identity_issuer_chain.pem",
                &collateral.qe_identity_issuer_chain,
            ),
            ("pck.crl", &collateral.pck_crl),
            ("root.crl", &collateral.root_crl),
            ("taken-at.txt", &taken.into_bytes()),
        ] {
            std::fs::write(folder.join(name), contents)?;
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
