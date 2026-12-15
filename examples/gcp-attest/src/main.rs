//! Attests the VM this runs on, and checks the attestation as a verifier would. See the
//! README of this example.

use teeware_tss_client::{attest, CertificateClient, DeviceTransport, TssClient};
use teeware_tss_client_gcp::{AkAlgorithm, Instance, AK_ROOT};

#[tokio::main]
async fn main() -> eyre::Result<()> {
    // What the quote is for: a verifier's nonce, so that an old quote cannot be replayed.
    let nonce = b"a nonce from the verifier";
    // The boot measurements to vouch for: firmware (0) and Secure Boot's policy (7).
    let pcrs = [0, 7];

    // On the VM: a quote of those PCRs, signed by the key Google certified for this VM.
    let mut client = TssClient::new(DeviceTransport::open("/dev/tpmrm0")?);
    let attestation = attest(&mut client, &AkAlgorithm::Ecc, nonce, &pcrs)?;

    // Anywhere: the key's certificate goes up to Google's root, the quote is signed by that
    // key, and it is of these PCR values.
    let certificates = CertificateClient::default();
    let chain = certificates.chain(&attestation.ak_certificate).await?;
    attestation.verify(&chain, AK_ROOT)?;
    // The rest is the verifier's to judge: that the quote is for its nonce, which VM this
    // is, and what it booted.
    eyre::ensure!(
        attestation.quote.extra_data.0 == nonce,
        "not for this nonce"
    );
    let vm = Instance::of(&attestation.ak_certificate)?;
    println!("{} in {}, {}", vm.instance_name, vm.project_id, vm.zone);
    for (pcr, value) in &attestation.pcrs {
        let value: String = value.iter().map(|byte| format!("{byte:02x}")).collect();
        println!("PCR {pcr}: {value}");
    }
    Ok(())
}
