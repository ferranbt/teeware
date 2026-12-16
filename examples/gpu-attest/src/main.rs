use std::time::SystemTime;
use teeware_nvidia_client::NvidiaClient;
use teeware_nvidia_verifier::{certificates, verify, Collateral};
use teeware_nvml::Nvml;

#[tokio::main]
async fn main() -> eyre::Result<()> {
    // The GPU signs its report with the nonce it is asked with.
    let nonce: [u8; 32] = rand::random();
    let evidence = Nvml::open()?.evidence(0, &nonce)?;

    // The report names the manifests it is to be checked with: NVIDIA has them.
    let client = NvidiaClient::default();
    let report = &evidence.report;
    let driver = client
        .get_rim(&report.driver_manifest(&evidence.arch)?)
        .await?;
    let vbios = client.get_rim(&report.vbios_manifest()).await?;

    // NVIDIA's responder says of each certificate whether it is revoked.
    let mut statuses = Vec::new();
    for [certificate, issuer] in certificates(&evidence, &driver, &vbios) {
        statuses.push(client.get_certificate_status(&certificate, &issuer).await?);
    }

    let collateral = Collateral {
        driver: &driver,
        vbios: &vbios,
        statuses: &statuses,
    };
    let report = verify(&evidence, &nonce, &collateral, SystemTime::now())?;
    println!("driver {}", report.driver_version);
    println!("vbios  {}", report.vbios_version);
    Ok(())
}
