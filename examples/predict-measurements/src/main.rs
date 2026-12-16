//! Says what a VM will measure, from the files it boots. See the README of this example.

use std::io::Read;

use teeware_measure::{diff, measurements, predict, Boot, EventLog, Platform, Stub, PHASES};

const USAGE: &str = "usage: predict-measurements <gcp-tdx|gcp-sev-snp|azure-tdx|azure-sev-snp> \
                     <unified kernel image> <disk> [shim] [--tpm-log <file>] [--ccel <file>]";

fn main() -> eyre::Result<()> {
    let mut arguments: Vec<String> = std::env::args().skip(1).collect();
    // The logs of a machine that booted it, to say where they depart from what is predicted.
    let mut log = |flag| -> eyre::Result<Option<EventLog>> {
        let Some(at) = arguments.iter().position(|argument| argument == flag) else {
            return Ok(None);
        };
        let file: Vec<String> = arguments.drain(at..(at + 2).min(arguments.len())).collect();
        let file = std::fs::read(file.get(1).ok_or_else(|| eyre::eyre!(USAGE))?)?;
        Ok(Some(EventLog::parse(&file)?))
    };
    let (tpm_log, ccel) = (log("--tpm-log")?, log("--ccel")?);
    let [platform, image, disk, shim @ ..] = &arguments[..] else {
        eyre::bail!(USAGE);
    };
    let platform = match platform.as_str() {
        "gcp-tdx" => Platform::GcpTdx,
        "gcp-sev-snp" => Platform::GcpSevSnp,
        "azure-tdx" => Platform::AzureTdx,
        "azure-sev-snp" => Platform::AzureSevSnp,
        _ => return Err(eyre::eyre!(USAGE)),
    };
    let image = std::fs::read(image)?;
    // Of the disk, its partition table only: its first 34 sectors.
    let mut table = Vec::new();
    std::fs::File::open(disk)?
        .take(34 * 512)
        .read_to_end(&mut table)?;
    let shim = shim.first().map(std::fs::read).transpose()?;

    let boot = Boot {
        loader: shim.as_deref(),
        image: &image,
        // Taken to be of a recent systemd.
        stub: Stub::V259,
        disk: &table,
        phases: &PHASES,
        secure_boot: None,
    };
    let predicted = measurements(platform, &boot)?;
    for (pcr, value) in predicted.pcrs {
        println!("PCR {pcr}: {}", hex(&value));
    }
    for (rtmr, value) in predicted.rtmrs {
        println!("RTMR {rtmr}: {}", hex(&value));
    }
    let logs = predict(platform, &boot)?;
    let tpm = tpm_log.iter().flat_map(|log| diff(&logs.tpm, log));
    let trust_domain = ccel.iter().flat_map(|log| diff(&logs.trust_domain, log));
    for (log, difference) in tpm
        .map(|d| ("vTPM", d))
        .chain(trust_domain.map(|d| ("CCEL", d)))
    {
        println!("{log}: {difference}");
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
