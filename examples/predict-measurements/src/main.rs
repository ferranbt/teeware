//! Says what a VM will measure, from the files it boots. See the README of this example.

use std::io::Read;

use teeware_measure::{algorithms, azure_sev_snp, azure_tdx, gcp_sev_snp, gcp_tdx, uki, Register};

const USAGE: &str = "usage: predict-measurements <gcp-tdx|gcp-sev-snp|azure-tdx|azure-sev-snp> \
                     <unified kernel image> <disk> [shim]";

fn main() -> eyre::Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [platform, image, disk, shim @ ..] = &arguments[..] else {
        eyre::bail!(USAGE);
    };
    let image = std::fs::read(image)?;
    // Of the disk, its partition table only: its first 34 sectors.
    let mut table = Vec::new();
    std::fs::File::open(disk)?
        .take(34 * 512)
        .read_to_end(&mut table)?;
    // Azure starts shim, which starts the image.
    let shim = || match shim {
        [shim] => Ok(std::fs::read(shim)?),
        _ => Err(eyre::eyre!("on Azure, shim is needed: {USAGE}")),
    };

    // What the firmware extends: where differs by cloud and by TEE.
    let firmware = match platform.as_str() {
        "gcp-tdx" => [
            ("PCR 2", gcp_tdx::pcr2(&table, &image)?),
            ("RTMR 1", gcp_tdx::rtmr1(&table, &image)?),
        ],
        "gcp-sev-snp" => [
            ("PCR 4", gcp_sev_snp::pcr4(&image)?),
            ("PCR 5", gcp_sev_snp::pcr5(&table)?),
        ],
        "azure-tdx" => [
            ("PCR 4", azure_tdx::pcr4(&shim()?, &image)?),
            ("PCR 5", azure_tdx::pcr5(&table)?),
        ],
        "azure-sev-snp" => [
            ("PCR 4", azure_sev_snp::pcr4(&shim()?, &image)?),
            ("PCR 5", azure_sev_snp::pcr5(&table)?),
        ],
        _ => return Err(eyre::eyre!(USAGE)),
    };
    for (register, value) in firmware {
        println!("{register}: {}", hex(&value));
    }

    // What the image extends of itself, the same everywhere: its sections, as it starts.
    // systemd extends more as the boot goes on.
    let mut pcr11 = Register::new(algorithms::SHA256);
    for section in uki(&image)? {
        pcr11.measure(&section);
    }
    println!("PCR 11, as the kernel starts: {}", hex(pcr11.value()));
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
