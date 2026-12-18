//! Records the boot of a VM, over SSH, into `testdata/<image>/<platform>`: what the tests
//! of this crate predict from, and what they compare their predictions with.
//!
//! ```bash
//! cargo run -p teeware-measure --example record -- mkosi gcp-tdx root@203.0.113.7
//! ```

use std::{fs, path::Path};
use teeware_measure::{algorithms, Platform};
use teeware_test_support::RemoteProxy;
use teeware_tsm_configfs::{RemoteFs, TsmClient};
use teeware_tss_client::{SshTransport, TssClient};

/// An image a VM boots from, and where what it boots is.
struct Image {
    name: &'static str,
    /// The unified kernel image: a pattern, where its name has the kernel's version.
    uki: &'static str,
    /// The loader the firmware starts before it, if any.
    loader: Option<&'static str>,
}

const IMAGES: [Image; 4] = [
    // Built by mkosi from the folder `images/mkosi`, booted by `terraform/image` or
    // `terraform/azure-image`: the same image, with Secure Boot on and off.
    Image {
        name: "mkosi",
        uki: "/boot/EFI/BOOT/BOOTX64.EFI",
        loader: None,
    },
    Image {
        name: "mkosi-no-secure-boot",
        uki: "/boot/EFI/BOOT/BOOTX64.EFI",
        loader: None,
    },
    // Ubuntu's image on Google Cloud and AWS, made to boot a unified kernel image:
    // `terraform` and `terraform/aws`.
    Image {
        name: "ubuntu",
        uki: "/boot/efi/EFI/Linux/teeware.efi",
        loader: None,
    },
    // Ubuntu's image for confidential VMs on Azure: `terraform/azure`.
    Image {
        name: "ubuntu-cvm",
        uki: "/boot/efi/EFI/ubuntu/kernel.efi-*",
        loader: Some("/boot/efi/EFI/ubuntu/shimx64.efi"),
    },
];

fn main() -> eyre::Result<()> {
    let arguments: Vec<String> = std::env::args().collect();
    let [_, image, platform, host] = &arguments[..] else {
        eyre::bail!("usage: record <image> <platform> <user@host>");
    };
    let Some(image) = IMAGES.iter().find(|known| known.name == image) else {
        eyre::bail!("not an image: {image}");
    };
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let dir = dir.join(image.name).join(platform);
    fs::create_dir_all(dir.join("pcrs"))?;
    fs::create_dir_all(dir.join("efivars"))?;

    let vm = RemoteProxy::new(host)?;
    let uki = vm.execute_command(&format!("ls {}", image.uki))?;
    let uki = uki.trim();
    fs::write(dir.join("uki.efi"), vm.read(uki)?)?;
    if let Some(loader) = image.loader {
        fs::write(dir.join("loader.efi"), vm.read(loader)?)?;
    }
    // The partition table, 34 sectors, of the disk that has the EFI system partition.
    let esp = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    let disk = format!("lsblk -rno PKNAME,PARTTYPE | awk '$2==\"{esp}\"{{print $1; exit}}'");
    let disk = vm.execute_command(&disk)?;
    eyre::ensure!(
        !disk.trim().is_empty(),
        "no disk has an EFI system partition"
    );
    let disk = format!("/dev/{}", disk.trim());
    fs::write(dir.join("disk"), vm.read_start(disk, 34 * 512)?)?;
    fs::write(dir.join("cmdline"), vm.read("/proc/cmdline")?)?;
    for variable in vm.execute_command("ls /sys/firmware/efi/efivars")?.lines() {
        let names = ["SecureBoot-", "PK-", "KEK-", "db-", "dbx-"];
        if names.iter().any(|name| variable.starts_with(name)) {
            let path = format!("/sys/firmware/efi/efivars/{variable}");
            fs::write(dir.join("efivars").join(variable), vm.read(path)?)?;
        }
    }
    // What only some machines have: the log of a trust domain, and systemd's own.
    for (file, path) in [
        (
            "tpm.log",
            "/sys/kernel/security/tpm0/binary_bios_measurements",
        ),
        ("ccel.log", "/sys/firmware/acpi/tables/data/CCEL"),
        ("systemd.log", "/run/log/systemd/tpm2-measure.log"),
    ] {
        if vm.execute_command(&format!("ls {path} || true"))?.trim() == path {
            fs::write(dir.join(file), vm.read(path)?)?;
        }
    }

    // In the hash the PCRs are attested in there: a NitroTPM's document has SHA-384.
    let algorithm = match platform.parse()? {
        Platform::AwsSevSnp => algorithms::SHA384,
        _ => algorithms::SHA256,
    };
    let mut tpm = TssClient::new(SshTransport::connect(host)?);
    for pcr in 0..24 {
        let [(_, value)] = &tpm.pcr_read(algorithm, &[pcr])?[..] else {
            eyre::bail!("no PCR {pcr}");
        };
        fs::write(dir.join("pcrs").join(pcr.to_string()), value)?;
    }

    // The kernel's report, where it gives one: in a trust domain it has the RTMRs.
    if let Ok(tsm) = TsmClient::new_with_fs(RemoteFs::new(host)?) {
        fs::write(dir.join("report.bin"), tsm.get_report([0x42; 64])?)?;
    }
    Ok(())
}
