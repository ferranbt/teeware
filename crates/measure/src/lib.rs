//! The measurements of a boot.
//!
//! As a machine boots, its firmware hashes what it is about to run or use and extends the
//! hash into a register, a PCR of the TPM or an RTMR of a trust domain, and writes what it
//! did in an event log. The registers are what a quote signs; the log is what explains them.
//!
//! [`EventLog`] reads a log, in the format of the TCG's PC Client Platform Firmware Profile,
//! and replays it into the value each register should have.
//!
//! [`efi_variable`], [`gpt`], [`efi_binary`], [`uki`] and [`kernel_command_line`] go the other
//! way: from what a machine will boot with, they give what will be hashed, before it boots.
//! [`Register`] puts those together into the value of a register, and [`gcp_tdx`], [`gcp_sev_snp`],
//! [`azure_sev_snp`] and [`azure_tdx`] do it for the registers of a cloud's firmware.

use std::collections::BTreeMap;

use ring::digest;

/// Why a log was not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the event log ends before its {0}")]
    Truncated(&'static str),
    #[error("not a TCG 2.0 event log: it does not start with its specification event")]
    NotAnEventLog,
    #[error("the event log uses hash algorithm {0:#06x} without saying its size")]
    UnknownAlgorithm(u16),
    #[error("the disk ends before its {0}")]
    TruncatedDisk(&'static str),
    #[error("the disk has no GUID partition table")]
    NotAPartitionTable,
    #[error("not an EFI binary: its {0} cannot be read")]
    NotAnEfiBinary(&'static str),
}

/// Hash algorithms, as the TPM names them (`TPM_ALG_ID`).
pub mod algorithms {
    pub const SHA1: u16 = 0x0004;
    pub const SHA256: u16 = 0x000b;
    pub const SHA384: u16 = 0x000c;
}

/// `EV_NO_ACTION`: an event that says something and extends nothing.
pub const EV_NO_ACTION: u32 = 3;

/// One thing the firmware measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The register it was extended into. In a TPM's log, the PCR. In a trust domain's, 0 is
    /// MRTD and 1 to 4 are RTMR 0 to 3.
    pub register: u32,
    /// What kind of thing was measured (`EV_*`).
    pub kind: u32,
    /// The hash that was extended, in each bank: the algorithm and the digest.
    pub digests: Vec<(u16, Vec<u8>)>,
    /// What the firmware wrote about it: for most kinds, what was hashed or a description.
    pub data: Vec<u8>,
}

/// A firmware's event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLog {
    pub events: Vec<Event>,
}

impl EventLog {
    /// Reads a log as the kernel hands it out: a TPM's from
    /// `/sys/kernel/security/tpm0/binary_bios_measurements`, a trust domain's from
    /// `/sys/firmware/acpi/tables/data/CCEL`. Padding after the last event is ignored.
    pub fn parse(log: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader(log);

        // The first event is in the older format, with one SHA-1 digest, and says which
        // algorithms the rest use and how long their digests are.
        reader.u32("first event")?;
        reader.u32("first event")?;
        reader.take(20, "first event")?;
        let size = reader.u32("first event")? as usize;
        let mut spec = Reader(reader.take(size, "specification event")?);
        if spec.take(16, "specification event")? != b"Spec ID Event03\0" {
            return Err(Error::NotAnEventLog);
        }
        // Platform class, version, errata, the size of a pointer.
        spec.take(8, "specification event")?;
        let mut sizes = BTreeMap::new();
        for _ in 0..spec.u32("specification event")? {
            let algorithm = spec.u16("specification event")?;
            sizes.insert(algorithm, spec.u16("specification event")? as usize);
        }

        let mut events = Vec::new();
        // What is left once the log ends is all zeros or all ones.
        while reader.0.iter().any(|byte| *byte != 0) && reader.0.iter().any(|byte| *byte != 0xff) {
            let register = reader.u32("event")?;
            let kind = reader.u32("event")?;
            let mut digests = Vec::new();
            for _ in 0..reader.u32("event's digests")? {
                let algorithm = reader.u16("event's digests")?;
                let size = *sizes
                    .get(&algorithm)
                    .ok_or(Error::UnknownAlgorithm(algorithm))?;
                digests.push((algorithm, reader.take(size, "event's digests")?.to_vec()));
            }
            let size = reader.u32("event's data")? as usize;
            events.push(Event {
                register,
                kind,
                digests,
                data: reader.take(size, "event's data")?.to_vec(),
            });
        }
        Ok(Self { events })
    }

    /// The value each register has after these events, in the bank of `algorithm`: every
    /// register starts at zeros and each event's digest is extended into its own, in order.
    /// A register no event names is not in the result: it is still zeros.
    ///
    /// These are the values a quote should be of, for the registers nothing extends after
    /// the firmware: an operating system that extends a register does not write it here.
    pub fn replay(&self, algorithm: u16) -> BTreeMap<u32, Vec<u8>> {
        let mut registers = BTreeMap::new();
        for event in &self.events {
            // The locality the TPM was started from is what PCR 0 starts at.
            if let (EV_NO_ACTION, Some(locality)) =
                (event.kind, event.data.strip_prefix(b"StartupLocality\0"))
            {
                let mut start = Register::new(algorithm);
                *start.value.last_mut().unwrap() = locality.first().copied().unwrap_or(0);
                registers.insert(0, start);
            }
            let digest = event.digests.iter().find(|(id, _)| *id == algorithm);
            let (Some((_, digest)), true) = (digest, event.kind != EV_NO_ACTION) else {
                continue;
            };
            let register = registers.entry(event.register);
            register
                .or_insert_with(|| Register::new(algorithm))
                .extend(digest);
        }
        let values = registers.into_iter();
        values
            .map(|(index, register)| (index, register.value))
            .collect()
    }
}

/// A register as it is extended, a PCR or an RTMR: to work out the value one will have from
/// what will be extended into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    hash: &'static digest::Algorithm,
    value: Vec<u8>,
}

impl Register {
    /// A register nothing was extended into yet, all zeros, in the bank of `algorithm`:
    /// [`algorithms::SHA256`] for a PCR, unless it says another, and [`algorithms::SHA384`]
    /// for an RTMR.
    pub fn new(algorithm: u16) -> Self {
        let hash = match algorithm {
            algorithms::SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            algorithms::SHA384 => &digest::SHA384,
            _ => &digest::SHA256,
        };
        let value = vec![0; hash.output_len()];
        Self { hash, value }
    }

    /// Extends the hash of `hashed`: of what is predicted, as [`uki`] and the others give it.
    pub fn measure(&mut self, hashed: &[u8]) {
        self.extend(digest::digest(self.hash, hashed).as_ref());
    }

    /// Extends `digest` as it is: one that cannot be predicted, taken from a log.
    pub fn extend(&mut self, digest: &[u8]) {
        let extended = digest::digest(self.hash, &[&self.value[..], digest].concat());
        self.value = extended.as_ref().to_vec();
    }

    /// What the register is now.
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// The namespaces of EFI variables (`EFI_GUID`), as the firmware holds them in memory.
pub mod guids {
    /// `EFI_GLOBAL_VARIABLE`: `SecureBoot`, `PK`, `KEK`.
    pub const GLOBAL: [u8; 16] = [
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b,
        0x8c,
    ];
    /// `EFI_IMAGE_SECURITY_DATABASE_GUID`: `db`, `dbx`.
    pub const IMAGE_SECURITY_DATABASE: [u8; 16] = [
        0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65,
        0x6f,
    ];
}

/// What the firmware hashes of a Secure Boot variable (`UEFI_VARIABLE_DATA`): the event it
/// extends into PCR 7, and into RTMR 0, is the hash of this.
///
/// `data` is the variable's contents, without the attributes Linux puts before them in
/// `/sys/firmware/efi/efivars`.
pub fn efi_variable(guid: &[u8; 16], name: &str, data: &[u8]) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    [
        &guid[..],
        &(name.len() as u64 / 2).to_le_bytes(),
        &(data.len() as u64).to_le_bytes(),
        &name,
        data,
    ]
    .concat()
}

/// What the firmware hashes of the partition table of the disk it boots from
/// (`UEFI_GPT_DATA`): the event it extends into PCR 5, or 2 on some firmware, and into
/// RTMR 1, is the hash of this.
///
/// `disk` is the start of the disk, up to the end of its partition entries: 34 sectors as
/// most tools write it.
pub fn gpt(disk: &[u8]) -> Result<Vec<u8>, Error> {
    // shortcut: sectors of 512 bytes; take the size as an argument when a disk has 4K ones.
    const SECTOR: usize = 512;
    // The size of `EFI_PARTITION_TABLE_HEADER`.
    const HEADER: usize = 92;

    let header = disk
        .get(SECTOR..SECTOR + HEADER)
        .ok_or(Error::TruncatedDisk("partition table header"))?;
    let entries_at = u64::from_le_bytes(header[72..80].try_into().unwrap());
    let count = u32::from_le_bytes(header[80..84].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(header[84..88].try_into().unwrap()) as usize;
    if !header.starts_with(b"EFI PART") || size < 16 {
        return Err(Error::NotAPartitionTable);
    }
    let entries = usize::try_from(entries_at)
        .ok()
        .and_then(|sector| sector.checked_mul(SECTOR))
        .and_then(|start| disk.get(start..start.checked_add(count.checked_mul(size)?)?))
        .ok_or(Error::TruncatedDisk("partition entries"))?;

    // Only the entries in use, which are those that say a type.
    let used: Vec<&[u8]> = entries
        .chunks_exact(size)
        .filter(|entry| entry[..16] != [0; 16])
        .collect();
    Ok([header, &(used.len() as u64).to_le_bytes(), &used.concat()].concat())
}

/// What the firmware hashes of an EFI binary it starts, a boot loader or a kernel (its
/// Authenticode hash): the event it extends into PCR 4, or 2 on some firmware, and into
/// RTMR 1, is the hash of this.
///
/// It is the file without what signing it changes: its checksum, where its signatures are,
/// and the signatures.
pub fn efi_binary(file: &[u8]) -> Result<Vec<u8>, Error> {
    let pe = number(file, 0x3c, 4, "header")?;
    let optional = pe + 24;
    // Where the count of data directories is, which the directories follow: it depends on
    // whether addresses are of 32 bits or 64.
    let directories = match number(file, optional, 2, "optional header")? {
        0x10b => optional + 92,
        0x20b => optional + 108,
        _ => return Err(Error::NotAnEfiBinary("optional header")),
    };
    let checksum = optional + 64;
    let headers = number(file, optional + 60, 4, "optional header")?;
    // The fifth directory says where the signatures are.
    let signed = number(file, directories, 4, "optional header")? > 4;
    let signatures = directories + 4 + 4 * 8;

    let mut hashed = part(file, 0, checksum, "headers")?.to_vec();
    if signed {
        hashed.extend(part(file, checksum + 4, signatures, "headers")?);
        hashed.extend(part(file, signatures + 8, headers, "headers")?);
    } else {
        hashed.extend(part(file, checksum + 4, headers, "headers")?);
    }

    // The sections, in the order they are in the file.
    let mut sections = sections(file)?;
    sections.sort_by_key(|section| section.start);
    let mut end = headers;
    for section in sections {
        let size = section.size_in_file;
        hashed.extend(part(file, section.start, section.start + size, "sections")?);
        end += size;
    }

    // What is after the sections, but the signatures, which are last.
    let signatures = match signed {
        true => number(file, signatures + 4, 4, "optional header")?,
        false => 0,
    };
    if file.len() > end + signatures {
        hashed.extend(&file[end..file.len() - signatures]);
    }
    Ok(hashed)
}

/// What systemd-stub hashes of the unified kernel image it is, in order: the events it
/// extends into PCR 11 are the hashes of these. systemd 255 extends RTMR 2 with them only in
/// a trust domain that has no TPM.
///
/// They are two for each section it knows that the image has: its name, then its contents.
/// The kernel is the second, the contents of `.linux`: the stub starts it as an EFI binary,
/// so the firmware measures that one as well, as [`efi_binary`] says.
pub fn uki(file: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    // The order of systemd-stub 257. `.pcrsig` is not measured: it signs these very values.
    const ORDER: [&str; 13] = [
        ".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat",
        ".pcrpkey", ".profile", ".dtbauto", ".hwids",
    ];
    let sections = sections(file)?;
    let mut hashed = Vec::new();
    for name in ORDER {
        let named = |section: &&Section| {
            let name_size = section.name.iter().position(|byte| *byte == 0);
            &section.name[..name_size.unwrap_or(8)] == name.as_bytes()
        };
        let Some(section) = sections.iter().find(named) else {
            continue;
        };
        hashed.push([name.as_bytes(), &[0]].concat());
        let end = section.start + section.size_in_memory;
        hashed.push(part(file, section.start, end, "sections")?.to_vec());
    }
    Ok(hashed)
}

/// What the Linux kernel hashes of the command line it is started with: the event it extends
/// into PCR 9 is the hash of this. It extends RTMR 2 with it only in a trust domain that has
/// no TPM.
///
/// It is the command line as the firmware hands it over: UTF-16, with its end.
pub fn kernel_command_line(command_line: &str) -> Vec<u8> {
    let units = command_line.encode_utf16().chain([0]);
    units.flat_map(u16::to_le_bytes).collect()
}

/// What Google's firmware extends on a Confidential VM (TDX) that boots a unified kernel
/// image straight from its disk, without shim or GRUB.
///
/// `disk` is the start of the disk, as [`gpt`] takes it, and `image` the unified kernel
/// image the firmware starts.
pub mod gcp_tdx {
    use super::{algorithms, efi_binary, gpt, kernel, Error, Register};

    /// PCR 2 of the vTPM.
    pub fn pcr2(disk: &[u8], image: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA256);
        boot(&mut register, disk, image)?;
        Ok(register.value().to_vec())
    }

    /// RTMR 1 of the trust domain: what PCR 2 has, between what the firmware says of
    /// starting the image and of handing the machine over to it.
    pub fn rtmr1(disk: &[u8], image: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA384);
        register.measure(b"Calling EFI Application from Boot Option");
        boot(&mut register, disk, image)?;
        register.measure(b"Exit Boot Services Invocation");
        register.measure(b"Exit Boot Services Returned with Success");
        Ok(register.value().to_vec())
    }

    /// The separator, the partition table, the image, and the kernel in it, which
    /// systemd-stub starts as an EFI binary of its own.
    fn boot(register: &mut Register, disk: &[u8], image: &[u8]) -> Result<(), Error> {
        register.measure(&[0; 4]);
        register.measure(&gpt(disk)?);
        register.measure(&efi_binary(image)?);
        register.measure(&efi_binary(&kernel(image)?)?);
        Ok(())
    }
}

/// What Google's firmware extends on a Confidential VM (SEV-SNP) that boots a unified kernel
/// image straight from its disk, without shim or GRUB: into the PCRs the specification says.
pub mod gcp_sev_snp {
    use super::{algorithms, efi_binary, gpt, kernel, Error, Register};

    /// PCR 4 of the vTPM: what is started. `image` is the unified kernel image.
    pub fn pcr4(image: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA256);
        register.measure(b"Calling EFI Application from Boot Option");
        register.measure(&[0; 4]);
        register.measure(&efi_binary(image)?);
        register.measure(&efi_binary(&kernel(image)?)?);
        Ok(register.value().to_vec())
    }

    /// PCR 5 of the vTPM: the partition table, and the machine handed over. `disk` is the
    /// start of the disk, as [`gpt`] takes it.
    pub fn pcr5(disk: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA256);
        register.measure(&[0; 4]);
        register.measure(&gpt(disk)?);
        register.measure(b"Exit Boot Services Invocation");
        register.measure(b"Exit Boot Services Returned with Success");
        Ok(register.value().to_vec())
    }
}

/// What Azure's firmware extends on a confidential VM (SEV-SNP) of Ubuntu's image, where
/// shim starts a unified kernel image: into the PCRs the specification says.
pub mod azure_sev_snp {
    use super::{algorithms, efi_binary, gpt, Error, Register};

    /// PCR 4 of the vTPM: what is started. `shim` is the first loader, and `image` the
    /// unified kernel image it starts.
    pub fn pcr4(shim: &[u8], image: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA256);
        register.measure(b"Calling EFI Application from Boot Option");
        register.measure(&[0; 4]);
        register.measure(&efi_binary(shim)?);
        register.measure(&efi_binary(image)?);
        Ok(register.value().to_vec())
    }

    /// PCR 5 of the vTPM: the partition table, and the machine handed over. `disk` is the
    /// start of the disk, as [`gpt`](super::gpt) takes it.
    pub fn pcr5(disk: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA256);
        register.measure(&[0; 4]);
        register.measure(&gpt(disk)?);
        register.measure(b"Exit Boot Services Invocation");
        register.measure(b"Exit Boot Services Returned with Success");
        Ok(register.value().to_vec())
    }
}

/// What Azure's firmware extends on a confidential VM (TDX) of Ubuntu's image, where shim
/// starts a unified kernel image: into the PCRs the specification says. The guest has no
/// event log of the trust domain, nor RTMRs of its own to read.
pub mod azure_tdx {
    use super::{algorithms, efi_binary, gpt, Error, Register};

    /// PCR 4 of the vTPM: what is started. `shim` is the first loader, and `image` the
    /// unified kernel image it starts.
    pub fn pcr4(shim: &[u8], image: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA256);
        register.measure(b"Calling EFI Application from Boot Option");
        register.measure(&[0; 4]);
        register.measure(&efi_binary(shim)?);
        register.measure(&efi_binary(image)?);
        Ok(register.value().to_vec())
    }

    /// PCR 5 of the vTPM: the partition table, and the machine handed over. `disk` is the
    /// start of the disk, as [`gpt`](super::gpt) takes it.
    pub fn pcr5(disk: &[u8]) -> Result<Vec<u8>, Error> {
        let mut register = Register::new(algorithms::SHA256);
        register.measure(&[0; 4]);
        register.measure(&gpt(disk)?);
        register.measure(b"Exit Boot Services Invocation");
        register.measure(b"Exit Boot Services Returned with Success");
        Ok(register.value().to_vec())
    }
}

/// The kernel in the unified kernel image `image`, which systemd-stub starts as an EFI
/// binary of its own: its `.linux` section.
fn kernel(image: &[u8]) -> Result<Vec<u8>, Error> {
    match &uki(image)?[..] {
        [name, kernel, ..] if name == b".linux\0" => Ok(kernel.clone()),
        _ => Err(Error::NotAnEfiBinary("kernel")),
    }
}

/// A section of an EFI binary: its name, padded with zeros, and where its contents are.
struct Section {
    name: [u8; 8],
    start: usize,
    size_in_file: usize,
    size_in_memory: usize,
}

fn sections(file: &[u8]) -> Result<Vec<Section>, Error> {
    let pe = number(file, 0x3c, 4, "header")?;
    if part(file, pe, pe + 4, "header")? != b"PE\0\0" {
        return Err(Error::NotAnEfiBinary("header"));
    }
    let table = pe + 24 + number(file, pe + 20, 2, "header")?;
    let mut sections = Vec::new();
    for section in 0..number(file, pe + 6, 2, "header")? {
        let section = table + 40 * section;
        sections.push(Section {
            name: part(file, section, section + 8, "sections")?
                .try_into()
                .unwrap(),
            start: number(file, section + 20, 4, "sections")?,
            size_in_file: number(file, section + 16, 4, "sections")?,
            size_in_memory: number(file, section + 8, 4, "sections")?,
        });
    }
    Ok(sections)
}

/// The bytes of an EFI binary from `start` up to `end`. `what` names them, for the error.
fn part<'a>(
    file: &'a [u8],
    start: usize,
    end: usize,
    what: &'static str,
) -> Result<&'a [u8], Error> {
    file.get(start..end).ok_or(Error::NotAnEfiBinary(what))
}

/// The little-endian number of `size` bytes at `at` of an EFI binary.
fn number(file: &[u8], at: usize, size: usize, what: &'static str) -> Result<usize, Error> {
    let mut number = [0; 8];
    number[..size].copy_from_slice(part(file, at, at + size, what)?);
    Ok(u64::from_le_bytes(number) as usize)
}

/// Bytes still to read, little-endian. `what` names the part being read, for the error if it
/// is cut short.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize, what: &'static str) -> Result<&'a [u8], Error> {
        let (taken, rest) = self
            .0
            .split_at_checked(size)
            .ok_or(Error::Truncated(what))?;
        self.0 = rest;
        Ok(taken)
    }

    fn u16(&mut self, what: &'static str) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2, what)?.try_into().unwrap()))
    }

    fn u32(&mut self, what: &'static str) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4, what)?.try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_test_support::{test_file, test_file_start, testdata_dir};
    use teeware_tss_client::new_test_tss_client;

    // These run on a Confidential VM (TDX): see the README.

    #[test]
    fn a_tpms_log_replays_into_its_pcrs() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let log = test_file(&dir, "/sys/kernel/security/tpm0/binary_bios_measurements")?;
        let replayed = EventLog::parse(&log)?.replay(algorithms::SHA256);

        // The PCRs of the firmware and of what it started: nothing extends them after.
        let firmware = [0, 1, 2, 3, 4, 5, 6, 7];
        let mut client = new_test_tss_client(&dir)?;
        for (pcr, value) in client.pcr_read(algorithms::SHA256, &firmware)? {
            assert_eq!(replayed.get(&pcr), Some(&value), "PCR {pcr}");
        }
        Ok(())
    }

    #[test]
    fn a_trust_domains_log_replays_into_its_rtmrs() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let log = test_file(&dir, "/sys/firmware/acpi/tables/data/CCEL")?;
        let replayed = EventLog::parse(&log)?.replay(algorithms::SHA384);

        let quote = teeware_tsm_configfs::new_test_tsm_client(&dir)?.get_report([0x42; 64])?;
        let quote = teeware_dcap::Quote::parse(&quote)?;
        // In the log RTMR 0 is register 1. One no event names is still zeros.
        for (rtmr, value) in quote.report.rtmrs.iter().enumerate() {
            let replayed = replayed.get(&(rtmr as u32 + 1)).cloned();
            assert_eq!(replayed.unwrap_or(vec![0; 48]), value, "RTMR {rtmr}");
        }
        Ok(())
    }

    const TPM_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

    /// Whether the log has an event that extended the hash of `predicted` into `pcr`.
    fn measured(log: &EventLog, pcr: u32, predicted: &[u8]) -> bool {
        let digest = digest::digest(&digest::SHA256, predicted).as_ref().to_vec();
        let digest = (algorithms::SHA256, digest);
        let mut events = log.events.iter().filter(|event| event.register == pcr);
        events.any(|event| event.digests.contains(&digest))
    }

    #[test]
    fn the_secure_boot_variables_are_predicted() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let log = EventLog::parse(&test_file(&dir, TPM_LOG)?)?;

        let global = (guids::GLOBAL, "8be4df61-93ca-11d2-aa0d-00e098032b8c");
        let database = (
            guids::IMAGE_SECURITY_DATABASE,
            "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
        );
        for ((guid, text), name) in [
            (global, "SecureBoot"),
            (global, "PK"),
            (global, "KEK"),
            (database, "db"),
            (database, "dbx"),
        ] {
            let file = test_file(&dir, &format!("/sys/firmware/efi/efivars/{name}-{text}"))?;
            // Linux puts the variable's attributes, four bytes, before its contents.
            let predicted = efi_variable(&guid, name, &file[4..]);
            assert!(measured(&log, 7, &predicted), "{name}");
        }
        Ok(())
    }

    #[test]
    fn the_partition_table_is_predicted() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let log = EventLog::parse(&test_file(&dir, TPM_LOG)?)?;
        // Recorded on a second boot: the first one grows the disk after the firmware measured it.
        let disk = test_file_start(&dir, "/dev/nvme0n1", 34 * 512)?;

        // Into which PCR is the firmware's: 5 by the specification, 2 in a trust domain of
        // Google's.
        let table = gpt(&disk)?;
        assert!([2, 5].iter().any(|pcr| measured(&log, *pcr, &table)));

        assert_eq!(
            gpt(&disk[..1024]),
            Err(Error::TruncatedDisk("partition entries"))
        );
        assert_eq!(gpt(&[0; 34 * 512]), Err(Error::NotAPartitionTable));
        Ok(())
    }

    #[test]
    fn a_unified_kernel_image_is_predicted() -> eyre::Result<()> {
        let dir = testdata_dir!();
        let log = EventLog::parse(&test_file(&dir, TPM_LOG)?)?;
        // The image the VM of the tests boots from: see the Terraform file.
        let image = test_file(&dir, "/boot/efi/EFI/Linux/teeware.efi")?;

        // What is started goes into the PCR the firmware has for it: 4 by the specification,
        // 2 in a trust domain of Google's.
        let started = |hashed: &[u8]| [2, 4].iter().any(|pcr| measured(&log, *pcr, hashed));
        assert!(started(&efi_binary(&image)?));

        // PCR 11 is all systemd-stub's while the firmware runs.
        let sections = uki(&image)?;
        let mut pcr11 = Register::new(algorithms::SHA256);
        for hashed in &sections {
            pcr11.measure(hashed);
        }
        let replayed = log.replay(algorithms::SHA256);
        assert_eq!(replayed.get(&11).map(Vec::as_slice), Some(pcr11.value()));

        // The kernel in it, which the stub starts, and the command line in it, which the stub
        // starts the kernel with: `.linux` and `.cmdline` are the first and third sections.
        assert!(started(&efi_binary(&sections[1])?));
        let command_line = std::str::from_utf8(&sections[5])?;
        assert!(measured(&log, 9, &kernel_command_line(command_line)));

        assert!(efi_binary(&image[..image.len() / 2]).is_err());
        assert!(efi_binary(&image[2..]).is_err());
        Ok(())
    }

    #[test]
    fn the_registers_of_googles_tdx_firmware_are_predicted() -> eyre::Result<()> {
        let dir = testdata_dir!("gcp-tdx");
        let image = test_file(&dir, "/boot/efi/EFI/Linux/teeware.efi")?;
        let disk = test_file_start(&dir, "/dev/nvme0n1", 34 * 512)?;
        let pcrs = new_test_tss_client(&dir)?.pcr_read(algorithms::SHA256, &[2])?;
        assert_eq!(pcrs, [(2, gcp_tdx::pcr2(&disk, &image)?)]);
        let quote = teeware_tsm_configfs::new_test_tsm_client(&dir)?.get_report([0x42; 64])?;
        let rtmrs = teeware_dcap::Quote::parse(&quote)?.report.rtmrs;
        assert_eq!(rtmrs[1][..], gcp_tdx::rtmr1(&disk, &image)?);
        Ok(())
    }

    #[test]
    fn the_registers_of_googles_sev_snp_firmware_are_predicted() -> eyre::Result<()> {
        let dir = testdata_dir!("gcp-sev-snp");
        let image = test_file(&dir, "/boot/efi/EFI/Linux/teeware.efi")?;
        let disk = test_file_start(&dir, "/dev/nvme0n1", 34 * 512)?;
        let pcrs = new_test_tss_client(&dir)?.pcr_read(algorithms::SHA256, &[4, 5])?;
        assert_eq!(
            pcrs,
            [
                (4, gcp_sev_snp::pcr4(&image)?),
                (5, gcp_sev_snp::pcr5(&disk)?)
            ]
        );
        Ok(())
    }

    /// The unified kernel image of Ubuntu's image for confidential VMs on Azure.
    const AZURE_IMAGE: &str = "/boot/efi/EFI/ubuntu/kernel.efi-7.0.0-1023-azure-fde";

    #[test]
    fn the_registers_of_azures_sev_snp_firmware_are_predicted() -> eyre::Result<()> {
        let dir = testdata_dir!("azure-sev-snp");
        // Recorded on a second boot: the first one grows the disk after the firmware measured it.
        let disk = test_file_start(&dir, "/dev/sda", 34 * 512)?;
        let shim = test_file(&dir, "/boot/efi/EFI/ubuntu/shimx64.efi")?;
        let image = test_file(&dir, AZURE_IMAGE)?;
        let pcrs = new_test_tss_client(&dir)?.pcr_read(algorithms::SHA256, &[4, 5])?;
        assert_eq!(
            pcrs,
            [
                (4, azure_sev_snp::pcr4(&shim, &image)?),
                (5, azure_sev_snp::pcr5(&disk)?)
            ]
        );

        // PCR 11 is all systemd-stub's while the firmware runs.
        let log = EventLog::parse(&test_file(&dir, TPM_LOG)?)?;
        let mut pcr11 = Register::new(algorithms::SHA256);
        for hashed in uki(&image)? {
            pcr11.measure(&hashed);
        }
        let replayed = log.replay(algorithms::SHA256);
        assert_eq!(replayed.get(&11).map(Vec::as_slice), Some(pcr11.value()));
        Ok(())
    }

    #[test]
    fn the_registers_of_azures_tdx_firmware_are_predicted() -> eyre::Result<()> {
        let dir = testdata_dir!("azure-tdx");
        // Recorded on a second boot: the first one grows the disk after the firmware measured it.
        let disk = test_file_start(&dir, "/dev/sda", 34 * 512)?;
        let shim = test_file(&dir, "/boot/efi/EFI/ubuntu/shimx64.efi")?;
        let image = test_file(&dir, AZURE_IMAGE)?;
        let pcrs = new_test_tss_client(&dir)?.pcr_read(algorithms::SHA256, &[4, 5])?;
        assert_eq!(
            pcrs,
            [
                (4, azure_tdx::pcr4(&shim, &image)?),
                (5, azure_tdx::pcr5(&disk)?)
            ]
        );

        // PCR 11 is all systemd-stub's while the firmware runs.
        let log = EventLog::parse(&test_file(&dir, TPM_LOG)?)?;
        let mut pcr11 = Register::new(algorithms::SHA256);
        for hashed in uki(&image)? {
            pcr11.measure(&hashed);
        }
        let replayed = log.replay(algorithms::SHA256);
        assert_eq!(replayed.get(&11).map(Vec::as_slice), Some(pcr11.value()));
        Ok(())
    }

    #[test]
    fn what_is_not_a_log_is_refused() -> eyre::Result<()> {
        let log = test_file(
            &testdata_dir!(),
            "/sys/kernel/security/tpm0/binary_bios_measurements",
        )?;
        assert_eq!(
            EventLog::parse(&log[..40]),
            Err(Error::Truncated("specification event"))
        );
        let mut other = log.clone();
        other[32] ^= 1;
        assert_eq!(EventLog::parse(&other), Err(Error::NotAnEventLog));
        // Cut in the middle of an event.
        assert!(matches!(
            EventLog::parse(&log[..log.len() / 2 + 1]),
            Err(Error::Truncated(_))
        ));
        Ok(())
    }
}
