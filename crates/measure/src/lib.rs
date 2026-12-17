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
//! [`Register`] puts those together into the value of a register.
//!
//! [`measurements`] does all of it: of a [`Boot`], what a machine boots, it gives the
//! registers the machine will have on a [`Platform`].

use std::collections::{BTreeMap, BTreeSet};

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
    #[error("not a platform: {0}")]
    UnknownPlatform(String),
}

/// Hash algorithms, as the TPM names them (`TPM_ALG_ID`).
pub mod algorithms {
    pub const SHA1: u16 = 0x0004;
    pub const SHA256: u16 = 0x000b;
    pub const SHA384: u16 = 0x000c;
}

/// `EV_NO_ACTION`: an event that says something and extends nothing.
pub const EV_NO_ACTION: u32 = 3;
/// The kinds of the events a boot is predicted to have.
const EV_SEPARATOR: u32 = 4;
const EV_IPL: u32 = 0xd;
const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
const EV_EFI_GPT_EVENT: u32 = 0x8000_0006;
const EV_EFI_ACTION: u32 = 0x8000_0007;
const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00e0;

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

/// What was measured, in a few words: the kind of the event and, where its data says it, the
/// name of what it is of.
impl std::fmt::Display for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let text = String::from_utf8_lossy(&self.data);
        match self.kind {
            EV_SEPARATOR => write!(f, "the separator"),
            EV_EFI_ACTION => write!(f, "the action \"{text}\""),
            EV_EFI_GPT_EVENT => write!(f, "the partition table"),
            EV_EFI_BOOT_SERVICES_APPLICATION => write!(f, "an EFI binary"),
            EV_IPL => write!(f, "a part of the kernel image"),
            EV_EFI_VARIABLE_DRIVER_CONFIG | EV_EFI_VARIABLE_AUTHORITY => {
                // `UEFI_VARIABLE_DATA`: after its namespace and two sizes, its name.
                let name = self.data.get(32..).unwrap_or_default().chunks_exact(2);
                let size = self.data.get(16..24).unwrap_or_default();
                let size = size.first().copied().unwrap_or(0) as usize;
                let name = name.take(size).map(|unit| char::from(unit[0]));
                write!(f, "the variable {}", name.collect::<String>())
            }
            kind => write!(f, "an event of kind {kind:#x}"),
        }
    }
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

fn hash(algorithm: u16) -> &'static digest::Algorithm {
    match algorithm {
        algorithms::SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        algorithms::SHA384 => &digest::SHA384,
        _ => &digest::SHA256,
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
        let hash = hash(algorithm);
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
    /// `SHIM_LOCK_GUID`: what shim says of itself, `SbatLevel` and `MokListRT`.
    pub const SHIM_LOCK: [u8; 16] = [
        0x50, 0xab, 0x5d, 0x60, 0x46, 0xe0, 0x00, 0x43, 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b,
        0x23,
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

/// The signatures (`EFI_SIGNATURE_DATA`: the owner, then the certificate or hash) of the
/// signature lists `lists`, which is what `PK`, `KEK`, `db` and `dbx` hold.
pub fn signatures(lists: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut lists = Reader(lists);
    let mut signatures = Vec::new();
    while !lists.0.is_empty() {
        lists.take(16, "signature list")?;
        let size = lists.u32("signature list")? as usize;
        let header = lists.u32("signature list")? as usize;
        let signature = lists.u32("signature list")? as usize;
        let rest = size
            .checked_sub(28)
            .ok_or(Error::Truncated("signature list"))?;
        let mut list = Reader(lists.take(rest, "signature list")?);
        list.take(header, "signature list")?;
        while signature > 0 && !list.0.is_empty() {
            signatures.push(list.take(signature, "signature")?);
        }
    }
    Ok(signatures)
}

/// PCR 7 of a machine in SHA-256, as the specification has the firmware extend it: the
/// variables of Secure Boot, then of `db` each signature that let a binary start, then what
/// shim says of what it let start.
///
/// `loader` is what the firmware starts before the image, if anything: it is read only if
/// it is shim.
pub fn pcr7(secure_boot: &SecureBoot, loader: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let mut register = Register::new(algorithms::SHA256);
    for (_, hashed) in secure_boot_events(secure_boot, loader)? {
        register.measure(&hashed);
    }
    Ok(register.value().to_vec())
}

/// The events of PCR 7: the kind of each and what is hashed.
fn secure_boot_events(
    secure_boot: &SecureBoot,
    loader: Option<&[u8]>,
) -> Result<Vec<(u32, Vec<u8>)>, Error> {
    let database = &guids::IMAGE_SECURITY_DATABASE;
    let enabled = [secure_boot.enabled as u8];
    let (set_up, authority) = (EV_EFI_VARIABLE_DRIVER_CONFIG, EV_EFI_VARIABLE_AUTHORITY);
    let mut events = vec![
        (set_up, efi_variable(&guids::GLOBAL, "SecureBoot", &enabled)),
        (set_up, efi_variable(&guids::GLOBAL, "PK", secure_boot.pk)),
        (set_up, efi_variable(&guids::GLOBAL, "KEK", secure_boot.kek)),
        (set_up, efi_variable(database, "db", secure_boot.db)),
        (set_up, efi_variable(database, "dbx", secure_boot.dbx)),
        (EV_SEPARATOR, vec![0; 4]),
    ];
    for signer in secure_boot.signers {
        events.push((authority, efi_variable(database, "db", signer)));
    }
    if secure_boot.shim {
        let shim = loader.ok_or(Error::NotAnEfiBinary("loader"))?;
        // The revocation level it sets on a machine that has none: of the two it carries,
        // the previous one. Their places follow a version, from where they are counted.
        let levels = section(shim, ".sbatlevel")?;
        let level = 4 + number(levels, 4, 4, "revocation level")?;
        let level = levels.get(level..).unwrap_or_default();
        let end = level.iter().position(|byte| *byte == 0);
        let level = &level[..end.ok_or(Error::NotAnEfiBinary("revocation level"))?];
        events.push((
            authority,
            efi_variable(&guids::SHIM_LOCK, "SbatLevel", level),
        ));
        // The certificate it carries, as a signature of its own.
        let vendor = section(shim, ".vendor_cert")?;
        let size = number(vendor, 0, 4, "vendor certificate")?;
        let start = number(vendor, 8, 4, "vendor certificate")?;
        let certificate = part(vendor, start, start + size, "vendor certificate")?;
        let signature = [&guids::SHIM_LOCK, certificate].concat();
        events.push((
            authority,
            efi_variable(&guids::SHIM_LOCK, "MokListRT", &signature),
        ));
    }
    Ok(events)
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
/// extends into PCR 11 are the hashes of these. In a trust domain systemd 259 extends RTMR 2
/// with them as well; systemd 255 does so only if the domain has no TPM.
///
/// They are two for each section it knows that the image has: its name, then its contents.
/// The kernel is the second, the contents of `.linux`. The stub of systemd 255 starts it as
/// an EFI binary of its own, so there the firmware measures that one as well, as
/// [`efi_binary`] says; the stub of systemd 259 does not.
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

/// What a machine boots: all that [`measurements`] needs to say its registers.
#[derive(Debug, Clone, Copy)]
pub struct Boot<'a> {
    /// The loader the firmware starts before the image, if there is one, such as shim.
    pub loader: Option<&'a [u8]>,
    /// The unified kernel image.
    pub image: &'a [u8],
    /// The stub the image is made with.
    pub stub: Stub,
    /// The start of the disk it boots from, as [`gpt`] takes it.
    pub disk: &'a [u8],
    /// The phases of the boot that systemd has reached, each of which it extends into
    /// PCR 11: [`PHASES`] once the machine is up, none as the kernel starts.
    pub phases: &'a [&'a str],
    /// How Secure Boot is set up. Without it PCR 7 is not said.
    pub secure_boot: Option<SecureBoot<'a>>,
}

/// The stub of a unified kernel image, by the version of systemd it is of: the two that
/// were booted, and what tells them apart in what is measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stub {
    /// Starts the kernel as an EFI binary of its own, which the firmware measures as one.
    V255,
    /// Starts the kernel itself, and in a trust domain extends the image into RTMR 2 as it
    /// does into PCR 11.
    V259,
}

/// The phases of a boot that systemd extends into PCR 11, up to a machine that is up.
pub const PHASES: [&str; 4] = ["enter-initrd", "leave-initrd", "sysinit", "ready"];

/// Secure Boot as a machine is set up with it: for [`pcr7`].
#[derive(Debug, Clone, Copy)]
pub struct SecureBoot<'a> {
    /// Whether it is on.
    pub enabled: bool,
    /// The contents of the variables `PK`, `KEK`, `db` and `dbx`, as [`efi_variable`] takes
    /// them.
    pub pk: &'a [u8],
    pub kek: &'a [u8],
    pub db: &'a [u8],
    pub dbx: &'a [u8],
    /// Of `db`, the signature that let each binary start, in order, as [`signatures`] gives
    /// them. None with Secure Boot off.
    pub signers: &'a [&'a [u8]],
    /// Whether the loader is shim, and lets the image start with the certificate it carries,
    /// on a machine it has not run on before. It is known only with Secure Boot on.
    pub shim: bool,
}

/// Where a machine runs: whose firmware measures its boot, and into which registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// A Confidential VM of Google Cloud, in a trust domain (TDX).
    GcpTdx,
    /// A Confidential VM of Google Cloud, under SEV-SNP.
    GcpSevSnp,
    /// A confidential VM of Azure, in a trust domain (TDX). Its guest has no RTMRs to read.
    AzureTdx,
    /// A confidential VM of Azure, under SEV-SNP.
    AzureSevSnp,
    /// An instance of AWS with a NitroTPM, under SEV-SNP.
    AwsSevSnp,
}

impl Platform {
    /// The hash its PCRs are attested in: SHA-384 in a NitroTPM's document, SHA-256 in the
    /// quote of any other vTPM.
    fn algorithm(self) -> u16 {
        match self {
            Platform::AwsSevSnp => algorithms::SHA384,
            _ => algorithms::SHA256,
        }
    }
}

/// From its name: `gcp-tdx`, `gcp-sev-snp`, `azure-tdx`, `azure-sev-snp` or `aws-sev-snp`.
impl std::str::FromStr for Platform {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        match name {
            "gcp-tdx" => Ok(Platform::GcpTdx),
            "gcp-sev-snp" => Ok(Platform::GcpSevSnp),
            "azure-tdx" => Ok(Platform::AzureTdx),
            "azure-sev-snp" => Ok(Platform::AzureSevSnp),
            "aws-sev-snp" => Ok(Platform::AwsSevSnp),
            _ => Err(Error::UnknownPlatform(name.to_string())),
        }
    }
}

/// The registers of a machine that can be said before it boots, by number: the PCRs of its
/// vTPM in SHA-256, or on AWS in SHA-384, and the RTMRs of its trust domain. One that is not
/// here cannot be said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Measurements {
    pub pcrs: BTreeMap<u32, Vec<u8>>,
    pub rtmrs: BTreeMap<u32, Vec<u8>>,
}

/// The registers `boot` will have on `platform`.
pub fn measurements(platform: Platform, boot: &Boot) -> Result<Measurements, Error> {
    let Logs { tpm, trust_domain } = predict(platform, boot)?;
    let mut pcrs = tpm.replay(platform.algorithm());
    // After what the stub extends of the image, systemd extends each phase it reaches,
    // which no log of the boot has.
    let mut pcr11 = Register::new(platform.algorithm());
    if let Some(value) = pcrs.remove(&11) {
        pcr11.value = value;
    }
    for phase in boot.phases {
        pcr11.measure(phase.as_bytes());
    }
    pcrs.insert(11, pcr11.value);
    // In its log RTMR 0 is register 1.
    let rtmrs = trust_domain.replay(algorithms::SHA384).into_iter();
    let rtmrs = rtmrs
        .map(|(register, value)| (register - 1, value))
        .collect();
    Ok(Measurements { pcrs, rtmrs })
}

/// The logs a boot is predicted to have: see [`predict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logs {
    /// That of its vTPM, in the hash of [`Measurements::pcrs`].
    pub tpm: EventLog,
    /// That of its trust domain, in SHA-384, where RTMR 0 is register 1. Empty where it has
    /// none, or none of its registers can be said.
    pub trust_domain: EventLog,
}

/// Where a log departs from another.
///
/// It is written as a line that says it: `register 4, event 3: expected nothing, has an EFI
/// binary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    pub register: u32,
    /// Which of the events of that register, counted from 0, leaving out those that extend
    /// nothing.
    pub at: usize,
    /// The event expected there, or none if the log has more events than expected.
    pub expected: Option<Event>,
    /// The event the log has there, or none if it has fewer than expected.
    pub actual: Option<Event>,
}

impl std::fmt::Display for Difference {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let said = |event: &Option<Event>| match event {
            Some(event) => event.to_string(),
            None => "nothing".to_string(),
        };
        let (expected, actual) = (said(&self.expected), said(&self.actual));
        let (register, at) = (self.register, self.at);
        write!(
            f,
            "register {register}, event {at}: expected {expected}, has {actual}"
        )
    }
}

/// For each register `expected` has events of, the first event of `actual` that does not
/// extend the same: none if `actual` extends into them what `expected` does.
pub fn diff(expected: &EventLog, actual: &EventLog) -> Vec<Difference> {
    let events = |log: &'_ EventLog, register| -> Vec<Event> {
        let events = log.events.iter().filter(|event| event.kind != EV_NO_ACTION);
        let events = events.filter(|event| event.register == register);
        events.cloned().collect()
    };
    let registers: BTreeSet<u32> = expected.events.iter().map(|event| event.register).collect();
    let mut differences = Vec::new();
    for register in registers {
        let (expected, actual) = (events(expected, register), events(actual, register));
        let at = (0..expected.len().max(actual.len())).find(|at| {
            let (Some(expected), Some(actual)) = (expected.get(*at), actual.get(*at)) else {
                return true;
            };
            let mut digests = expected.digests.iter();
            !digests.all(|digest| actual.digests.contains(digest))
        });
        if let Some(at) = at {
            differences.push(Difference {
                register,
                at,
                expected: expected.get(at).cloned(),
                actual: actual.get(at).cloned(),
            });
        }
    }
    differences
}

/// The logs `boot` will have on `platform`, of the registers that can be said: to [`diff`]
/// with those a machine has, when its registers are not those of [`measurements`]. They
/// end where the kernel starts: systemd's phases are not in them.
pub fn predict(platform: Platform, boot: &Boot) -> Result<Logs, Error> {
    let action = |action: &'static [u8]| (EV_EFI_ACTION, action);
    let calling = action(b"Calling EFI Application from Boot Option");
    let handed_over = [
        action(b"Exit Boot Services Invocation"),
        action(b"Exit Boot Services Returned with Success"),
    ];
    let separator = (EV_SEPARATOR, &[0; 4][..]);
    let table = gpt(boot.disk)?;
    let table = (EV_EFI_GPT_EVENT, &table[..]);
    let sections = uki(boot.image)?;
    // The EFI binaries started, in order. Of the image the kernel is the first section.
    let kernel = sections.get(1).filter(|_| boot.stub == Stub::V255);
    let started = boot.loader.into_iter().chain([boot.image]);
    let started = started.chain(kernel.map(Vec::as_slice));
    let started: Vec<Vec<u8>> = started.map(efi_binary).collect::<Result<_, _>>()?;
    let started = started.iter();
    let started = started.map(|binary| (EV_EFI_BOOT_SERVICES_APPLICATION, &binary[..]));
    let sections: Vec<_> = sections
        .iter()
        .map(|section| (EV_IPL, &section[..]))
        .collect();

    let (mut tpm, mut trust_domain) = (Vec::new(), Vec::new());
    let extend = |log: &mut Vec<Event>, register, algorithm, hashed: &[(u32, &[u8])]| {
        for (kind, hashed) in hashed {
            let digest = digest::digest(hash(algorithm), hashed).as_ref().to_vec();
            // The firmware writes what it hashed, unless that is a binary or a section.
            let written = ![EV_EFI_BOOT_SERVICES_APPLICATION, EV_IPL].contains(kind);
            log.push(Event {
                register,
                kind: *kind,
                digests: vec![(algorithm, digest)],
                data: hashed[..hashed.len() * written as usize].to_vec(),
            });
        }
    };
    let (bank, sha384) = (platform.algorithm(), algorithms::SHA384);
    if platform == Platform::GcpTdx {
        // Google's firmware for trust domains has in PCR 2, and in RTMR 1, what the
        // specification has in PCRs 4 and 5.
        let pcr2: Vec<_> = [separator, table].into_iter().chain(started).collect();
        extend(&mut tpm, 2, bank, &pcr2);
        let rtmr1 = [&[calling][..], &pcr2, &handed_over].concat();
        extend(&mut trust_domain, 2, sha384, &rtmr1);
        // Of them its vTPM is left with only what the firmware says of itself.
        extend(&mut tpm, 4, bank, &[calling, separator]);
        extend(
            &mut tpm,
            5,
            bank,
            &[separator, handed_over[0], handed_over[1]],
        );
    } else {
        let pcr4: Vec<_> = [calling, separator].into_iter().chain(started).collect();
        extend(&mut tpm, 4, bank, &pcr4);
        let pcr5 = [separator, table, handed_over[0], handed_over[1]];
        extend(&mut tpm, 5, bank, &pcr5);
    }
    if let Some(secure_boot) = &boot.secure_boot {
        let events = secure_boot_events(secure_boot, boot.loader)?;
        let events: Vec<_> = events
            .iter()
            .map(|(kind, hashed)| (*kind, &hashed[..]))
            .collect();
        extend(&mut tpm, 7, bank, &events);
    }
    // What the stub extends of the image.
    if platform == Platform::GcpTdx && boot.stub == Stub::V259 {
        extend(&mut trust_domain, 3, sha384, &sections);
    }
    extend(&mut tpm, 11, bank, &sections);
    let log = |events| EventLog { events };
    Ok(Logs {
        tpm: log(tpm),
        trust_domain: log(trust_domain),
    })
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

/// The contents of the section `name` of an EFI binary. A name of more than eight bytes is
/// in the string table, which follows the symbols, and the section has its place there.
fn section<'a>(file: &'a [u8], name: &str) -> Result<&'a [u8], Error> {
    let pe = number(file, 0x3c, 4, "header")?;
    let strings = number(file, pe + 12, 4, "header")? + 18 * number(file, pe + 16, 4, "header")?;
    for section in sections(file)? {
        let size = section.name.iter().position(|byte| *byte == 0);
        let mut named = &section.name[..size.unwrap_or(8)];
        let place = std::str::from_utf8(named).ok();
        if let Some(place) = place.and_then(|name| name.strip_prefix('/')?.parse::<usize>().ok()) {
            let long = file.get(strings + place..).unwrap_or_default();
            named = long.split(|byte| *byte == 0).next().unwrap_or_default();
        }
        if named == name.as_bytes() {
            let end = section.start + section.size_in_memory.min(section.size_in_file);
            return part(file, section.start, end, "sections");
        }
    }
    Err(Error::NotAnEfiBinary("sections"))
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
    use std::path::{Path, PathBuf};

    /// An image the recorder boots, and of it what only who made it knows: see
    /// `examples/record.rs`.
    struct Image {
        name: &'static str,
        stub: Stub,
        /// How far systemd says its boot got.
        phases: &'static [&'static str],
        /// Whether Secure Boot is on, which it is with what its first certificate signed.
        secure_boot: bool,
    }

    const IMAGES: [Image; 4] = [
        Image {
            name: "mkosi",
            stub: Stub::V259,
            phases: &PHASES,
            secure_boot: true,
        },
        Image {
            name: "mkosi-no-secure-boot",
            stub: Stub::V259,
            phases: &PHASES,
            secure_boot: false,
        },
        Image {
            name: "ubuntu",
            stub: Stub::V255,
            phases: &[],
            secure_boot: false,
        },
        Image {
            name: "ubuntu-cvm",
            stub: Stub::V259,
            phases: &["sysinit", "ready"],
            secure_boot: true,
        },
    ];

    const PLATFORMS: [&str; 5] = [
        "gcp-tdx",
        "gcp-sev-snp",
        "azure-tdx",
        "azure-sev-snp",
        "aws-sev-snp",
    ];

    /// A boot the recorder wrote: an image on a platform, and the folder of its files.
    struct Recorded {
        image: &'static Image,
        platform: Platform,
        dir: PathBuf,
    }

    impl Recorded {
        fn file(&self, file: &str) -> Vec<u8> {
            std::fs::read(self.dir.join(file)).unwrap_or_else(|_| panic!("{self}: no {file}"))
        }

        /// The contents of a variable of Secure Boot, without the attributes, four bytes,
        /// that Linux puts before them. Empty if the machine does not have it.
        fn variable(&self, name: &str) -> Vec<u8> {
            let file = std::fs::read(self.dir.join("efivars").join(name)).unwrap_or_default();
            file.get(4..).unwrap_or_default().to_vec()
        }

        fn log(&self) -> EventLog {
            EventLog::parse(&self.file("tpm.log")).unwrap()
        }

        /// Whether the log has an event that extended the hash of `predicted` into `pcr`.
        fn measured(&self, pcr: u32, predicted: &[u8]) -> bool {
            let digest = digest::digest(&digest::SHA256, predicted).as_ref().to_vec();
            let digest = (algorithms::SHA256, digest);
            let log = self.log();
            let mut events = log.events.iter().filter(|event| event.register == pcr);
            events.any(|event| event.digests.contains(&digest))
        }
    }

    impl std::fmt::Display for Recorded {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "{} on {:?}", self.image.name, self.platform)
        }
    }

    /// Every boot recorded: each image on the platforms it boots on.
    fn boots() -> Vec<Recorded> {
        let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
        let mut boots = Vec::new();
        for image in &IMAGES {
            for name in PLATFORMS {
                let dir = testdata.join(image.name).join(name);
                if dir.exists() {
                    boots.push(Recorded {
                        image,
                        platform: name.parse().unwrap(),
                        dir,
                    });
                }
            }
        }
        assert_eq!(boots.len(), 11);
        boots
    }

    const PK: &str = "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    const KEK: &str = "KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    const DB: &str = "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f";
    const DBX: &str = "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f";
    const SECURE_BOOT: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

    #[test]
    fn the_registers_of_a_boot_are_predicted() -> eyre::Result<()> {
        for boot in boots() {
            let (image, disk) = (boot.file("uki.efi"), boot.file("disk"));
            let loader = std::fs::read(boot.dir.join("loader.efi")).ok();
            let (pk, kek) = (boot.variable(PK), boot.variable(KEK));
            let (db, dbx) = (boot.variable(DB), boot.variable(DBX));
            let signers = signatures(&db)?;
            let secure_boot = SecureBoot {
                enabled: boot.image.secure_boot,
                pk: &pk,
                kek: &kek,
                db: &db,
                dbx: &dbx,
                signers: &signers[..boot.image.secure_boot as usize],
                shim: loader.is_some(),
            };
            let booted = Boot {
                loader: loader.as_deref(),
                image: &image,
                stub: boot.image.stub,
                disk: &disk,
                phases: boot.image.phases,
                secure_boot: Some(secure_boot),
            };
            let predicted = measurements(boot.platform, &booted)?;
            let expected = predict(boot.platform, &booted)?;
            assert_eq!(diff(&expected.tpm, &boot.log()), [], "{boot}");
            if let Ok(log) = std::fs::read(boot.dir.join("ccel.log")) {
                let log = EventLog::parse(&log)?;
                assert_eq!(diff(&expected.trust_domain, &log), [], "{boot}");
            }
            for (pcr, value) in &predicted.pcrs {
                assert_eq!(
                    &boot.file(&format!("pcrs/{pcr}")),
                    value,
                    "{boot}: PCR {pcr}"
                );
            }
            if !predicted.rtmrs.is_empty() {
                let rtmrs = teeware_dcap::Quote::parse(&boot.file("report.bin"))?
                    .report
                    .rtmrs;
                for (rtmr, value) in &predicted.rtmrs {
                    assert_eq!(rtmrs[*rtmr as usize][..], value[..], "{boot}: RTMR {rtmr}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn a_boot_that_is_not_the_one_said_is_told_apart() -> eyre::Result<()> {
        for boot in boots().iter().filter(|boot| boot.image.stub == Stub::V255) {
            let (image, disk) = (boot.file("uki.efi"), boot.file("disk"));
            // Said to start its kernel itself, which it does not.
            let said = Boot {
                loader: None,
                image: &image,
                stub: Stub::V259,
                disk: &disk,
                phases: &[],
                secure_boot: None,
            };
            let differences = diff(&predict(boot.platform, &said)?.tpm, &boot.log());
            let [difference] = &differences[..] else {
                panic!("{boot}: {differences:?}");
            };
            // The kernel, started after all that was expected.
            let kernel = difference.actual.as_ref().unwrap();
            assert_eq!(kernel.kind, EV_EFI_BOOT_SERVICES_APPLICATION, "{boot}");
            assert_eq!(difference.expected, None, "{boot}");
            let said = difference.to_string();
            assert!(
                said.ends_with("expected nothing, has an EFI binary"),
                "{said}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_log_replays_into_its_registers() -> eyre::Result<()> {
        for boot in boots() {
            // The PCRs of the firmware and of what it started: nothing extends them after.
            let replayed = boot.log().replay(boot.platform.algorithm());
            for pcr in 0..8 {
                let recorded = boot.file(&format!("pcrs/{pcr}"));
                assert_eq!(replayed.get(&pcr), Some(&recorded), "{boot}: PCR {pcr}");
            }
            // The log of a trust domain, where its guest has one.
            let Ok(log) = std::fs::read(boot.dir.join("ccel.log")) else {
                continue;
            };
            let replayed = EventLog::parse(&log)?.replay(algorithms::SHA384);
            let rtmrs = teeware_dcap::Quote::parse(&boot.file("report.bin"))?
                .report
                .rtmrs;
            // In the log RTMR 0 is register 1. One no event names is still zeros.
            for (rtmr, value) in rtmrs.iter().enumerate() {
                let replayed = replayed.get(&(rtmr as u32 + 1)).cloned();
                assert_eq!(
                    replayed.unwrap_or(vec![0; 48]),
                    value,
                    "{boot}: RTMR {rtmr}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn what_the_firmware_measures_is_predicted() -> eyre::Result<()> {
        for boot in boots() {
            // The variables of Secure Boot, that the machine has.
            for (guid, name) in [
                (guids::GLOBAL, SECURE_BOOT),
                (guids::GLOBAL, PK),
                (guids::GLOBAL, KEK),
                (guids::IMAGE_SECURITY_DATABASE, DB),
                (guids::IMAGE_SECURITY_DATABASE, DBX),
            ] {
                if boot.dir.join("efivars").join(name).exists() {
                    let variable = name.split('-').next().unwrap();
                    let predicted = efi_variable(&guid, variable, &boot.variable(name));
                    assert!(boot.measured(7, &predicted), "{boot}: {variable}");
                }
            }
            // The command line the kernel was started with.
            let command_line = String::from_utf8(boot.file("cmdline"))?;
            let predicted = kernel_command_line(command_line.trim_end());
            assert!(boot.measured(9, &predicted), "{boot}: command line");
        }
        Ok(())
    }

    #[test]
    fn what_cannot_be_read_is_refused() -> eyre::Result<()> {
        let boot = &boots()[0];
        let log = boot.file("tpm.log");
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

        let disk = boot.file("disk");
        assert_eq!(
            gpt(&disk[..1024]),
            Err(Error::TruncatedDisk("partition entries"))
        );
        assert_eq!(gpt(&[0; 34 * 512]), Err(Error::NotAPartitionTable));

        let image = boot.file("uki.efi");
        assert!(efi_binary(&image[..image.len() / 2]).is_err());
        assert!(efi_binary(&image[2..]).is_err());

        let db = boot.variable(DB);
        assert!(signatures(&db[..db.len() - 1]).is_err());
        Ok(())
    }
}
