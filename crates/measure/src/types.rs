//! The binary formats this crate reads, laid out as their specifications have them, and
//! what the firmware hashes of each.

// The fields are the layout of each format: not every one is read after it is decoded.
#![allow(dead_code)]

use std::io::Cursor;

use binrw::{
    binread,
    io::{Read, Seek, SeekFrom},
    BinRead, BinResult, Endian, NullString,
};

use crate::Error;

/// The first event of a TCG log (`TCG_PCClientPCREvent` holding `TCG_EfiSpecIdEvent`): in
/// the older format, with one SHA-1 digest, it says which algorithms the rest use and how
/// long their digests are.
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct SpecificationEvent {
    pub register: u32,
    pub kind: u32,
    pub sha1: [u8; 20],
    pub size: u32,
    #[br(magic = b"Spec ID Event03\0")]
    pub platform_class: u32,
    pub version_minor: u8,
    pub version_major: u8,
    pub errata: u8,
    pub pointer_size: u8,
    #[br(temp)]
    algorithms: u32,
    #[br(count = algorithms)]
    pub sizes: Vec<DigestSize>,
    #[br(temp)]
    vendor_size: u8,
    #[br(count = vendor_size)]
    pub vendor: Vec<u8>,
}

/// The size of the digests of one algorithm (`TCG_EfiSpecIdEventAlgorithmSize`).
#[binread]
#[br(little)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestSize {
    pub algorithm: u16,
    pub size: u16,
}

/// An event (`TCG_PCR_EVENT2`): what it extended into a register, one digest for each
/// bank, and what was hashed or said.
#[binread]
#[br(little, import(sizes: Vec<DigestSize>))]
#[derive(Debug)]
pub struct Event {
    pub register: u32,
    pub kind: u32,
    #[br(temp)]
    count: u32,
    #[br(count = count, args { inner: (sizes,) })]
    pub digests: Vec<Digest>,
    #[br(temp)]
    size: u32,
    #[br(count = size)]
    pub data: Vec<u8>,
}

/// A digest of an event (`TPMT_HA`), as long as the specification event says its algorithm's
/// are.
#[binread]
#[br(little, import(sizes: Vec<DigestSize>))]
#[derive(Debug)]
pub struct Digest {
    #[br(assert(
        sizes.iter().any(|size| size.algorithm == algorithm),
        Error::UnknownAlgorithm(algorithm)
    ))]
    pub algorithm: u16,
    #[br(count = sizes.iter().find(|size| size.algorithm == algorithm).map_or(0, |size| size.size))]
    pub value: Vec<u8>,
}

/// A list of signatures of one type (`EFI_SIGNATURE_LIST`): certificates or hashes, each
/// with its owner before it (`EFI_SIGNATURE_DATA`). A Secure Boot variable holds them one
/// after another to its end.
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct SignatureList {
    pub signature_type: [u8; 16],
    #[br(temp)]
    size: u32,
    #[br(temp)]
    header_size: u32,
    #[br(temp, assert(signature_size > 0 && size >= 28 + header_size))]
    signature_size: u32,
    #[br(temp, count = header_size)]
    header: Vec<u8>,
    #[br(count = (size - 28 - header_size) / signature_size, args { inner: binrw::args! { count: signature_size as usize } })]
    pub signatures: Vec<Vec<u8>>,
}

// shortcut: sectors of 512 bytes; take the size as an argument when a disk has 4K ones.
const SECTOR: u64 = 512;

/// The partition table of a disk: its header (`EFI_PARTITION_TABLE_HEADER`), in the second
/// sector, and the entries it points to.
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct PartitionTable {
    /// The header, as it is on the disk.
    #[br(seek_before = SeekFrom::Start(SECTOR), restore_position)]
    pub header: [u8; 92],
    #[br(seek_before = SeekFrom::Start(SECTOR), assert(signature == *b"EFI PART"))]
    pub signature: [u8; 8],
    pub revision: u32,
    pub header_size: u32,
    pub header_crc: u32,
    pub reserved: u32,
    pub lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub guid: [u8; 16],
    pub entries_lba: u64,
    #[br(temp)]
    count: u32,
    #[br(assert(entry_size >= 16))]
    pub entry_size: u32,
    pub entries_crc: u32,
    #[br(
        seek_before = SeekFrom::Start(entries_lba.saturating_mul(SECTOR)),
        count = count,
        args { inner: binrw::args! { count: entry_size as usize } }
    )]
    pub entries: Vec<Vec<u8>>,
}

impl PartitionTable {
    /// Reads the start of a disk, up to the end of its partition entries: 34 sectors as most
    /// tools write it.
    pub fn parse(disk: &[u8]) -> Result<Self, Error> {
        Self::read(&mut Cursor::new(disk)).map_err(|_| Error::NotAPartitionTable)
    }

    /// What the firmware hashes of it (`UEFI_GPT_DATA`): the event it extends into PCR 5, or 2
    /// on some firmware, and into RTMR 1, is the hash of this. It is the header, then the
    /// entries in use, which are those that say a type.
    pub fn hashed(&self) -> Vec<u8> {
        let used: Vec<&[u8]> = self
            .entries
            .iter()
            .filter(|entry| entry[..16] != [0; 16])
            .map(Vec::as_slice)
            .collect();
        let count = (used.len() as u64).to_le_bytes();
        [&self.header[..], &count, &used.concat()].concat()
    }
}

/// An EFI binary, a boot loader or a kernel: the file and its headers.
#[derive(Debug)]
pub struct EfiBinary<'a> {
    file: &'a [u8],
    headers: Headers,
}

impl<'a> EfiBinary<'a> {
    pub fn parse(file: &'a [u8]) -> Result<Self, Error> {
        let headers = Headers::read(&mut Cursor::new(file)).map_err(|_| Error::NotAnEfiBinary)?;
        Ok(Self { file, headers })
    }

    /// What the firmware hashes of it when it starts it (its Authenticode hash): the event
    /// it extends into PCR 4, or 2 on some firmware, and into RTMR 1, is the hash of this.
    ///
    /// It is the file without what signing it changes: its checksum, where its signatures
    /// are, and the signatures.
    pub fn authenticode(&self) -> Result<Vec<u8>, Error> {
        let optional = &self.headers.optional;
        let headers = u64::from(optional.headers_size);
        // The fifth directory says where the signatures are.
        let certificates = optional.directories.get(4);

        let mut hashed = self.bytes(0, optional.checksum_at)?.to_vec();
        let mut from = optional.checksum_at + 4;
        if let Some(certificates) = certificates {
            hashed.extend(self.bytes(from, certificates.at)?);
            from = certificates.at + 8;
        }
        hashed.extend(self.bytes(from, headers)?);

        // The sections, in the order they are in the file.
        let mut sections: Vec<_> = self.headers.sections.iter().collect();
        sections.sort_by_key(|section| section.raw_data_at);
        let mut end = headers;
        for section in sections {
            let (start, size) = (
                u64::from(section.raw_data_at),
                u64::from(section.raw_data_size),
            );
            hashed.extend(self.bytes(start, start + size)?);
            end += size;
        }

        // What is after the sections, but the signatures, which are last.
        let signatures = certificates.map_or(0, |certificates| u64::from(certificates.size));
        if self.file.len() as u64 > end + signatures {
            hashed.extend(&self.file[end as usize..self.file.len() - signatures as usize]);
        }
        Ok(hashed)
    }

    /// What systemd-stub hashes of the unified kernel image it is, in order: the events it
    /// extends into PCR 11 are the hashes of these. In a trust domain systemd 259 extends
    /// RTMR 2 with them as well; systemd 255 does so only if the domain has no TPM.
    ///
    /// They are two for each section it knows that the image has: its name, then its
    /// contents. The kernel is the second, the contents of `.linux`. The stub of systemd 255
    /// starts it as an EFI binary of its own, so there the firmware measures that one as
    /// well, as [`Self::authenticode`] says; the stub of systemd 259 does not.
    pub fn measured_sections(&self) -> Result<Vec<Vec<u8>>, Error> {
        // The order of systemd-stub 257. `.pcrsig` is not measured: it signs these values.
        const ORDER: [&str; 13] = [
            ".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname",
            ".sbat", ".pcrpkey", ".profile", ".dtbauto", ".hwids",
        ];
        let mut hashed = Vec::new();
        for name in ORDER {
            let named = |section: &&SectionHeader| section.name() == name.as_bytes();
            let Some(section) = self.headers.sections.iter().find(named) else {
                continue;
            };
            hashed.push([name.as_bytes(), &[0]].concat());
            let start = u64::from(section.raw_data_at);
            let contents = self.bytes(start, start + u64::from(section.virtual_size))?;
            hashed.push(contents.to_vec());
        }
        Ok(hashed)
    }

    /// Of shim, the revocation level it sets on a machine that has none: of the two it
    /// carries, the previous one.
    pub fn sbat_level(&self) -> Result<Vec<u8>, Error> {
        let levels = SbatLevels::read(&mut Cursor::new(self.section(".sbatlevel")?));
        Ok(levels.map_err(|_| Error::NotAnEfiBinary)?.previous.0)
    }

    /// Of shim, the certificate it carries, which it lets a binary start with.
    pub fn vendor_certificate(&self) -> Result<Vec<u8>, Error> {
        let vendor = VendorCertificates::read(&mut Cursor::new(self.section(".vendor_cert")?));
        Ok(vendor.map_err(|_| Error::NotAnEfiBinary)?.authorized)
    }

    /// The contents of the section `name`. A name of more than eight bytes is in the string
    /// table, which follows the symbols, and the section has its place there.
    fn section(&self, name: &str) -> Result<&'a [u8], Error> {
        let coff = &self.headers.coff;
        let strings = coff.symbol_table_at as usize + 18 * coff.symbols as usize;
        for section in &self.headers.sections {
            let mut named = section.name();
            let place = std::str::from_utf8(named).ok();
            if let Some(place) =
                place.and_then(|name| name.strip_prefix('/')?.parse::<usize>().ok())
            {
                let long = self.file.get(strings + place..).unwrap_or_default();
                named = long.split(|byte| *byte == 0).next().unwrap_or_default();
            }
            if named == name.as_bytes() {
                let start = u64::from(section.raw_data_at);
                let size = section.virtual_size.min(section.raw_data_size);
                return self.bytes(start, start + u64::from(size));
            }
        }
        Err(Error::NotAnEfiBinary)
    }

    /// The bytes of the file from `start` up to `end`, which its headers said are there.
    fn bytes(&self, start: u64, end: u64) -> Result<&'a [u8], Error> {
        let bytes = self.file.get(start as usize..end as usize);
        bytes.ok_or(Error::NotAnEfiBinary)
    }
}

/// The headers of an EFI binary (PE32+, or PE32) and the table of its sections. Of the DOS
/// header before them, only where they are.
#[binread]
#[br(little, magic = b"MZ")]
#[derive(Debug)]
struct Headers {
    #[br(seek_before = SeekFrom::Start(0x3c))]
    headers_at: u32,
    #[br(seek_before = SeekFrom::Start(headers_at.into()), assert(signature == *b"PE\0\0"))]
    signature: [u8; 4],
    coff: CoffHeader,
    optional: OptionalHeader,
    #[br(
        seek_before = SeekFrom::Start(u64::from(headers_at) + 24 + u64::from(coff.optional_header_size)),
        count = coff.sections
    )]
    sections: Vec<SectionHeader>,
}

/// The COFF header of a binary.
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct CoffHeader {
    pub machine: u16,
    pub sections: u16,
    pub timestamp: u32,
    pub symbol_table_at: u32,
    pub symbols: u32,
    pub optional_header_size: u16,
    pub characteristics: u16,
}

/// The optional header of a binary, which an EFI binary always has. Addresses and sizes of
/// memory are of 64 bits in PE32+ and of 32 in PE32.
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct OptionalHeader {
    #[br(assert(magic == 0x10b || magic == 0x20b))]
    pub magic: u16,
    #[br(calc = magic == 0x20b)]
    pub plus: bool,
    pub linker_version: [u8; 2],
    pub code_size: u32,
    pub initialized_data_size: u32,
    pub uninitialized_data_size: u32,
    pub entry_point: u32,
    pub code_base: u32,
    #[br(if(!plus))]
    pub data_base: Option<u32>,
    #[br(parse_with = address, args(plus))]
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub os_version: [u16; 2],
    pub image_version: [u16; 2],
    pub subsystem_version: [u16; 2],
    pub win32_version: u32,
    pub image_size: u32,
    pub headers_size: u32,
    /// Where the checksum is in the file: signing a binary changes it.
    #[br(parse_with = position)]
    pub checksum_at: u64,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    #[br(parse_with = address, args(plus))]
    pub stack_reserve: u64,
    #[br(parse_with = address, args(plus))]
    pub stack_commit: u64,
    #[br(parse_with = address, args(plus))]
    pub heap_reserve: u64,
    #[br(parse_with = address, args(plus))]
    pub heap_commit: u64,
    pub loader_flags: u32,
    #[br(temp, assert(directories <= 16))]
    directories: u32,
    /// The fifth is the certificate table: where the signatures are.
    #[br(count = directories)]
    pub directories: Vec<DataDirectory>,
}

/// A data directory of the optional header (`IMAGE_DATA_DIRECTORY`).
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct DataDirectory {
    /// Where the directory itself is in the file.
    #[br(parse_with = position)]
    pub at: u64,
    pub address: u32,
    pub size: u32,
}

/// A section header (`IMAGE_SECTION_HEADER`).
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct SectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_data_size: u32,
    pub raw_data_at: u32,
    pub relocations_at: u32,
    pub line_numbers_at: u32,
    pub relocations: u16,
    pub line_numbers: u16,
    pub characteristics: u32,
}

impl SectionHeader {
    /// Its name, without the zeros that pad it.
    pub fn name(&self) -> &[u8] {
        let end = self.name.iter().position(|byte| *byte == 0);
        &self.name[..end.unwrap_or(8)]
    }
}

/// Shim's section `.sbatlevel`: the two revocation levels it carries, each where an offset
/// counted from after the version says.
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct SbatLevels {
    pub version: u32,
    #[br(temp)]
    previous_at: u32,
    #[br(temp)]
    latest_at: u32,
    #[br(seek_before = SeekFrom::Start(4 + u64::from(previous_at)))]
    pub previous: NullString,
    #[br(seek_before = SeekFrom::Start(4 + u64::from(latest_at)))]
    pub latest: NullString,
}

/// Shim's section `.vendor_cert`: the certificate it trusts, where the section says.
#[binread]
#[br(little)]
#[derive(Debug)]
pub struct VendorCertificates {
    #[br(temp)]
    authorized_size: u32,
    pub deauthorized_size: u32,
    #[br(temp)]
    authorized_at: u32,
    pub deauthorized_at: u32,
    #[br(seek_before = SeekFrom::Start(authorized_at.into()), count = authorized_size)]
    pub authorized: Vec<u8>,
}

/// An address or a size of memory: of 64 bits if `plus`, of 32 otherwise.
fn address<R: Read + Seek>(reader: &mut R, endian: Endian, (plus,): (bool,)) -> BinResult<u64> {
    match plus {
        true => u64::read_options(reader, endian, ()),
        false => u32::read_options(reader, endian, ()).map(u64::from),
    }
}

/// Where the reader is: for the fields that signing a binary changes.
fn position<R: Read + Seek>(reader: &mut R, _: Endian, _: ()) -> BinResult<u64> {
    Ok(reader.stream_position()?)
}
