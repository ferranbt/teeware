//! The layout of a quote (version 4), as Intel's quoting enclave writes it. Integers are
//! little-endian.

use x509_parser::pem::Pem;

use crate::Error;

/// A TDX quote: what a trust domain is (its measurements) and says (its report data), signed
/// by the quoting enclave of the platform it runs on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub header: Header,
    pub report: TdReport,
    pub signature: SignatureData,
    /// The header and the report as they were signed.
    pub(crate) signed: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u16,
    pub attestation_key_type: u16,
    pub tee_type: u32,
    pub qe_vendor_id: [u8; 16],
    pub user_data: [u8; 20],
}

/// What the TDX module reports of a trust domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdReport {
    /// The security versions of the TDX module and what is under it.
    pub tee_tcb_svn: [u8; 16],
    /// The measurement of the TDX module, and of its signer.
    pub mr_seam: [u8; 48],
    pub mr_signer_seam: [u8; 48],
    pub seam_attributes: [u8; 8],
    /// The domain's attributes. The first byte's first bit says it can be debugged.
    pub td_attributes: [u8; 8],
    pub xfam: [u8; 8],
    /// The measurement of the domain's initial contents: its firmware.
    pub mr_td: [u8; 48],
    pub mr_config_id: [u8; 48],
    pub mr_owner: [u8; 48],
    pub mr_owner_config: [u8; 48],
    /// The runtime measurement registers, extended as the domain boots and runs.
    pub rtmrs: [[u8; 48]; 4],
    /// What the domain asked the quote for.
    pub report_data: [u8; 64],
}

/// What makes a quote verifiable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureData {
    /// Over the header and the report, by the attestation key: `r` and `s`.
    pub signature: [u8; 64],
    /// The quoting enclave's attestation key, a P-256 point: `x` and `y`.
    pub attestation_key: [u8; 64],
    /// The quoting enclave's own report, which vouches for the attestation key.
    pub qe_report: EnclaveReport,
    /// Over that report, by the platform's certified key (PCK).
    pub qe_report_signature: [u8; 64],
    pub qe_auth_data: Vec<u8>,
    /// The PCK's certificate and its issuers', up to Intel's root, DER.
    pub pck_certificates: Vec<Vec<u8>>,
}

/// An SGX enclave's report: here, the quoting enclave's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnclaveReport {
    pub cpu_svn: [u8; 16],
    pub misc_select: [u8; 4],
    pub attributes: [u8; 16],
    pub mr_enclave: [u8; 32],
    pub mr_signer: [u8; 32],
    pub isv_prod_id: u16,
    pub isv_svn: u16,
    pub report_data: [u8; 64],
    /// The report as it was signed.
    pub(crate) signed: Vec<u8>,
}

const VERSION: u16 = 4;
/// ECDSA with P-256.
const KEY_TYPE_ECDSA_P256: u16 = 2;
const TEE_TYPE_TDX: u32 = 0x81;
/// Intel's quoting enclave.
const QE_VENDOR_INTEL: [u8; 16] = [
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07,
];
/// Certification data that is the quoting enclave's report, and holds more of itself.
const CERTIFICATION_QE_REPORT: u16 = 6;
/// Certification data that is the PCK's certificate chain, PEM.
const CERTIFICATION_PCK_CHAIN: u16 = 5;

const HEADER_SIZE: usize = 48;
const TD_REPORT_SIZE: usize = 584;
const ENCLAVE_REPORT_SIZE: usize = 384;

impl Quote {
    /// Decodes a TDX quote. Bytes after it are ignored: the kernel hands quotes out padded.
    pub fn parse(quote: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader { bytes: quote };
        let signed = quote
            .get(..HEADER_SIZE + TD_REPORT_SIZE)
            .ok_or(Error::Truncated("report"))?;

        let version = reader.u16("header")?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let attestation_key_type = reader.u16("header")?;
        if attestation_key_type != KEY_TYPE_ECDSA_P256 {
            return Err(Error::UnsupportedKeyType(attestation_key_type));
        }
        let tee_type = reader.u32("header")?;
        if tee_type != TEE_TYPE_TDX {
            return Err(Error::UnsupportedTeeType(tee_type));
        }
        // Reserved.
        reader.take(4, "header")?;
        let header = Header {
            version,
            attestation_key_type,
            tee_type,
            qe_vendor_id: reader.array("header")?,
            user_data: reader.array("header")?,
        };

        if header.qe_vendor_id != QE_VENDOR_INTEL {
            return Err(Error::UnsupportedQeVendor);
        }

        let report = TdReport {
            tee_tcb_svn: reader.array("report")?,
            mr_seam: reader.array("report")?,
            mr_signer_seam: reader.array("report")?,
            seam_attributes: reader.array("report")?,
            td_attributes: reader.array("report")?,
            xfam: reader.array("report")?,
            mr_td: reader.array("report")?,
            mr_config_id: reader.array("report")?,
            mr_owner: reader.array("report")?,
            mr_owner_config: reader.array("report")?,
            rtmrs: [
                reader.array("report")?,
                reader.array("report")?,
                reader.array("report")?,
                reader.array("report")?,
            ],
            report_data: reader.array("report")?,
        };

        let size = reader.u32("signature data")? as usize;
        let mut reader = Reader {
            bytes: reader.take(size, "signature data")?,
        };
        let signature = reader.array("signature")?;
        let attestation_key = reader.array("attestation key")?;

        let mut reader = reader.certification_data(CERTIFICATION_QE_REPORT)?;
        let qe_report = EnclaveReport::parse(reader.take(ENCLAVE_REPORT_SIZE, "enclave report")?)?;
        let qe_report_signature = reader.array("enclave report's signature")?;
        let size = reader.u16("authentication data")? as usize;
        let qe_auth_data = reader.take(size, "authentication data")?.to_vec();

        let chain = reader.certification_data(CERTIFICATION_PCK_CHAIN)?.bytes;
        let mut pck_certificates = Vec::new();
        for pem in Pem::iter_from_buffer(chain) {
            let pem = pem.map_err(|error| Error::Certificate(error.to_string()))?;
            pck_certificates.push(pem.contents);
        }

        Ok(Self {
            header,
            report,
            signature: SignatureData {
                signature,
                attestation_key,
                qe_report,
                qe_report_signature,
                qe_auth_data,
                pck_certificates,
            },
            signed: signed.to_vec(),
        })
    }
}

impl EnclaveReport {
    fn parse(report: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader { bytes: report };
        let what = "enclave report";
        let cpu_svn = reader.array(what)?;
        let misc_select = reader.array(what)?;
        reader.take(28, what)?;
        let attributes = reader.array(what)?;
        let mr_enclave = reader.array(what)?;
        reader.take(32, what)?;
        let mr_signer = reader.array(what)?;
        reader.take(96, what)?;
        let isv_prod_id = reader.u16(what)?;
        let isv_svn = reader.u16(what)?;
        reader.take(60, what)?;
        Ok(Self {
            cpu_svn,
            misc_select,
            attributes,
            mr_enclave,
            mr_signer,
            isv_prod_id,
            isv_svn,
            report_data: reader.array(what)?,
            signed: report.to_vec(),
        })
    }
}

/// Bytes still to read. `what` names the part being read, for the error if it is cut short.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize, what: &'static str) -> Result<&'a [u8], Error> {
        let (taken, rest) = self
            .bytes
            .split_at_checked(size)
            .ok_or(Error::Truncated(what))?;
        self.bytes = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], Error> {
        Ok(self.take(N, what)?.try_into().expect("N bytes were taken"))
    }

    fn u16(&mut self, what: &'static str) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    fn u32(&mut self, what: &'static str) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    /// Certification data: a type, a size and that many bytes. Only `expected` is accepted.
    fn certification_data(&mut self, expected: u16) -> Result<Reader<'a>, Error> {
        let kind = self.u16("certification data")?;
        if kind != expected {
            return Err(Error::UnsupportedCertificationData(kind));
        }
        let size = self.u32("certification data")? as usize;
        Ok(Reader {
            bytes: self.take(size, "certification data")?,
        })
    }
}
