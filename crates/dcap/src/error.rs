/// Why a quote was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("the quote ends before its {0}")]
    Truncated(&'static str),
    #[error("quote version {0} is not supported")]
    UnsupportedVersion(u16),
    #[error("TEE type {0:#x} is not supported")]
    UnsupportedTeeType(u32),
    #[error("attestation key type {0} is not supported")]
    UnsupportedKeyType(u16),
    #[error("certification data of type {0} is not supported")]
    UnsupportedCertificationData(u16),
    #[error("a certificate of the quote cannot be read: {0}")]
    Certificate(String),
    #[error("the quote has no certificate for the platform's key")]
    NoCertificates,
    #[error("the certificates do not end at Intel's root")]
    UntrustedRoot,
    #[error("the quote is not by Intel's quoting enclave")]
    UnsupportedQeVendor,
    #[error("the chain has more certificates than Intel issues")]
    TooManyCertificates,
    #[error("certificate {0} of the chain is not valid at that time")]
    CertificateNotValid(usize),
    #[error("certificate {0} of the chain is not issued by the next, a certificate authority")]
    CertificateIssuer(usize),
    #[error("the trust domain is not one to trust: {0}")]
    TdAttributes(&'static str),
    #[error("Intel revoked the platform or its quoting enclave")]
    TcbRevoked,
    #[error("certificate {0} of the chain is not signed by the next")]
    CertificateSignature(usize),
    #[error("the quoting enclave's report is not signed by the platform's key")]
    QeReportSignature,
    #[error("the quoting enclave's report is not for this attestation key")]
    QeReportData,
    #[error("the quote is not signed by the attestation key")]
    QuoteSignature,
    #[error("the platform's certificate does not say its {0}")]
    PckExtension(&'static str),
    #[error("Intel's collateral cannot be read: {0}")]
    Collateral(String),
    #[error("the collateral's certificate is not Intel's TCB signing certificate")]
    CollateralSigner,
    #[error("the collateral is not signed by its certificate")]
    CollateralSignature,
    #[error("the collateral's certificate was revoked")]
    CollateralSignerRevoked,
    #[error("the collateral is not current: it is not issued yet, or its next update is due")]
    CollateralNotCurrent,
    #[error("the TCB info is for another family of platforms")]
    TcbInfoPlatform,
    #[error("the platform is older than every level of the TCB info")]
    TcbLevelNotFound,
    #[error("the TDX module is not one the TCB info knows: {0}")]
    TdxModule(&'static str),
    #[error("a revocation list cannot be read: {0}")]
    Crl(String),
    #[error("the revocation list is not signed by the issuer of certificate {0} of the chain")]
    CrlSignature(usize),
    #[error("the revocation list for certificate {0} of the chain is not current")]
    CrlNotCurrent(usize),
    #[error("certificate {0} of the chain was revoked")]
    Revoked(usize),
    #[error("the quoting enclave is not the one Intel describes: {0}")]
    QeIdentity(&'static str),
}
