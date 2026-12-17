//! Was a certificate of the quote revoked: the lists Intel publishes of those it took back
//! (CRLs).

use std::time::{SystemTime, UNIX_EPOCH};

use x509_parser::prelude::{CertificateRevocationList, FromDer, X509Certificate};

use crate::{Error, Quote};

/// Which of Intel's authorities issued a platform's certificate: each has a revocation list
/// of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PckCa {
    Platform,
    Processor,
}

impl Quote {
    /// The authority that issued the platform's certificate: whose revocation list
    /// [`Quote::verify_not_revoked`] needs.
    pub fn pck_ca(&self) -> Result<PckCa, Error> {
        let issuer = self
            .signature
            .pck_certificates
            .get(1)
            .ok_or(Error::NoCertificates)?;
        let (_, issuer) = X509Certificate::from_der(issuer)
            .map_err(|error| Error::Certificate(error.to_string()))?;
        let mut names = issuer.subject().iter_common_name();
        match names.next().and_then(|name| name.as_str().ok()) {
            Some("Intel SGX PCK Platform CA") => Ok(PckCa::Platform),
            Some("Intel SGX PCK Processor CA") => Ok(PckCa::Processor),
            _ => Err(Error::Certificate(
                "the platform's certificate is from an unknown authority".into(),
            )),
        }
    }

    /// Checks that Intel took back neither the platform's certificate nor its issuer's. For a
    /// quote that passed [`Quote::verify_signature`], which is what says the certificates
    /// are Intel's.
    ///
    /// `pck_crl` is the revocation list of the authority that issued the platform's
    /// certificate ([`Quote::pck_ca`]), and `root_crl` that of Intel's root, both DER. Each
    /// must be signed by the certificate above the one it is checked for, and be current at
    /// `now`: issued, and its next update not yet due.
    pub fn verify_not_revoked(
        &self,
        pck_crl: &[u8],
        root_crl: &[u8],
        now: SystemTime,
    ) -> Result<(), Error> {
        let certificates = &self.signature.pck_certificates;
        for (i, crl) in [pck_crl, root_crl].into_iter().enumerate() {
            let issuer = certificates.get(i + 1).ok_or(Error::NoCertificates)?;
            let (_, certificate) = X509Certificate::from_der(&certificates[i])
                .map_err(|error| Error::Certificate(error.to_string()))?;
            if revoked(crl, issuer, certificate.raw_serial(), now, i)? {
                return Err(Error::Revoked(i));
            }
        }
        Ok(())
    }
}

/// Whether `crl`, which must be signed by `issuer` and current at `now`, lists the
/// certificate with the serial number `serial`. `index` is that certificate's place in the
/// chain, for errors.
pub(crate) fn revoked(
    crl: &[u8],
    issuer: &[u8],
    serial: &[u8],
    now: SystemTime,
    index: usize,
) -> Result<bool, Error> {
    let (_, crl) =
        CertificateRevocationList::from_der(crl).map_err(|error| Error::Crl(error.to_string()))?;
    let (_, issuer) =
        X509Certificate::from_der(issuer).map_err(|error| Error::Certificate(error.to_string()))?;
    crate::verify::verify_der(
        &issuer.public_key().subject_public_key.data,
        crl.tbs_cert_list.as_ref(),
        &crl.signature_value.data,
    )
    .map_err(|()| Error::CrlSignature(index))?;

    let now = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64);
    // A list that does not say when the next is due cannot be told from a stale one.
    let next_update = crl.next_update().ok_or(Error::CrlNotCurrent(index))?;
    if now < crl.last_update().timestamp() || now > next_update.timestamp() {
        return Err(Error::CrlNotCurrent(index));
    }
    let listed = crl
        .iter_revoked_certificates()
        .any(|revoked| revoked.raw_serial() == serial);
    Ok(listed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate the list names is revoked: the list's own first entry.
    #[test]
    fn a_listed_certificate_is_revoked() -> eyre::Result<()> {
        let dir = teeware_test_support::testdata_dir!();
        let quote = teeware_tsm_configfs::new_test_tsm_client(&dir)?.get_report([0x42; 64])?;
        let quote = Quote::parse(&quote)?;
        let issuer = &quote.signature.pck_certificates[1];
        let ca = match quote.pck_ca()? {
            crate::PckCa::Platform => teeware_pcs_client::CaType::Platform,
            crate::PckCa::Processor => teeware_pcs_client::CaType::Processor,
        };
        let client =
            teeware_pcs_client::PCSClient::new(teeware_test_support::new_test_http_client(&dir));
        let pck_crl = tokio::runtime::Runtime::new()?.block_on(client.get_pck_clr(ca))?;
        let now = teeware_test_support::test_now(&dir)?;

        let (_, crl) = CertificateRevocationList::from_der(&pck_crl).unwrap();
        let listed = crl.iter_revoked_certificates().next().unwrap().raw_serial();
        assert!(revoked(&pck_crl, issuer, listed, now, 0)?);
        assert!(!revoked(&pck_crl, issuer, &[1, 2, 3], now, 0)?);
        Ok(())
    }
}
