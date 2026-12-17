//! Attestation documents of AWS's NitroTPM.
//!
//! An EC2 instance with a NitroTPM can ask the hypervisor for a document of its PCRs, which
//! AWS signs: what the instance booted, without trusting who runs it. It is AWS's word, not
//! that of the maker of the processor.
//!
//! ```no_run
//! use teeware_nitro::{attest, Document};
//! use teeware_tss_client::{DeviceTransport, TssClient};
//!
//! // On the instance, for the nonce of who asks.
//! # let nonce = [0; 32];
//! let mut client = TssClient::new(DeviceTransport::default());
//! let document = attest(&mut client, &nonce, None)?;
//!
//! // Where it is verified.
//! let document = Document::parse(&document)?;
//! document.verify(&nonce, std::time::SystemTime::now())?;
//! // The rest is the verifier's to judge: `document.pcrs`, `document.user_data`.
//! # Ok::<(), teeware_nitro::Error>(())
//! ```

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use coset::{iana, Algorithm};
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
use serde_bytes::ByteBuf;
use teeware_tss_client::{algorithms, NvPublic, Transport, TssClient};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

mod types;
pub use types::{Digest, Document};
use types::{Request, Response};

/// AWS's root for what Nitro signs (`aws.nitro-enclaves`), DER.
pub const ROOT: &[u8] = include_bytes!("fixtures/root_g1.der");

/// Why a document was not given, not read, or does not verify.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Tpm(#[from] teeware_tss_client::Error),
    #[error("the request cannot be written: {0}")]
    Request(String),
    #[error("the Nitro Secure Module answered {0}")]
    Refused(String),
    #[error("not an attestation document: {0}")]
    NotADocument(String),
    #[error("certificate {0} of the chain is not one")]
    NotACertificate(usize),
    #[error("the root is not AWS's")]
    UnknownRoot,
    #[error("certificate {0} of the chain is not valid at that time")]
    NotValid(usize),
    #[error("certificate {0} of the chain is not signed by the next")]
    NotIssued(usize),
    #[error("the document is not signed by its certificate's key")]
    NotSigned,
    #[error("the document is for another nonce")]
    Nonce,
}

/// Asks the instance's NitroTPM for a document with `nonce`, and `user_data` if there is
/// any: 1024 bytes at most of each. For [`Document::parse`].
pub fn attest<T: Transport>(
    client: &mut TssClient<T>,
    nonce: &[u8],
    user_data: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let request = Request::Attestation {
        user_data: user_data.map(ByteBuf::from),
        nonce: Some(ByteBuf::from(nonce)),
        public_key: None,
    };
    let mut message = Vec::new();
    ciborium::into_writer(&request, &mut message)
        .map_err(|error| Error::Request(error.to_string()))?;

    // The request and its answer go through an NV index, made for them.
    let size = 5 * 1024 + nonce.len() + user_data.map_or(0, <[u8]>::len);
    let index = define(client, size as u16)?;
    let answer = exchange(client, index, &message);
    client.nv_undefine_space(index)?;

    match ciborium::from_reader(&answer?[..]) {
        Ok(Response::Attestation { document }) => Ok(document.into_vec()),
        Ok(Response::Error(error)) => Err(Error::Refused(error)),
        Err(error) => Err(Error::NotADocument(error.to_string())),
    }
}

/// An NV index of `size` bytes: the first that is free of those an owner may define.
fn define<T: Transport>(client: &mut TssClient<T>, size: u16) -> teeware_tss_client::Result<u32> {
    /// `TPM_RC_NV_DEFINED`: there is one already.
    const DEFINED: teeware_tss_client::Error = teeware_tss_client::Error::Tpm(0x14c);
    let mut index = 0x0180_0000;
    loop {
        let defined = client.nv_define_space(NvPublic {
            index,
            name_algorithm: algorithms::SHA256,
            // AUTHREAD, AUTHWRITE: the index's own (empty) password reads and writes it.
            attributes: 0x0004_0004,
            auth_policy: Default::default(),
            data_size: size,
        });
        match defined {
            Err(error) if error == DEFINED && index < 0x01bf_ffff => index += 1,
            other => return other.map(|()| index),
        }
    }
}

/// Has the Nitro Secure Module answer `message`, in the NV index `index`.
fn exchange<T: Transport>(
    client: &mut TssClient<T>,
    index: u32,
    message: &[u8],
) -> teeware_tss_client::Result<Vec<u8>> {
    /// AWS's own command (`TPM2_VENDOR_AWS_NSM_REQUEST`): it replaces what is in the index
    /// with the answer.
    const NSM_REQUEST: u32 = 0x2000_0001;
    client.nv_write(index, index, message)?;
    let _: (_, teeware_tss_client::Empty) =
        client.run_authorized(NSM_REQUEST, &[index, index], 1, (), 0)?;
    client.nv_read(index, index)
}

impl Document {
    /// Its certificates, from the one whose key signed it up to the root.
    fn chain(&self) -> Result<Vec<X509Certificate<'_>>, Error> {
        std::iter::once(&self.certificate)
            .chain(self.cabundle.iter().rev())
            .enumerate()
            .map(|(i, der)| match X509Certificate::from_der(der) {
                Ok((_, certificate)) => Ok(certificate),
                Err(_) => Err(Error::NotACertificate(i)),
            })
            .collect()
    }

    /// When it stops verifying, as the first of its certificates does: AWS gives the one
    /// that signs about three hours.
    pub fn expires(&self) -> Result<SystemTime, Error> {
        let chain = self.chain()?;
        let ends = chain.iter().map(|c| c.validity().not_after.timestamp());
        Ok(UNIX_EPOCH + Duration::from_secs(ends.min().unwrap_or(0).max(0) as u64))
    }

    /// Checks that AWS signed this document, at the time `now`, and that it was made for
    /// `nonce`.
    ///
    /// What the PCRs are to be is for the caller to judge.
    pub fn verify(&self, nonce: &[u8], now: SystemTime) -> Result<(), Error> {
        if self.cabundle.first().map(|root| &root[..]) != Some(ROOT) {
            return Err(Error::UnknownRoot);
        }
        let chain = self.chain()?;
        let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        for (i, certificate) in chain.iter().enumerate() {
            let now = ASN1Time::from_timestamp(since.as_secs() as i64);
            if !now.is_ok_and(|now| certificate.validity().is_valid_at(now)) {
                return Err(Error::NotValid(i));
            }
            // The last one, the root, signs itself.
            let issuer = chain.get(i + 1).unwrap_or(certificate);
            let signed = certificate.verify_signature(Some(issuer.public_key()));
            if certificate.issuer().as_raw() != issuer.subject().as_raw()
                || !issuer.is_ca()
                || signed.is_err()
            {
                return Err(Error::NotIssued(i));
            }
        }

        // ECDSA on P-384 with SHA-384 (ES384), which is all that AWS signs with.
        if self.signed.protected.header.alg != Some(Algorithm::Assigned(iana::Algorithm::ES384)) {
            return Err(Error::NotSigned);
        }
        let key = &chain[0].public_key().subject_public_key.data;
        let key = UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, key);
        self.signed
            .verify_signature(&[], |signature, signed| key.verify(signed, signature))
            .map_err(|_| Error::NotSigned)?;

        if self.nonce.as_ref().map(|nonce| &nonce[..]) != Some(nonce) {
            return Err(Error::Nonce);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_test_support::{test_now, testdata_dir};
    use teeware_tss_client::new_test_tss_client;

    // This runs on an EC2 instance with a NitroTPM: see the README.

    #[test]
    fn a_document_verifies() -> eyre::Result<()> {
        let dir = testdata_dir!("aws-sev-snp");
        let mut client = new_test_tss_client(&dir)?;
        let pcrs = client.pcr_read(algorithms::SHA384, &[0, 4, 7])?;
        let bytes = attest(&mut client, b"a nonce", Some(b"some data"))?;
        let now = test_now(&dir)?;
        let document = Document::parse(&bytes)?;
        document.verify(b"a nonce", now)?;

        // It is of this TPM, and says what it was asked to.
        for (pcr, value) in pcrs {
            assert_eq!(document.pcrs[&pcr], value, "PCR {pcr}");
        }
        assert_eq!(document.user_data, Some(ByteBuf::from(*b"some data")));

        // Good until it expires, and not after.
        let expires = document.expires()?;
        document.verify(b"a nonce", expires)?;
        let refused = document.verify(b"a nonce", expires + Duration::from_secs(1));
        assert!(matches!(refused, Err(Error::NotValid(_))));
        // Not for another nonce.
        assert!(matches!(
            document.verify(b"another", now),
            Err(Error::Nonce)
        ));
        // Not up to another root, nor with a link of the chain missing.
        let mut other = document.clone();
        other.cabundle[0] = other.cabundle[1].clone();
        assert!(matches!(
            other.verify(b"a nonce", now),
            Err(Error::UnknownRoot)
        ));
        let mut other = document.clone();
        other.cabundle.pop();
        assert!(matches!(
            other.verify(b"a nonce", now),
            Err(Error::NotIssued(0))
        ));
        // Not a document that says something else.
        let mut other = bytes.clone();
        let at = bytes
            .windows(9)
            .position(|window| window == b"some data")
            .unwrap();
        other[at] ^= 1;
        assert!(matches!(
            Document::parse(&other)?.verify(b"a nonce", now),
            Err(Error::NotSigned)
        ));
        Ok(())
    }
}
