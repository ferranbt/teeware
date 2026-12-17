use crate::primitives::{
    self, AuthCommand, CapabilitiesResponse, CreatePrimaryParameters, Empty,
    NvDefineSpaceParameters, NvPublic, NvReadParameters, NvReadPublicResponse, NvWriteParameters,
    PcrReadResponse, Quote, QuoteParameters, ResponseHeader, Scheme, SensitiveCreate, TaggedDigest,
};
use crate::{ensure, Error, PcrSelection, Result};
use teeware_tss_serde::{Tpm2b, Tpm2bOf, TssDeserialize, TssReader, TssSerialize};

/// A trait for abstracting the underlying transport mechanism used to communicate with a TPM.
///
/// This trait allows the TSS client to work with different transport implementations
/// (e.g., TCP, USB, SPI) without being tightly coupled to any specific transport method.
pub trait Transport {
    /// Sends one command and returns the TPM's whole response, header included, whatever its
    /// response code. An error is a failure to exchange them at all.
    fn send_command(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}

/// A TSS (TPM Software Stack) client for communicating with Trusted Platform Modules (TPMs).
///
/// The `TssClient` provides a high-level interface for TPM operations, handling command
/// serialization, transport communication, and response deserialization. It is generic
/// over the transport mechanism, allowing it to work with different communication channels.
///
/// # Type Parameters
///
/// * `T` - The transport type that implements the [`Transport`] trait
///
/// # Examples
///
/// ```no_run
/// use teeware_tss_client::{DeviceTransport, TssClient};
///
/// let mut client = TssClient::new(DeviceTransport::default());
/// ```
pub struct TssClient<T> {
    transport: T,
}

impl<T> TssClient<T>
where
    T: Transport,
{
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// The transport, back: a [`crate::Recorder`]'s transcript, for one.
    pub fn into_transport(self) -> T {
        self.transport
    }

    pub fn startup(&mut self, startup_type: u16) -> Result<()> {
        let command = primitives::StartupCommand { startup_type };
        let _ = self.run_command::<Empty>(primitives::commands::STARTUP, command)?;
        Ok(())
    }

    pub fn get_capabilities(
        &mut self,
        capability: u32,
        property: u32,
        property_count: u32,
    ) -> Result<CapabilitiesResponse> {
        let result: CapabilitiesResponse = self.run_command(
            primitives::commands::GET_CAPABILITY,
            primitives::GetCapabilityCommand {
                capability,
                property,
                property_count,
            },
        )?;
        Ok(result)
    }

    /// The values of `pcrs` in the bank of `algorithm`, by ascending index.
    pub fn pcr_read(&mut self, algorithm: u16, pcrs: &[u32]) -> Result<Vec<(u32, Vec<u8>)>> {
        let mut values = Vec::new();
        let mut remaining: Vec<u32> = pcrs.to_vec();
        remaining.sort_unstable();
        remaining.dedup();

        // A TPM answers with as many as fit in one response, at least one.
        while !remaining.is_empty() {
            let response: PcrReadResponse = self.run_command(
                primitives::commands::READ_PCR,
                vec![PcrSelection::new(algorithm, &remaining)?],
            )?;
            let read: Vec<u32> = response
                .selection
                .into_iter()
                .flat_map(|selection| selection.pcrs)
                .collect();
            ensure!(
                response.digests.len() == read.len() && !read.is_empty(),
                Decode,
                "the TPM read none of PCRs {remaining:?}"
            );
            for (pcr, digest) in read.into_iter().zip(response.digests) {
                values.push((pcr, digest.0));
                remaining.retain(|other| *other != pcr);
            }
        }
        values.sort();
        Ok(values)
    }

    /// Extends `pcr` in the bank of `algorithm` with `digest`.
    pub fn pcr_extend(&mut self, pcr: u32, algorithm: u16, digest: &[u8]) -> Result<()> {
        let digests = vec![TaggedDigest {
            algorithm,
            digest: digest.to_vec(),
        }];
        let _: (_, Empty) =
            self.run_authorized(primitives::commands::PCR_EXTEND, &[pcr], 1, digests, 0)?;
        Ok(())
    }

    /// Sets `pcr` back to zeros, in every bank. Only the PCRs a TPM lets its user reset can
    /// be: 16 and 23 on a PC, which are for debugging and for applications.
    pub fn pcr_reset(&mut self, pcr: u32) -> Result<()> {
        let _: (_, Empty) =
            self.run_authorized(primitives::commands::PCR_RESET, &[pcr], 1, (), 0)?;
        Ok(())
    }

    /// What an NV index is: its size and attributes.
    pub fn nv_read_public(&mut self, index: u32) -> Result<NvPublic> {
        let response: NvReadPublicResponse =
            self.run_command(primitives::commands::NV_READ_PUBLIC, index)?;
        Ok(response.public.0)
    }

    /// The whole contents of an NV index, authorized by `auth_handle` with an empty password:
    /// the index itself, or a hierarchy such as [`primitives::handles::OWNER`].
    pub fn nv_read(&mut self, auth_handle: u32, index: u32) -> Result<Vec<u8>> {
        /// No TPM's limit for one read is below this (`TPM_PT_NV_BUFFER_MAX`).
        const CHUNK: usize = 512;
        let size = self.nv_read_public(index)?.data_size as usize;
        let mut data = Vec::with_capacity(size);
        while data.len() < size {
            let parameters = NvReadParameters {
                size: (size - data.len()).min(CHUNK) as u16,
                offset: data.len() as u16,
            };
            let (_, chunk): (_, Tpm2b) = self.run_authorized(
                primitives::commands::NV_READ,
                &[auth_handle, index],
                1,
                parameters,
                0,
            )?;
            ensure!(
                !chunk.0.is_empty(),
                Decode,
                "the TPM read nothing of NV index {index:#x}"
            );
            data.extend_from_slice(&chunk.0);
        }
        Ok(data)
    }

    /// Makes the NV index that `public` describes, in the owner's name, with an empty password.
    /// It stays until [`Self::nv_undefine_space`].
    pub fn nv_define_space(&mut self, public: NvPublic) -> Result<()> {
        let parameters = NvDefineSpaceParameters {
            auth: Tpm2b::default(),
            public: Tpm2bOf(public),
        };
        let _: (_, Empty) = self.run_authorized(
            primitives::commands::NV_DEFINE_SPACE,
            &[primitives::handles::OWNER],
            1,
            parameters,
            0,
        )?;
        Ok(())
    }

    /// Writes `data` at the start of an NV index, authorized as in [`Self::nv_read`].
    pub fn nv_write(&mut self, auth_handle: u32, index: u32, data: &[u8]) -> Result<()> {
        /// No TPM's limit for one write is below this (`TPM_PT_NV_BUFFER_MAX`).
        const CHUNK: usize = 512;
        for (i, chunk) in data.chunks(CHUNK).enumerate() {
            let parameters = NvWriteParameters {
                data: chunk.into(),
                offset: (i * CHUNK) as u16,
            };
            let _: (_, Empty) = self.run_authorized(
                primitives::commands::NV_WRITE,
                &[auth_handle, index],
                1,
                parameters,
                0,
            )?;
        }
        Ok(())
    }

    /// Removes an NV index that [`Self::nv_define_space`] made.
    pub fn nv_undefine_space(&mut self, index: u32) -> Result<()> {
        let _: (_, Empty) = self.run_authorized(
            primitives::commands::NV_UNDEFINE_SPACE,
            &[primitives::handles::OWNER, index],
            1,
            (),
            0,
        )?;
        Ok(())
    }

    /// Creates the primary key that `template` (a `TPMT_PUBLIC`, encoded: see
    /// [`primitives::Public`]) describes under `hierarchy`, and loads it. The same template
    /// gives the same key every time. Flush the handle with [`Self::flush_context`] when done.
    pub fn create_primary(&mut self, hierarchy: u32, template: &[u8]) -> Result<PrimaryKey> {
        let parameters = CreatePrimaryParameters {
            // No password, no data.
            sensitive: Tpm2bOf(SensitiveCreate::default()),
            public: template.into(),
            outside_info: Tpm2b::default(),
            creation_pcr: Vec::new(),
        };
        // The key's public area is the first of what the TPM answers.
        let (handles, public): (_, Tpm2b) = self.run_authorized(
            primitives::commands::CREATE_PRIMARY,
            &[hierarchy],
            1,
            parameters,
            1,
        )?;
        Ok(PrimaryKey {
            handle: handles[0],
            public: public.0,
        })
    }

    /// The public area (`TPMT_PUBLIC`) of the key at `handle`: one that is loaded, or one the
    /// TPM keeps.
    pub fn read_public(&mut self, handle: u32) -> Result<Vec<u8>> {
        let response: primitives::ReadPublicResponse =
            self.run_command(primitives::commands::READ_PUBLIC, handle)?;
        Ok(response.public.0)
    }

    /// A quote of `pcrs` in the bank of `algorithm`, signed by the loaded key `key` with its own
    /// scheme. `qualifying_data` comes back in the quote as its extra data: a nonce, or the
    /// hash of what the quote is for.
    pub fn quote(
        &mut self,
        key: u32,
        qualifying_data: &[u8],
        algorithm: u16,
        pcrs: &[u32],
    ) -> Result<Quote> {
        let parameters = QuoteParameters {
            qualifying_data: qualifying_data.into(),
            scheme: Scheme::Null,
            pcrs: vec![PcrSelection::new(algorithm, pcrs)?],
        };
        let (_, quote) =
            self.run_authorized(primitives::commands::QUOTE, &[key], 1, parameters, 0)?;
        Ok(quote)
    }

    /// Unloads a key or session.
    pub fn flush_context(&mut self, handle: u32) -> Result<()> {
        let _ = self.run_command::<Empty>(primitives::commands::FLUSH_CONTEXT, handle)?;
        Ok(())
    }

    /// Clears the count of failed authorizations, with the lockout hierarchy's empty password.
    ///
    /// A TPM adds one to that count each time it starts without having been shut down, and
    /// past its limit refuses every key that is protected against guessing.
    pub fn dictionary_attack_lock_reset(&mut self) -> Result<()> {
        let lockout = primitives::handles::LOCKOUT;
        let _: (_, Empty) = self.run_authorized(
            primitives::commands::DICTIONARY_ATTACK_LOCK_RESET,
            &[lockout],
            1,
            (),
            0,
        )?;
        Ok(())
    }

    pub fn run_command<TS: TssDeserialize>(
        &mut self,
        command_code: u32,
        command_body: impl TssSerialize,
    ) -> Result<TS> {
        let body = command_body.to_tss_bytes();
        let response = self.transmit(primitives::tags::NO_SESSIONS, command_code, &body)?;
        let result = TS::from_tss_bytes(&response)?;
        Ok(result)
    }

    /// A command with handles, the first `authorized` of them each authorized by an empty
    /// password. Returns the response's handles (`response_handles` of them) and parameters.
    pub fn run_authorized<TS: TssDeserialize>(
        &mut self,
        command_code: u32,
        handles: &[u32],
        authorized: usize,
        parameters: impl TssSerialize,
        response_handles: usize,
    ) -> Result<(Vec<u32>, TS)> {
        // The handles, the sessions with the size they take, and the parameters.
        let mut body: Vec<u8> = handles.iter().flat_map(u32::to_tss_bytes).collect();
        let sessions: Vec<u8> = (0..authorized)
            .flat_map(|_| AuthCommand::empty_password().to_tss_bytes())
            .collect();
        body.extend_from_slice(&(sessions.len() as u32).to_tss_bytes());
        body.extend_from_slice(&sessions);
        body.extend_from_slice(&parameters.to_tss_bytes());

        let response = self.transmit(primitives::tags::SESSIONS, command_code, &body)?;
        let mut reader = TssReader::new(&response);
        let mut handles = Vec::new();
        for _ in 0..response_handles {
            handles.push(u32::from_tss_reader(&mut reader)?);
        }
        // The parameters, after their size. The sessions' answers follow.
        let size = u32::from_tss_reader(&mut reader)? as usize;
        Ok((handles, TS::from_tss_bytes(&reader.read_bytes(size)?)?))
    }

    /// Sends a command and returns what follows the header of a successful response.
    fn transmit(&mut self, tag: u16, command_code: u32, body: &[u8]) -> Result<Vec<u8>> {
        let header = primitives::CommandHeader {
            tag,
            command_code,
            length: 10 + body.len() as u32,
        };
        let input = [header.to_tss_bytes().as_slice(), body].concat();

        // TPM_RC_RETRY: the TPM could not start the command now, and wants it sent again.
        const RETRY: u32 = 0x922;
        let mut tries = 0;
        let (header, response) = loop {
            let response = self.transport.send_command(&input)?;
            let header = ResponseHeader::from_tss_bytes(&response)?;
            tries += 1;
            if header.response_code != RETRY || tries == 20 {
                break (header, response);
            }
            std::thread::sleep(std::time::Duration::from_millis(10 * tries));
        };
        if header.response_code != 0 {
            return Err(Error::Tpm(header.response_code));
        }
        Ok(response[10..].to_vec())
    }
}

/// A key in the TPM: one that [`TssClient::create_primary`] loaded, or one the TPM keeps.
#[derive(Debug, Clone)]
pub struct PrimaryKey {
    pub handle: u32,
    /// Its public area (`TPMT_PUBLIC`).
    pub public: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::{algorithms, handles, Public, Symmetric};
    use crate::{new_test_tss_client, Attest, Capabilities, Signature};

    // These run on the vTPM of a Confidential VM on Google Cloud: see the README.

    fn sha256(data: &[u8]) -> Vec<u8> {
        ring::digest::digest(&ring::digest::SHA256, data)
            .as_ref()
            .to_vec()
    }

    #[test]
    fn the_family_is_2_0() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        let family = client.get_capabilities(
            primitives::capabilities::TPM_PROPERTIES,
            primitives::properties::FAMILY_INDICATOR,
            1,
        )?;
        let Capabilities::TaggedProperties(properties) = family.capabilities else {
            eyre::bail!("not tagged properties");
        };
        assert_eq!(properties[0].value.to_be_bytes(), *b"2.0\0");
        Ok(())
    }

    #[test]
    fn a_response_code_is_an_error() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        // A TPM that is running was already started. TPM_RC_INITIALIZE.
        let error = client.startup(primitives::startup_type::CLEAR).unwrap_err();
        assert_eq!(error, Error::Tpm(0x100));
        Ok(())
    }

    #[test]
    fn pcrs_are_read() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        // Whatever the order asked, by ascending index.
        let pcrs = client.pcr_read(algorithms::SHA256, &[7, 0, 14])?;
        let indices: Vec<u32> = pcrs.iter().map(|(pcr, _)| *pcr).collect();
        assert_eq!(indices, [0, 7, 14]);
        assert!(pcrs.iter().all(|(_, value)| value.len() == 32));
        // A machine that booted measured its firmware.
        assert_ne!(pcrs[0].1, [0; 32]);
        Ok(())
    }

    #[test]
    fn a_pcr_is_extended() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        // PCR 23 is for applications, and no other test reads it.
        let before = client.pcr_read(algorithms::SHA256, &[23])?.remove(0).1;
        let event = [0x11; 32];
        client.pcr_extend(23, algorithms::SHA256, &event)?;
        let after = client.pcr_read(algorithms::SHA256, &[23])?.remove(0).1;
        assert_eq!(after, sha256(&[before, event.to_vec()].concat()));
        Ok(())
    }

    #[test]
    fn a_pcr_is_reset() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        // PCR 16 is for debugging, and no other test touches it.
        client.pcr_extend(16, algorithms::SHA256, &[0x11; 32])?;
        client.pcr_reset(16)?;
        let value = client.pcr_read(algorithms::SHA256, &[16])?.remove(0).1;
        assert_eq!(value, [0; 32]);
        // A PCR of the boot cannot be reset.
        assert!(client.pcr_reset(0).is_err());
        Ok(())
    }

    #[test]
    fn an_nv_index_is_read() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        // An index every VM of the platform has: on Azure the certificate of its attestation
        // key, on Compute Engine the template of the RSA one.
        let index = match teeware_test_support::test_platform().starts_with("azure") {
            true => 0x01c1_01d0,
            false => 0x01c1_0001,
        };
        let public = client.nv_read_public(index)?;
        assert_eq!(public.index, index);
        let data = client.nv_read(handles::OWNER, index)?;
        assert_eq!(data.len(), public.data_size as usize);
        Ok(())
    }

    /// A restricted RSA 2048 signing key (RSASSA with SHA-256): what an attestation key is.
    fn signing_key_template() -> Vec<u8> {
        Public::Rsa {
            name_algorithm: algorithms::SHA256,
            // fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, restricted, sign.
            attributes: 0x0005_0072,
            auth_policy: Tpm2b::default(),
            symmetric: Symmetric::Null,
            scheme: Scheme::Rsassa(algorithms::SHA256),
            key_bits: 2048,
            exponent: 0,
            modulus: Tpm2b::default(),
        }
        .to_tss_bytes()
    }

    #[test]
    fn a_key_quotes_pcrs() -> eyre::Result<()> {
        let mut client = new_test_tss_client!()?;
        let (nonce, pcrs) = ([0x42; 32], [0, 7]);
        let key = client.create_primary(handles::ENDORSEMENT, &signing_key_template())?;
        assert_eq!(key.public[..2], algorithms::RSA.to_be_bytes());
        let values = client.pcr_read(algorithms::SHA256, &pcrs)?;
        let quote = client.quote(key.handle, &nonce, algorithms::SHA256, &pcrs)?;

        // The quote is for the nonce and of those PCRs: its digest is the hash of their
        // values, one after the other.
        let attest = Attest::parse(&quote.attest)?;
        assert_eq!(attest.extra_data.0, nonce);
        assert_eq!(attest.pcr_selections.len(), 1);
        assert_eq!(attest.pcr_selections[0].algorithm, algorithms::SHA256);
        assert_eq!(attest.pcr_selections[0].pcrs, pcrs);
        let values: Vec<u8> = values.into_iter().flat_map(|(_, value)| value).collect();
        assert_eq!(attest.pcr_digest.0, sha256(&values));

        // Signed as the key's scheme says, with a signature the size of the key.
        let Signature::Rsassa { hash, signature } = Signature::parse(&quote.signature)? else {
            eyre::bail!("not an RSASSA signature");
        };
        assert_eq!(hash, algorithms::SHA256);
        assert_eq!(signature.0.len(), 256);

        // A flushed key is gone: its handle is refused, by the TPM or by the kernel before it.
        client.flush_context(key.handle)?;
        let flushed = client.quote(key.handle, &nonce, algorithms::SHA256, &pcrs);
        assert!(flushed.is_err());
        Ok(())
    }

    #[test]
    fn the_lockout_is_reset() -> eyre::Result<()> {
        Ok(new_test_tss_client!()?.dictionary_attack_lock_reset()?)
    }
}
