//! What carries commands to a TPM: a device of this machine or of another over SSH, the
//! reference simulator over TCP, and a recording.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};

use base64::prelude::*;
use teeware_test_support::RemoteProxy;

use crate::{ensure, Error, Result, Transport, TssClient};

/// A TPM device of this machine, such as `/dev/tpmrm0`: one write is a command, one read its
/// response.
///
/// Prefer `/dev/tpmrm0` to `/dev/tpm0`: the kernel's resource manager then frees what a
/// client left loaded when the device is closed.
pub struct DeviceTransport {
    device: File,
}

impl DeviceTransport {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let device = OpenOptions::new().read(true).write(true).open(path)?;
        Ok(Self { device })
    }
}

/// The kernel's resource manager, `/dev/tpmrm0`. Panics if it cannot be opened.
impl Default for DeviceTransport {
    fn default() -> Self {
        Self::open("/dev/tpmrm0").unwrap()
    }
}

impl Transport for DeviceTransport {
    fn send_command(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.device.write_all(command)?;
        // The largest response a TPM gives (TPM2_MAX_RESPONSE_SIZE).
        let mut response = vec![0; 4096];
        let length = self.device.read(&mut response)?;
        response.truncate(length);
        Ok(response)
    }
}

pub struct TcpTransport {
    stream: TcpStream,
}

impl TcpTransport {
    pub fn connect<A: ToSocketAddrs>(addr: A) -> Result<Self> {
        Self::reset_platform()?;

        let stream = TcpStream::connect(addr)?;
        Ok(Self { stream })
    }

    fn reset_platform() -> Result<()> {
        let mut platform_stream = TcpStream::connect("localhost:2322")?;

        // Power Off
        platform_stream.write_all(&[0x00, 0x00, 0x00, 0x02])?;
        platform_stream.flush()?;
        let mut response = [0u8; 4];
        platform_stream.read_exact(&mut response)?;

        // Power On
        platform_stream.write_all(&[0x00, 0x00, 0x00, 0x01])?;
        platform_stream.flush()?;
        let mut response = [0u8; 4];
        platform_stream.read_exact(&mut response)?;

        // NV On
        platform_stream.write_all(&[0x00, 0x00, 0x00, 0x0B])?;
        platform_stream.flush()?;
        platform_stream.read_exact(&mut response)?;

        drop(platform_stream);

        Ok(())
    }
}

impl Default for TcpTransport {
    fn default() -> Self {
        Self::connect("localhost:2321").unwrap()
    }
}

impl Transport for TcpTransport {
    fn send_command(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        // 1. Command type: TPM_SEND_COMMAND
        self.stream.write_all(&[0x00, 0x00, 0x00, 0x08])?; // TPM_SEND_COMMAND

        // 2. Locality
        self.stream.write_all(&[0x00])?; // Locality 0

        // 3. Length-prefixed TPM packet (big-endian length)
        let tpm_len = (command.len() as u32).to_be_bytes();
        self.stream.write_all(&tpm_len)?;

        // 4. TPM packet
        self.stream.write_all(command)?;
        self.stream.flush()?;

        // 5. Wait for the response
        #[allow(unused_assignments)]
        let mut response_len = 0;
        loop {
            let mut len_bytes = [0u8; 4];
            self.stream.read_exact(&mut len_bytes)?;
            response_len = u32::from_be_bytes(len_bytes);

            if response_len != 0 {
                break;
            }
        }

        // Read TPM response
        let mut tpm_response = vec![0u8; response_len as usize];
        self.stream.read_exact(&mut tpm_response)?;

        Ok(tpm_response)
    }
}

// Recording what a TPM answered, and answering from a recording. A transcript is text: a line
// `> <hex>` for each command and `< <hex>` for its response.

/// Passes commands to another transport and keeps every command and response.
pub struct Recorder<T> {
    inner: T,
    exchanges: Vec<(Vec<u8>, Vec<u8>)>,
}

impl<T: Transport> Recorder<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            exchanges: Vec::new(),
        }
    }

    /// What was exchanged so far, as a transcript.
    pub fn transcript(&self) -> String {
        let mut transcript = String::new();
        for (command, response) in &self.exchanges {
            transcript.push_str(&format!("> {}\n< {}\n", hex(command), hex(response)));
        }
        transcript
    }
}

impl<T: Transport> Transport for Recorder<T> {
    fn send_command(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        let response = self.inner.send_command(command)?;
        self.exchanges.push((command.to_vec(), response.clone()));
        Ok(response)
    }
}

/// Answers from a transcript. A command that is not the next one recorded is an error, so a
/// test that replays a transcript also checks every byte the client sends.
pub struct Replay {
    exchanges: VecDeque<(Vec<u8>, Vec<u8>)>,
}

impl Replay {
    pub fn new(transcript: &str) -> Result<Self> {
        let mut exchanges = VecDeque::new();
        let mut command = None;
        for line in transcript.lines().map(str::trim).filter(|l| !l.is_empty()) {
            match (line.split_at_checked(2), command.take()) {
                (Some(("> ", bytes)), None) => command = Some(unhex(bytes)?),
                (Some(("< ", bytes)), Some(command)) => {
                    exchanges.push_back((command, unhex(bytes)?))
                }
                _ => {
                    return Err(Error::Transport(format!(
                        "not a transcript line here: {line}"
                    )))
                }
            }
        }
        ensure!(
            command.is_none(),
            Transport,
            "the last command has no response"
        );
        Ok(Self { exchanges })
    }

    /// How many recorded exchanges have not been replayed.
    pub fn remaining(&self) -> usize {
        self.exchanges.len()
    }
}

impl Transport for Replay {
    fn send_command(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        let Some((expected, response)) = self.exchanges.pop_front() else {
            return Err(Error::Transport(format!(
                "a command past the end of the transcript: {}",
                hex(command)
            )));
        };
        ensure!(
            command == expected,
            Transport,
            "not the recorded command:\n  sent     {}\n  recorded {}",
            hex(command),
            hex(&expected)
        );
        Ok(response)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    ensure!(
        text.len() % 2 == 0,
        Transport,
        "an odd number of hex digits"
    );
    (0..text.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(text.get(i..i + 2).unwrap_or("?"), 16).map_err(Error::transport)
        })
        .collect()
}

/// The TPM device of another machine, `/dev/tpmrm0`, over SSH: `ssh <host>` must log in
/// without asking anything, as a user who can `sudo` without a password.
pub struct SshTransport {
    shell: RemoteProxy,
}

impl SshTransport {
    pub fn connect(host: &str) -> Result<Self> {
        let shell = RemoteProxy::new(host)?;
        // One handle for the whole session: a key loaded by one command is there for the next,
        // and the kernel frees what is left when the session ends.
        let opened = shell.execute_command("exec 3<>/dev/tpmrm0 && echo opened")?;
        ensure!(
            opened == "opened",
            Transport,
            "cannot open /dev/tpmrm0 on {host}"
        );
        Ok(Self { shell })
    }
}

impl Transport for SshTransport {
    fn send_command(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        // One write is a command, one read its response: `dd` does each in one piece.
        let response = self.shell.execute_command(&format!(
            "echo {} | base64 -d | dd bs=4096 iflag=fullblock status=none >&3; \
             dd bs=4096 count=1 status=none <&3 | base64 -w 0; echo",
            BASE64_STANDARD.encode(command)
        ))?;
        let response = BASE64_STANDARD
            .decode(response.trim())
            .map_err(Error::transport)?;
        ensure!(
            !response.is_empty(),
            Transport,
            "the remote TPM did not answer"
        );
        Ok(response)
    }
}

/// The TPM of a test: a real one that is recorded, or the recording.
pub enum Fixture {
    Replay(Replay),
    Record(Recorder<SshTransport>, PathBuf),
}

/// A client for the test it is called in: see [`new_test_tss_client`]. Its fixture is the
/// folder `testdata/<the platform>/<the test's name>` of the crate the test is in.
#[macro_export]
macro_rules! new_test_tss_client {
    () => {
        $crate::new_test_tss_client(&$crate::testdata_dir!())
    };
}

/// A client for a test whose fixture is the folder `dir`.
///
/// With `TEEWARE_TEE=user@host` its TPM is that machine's, over SSH, and what it answered is
/// written to `tpm.txt` in `dir` when the client is dropped. Without it the client replays
/// that file, and must send exactly the commands that were recorded.
pub fn new_test_tss_client(dir: &str) -> Result<TssClient<Fixture>> {
    let transcript = Path::new(dir).join("tpm.txt");
    Ok(TssClient::new(match teeware_test_support::test_tee() {
        Some(host) => Fixture::Record(Recorder::new(SshTransport::connect(&host)?), transcript),
        None => Fixture::Replay(Replay::new(&std::fs::read_to_string(transcript)?)?),
    }))
}

impl Transport for Fixture {
    fn send_command(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Replay(replay) => replay.send_command(command),
            Self::Record(recorder, _) => recorder.send_command(command),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // A test that panicked records nothing, and is not blamed twice.
        if std::thread::panicking() {
            return;
        }
        match self {
            Self::Replay(replay) => {
                assert_eq!(replay.remaining(), 0, "the fixture has more commands")
            }
            Self::Record(recorder, transcript) => {
                std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
                std::fs::write(transcript, recorder.transcript()).unwrap();
            }
        }
    }
}
