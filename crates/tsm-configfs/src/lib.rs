//! Simple TSM ConfigFS interface
//!
//! ```no_run
//! use teeware_tsm_configfs::TsmClient;
//!
//! let tsm = TsmClient::new().unwrap();
//! let report = tsm.get_report([0; 64]).unwrap();
//! println!("Report: {} bytes", report.len());
//! ```

use rand::Rng;
use std::fs;
use std::path::{Path, PathBuf};
use teeware_test_support::RemoteProxy;

const TSM_BASE_PATH: &str = "/sys/kernel/config/tsm/report";

#[derive(Debug)]
pub enum TsmError {
    Io(std::io::Error),
    NotAvailable,
    /// The kernel attests with something this crate does not know.
    Provider(String),
}

/// What the kernel attests with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Tdx,
    SevSnp,
}

impl std::error::Error for TsmError {}

impl std::fmt::Display for TsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<std::io::Error> for TsmError {
    fn from(e: std::io::Error) -> Self {
        TsmError::Io(e)
    }
}

pub struct LocalFs;

impl Fs for LocalFs {
    fn mkdir<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        fs::create_dir_all(path)?;
        Ok(())
    }

    fn read<P: AsRef<Path>>(&self, path: P) -> Result<Vec<u8>> {
        let data = fs::read(path)?;
        Ok(data)
    }

    fn write<P: AsRef<Path>, C: AsRef<[u8]>>(&self, path: P, data: C) -> Result<()> {
        fs::write(path, data)?;
        Ok(())
    }

    fn remove<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        fs::remove_dir_all(path)?;
        Ok(())
    }
}

pub struct RemoteFs {
    proxy: RemoteProxy,
}

impl RemoteFs {
    pub fn new(host: &str) -> Result<Self> {
        let proxy = RemoteProxy::new(host).unwrap();
        Ok(RemoteFs { proxy })
    }
}

impl Fs for RemoteFs {
    fn mkdir<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        self.proxy.mkdir(path).unwrap();
        Ok(())
    }

    fn read<P: AsRef<Path>>(&self, path: P) -> Result<Vec<u8>> {
        let data = self.proxy.read(path).unwrap();
        Ok(data)
    }

    fn write<P: AsRef<Path>, C: AsRef<[u8]>>(&self, path: P, data: C) -> Result<()> {
        self.proxy.write(path, data).unwrap();
        Ok(())
    }

    fn remove<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        self.proxy.remove(path).unwrap();
        Ok(())
    }
}

/// The files of a test: those of another machine, which are recorded, or the recording.
pub struct FixtureFs {
    dir: PathBuf,
    remote: Option<RemoteFs>,
}

impl FixtureFs {
    /// The recording of the file at `path`: by its name alone, since each session has a folder
    /// of its own.
    fn recorded<P: AsRef<Path>>(&self, path: P) -> PathBuf {
        self.dir.join(path.as_ref().file_name().unwrap_or_default())
    }
}

impl Fs for FixtureFs {
    fn mkdir<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        self.remote.as_ref().map_or(Ok(()), |fs| fs.mkdir(path))
    }

    fn read<P: AsRef<Path>>(&self, path: P) -> Result<Vec<u8>> {
        let Some(remote) = &self.remote else {
            return Ok(fs::read(self.recorded(path))?);
        };
        let data = remote.read(&path)?;
        fs::create_dir_all(&self.dir)?;
        fs::write(self.recorded(path), &data)?;
        Ok(data)
    }

    fn write<P: AsRef<Path>, C: AsRef<[u8]>>(&self, path: P, data: C) -> Result<()> {
        self.remote
            .as_ref()
            .map_or(Ok(()), |fs| fs.write(path, data))
    }

    fn remove<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        self.remote.as_ref().map_or(Ok(()), |fs| fs.remove(path))
    }
}

/// A client for a test whose fixture is the folder `dir`.
///
/// With `TEEWARE_TEE=user@host` it asks that machine's kernel, over SSH, and every file it
/// reads is written to `dir`. Without it the client reads those.
pub fn new_test_tsm_client(dir: &str) -> Result<TsmClient<FixtureFs>> {
    let remote = match teeware_test_support::test_tee() {
        Some(host) => Some(RemoteFs::new(&host)?),
        None => None,
    };
    TsmClient::new_with_fs(FixtureFs {
        dir: dir.into(),
        remote,
    })
}

pub trait Fs {
    fn mkdir<P: AsRef<Path>>(&self, path: P) -> Result<()>;
    fn read<P: AsRef<Path>>(&self, path: P) -> Result<Vec<u8>>;
    fn write<P: AsRef<Path>, C: AsRef<[u8]>>(&self, path: P, data: C) -> Result<()>;
    fn remove<P: AsRef<Path>>(&self, path: P) -> Result<()>;

    fn read_to_string<P: AsRef<Path>>(&self, path: P) -> Result<String> {
        let data = self.read(path)?;
        let s = String::from_utf8(data).unwrap();
        Ok(s)
    }
}

pub type Result<T> = std::result::Result<T, TsmError>;

pub struct TsmClient<F: Fs = LocalFs> {
    session_path: PathBuf,
    fs: F,
}

impl TsmClient {
    pub fn new() -> Result<Self> {
        let fs = LocalFs;
        Self::new_with_fs(fs)
    }
}

impl<F: Fs> TsmClient<F> {
    /// Create a new TSM client
    pub fn new_with_fs(fs: F) -> Result<Self> {
        // TODO: Check if TSM path exists

        // Create random session directory
        let session_id: u32 = rand::thread_rng().gen();
        let session_path = PathBuf::from(format!("{}/session-{}", TSM_BASE_PATH, session_id));

        // Create the directory
        fs.mkdir(&session_path)?;

        Ok(TsmClient { session_path, fs })
    }

    /// Get an attestation report
    pub fn get_report(&self, data: [u8; 64]) -> Result<Vec<u8>> {
        // Write some data to inblob
        let input_data = data.to_vec();
        let inblob_path = self.session_path.join("inblob");
        self.fs.write(&inblob_path, input_data)?;

        // Read the report from outblob
        let outblob_path = self.session_path.join("outblob");
        let report = self.fs.read(&outblob_path)?;

        Ok(report)
    }

    /// What the provider gives beside the last report: under SEV-SNP, the table of the
    /// certificates the report is verified with. Empty if it gives nothing.
    pub fn get_auxiliary(&self) -> Result<Vec<u8>> {
        self.fs.read(self.session_path.join("auxblob"))
    }

    /// What the kernel attests with.
    pub fn get_provider(&self) -> Result<Provider> {
        let provider_path = self.session_path.join("provider");
        match self.fs.read_to_string(&provider_path)?.trim() {
            "tdx_guest" => Ok(Provider::Tdx),
            "sev_guest" => Ok(Provider::SevSnp),
            other => Err(TsmError::Provider(other.to_string())),
        }
    }
}

impl<F: Fs> Drop for TsmClient<F> {
    fn drop(&mut self) {
        // Clean up the session directory
        let _ = self.fs.remove(&self.session_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // This runs on a Confidential VM (TDX): see the README.

    #[test]
    fn a_report_is_taken() -> eyre::Result<()> {
        let client = new_test_tsm_client(&teeware_test_support::testdata_dir!())?;
        client.get_provider()?;
        let report = client.get_report([0x42; 64])?;
        // The report holds what it was asked for.
        assert!(report.windows(64).any(|window| window == [0x42; 64]));
        Ok(())
    }
}
