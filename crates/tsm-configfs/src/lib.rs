//! Simple TSM ConfigFS interface
//!
//! ```rust
//! use tsm_configfs::TsmClient;
//!
//! let tsm = TsmClient::new().unwrap();
//! let report = tsm.get_report().unwrap();
//! println!("Report: {} bytes", report.len());
//! ```

use rand::Rng;
use remote_fs_proxy::RemoteProxy;
use std::fs;
use std::path::{Path, PathBuf};

const TSM_BASE_PATH: &str = "/sys/kernel/config/tsm/report";

#[derive(Debug)]
pub enum TsmError {
    Io(std::io::Error),
    NotAvailable,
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

    /// Get the TSM provider name
    pub fn get_provider(&self) -> Result<String> {
        let provider_path = self.session_path.join("provider");
        let provider = self.fs.read_to_string(&provider_path)?;
        Ok(provider.trim().to_string())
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
    use remote_fs_proxy::RemoteProxy;

    macro_rules! test_client {
        () => {
            match std::env::var("TSM_TEST_HOST") {
                Ok(host) => {
                    let proxy = RemoteProxy::new(&host)?;
                    let fs = RemoteFs { proxy };
                    TsmClient::new_with_fs(fs)?
                }
                Err(_) => {
                    eprintln!("Skipping test: TSM_TEST_HOST environment variable not set");
                    return Ok(());
                }
            }
        };
    }

    #[test]
    fn tsm_get_report() -> eyre::Result<()> {
        let client = test_client!();

        let provider = client.get_provider()?;
        assert_eq!(provider, "tdx_guest");

        let data = [0; 64];
        let report = client.get_report(data)?;
        assert_eq!(report.len(), 8000);

        Ok(())
    }
}
