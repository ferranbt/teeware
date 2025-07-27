use base64::prelude::*;
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Mutex,
};
use thiserror::Error;
use tracing::debug;

#[derive(Error, Debug)]
pub enum ProxyError {
    #[error("SSH command failed: {0}")]
    SshCommand(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Remote command failed with exit code {code}: {stderr}")]
    RemoteCommand { code: i32, stderr: String },

    #[error("Connection failed: {0}")]
    Connection(String),

    #[error("Sudo session failed: {0}")]
    Sudo(String),
}

pub type Result<T> = std::result::Result<T, ProxyError>;

pub struct RemoteProxy {
    host: String,
    ssh_session: Mutex<Option<Child>>,
}

impl RemoteProxy {
    pub fn new(host: &str) -> Result<Self> {
        let proxy = Self {
            host: host.to_string(),
            ssh_session: Mutex::new(None),
        };

        // Establish the SSH session
        proxy.establish_session()?;

        Ok(proxy)
    }

    /// Establish persistent SSH session with sudo
    fn establish_session(&self) -> Result<()> {
        debug!("Establishing SSH session to {}", self.host);

        let child = Command::new("ssh")
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg("-o")
            .arg("ServerAliveInterval=60")
            .arg("-o")
            .arg("ServerAliveCountMax=3")
            .arg(&self.host)
            .arg("sudo")
            .arg("-n")
            .arg("bash")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut session_guard = self.ssh_session.lock().unwrap();
        *session_guard = Some(child);

        debug!("SSH session established");
        Ok(())
    }

    /// Execute a command in the persistent SSH session
    fn execute_command(&self, command: &str) -> Result<String> {
        debug!("Executing: {}", command);

        let mut session_guard = self.ssh_session.lock().unwrap();
        let session = session_guard
            .as_mut()
            .ok_or_else(|| ProxyError::Connection("SSH session not established".to_string()))?;

        let stdin = session
            .stdin
            .as_mut()
            .ok_or_else(|| ProxyError::Connection("SSH session stdin not available".to_string()))?;

        // Send command with a unique marker for output parsing
        let marker = format!("COMMAND_END_{}", rand::random::<u32>());
        let full_command = format!("{}\necho '{}'\n", command, marker);

        debug!("Sending command: {}", full_command);

        stdin.write_all(full_command.as_bytes())?;
        stdin.flush()?;

        // Read output until we see our marker
        let stdout = session.stdout.as_mut().ok_or_else(|| {
            ProxyError::Connection("SSH session stdout not available".to_string())
        })?;

        let mut reader = BufReader::new(stdout);
        let mut output = String::new();
        let mut line = String::new();

        loop {
            line.clear();
            reader.read_line(&mut line)?;

            if line.trim() == marker {
                break;
            }

            output.push_str(&line);
        }

        // Remove the last newline if present
        if output.ends_with('\n') {
            output.pop();
        }

        Ok(output)
    }

    /// Create a directory
    pub fn mkdir<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let path_str = path.as_ref().to_string_lossy();
        let command = format!("mkdir -p '{}'", path_str);

        self.execute_command(&command)?;
        debug!("Created directory: {}", path_str);
        Ok(())
    }

    /// Write data to a file
    pub fn write<P: AsRef<Path>, C: AsRef<[u8]>>(&self, path: P, data: C) -> Result<()> {
        let path_str = path.as_ref().to_string_lossy();

        // Use base64 encoding to safely transport binary data
        let data_b64 = BASE64_STANDARD.encode(data);
        let command = format!("echo '{}' | base64 -d > '{}'", data_b64, path_str);

        self.execute_command(&command)?;
        debug!("Wrote bytes to: {}", path_str);
        Ok(())
    }

    /// Read data from a file
    pub fn read<P: AsRef<Path>>(&self, path: P) -> Result<Vec<u8>> {
        let path_str = path.as_ref().to_string_lossy();

        let command = format!("cat '{}' | base64 -w 0; echo", path_str);
        let output = self.execute_command(&command)?;

        // Decode base64 response
        let data = BASE64_STANDARD
            .decode(output.trim())
            .map_err(|e| ProxyError::SshCommand(format!("base64 decode failed: {}", e)))?;

        debug!("Read {} bytes from: {}", data.len(), path_str);
        Ok(data)
    }

    /// Remove a file or directory
    pub fn remove<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let path_str = path.as_ref().to_string_lossy();
        let command = format!("rm -rf '{}'", path_str);

        self.execute_command(&command)?;
        debug!("Removed: {}", path_str);

        Ok(())
    }
}

impl Drop for RemoteProxy {
    fn drop(&mut self) {
        // Clean up SSH session
        if let Ok(mut session_guard) = self.ssh_session.try_lock() {
            if let Some(mut child) = session_guard.take() {
                let _ = child.kill();
                debug!("SSH session terminated");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    // Helper to get test host from environment
    fn get_test_host() -> Option<String> {
        env::var("TEST_SSH_HOST").ok()
    }

    // Skip tests if no test host is configured
    macro_rules! skip_without_host {
    ($host:expr) => {
        match $host {
            Some(host) => host,
            None => {
                println!("Skipping test - set TEST_SSH_HOST environment variable to run integration tests");
                return Ok(());
            }
        }
    };
}

    #[test]
    fn test_basic_file_operations() -> eyre::Result<()> {
        let host = skip_without_host!(get_test_host());
        let proxy = RemoteProxy::new(&host)?;

        // Test directory creation
        proxy.mkdir("/tmp/proxy-test")?;

        // Test file write
        let test_data = b"Hello, world!";
        proxy.write("/tmp/proxy-test/test.txt", test_data)?;

        // Test file read
        let read_data = proxy.read("/tmp/proxy-test/test.txt")?;
        assert_eq!(read_data, test_data);

        Ok(())
    }

    #[test]
    fn test_binary_data() -> eyre::Result<()> {
        let host = skip_without_host!(get_test_host());
        let proxy = RemoteProxy::new(&host)?;

        // Test with binary data (including null bytes)
        let binary_data = vec![0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD];

        proxy.mkdir("/tmp/proxy-binary-test")?;
        proxy.write("/tmp/proxy-binary-test/binary.dat", &binary_data)?;

        let read_data = proxy.read("/tmp/proxy-binary-test/binary.dat")?;
        assert_eq!(read_data, binary_data);

        proxy.remove("/tmp/proxy-binary-test")?;

        Ok(())
    }
}
