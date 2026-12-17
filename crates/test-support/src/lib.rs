use base64::prelude::*;
use reqwest_middleware::reqwest::{Client, Request, Response};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware, Middleware, Next};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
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

/// The machine the tests run against, `user@host`, when they are to: `TEEWARE_TEE`. Without
/// it they replay what was recorded there.
pub fn test_tee() -> Option<String> {
    std::env::var("TEEWARE_TEE").ok()
}

/// The kind of machine the tests are of, such as `gcp-sev-snp`: `TEEWARE_PLATFORM`, and
/// `gcp-tdx` without it. Each has its own recordings, so [`test_tee`] is to be one of it.
pub fn test_platform() -> String {
    test_platform_or("gcp-tdx")
}

/// [`test_platform`], for the tests of a crate that is of other platforms: without
/// `TEEWARE_PLATFORM` they are of `default`.
pub fn test_platform_or(default: &str) -> String {
    std::env::var("TEEWARE_PLATFORM").unwrap_or_else(|_| default.to_string())
}

/// The folder of the fixtures of the test `name` of the crate at `crate_dir`:
/// `testdata/<the platform>/<name>`, the platform being `default` without `TEEWARE_PLATFORM`.
///
/// A test that replays and was not recorded on that platform replays what it has, of
/// `default`: with any platform named, every test of every crate has something to run on.
///
/// A test that is of no machine, such as one of a service anyone reaches, has no platform:
/// with `default` empty its folder is `testdata/<name>`, whatever `TEEWARE_PLATFORM` is.
pub fn testdata_dir(crate_dir: &str, default: &str, name: &str) -> String {
    if default.is_empty() {
        return format!("{crate_dir}/testdata/{name}");
    }
    let of = |platform: &str| format!("{crate_dir}/testdata/{platform}/{name}");
    let dir = of(&test_platform_or(default));
    match test_tee().is_some() || Path::new(&dir).exists() {
        true => dir,
        false => of(default),
    }
}

/// The folder of the fixtures of the test this is called in, as [`testdata_dir`] says, of
/// the crate the test is in. The platform given is the default one: `gcp-tdx` if none is,
/// and `""` is for a test of no machine.
#[macro_export]
macro_rules! testdata_dir {
    () => {
        $crate::testdata_dir!("gcp-tdx")
    };
    ($default:literal) => {{
        fn here() {}
        // The compiler's name of `here`: the path of the test function, then `::here`.
        let path = std::any::type_name_of_val(&here).trim_end_matches("::here");
        let name = path.trim_end_matches("::{{closure}}").rsplit("::").next();
        $crate::testdata_dir(env!("CARGO_MANIFEST_DIR"), $default, name.unwrap())
    }};
}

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
    pub fn execute_command(&self, command: &str) -> Result<String> {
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
            if reader.read_line(&mut line)? == 0 {
                return Err(ProxyError::Connection("the SSH session ended".to_string()));
            }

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

    /// Read the first `size` bytes of a file
    pub fn read_start<P: AsRef<Path>>(&self, path: P, size: usize) -> Result<Vec<u8>> {
        let path = path.as_ref().to_string_lossy();
        let output =
            self.execute_command(&format!("head -c {size} '{path}' | base64 -w 0; echo"))?;
        BASE64_STANDARD
            .decode(output.trim())
            .map_err(|e| ProxyError::SshCommand(format!("base64 decode failed: {e}")))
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

/// The middleware of [`new_test_http_client`]: answers requests from a folder, or lets them
/// through and writes each answer there. An answer is two files named after its URL: the
/// body, and `.headers`, a line each.
struct HttpFixture {
    dir: PathBuf,
    record: bool,
    /// Whether a request is made from the TEE, for what only answers there.
    on_tee: bool,
}

#[async_trait::async_trait]
impl Middleware for HttpFixture {
    async fn handle(
        &self,
        request: Request,
        extensions: &mut http::Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        let url = request.url().as_str();
        let name: String = url
            .split_once("://")
            .map_or(url, |(_, rest)| rest)
            .chars()
            .map(|c| match c {
                c if c.is_ascii_alphanumeric() || ".=-".contains(c) => c,
                _ => '_',
            })
            .collect();
        let (body, headers) = (self.dir.join(&name), self.dir.join(name + ".headers"));
        let io = reqwest_middleware::Error::middleware::<std::io::Error>;
        if self.record && self.on_tee {
            // curl on the TEE makes the request, and writes the answer where it is read from.
            let run = || -> Result<(Vec<u8>, Vec<u8>)> {
                let proxy = RemoteProxy::new(&test_tee().unwrap_or_default())?;
                let sent = request.body().and_then(|body| body.as_bytes());
                proxy.write("/tmp/teeware-request", sent.unwrap_or_default())?;
                let mut curl = format!("curl -sf -X {} -o /tmp/teeware-body", request.method());
                for (name, value) in request.headers() {
                    curl += &format!(" -H '{name}: {}'", value.to_str().unwrap_or_default());
                }
                curl += " -D /tmp/teeware-headers --data-binary @/tmp/teeware-request";
                proxy.execute_command(&format!("{curl} '{url}'"))?;
                let headers = proxy.read("/tmp/teeware-headers")?;
                // The first line says how it went: `HTTP/1.1 200 OK`.
                match headers.split(|byte| *byte == b' ').nth(1) {
                    Some([b'2', ..]) => Ok((headers, proxy.read("/tmp/teeware-body")?)),
                    _ => Err(ProxyError::SshCommand(format!("no answer to {curl}"))),
                }
            };
            let (lines, answer) = run().map_err(reqwest_middleware::Error::middleware)?;
            std::fs::create_dir_all(&self.dir).map_err(io)?;
            std::fs::write(&headers, lines).map_err(io)?;
            std::fs::write(&body, answer).map_err(io)?;
        } else if self.record {
            let response = next.run(request, extensions).await?.error_for_status()?;
            let lines: String = response
                .headers()
                .iter()
                .map(|(name, value)| format!("{name}: {}\n", value.to_str().unwrap_or_default()))
                .collect();
            std::fs::create_dir_all(&self.dir).map_err(io)?;
            std::fs::write(&headers, lines).map_err(io)?;
            std::fs::write(&body, response.bytes().await?).map_err(io)?;
        }
        let mut response = http::Response::builder();
        let headers = std::fs::read_to_string(headers).map_err(io)?;
        for (name, value) in headers.lines().filter_map(|line| line.split_once(": ")) {
            response = response.header(name, value);
        }
        let body = std::fs::read(body).map_err(io)?;
        let response = response.body(body);
        Ok(response
            .map_err(reqwest_middleware::Error::middleware)?
            .into())
    }
}

/// The time of a test whose fixture is the folder `dir`: what the test checks dates against.
///
/// With [`test_tee`] it is now, written to `recorded-at.txt` in `dir`. Without it, it is
/// what was written: when the test's fixture was recorded.
pub fn test_now(dir: &str) -> std::io::Result<SystemTime> {
    let recorded = Path::new(dir).join("recorded-at.txt");
    if test_tee().is_some() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        std::fs::create_dir_all(dir)?;
        std::fs::write(&recorded, format!("{}\n", now.as_secs()))?;
    }
    let seconds = std::fs::read_to_string(recorded)?.trim().parse();
    Ok(UNIX_EPOCH + Duration::from_secs(seconds.map_err(std::io::Error::other)?))
}

/// The file at `path` of the machine a test runs against, for a test whose fixture is the
/// folder `dir`.
///
/// With [`test_tee`] it is read from that machine, as root, and written to `dir` under its
/// own name. Without it, it is read from there.
pub fn test_file(dir: &str, path: &str) -> Result<Vec<u8>> {
    recorded(dir, path, format!("cat '{path}'"))
}

/// The first `size` bytes of the file at `path`, as [`test_file`]: for a disk, which is too
/// large to record whole.
pub fn test_file_start(dir: &str, path: &str, size: usize) -> Result<Vec<u8>> {
    recorded(dir, path, format!("head -c {size} '{path}'"))
}

/// What `command` prints when run in the TEE, kept as `name` in `dir`.
///
/// With [`test_tee`] it is run there and what it prints is written. Without, that is read
/// back.
pub fn test_command(dir: &str, name: &str, command: String) -> Result<Vec<u8>> {
    recorded(dir, name, command)
}

fn recorded(dir: &str, path: &str, command: String) -> Result<Vec<u8>> {
    let recorded = Path::new(dir).join(Path::new(path).file_name().unwrap_or_default());
    if let Some(host) = test_tee() {
        let output =
            RemoteProxy::new(&host)?.execute_command(&format!("{command} | base64 -w 0; echo"))?;
        let data = BASE64_STANDARD
            .decode(output.trim())
            .map_err(|e| ProxyError::SshCommand(format!("base64 decode failed: {e}")))?;
        std::fs::create_dir_all(dir)?;
        std::fs::write(&recorded, data)?;
    }
    Ok(std::fs::read(recorded)?)
}

/// An HTTP client for a test whose fixture is the folder `dir`.
///
/// With [`test_tee`] it is over the network, and every answer is written to `dir`. Without
/// it the client answers from those, and makes no request.
pub fn new_test_http_client(dir: &str) -> ClientWithMiddleware {
    let fixture = HttpFixture {
        dir: dir.into(),
        record: test_tee().is_some(),
        on_tee: false,
    };
    ClientBuilder::new(Client::new()).with(fixture).build()
}

/// The same, for what only answers inside the TEE, such as a host's metadata service: with
/// [`test_tee`] each request is made there.
pub fn new_test_tee_http_client(dir: &str) -> ClientWithMiddleware {
    let fixture = HttpFixture {
        dir: dir.into(),
        record: test_tee().is_some(),
        on_tee: true,
    };
    ClientBuilder::new(Client::new()).with(fixture).build()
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
