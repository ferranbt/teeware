//! Evidence of an NVIDIA GPU: the report of its firmware that the GPU signs, and the
//! certificates of the key it signs with.
//!
//! It is taken through NVML, the management library that comes with NVIDIA's driver, loaded
//! when [`Nvml::open`] runs: nothing of NVIDIA's is needed to build.
//!
//! ```no_run
//! use teeware_nvml::Nvml;
//!
//! let mut nvml = Nvml::open()?;
//! for gpu in 0..nvml.gpu_count()? {
//!     let evidence = nvml.evidence(gpu, &[7; 32])?;
//! }
//! # Ok::<(), teeware_nvml::Error>(())
//! ```

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};

const LIBRARY: &str = "libnvidia-ml.so.1";

use teeware_nvidia_verifier::Written;
pub use teeware_nvidia_verifier::{Evidence, NONCE_SIZE};

// The sizes and the places of the fields are those of `nvmlConfComputeGpuAttestationReport_t`
// and `nvmlConfComputeGpuCertificate_t` in NVIDIA's nvml.h.
const REPORT_NONCE: usize = 12;
const REPORT_DATA: usize = REPORT_NONCE + NONCE_SIZE;
const REPORT_SIZE: usize = REPORT_DATA + 0x2000 + 0x1000;
const CERTIFICATE_DATA: usize = 8 + 0x1000;
const CERTIFICATE_SIZE: usize = CERTIFICATE_DATA + 0x1400;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("NVIDIA's management library cannot be used: {0}")]
    Library(#[from] libloading::Error),
    #[error("NVIDIA's management library cannot be reached: {0}")]
    Transport(String),
    #[error("{call}: {message}")]
    Nvml { call: String, message: String },
    #[error("not the evidence of a GPU: {0}")]
    Evidence(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// What a function of the library is called with, after the GPU if it is of one.
pub enum Argument<'a> {
    /// A structure the call reads and fills.
    Buffer(&'a mut [u8]),
    /// A text the call fills: the library is also given its size.
    Text(&'a mut [u8]),
    /// A number.
    Value(u32),
}

/// How the functions of the library are called.
pub trait Transport {
    /// Calls `function`, for the GPU number `gpu` if it is of one.
    fn call(&mut self, function: &str, gpu: Option<u32>, argument: Argument) -> Result<()>;
}

/// The library of this machine.
pub struct LibraryTransport {
    library: libloading::Library,
}

type Device = *mut c_void;

impl LibraryTransport {
    pub fn open() -> Result<Self> {
        // SAFETY: the library is NVIDIA's, and what runs when it loads is its own.
        let transport = Self {
            library: unsafe { libloading::Library::new(LIBRARY)? },
        };
        let init = transport.function::<unsafe extern "C" fn() -> c_int>("nvmlInit_v2")?;
        // SAFETY: the signature is that of nvml.h.
        transport.check("nvmlInit_v2", unsafe { init() })?;
        Ok(transport)
    }

    fn function<T: Copy>(&self, name: &str) -> Result<T> {
        // SAFETY: each caller gives the type nvml.h declares for `name`.
        Ok(*unsafe { self.library.get::<T>(name.as_bytes())? })
    }

    fn check(&self, call: &str, code: c_int) -> Result<()> {
        if code == 0 {
            return Ok(());
        }
        type ErrorString = unsafe extern "C" fn(c_int) -> *const c_char;
        let message = match self.function::<ErrorString>("nvmlErrorString") {
            // SAFETY: the library returns a string of its own, never freed.
            Ok(text) => unsafe { CStr::from_ptr(text(code)) }
                .to_string_lossy()
                .into_owned(),
            Err(_) => format!("error {code}"),
        };
        Err(Error::Nvml {
            call: call.into(),
            message,
        })
    }
}

impl Transport for LibraryTransport {
    fn call(&mut self, function: &str, gpu: Option<u32>, argument: Argument) -> Result<()> {
        let mut device: Device = std::ptr::null_mut();
        if let Some(gpu) = gpu {
            let call = "nvmlDeviceGetHandleByIndex";
            let handle =
                self.function::<unsafe extern "C" fn(c_uint, *mut Device) -> c_int>(call)?;
            // SAFETY: the signature is that of nvml.h, and `device` outlives the call.
            self.check(call, unsafe { handle(gpu, &mut device) })?;
        }
        // SAFETY: a function of nvml.h takes the GPU if it is of one, then what `Argument`
        // says, and what is pointed to outlives the call.
        let code = unsafe {
            match (gpu, argument) {
                (None, Argument::Buffer(b)) => self
                    .function::<unsafe extern "C" fn(*mut u8) -> c_int>(function)?(
                    b.as_mut_ptr()
                ),
                (None, Argument::Text(b)) => self
                    .function::<unsafe extern "C" fn(*mut u8, c_uint) -> c_int>(function)?(
                    b.as_mut_ptr(),
                    b.len() as c_uint,
                ),
                (None, Argument::Value(v)) => {
                    self.function::<unsafe extern "C" fn(c_uint) -> c_int>(function)?(v)
                }
                (Some(_), Argument::Buffer(b)) => {
                    self.function::<unsafe extern "C" fn(Device, *mut u8) -> c_int>(function)?(
                        device,
                        b.as_mut_ptr(),
                    )
                }
                (Some(_), Argument::Text(b)) => {
                    self.function::<unsafe extern "C" fn(Device, *mut u8, c_uint) -> c_int>(
                        function,
                    )?(device, b.as_mut_ptr(), b.len() as c_uint)
                }
                (Some(_), Argument::Value(v)) => {
                    self.function::<unsafe extern "C" fn(Device, c_uint) -> c_int>(function)?(
                        device, v,
                    )
                }
            }
        };
        self.check(function, code)
    }
}

impl Drop for LibraryTransport {
    fn drop(&mut self) {
        if let Ok(shutdown) = self.function::<unsafe extern "C" fn() -> c_int>("nvmlShutdown") {
            // SAFETY: the signature is that of nvml.h.
            unsafe { shutdown() };
        }
    }
}

/// Whether the machine runs its GPUs confidentially, in the numbers of nvml.h.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfidentialSettings {
    pub environment: u32,
    pub cc_feature: u32,
    pub dev_tools_mode: u32,
    pub multi_gpu_mode: u32,
}

/// NVIDIA's management library.
pub struct Nvml<T: Transport> {
    transport: T,
}

impl Nvml<LibraryTransport> {
    /// The library of this machine, loaded and started.
    pub fn open() -> Result<Self> {
        Ok(Self::new(LibraryTransport::open()?))
    }
}

impl<T: Transport> Nvml<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// The version of NVIDIA's driver.
    pub fn driver_version(&mut self) -> Result<String> {
        self.text("nvmlSystemGetDriverVersion", None, 80)
    }

    /// As [`Self::confidential_settings`], by the older call, which leaves `multi_gpu_mode` 0.
    pub fn confidential_state(&mut self) -> Result<ConfidentialSettings> {
        let b = self.buffer("nvmlSystemGetConfComputeState", None, vec![0; 12])?;
        Ok(ConfidentialSettings {
            environment: number(&b, 0),
            cc_feature: number(&b, 4),
            dev_tools_mode: number(&b, 8),
            multi_gpu_mode: 0,
        })
    }

    pub fn confidential_settings(&mut self) -> Result<ConfidentialSettings> {
        // The structure starts with its version: its size, and 1 in the highest byte.
        let mut b = vec![0; 20];
        b[..4].copy_from_slice(&(20u32 | 1 << 24).to_ne_bytes());
        let b = self.buffer("nvmlSystemGetConfComputeSettings", None, b)?;
        Ok(ConfidentialSettings {
            environment: number(&b, 4),
            cc_feature: number(&b, 8),
            dev_tools_mode: number(&b, 12),
            multi_gpu_mode: number(&b, 16),
        })
    }

    /// Whether the GPUs take work: a confidential machine sets it once it trusts them.
    pub fn gpus_ready(&mut self) -> Result<bool> {
        Ok(self.number("nvmlSystemGetConfComputeGpusReadyState", None)? != 0)
    }

    pub fn set_gpus_ready(&mut self, ready: bool) -> Result<()> {
        let call = "nvmlSystemSetConfComputeGpusReadyState";
        self.transport
            .call(call, None, Argument::Value(ready as u32))
    }

    /// How many GPUs the machine has.
    pub fn gpu_count(&mut self) -> Result<u32> {
        self.number("nvmlDeviceGetCount", None)
    }

    /// The architecture of the GPU number `gpu`, such as `HOPPER`.
    pub fn architecture(&mut self, gpu: u32) -> Result<String> {
        Ok(match self.number("nvmlDeviceGetArchitecture", Some(gpu))? {
            7 => "AMPERE",
            9 => "HOPPER",
            10 => "BLACKWELL",
            13 => "RUBIN",
            other => {
                return Err(Error::Evidence(format!(
                    "architecture {other} is not known"
                )))
            }
        }
        .into())
    }

    pub fn board_id(&mut self, gpu: u32) -> Result<u32> {
        self.number("nvmlDeviceGetBoardId", Some(gpu))
    }

    pub fn uuid(&mut self, gpu: u32) -> Result<String> {
        self.text("nvmlDeviceGetUUID", Some(gpu), 80)
    }

    pub fn vbios_version(&mut self, gpu: u32) -> Result<String> {
        self.text("nvmlDeviceGetVbiosVersion", Some(gpu), 32)
    }

    /// The evidence of the GPU number `gpu`, its report made for `nonce`.
    pub fn evidence(&mut self, gpu: u32, nonce: &[u8; NONCE_SIZE]) -> Result<Evidence> {
        let arch = self.architecture(gpu)?;

        let call = "nvmlDeviceGetConfComputeGpuAttestationReport";
        let mut b = vec![0; REPORT_SIZE];
        b[REPORT_NONCE..REPORT_DATA].copy_from_slice(nonce);
        let b = self.buffer(call, Some(gpu), b)?;
        let report = b[REPORT_DATA..]
            .get(..number(&b, 4) as usize)
            .ok_or_else(|| Error::Evidence("the report is larger than its buffer".into()))?;

        let call = "nvmlDeviceGetConfComputeGpuCertificate";
        let b = self.buffer(call, Some(gpu), vec![0; CERTIFICATE_SIZE])?;
        let certificates = b[CERTIFICATE_DATA..]
            .get(..number(&b, 4) as usize)
            .ok_or_else(|| {
                Error::Evidence("the certificates are larger than their buffer".into())
            })?;

        let written = Written {
            arch,
            nonce: *nonce,
            evidence: report.to_vec(),
            certificate: certificates.to_vec(),
        };
        Evidence::try_from(written).map_err(|error| Error::Evidence(error.to_string()))
    }

    fn buffer(&mut self, function: &str, gpu: Option<u32>, mut b: Vec<u8>) -> Result<Vec<u8>> {
        self.transport
            .call(function, gpu, Argument::Buffer(&mut b))?;
        Ok(b)
    }

    fn number(&mut self, function: &str, gpu: Option<u32>) -> Result<u32> {
        Ok(number(&self.buffer(function, gpu, vec![0; 4])?, 0))
    }

    fn text(&mut self, function: &str, gpu: Option<u32>, size: usize) -> Result<String> {
        let mut b = vec![0; size];
        self.transport.call(function, gpu, Argument::Text(&mut b))?;
        let end = b.iter().position(|&c| c == 0).unwrap_or(size);
        Ok(String::from_utf8_lossy(&b[..end]).into_owned())
    }
}

fn number(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_nvidia_client::NvidiaClient;
    use teeware_test_support::{new_test_http_client, test_command, test_now, testdata_dir};

    // The library called by name in the TEE, what it is given in hex: it prints 0 and what
    // the call filled, or 1 and the error of the library.
    const CALL: &str = r#"
import ctypes, sys
function, gpu, kind, value = sys.argv[1:5]
nvml = ctypes.CDLL("libnvidia-ml.so.1")
nvml.nvmlErrorString.restype = ctypes.c_char_p
def check(code):
    if code:
        sys.stdout.buffer.write(b"\x01" + nvml.nvmlErrorString(code))
        sys.exit()
check(nvml.nvmlInit_v2())
arguments, filled = [], b""
if gpu != "-":
    device = ctypes.c_void_p()
    check(nvml.nvmlDeviceGetHandleByIndex(int(gpu), ctypes.byref(device)))
    arguments.append(device)
if kind == "value":
    arguments.append(ctypes.c_uint(int(value)))
else:
    filled = ctypes.create_string_buffer(bytes.fromhex(value), len(value) // 2)
    arguments.append(filled)
    if kind == "text":
        arguments.append(ctypes.c_uint(len(filled)))
check(getattr(nvml, function)(*arguments))
sys.stdout.buffer.write(b"\x00" + bytes(filled))
nvml.nvmlShutdown()
"#;

    /// The library of the TEE, each call recorded in `dir`, or the calls recorded there.
    struct TestTransport {
        dir: String,
    }

    impl Transport for TestTransport {
        fn call(&mut self, function: &str, gpu: Option<u32>, argument: Argument) -> Result<()> {
            let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let (kind, value) = match &argument {
                Argument::Buffer(b) => ("buffer", hex(b)),
                Argument::Text(b) => ("text", hex(b)),
                Argument::Value(v) => ("value", v.to_string()),
            };
            let (name, gpu) = match gpu {
                Some(gpu) => (format!("{function}-{gpu}"), gpu.to_string()),
                None => (function.to_string(), "-".into()),
            };
            let command = format!("python3 -c '{CALL}' {function} {gpu} {kind} {value}");
            let answer = test_command(&self.dir, &name, command)
                .map_err(|e| Error::Transport(e.to_string()))?;
            match (answer.split_first(), argument) {
                (Some((0, filled)), Argument::Buffer(b) | Argument::Text(b))
                    if filled.len() == b.len() =>
                {
                    b.copy_from_slice(filled)
                }
                (Some((0, _)), Argument::Value(_)) => {}
                (Some((1, message)), _) => {
                    return Err(Error::Nvml {
                        call: function.into(),
                        message: String::from_utf8_lossy(message).into_owned(),
                    })
                }
                _ => return Err(Error::Transport(format!("{function} was not answered"))),
            }
            Ok(())
        }
    }

    macro_rules! new_test_nvml {
        () => {
            Nvml::new(TestTransport {
                dir: testdata_dir!(),
            })
        };
    }

    #[tokio::test]
    async fn the_evidence_of_a_gpu_is_verified() -> eyre::Result<()> {
        use teeware_nvidia_verifier::{certificates, verify, Collateral, Error, Manifest, Report};

        let mut nvml = new_test_nvml!();
        let nonce = [7; NONCE_SIZE];
        let evidence = nvml.evidence(0, &nonce)?;

        // The report names the manifests it is to be checked with.
        let report = &evidence.report;
        let client = NvidiaClient::new(new_test_http_client(&testdata_dir!()));
        let driver = client
            .get_rim(&report.driver_manifest(&evidence.arch)?)
            .await?;
        let vbios = client.get_rim(&report.vbios_manifest()).await?;
        // And says who is not to be revoked: NVIDIA's responder is asked of each.
        let mut statuses = Vec::new();
        for [certificate, issuer] in certificates(&evidence, &driver, &vbios) {
            statuses.push(client.get_certificate_status(&certificate, &issuer).await?);
        }
        let collateral = Collateral {
            driver: &driver,
            vbios: &vbios,
            statuses: &statuses,
        };
        // The time of the answers, which hold for a day.
        let now = test_now(&testdata_dir!())?;
        assert_eq!(verify(&evidence, &nonce, &collateral, now)?, report);

        // Another nonce, a report that was changed, and the manifests of another version.
        let refused = verify(&evidence, &[8; NONCE_SIZE], &collateral, now);
        assert_eq!(refused, Err(Error::Nonce));
        let mut changed = evidence.report.to_bytes();
        changed[200] ^= 1;
        let changed = Evidence {
            report: Report::parse(&changed)?,
            ..evidence.clone()
        };
        let rootless = Evidence {
            certificates: Vec::new(),
            ..evidence.clone()
        };
        let refused = verify(&rootless, &nonce, &collateral, now);
        assert_eq!(refused, Err(Error::UntrustedRoot));
        let refused = verify(&changed, &nonce, &collateral, now);
        assert_eq!(refused, Err(Error::ReportSignature));
        let swapped = Collateral {
            driver: collateral.vbios,
            vbios: collateral.driver,
            ..collateral
        };
        let refused = verify(&evidence, &nonce, &swapped, now);
        assert!(matches!(refused, Err(Error::ManifestVersion { .. })));

        // A manifest that says something else than NVIDIA signed.
        let changed = String::from_utf8(driver.document.clone())?.replacen("True", "False", 1);
        let changed = Manifest {
            document: changed.into_bytes(),
            ..driver.clone()
        };
        let changed = Collateral {
            driver: &changed,
            ..collateral
        };
        let refused = verify(&evidence, &nonce, &changed, now);
        assert!(matches!(refused, Err(Error::ManifestSignature(_))));

        // No answer for one of the certificates, and answers that no longer hold.
        let fewer = Collateral {
            statuses: &statuses[1..],
            ..collateral
        };
        let refused = verify(&evidence, &nonce, &fewer, now);
        assert!(matches!(refused, Err(Error::Revoked(_))));
        let later = now + std::time::Duration::from_secs(30 * 24 * 3600);
        let refused = verify(&evidence, &nonce, &collateral, later);
        assert!(matches!(refused, Err(Error::Revoked(_))));
        Ok(())
    }

    #[test]
    fn the_evidence_of_a_gpu_is_taken() -> eyre::Result<()> {
        let mut nvml = new_test_nvml!();
        let nonce = [7; NONCE_SIZE];
        let evidence = nvml.evidence(0, &nonce)?;
        assert_eq!(evidence.nonce, nonce);
        assert_eq!(evidence.report.nonce, nonce);
        assert!(!evidence.certificates.is_empty());

        // As JSON it is what NVIDIA's tools write and read.
        let json = serde_json::to_value(&evidence)?;
        for field in ["arch", "nonce", "evidence", "certificate"] {
            assert!(json[field].is_string(), "{field}");
        }
        assert_eq!(serde_json::from_value::<Evidence>(json)?, evidence);
        Ok(())
    }

    #[test]
    fn the_machine_and_its_gpus_are_described() -> eyre::Result<()> {
        let mut nvml = new_test_nvml!();
        assert!(!nvml.driver_version()?.is_empty());
        // The two calls say the same of what both tell.
        let settings = nvml.confidential_settings()?;
        let state = nvml.confidential_state()?;
        assert_eq!(state.cc_feature, settings.cc_feature);
        assert_eq!(state.environment, settings.environment);
        // Set to what it is: nothing of the machine changes.
        let ready = nvml.gpus_ready()?;
        nvml.set_gpus_ready(ready)?;

        let gpus = nvml.gpu_count()?;
        assert!(gpus > 0);
        for gpu in 0..gpus {
            assert!(!nvml.architecture(gpu)?.is_empty());
            assert!(nvml.uuid(gpu)?.starts_with("GPU-"));
            assert!(!nvml.vbios_version(gpu)?.is_empty());
            nvml.board_id(gpu)?;
        }
        Ok(())
    }

    #[test]
    fn an_error_of_the_library_is_an_error() -> eyre::Result<()> {
        let gpus = new_test_nvml!().gpu_count()?;
        assert!(matches!(
            new_test_nvml!().uuid(gpus),
            Err(Error::Nvml { .. })
        ));
        Ok(())
    }

    /// `nvidia-smi`, NVIDIA's own tool, in the TEE: what it prints recorded in `dir`, or what
    /// was recorded there.
    struct NvidiaSmi {
        dir: String,
    }

    impl NvidiaSmi {
        fn run(&self, name: &str, arguments: &str) -> eyre::Result<String> {
            let printed = test_command(&self.dir, name, format!("nvidia-smi {arguments}"))?;
            Ok(String::from_utf8(printed)?)
        }

        /// Of the first GPU: the version of the driver, its UUID and that of its VBIOS.
        fn gpu(&self) -> eyre::Result<[String; 3]> {
            let fields = "driver_version,uuid,vbios_version";
            let arguments = format!("--format=csv,noheader --query-gpu={fields}");
            let printed = self.run("nvidia-smi-query", &arguments)?;
            let gpu = printed.lines().next().unwrap_or_default().split(", ");
            let gpu: Vec<String> = gpu.map(str::to_string).collect();
            gpu.try_into()
                .map_err(|gpu| eyre::eyre!("not three fields: {gpu:?}"))
        }

        /// Whether the GPUs run confidentially.
        fn confidential(&self) -> eyre::Result<bool> {
            let printed = self.run("nvidia-smi-conf-compute-f", "conf-compute -f")?;
            Ok(printed.contains("CC status: ON"))
        }

        /// Whether the GPUs take work.
        fn gpus_ready(&self) -> eyre::Result<bool> {
            let printed = self.run("nvidia-smi-conf-compute-grs", "conf-compute -grs")?;
            Ok(printed.contains("state: ready"))
        }

        /// All it says of the machine and of its GPUs.
        fn everything(&self) -> eyre::Result<String> {
            let confidential = self.run("nvidia-smi-conf-compute-q", "conf-compute -q")?;
            Ok(self.run("nvidia-smi-q", "-q")? + &confidential)
        }
    }

    #[test]
    fn nvidias_own_tool_says_the_same() -> eyre::Result<()> {
        let mut nvml = new_test_nvml!();
        let nvidia_smi = NvidiaSmi {
            dir: testdata_dir!(),
        };
        let ours = [
            nvml.driver_version()?,
            nvml.uuid(0)?,
            nvml.vbios_version(0)?,
        ];
        assert_eq!(nvidia_smi.gpu()?, ours);
        let confidential = nvml.confidential_settings()?.cc_feature != 0;
        assert_eq!(nvidia_smi.confidential()?, confidential);
        assert_eq!(nvidia_smi.gpus_ready()?, nvml.gpus_ready()?);
        assert!(nvidia_smi.everything()?.contains(&ours[1]));
        Ok(())
    }

    /// A library with one GPU, that fills what it is asked the way nvml.h says.
    struct Fake;

    impl Transport for Fake {
        fn call(&mut self, function: &str, _: Option<u32>, argument: Argument) -> Result<()> {
            let (Argument::Buffer(b) | Argument::Text(b)) = argument else {
                return Ok(());
            };
            match function {
                "nvmlDeviceGetArchitecture" => b.copy_from_slice(&9u32.to_ne_bytes()),
                "nvmlDeviceGetConfComputeGpuAttestationReport" => {
                    assert_eq!(b.len(), REPORT_SIZE);
                    b[4..8].copy_from_slice(&3u32.to_ne_bytes());
                    b[REPORT_DATA..REPORT_DATA + 3].copy_from_slice(b"abc");
                }
                "nvmlDeviceGetConfComputeGpuCertificate" => {
                    assert_eq!(b.len(), CERTIFICATE_SIZE);
                    b[4..8].copy_from_slice(&2u32.to_ne_bytes());
                    b[CERTIFICATE_DATA..CERTIFICATE_DATA + 2].copy_from_slice(b"de");
                }
                "nvmlDeviceGetUUID" => b[..5].copy_from_slice(b"GPU-1"),
                _ => b[4..8].copy_from_slice(&u32::MAX.to_ne_bytes()),
            }
            Ok(())
        }
    }

    #[test]
    fn what_the_library_fills_is_read() {
        let mut nvml = Nvml::new(Fake);
        // What it fills, `abc` and `de`, is read, and is not the evidence of a GPU.
        let refused = nvml.evidence(0, &[0xab; NONCE_SIZE]);
        assert!(matches!(refused, Err(Error::Evidence(_))));
        assert_eq!(nvml.uuid(0).unwrap(), "GPU-1");
    }
}
