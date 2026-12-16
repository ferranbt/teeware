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

use binrw::{binrw, BinRead, BinWrite};
use std::{
    ffi::{c_char, c_int, c_uint, c_void, CStr},
    io::Cursor,
};

const LIBRARY: &str = "libnvidia-ml.so.1";

use teeware_nvidia_verifier::Written;
pub use teeware_nvidia_verifier::{Architecture, Evidence, NONCE_SIZE};

/// What the library fills with the report of a GPU (`nvmlConfComputeGpuAttestationReport_t`).
#[binrw]
struct AttestationReport {
    // Whether there is a second report, of a part these GPUs do not have.
    #[brw(pad_before = 4)]
    size: u32,
    // The size of the second report.
    #[brw(pad_before = 4)]
    nonce: [u8; NONCE_SIZE],
    // The second report.
    #[brw(pad_after = 0x1000)]
    report: [u8; 0x2000],
}

/// What it fills with the certificates of a GPU (`nvmlConfComputeGpuCertificate_t`): those of
/// the GPU, then those of the key it signs reports with, as PEM.
#[binrw]
struct GpuCertificate {
    #[brw(pad_before = 4)]
    size: u32,
    #[brw(pad_before = 0x1000)]
    certificates: [u8; 0x1400],
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("NVIDIA's management library cannot be used: {0}")]
    Library(#[from] libloading::Error),
    #[error("NVIDIA's management library cannot be reached: {0}")]
    Transport(String),
    #[error("{call}: {message}")]
    Nvml { call: String, message: String },
    #[error("a GPU of the architecture {0} is not known")]
    Architecture(u32),
    #[error("not the evidence of a GPU: {0}")]
    Evidence(#[from] teeware_nvidia_verifier::Error),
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

/// Whether the machine runs its GPUs confidentially, in the numbers of nvml.h
/// (`nvmlSystemConfComputeSettings_t`).
#[binrw]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfidentialSettings {
    // The version of the structure: its size, and 1 in the highest byte.
    #[br(temp)]
    #[bw(calc = 20 | 1 << 24)]
    version: u32,
    pub environment: u32,
    pub cc_feature: u32,
    pub dev_tools_mode: u32,
    pub multi_gpu_mode: u32,
}

/// The same by the older call (`nvmlConfComputeSystemState_t`).
#[binrw]
#[derive(Default)]
struct ConfidentialState {
    environment: u32,
    cc_feature: u32,
    dev_tools_mode: u32,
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
        let call = "nvmlSystemGetConfComputeState";
        let state = self.structure(call, None, ConfidentialState::default())?;
        Ok(ConfidentialSettings {
            environment: state.environment,
            cc_feature: state.cc_feature,
            dev_tools_mode: state.dev_tools_mode,
            multi_gpu_mode: 0,
        })
    }

    pub fn confidential_settings(&mut self) -> Result<ConfidentialSettings> {
        let call = "nvmlSystemGetConfComputeSettings";
        self.structure(call, None, ConfidentialSettings::default())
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

    /// The architecture of the GPU number `gpu`, from its number in nvml.h.
    pub fn architecture(&mut self, gpu: u32) -> Result<Architecture> {
        match self.number("nvmlDeviceGetArchitecture", Some(gpu))? {
            7 => Ok(Architecture::Ampere),
            9 => Ok(Architecture::Hopper),
            10 => Ok(Architecture::Blackwell),
            13 => Ok(Architecture::Rubin),
            other => Err(Error::Architecture(other)),
        }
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
        let asked = AttestationReport {
            size: 0,
            nonce: *nonce,
            report: [0; 0x2000],
        };
        let filled = self.structure(call, Some(gpu), asked)?;
        let report = filled.report.get(..filled.size as usize);
        let report = report
            .ok_or_else(|| Error::Transport("the report is larger than its buffer".into()))?;

        let call = "nvmlDeviceGetConfComputeGpuCertificate";
        let asked = GpuCertificate {
            size: 0,
            certificates: [0; 0x1400],
        };
        let chain = self.structure(call, Some(gpu), asked)?;
        let certificates = chain.certificates.get(..chain.size as usize);
        let certificates = certificates.ok_or_else(|| {
            Error::Transport("the certificates are larger than their buffer".into())
        })?;

        let written = Written {
            arch,
            nonce: *nonce,
            evidence: report.to_vec(),
            certificate: certificates.to_vec(),
        };
        Ok(Evidence::try_from(written)?)
    }

    /// Calls `function` with `asked` as nvml.h lays it out, and reads what the call filled.
    fn structure<S>(&mut self, function: &str, gpu: Option<u32>, asked: S) -> Result<S>
    where
        S: for<'a> BinRead<Args<'a> = ()> + for<'a> BinWrite<Args<'a> = ()>,
    {
        let not = |error: binrw::Error| Error::Transport(error.to_string());
        let mut b = Cursor::new(Vec::new());
        asked.write_le(&mut b).map_err(not)?;
        let mut b = b.into_inner();
        self.transport
            .call(function, gpu, Argument::Buffer(&mut b))?;
        S::read_le(&mut Cursor::new(b)).map_err(not)
    }

    fn number(&mut self, function: &str, gpu: Option<u32>) -> Result<u32> {
        self.structure(function, gpu, 0)
    }

    fn text(&mut self, function: &str, gpu: Option<u32>, size: usize) -> Result<String> {
        let mut b = vec![0; size];
        self.transport.call(function, gpu, Argument::Text(&mut b))?;
        let text = CStr::from_bytes_until_nul(&b);
        let text = text.map_err(|_| Error::Transport(format!("{function} filled no text")))?;
        Ok(text.to_string_lossy().into_owned())
    }
}

/// How `nvidia-smi`, NVIDIA's own tool, is run: what it prints when given `arguments`.
pub trait Run {
    fn run(&mut self, arguments: &str) -> Result<String>;
}

/// The `nvidia-smi` of this machine.
#[derive(Debug, Default)]
pub struct Program;

impl Run for Program {
    fn run(&mut self, arguments: &str) -> Result<String> {
        let not = |why: String| Error::Transport(format!("nvidia-smi {arguments}: {why}"));
        let ran = std::process::Command::new("nvidia-smi")
            .args(arguments.split(' '))
            .output()
            .map_err(|error| not(error.to_string()))?;
        if !ran.status.success() {
            return Err(not(String::from_utf8_lossy(&ran.stderr).into_owned()));
        }
        Ok(String::from_utf8_lossy(&ran.stdout).into_owned())
    }
}

/// What `nvidia-smi` says of a GPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gpu {
    pub driver_version: String,
    pub uuid: String,
    pub vbios_version: String,
}

/// `nvidia-smi`: what the library says, as NVIDIA's own tool prints it.
#[derive(Debug, Default)]
pub struct Smi<R: Run = Program> {
    run: R,
}

impl<R: Run> Smi<R> {
    pub fn new(run: R) -> Self {
        Self { run }
    }

    /// The first GPU.
    pub fn gpu(&mut self) -> Result<Gpu> {
        let fields = "driver_version,uuid,vbios_version";
        let arguments = format!("--format=csv,noheader --query-gpu={fields}");
        let printed = self.run.run(&arguments)?;
        let mut gpu = printed.lines().next().unwrap_or_default().split(", ");
        let mut field = || {
            let field = gpu.next().map(str::to_string);
            field.ok_or_else(|| Error::Transport(format!("nvidia-smi printed {printed:?}")))
        };
        Ok(Gpu {
            driver_version: field()?,
            uuid: field()?,
            vbios_version: field()?,
        })
    }

    /// Whether the GPUs run confidentially.
    pub fn confidential(&mut self) -> Result<bool> {
        Ok(self.run.run("conf-compute -f")?.contains("CC status: ON"))
    }

    /// Whether the GPUs take work.
    pub fn gpus_ready(&mut self) -> Result<bool> {
        Ok(self.run.run("conf-compute -grs")?.contains("state: ready"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeware_nvidia_client::NvidiaClient;
    use teeware_test_support::{new_test_http_client, test_command, test_now, testdata_dir};

    // The library called by name in the TEE, what it is given in hex: it prints 0 and what
    // the call filled, or 1 and the error of the library.
    const CALL: &str = include_str!("../testdata/call.py");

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
            .get_rim(&report.driver_manifest(evidence.arch)?)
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
        let changed = String::from_utf8(driver.document().to_vec())?.replacen("True", "False", 1);
        let refused = Manifest::parse(changed.as_bytes());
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
            nvml.architecture(gpu)?;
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

    /// `nvidia-smi` in the TEE: what it prints recorded in `dir`, or what was recorded there.
    struct TestRun {
        dir: String,
    }

    impl Run for TestRun {
        fn run(&mut self, arguments: &str) -> Result<String> {
            let name = format!("nvidia-smi {arguments}").replace(
                |c: char| !(c.is_ascii_alphanumeric() || ".=-".contains(c)),
                "_",
            );
            let printed = test_command(&self.dir, &name, format!("nvidia-smi {arguments}"))
                .map_err(|error| Error::Transport(error.to_string()))?;
            Ok(String::from_utf8_lossy(&printed).into_owned())
        }
    }

    #[test]
    fn nvidias_own_tool_says_the_same() -> eyre::Result<()> {
        let mut nvml = new_test_nvml!();
        let mut smi = Smi::new(TestRun {
            dir: testdata_dir!(),
        });
        let ours = Gpu {
            driver_version: nvml.driver_version()?,
            uuid: nvml.uuid(0)?,
            vbios_version: nvml.vbios_version(0)?,
        };
        assert_eq!(smi.gpu()?, ours);
        let confidential = nvml.confidential_settings()?.cc_feature != 0;
        assert_eq!(smi.confidential()?, confidential);
        assert_eq!(smi.gpus_ready()?, nvml.gpus_ready()?);

        // All it says of the machine and of its GPUs.
        let mut run = TestRun {
            dir: testdata_dir!(),
        };
        let everything = run.run("-q")? + &run.run("conf-compute -q")?;
        assert!(everything.contains(&ours.uuid));
        Ok(())
    }
}
