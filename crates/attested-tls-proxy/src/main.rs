//! A tunnel to a TEE, for clients and servers that know nothing of attestation.
//!
//! In the TEE, `teeware-proxy server` takes connections over attested TLS and passes them
//! on to a server there. Elsewhere, `teeware-proxy client` takes plain connections, from
//! `curl` say, and passes them on to that TEE, after checking that it is one that is
//! expected:
//!
//! ```text
//! teeware-proxy server --listen 0.0.0.0:443 --upstream 127.0.0.1:8080 --name tee.example
//! teeware-proxy client --listen 127.0.0.1:8080 --server tee.example:443 --expect rtmr2=<hex>
//! ```

use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::Parser;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};
use teeware_attested_tls::{AttestedCertificate, AttestedVerifier, KernelReport, Policy};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// How long after a certificate could not be renewed it is tried again.
const RETRY: Duration = Duration::from_secs(60);

#[derive(Parser)]
#[command(about = "A tunnel to a TEE, attested TLS between its two ends")]
enum Command {
    /// The end in the TEE: takes attested TLS, passes it on in the clear to a server there.
    Server {
        /// Where connections are taken.
        #[arg(long)]
        listen: String,
        /// The server they are passed on to.
        #[arg(long)]
        upstream: String,
        /// The name in the certificate: what clients call this end.
        #[arg(long)]
        name: String,
        /// How long a certificate is valid; a new one is made at half of it, or of what its
        /// evidence is good for if that is less.
        #[arg(long, default_value_t = 24)]
        validity_hours: u64,
    },
    /// The other end: takes connections in the clear, passes them on to the TEE.
    Client {
        /// Where connections are taken.
        #[arg(long)]
        listen: String,
        /// The end in the TEE, as `host:port`.
        #[arg(long)]
        server: String,
        /// The name in its certificate, if not that host.
        #[arg(long)]
        name: Option<String>,
        /// What the TEE must measure, as `name=hex`: `mrtd` and `rtmr0` to `rtmr3` of a
        /// TDX domain, `measurement` of an SEV-SNP guest, and `pcr0` to `pcr23` of the
        /// NitroTPM of one on AWS. All that are given must hold.
        #[arg(long, required = true)]
        expect: Vec<Expected>,
    },
}

/// A measurement a TEE is expected to have, as `name=hex`.
#[derive(Debug, Clone)]
struct Expected {
    name: String,
    value: [u8; 48],
}

impl FromStr for Expected {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (name, value) = text.split_once('=').ok_or("it is not name=hex")?;
        let value = hex::decode(value).map_err(|e| e.to_string())?;
        let expected = Self {
            name: name.into(),
            value: value.try_into().map_err(|_| "a measurement is 48 bytes")?,
        };
        match expected.add_to(&mut Policy::default()) {
            Some(()) => Ok(expected),
            None => Err(format!("there is no measurement {name}")),
        }
    }
}

impl Expected {
    /// Has `policy` expect this too. None if nothing is measured under that name.
    fn add_to(&self, policy: &mut Policy) -> Option<()> {
        let number = |kind| self.name.strip_prefix(kind)?.parse::<u32>().ok();
        match self.name.as_str() {
            "mrtd" => policy.mr_td = Some(self.value),
            "measurement" => policy.measurement = Some(self.value),
            _ => match (number("rtmr"), number("pcr")) {
                (Some(i), _) => *policy.rtmrs.get_mut(i as usize)? = Some(self.value),
                (_, Some(i @ 0..=23)) => _ = policy.pcrs.insert(i, self.value),
                _ => return None,
            },
        }
        Some(())
    }
}

/// The policy that all of `expected` makes.
fn policy(expected: &[Expected]) -> Policy {
    let mut policy = Policy::default();
    for expected in expected {
        // Known to be one: it was read.
        expected.add_to(&mut policy);
    }
    policy
}

/// Takes TLS connections and passes each on to `upstream`, with the configuration that
/// is current when it comes.
async fn serve(
    listener: TcpListener,
    upstream: String,
    config: watch::Receiver<Arc<ServerConfig>>,
) -> eyre::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = TlsAcceptor::from(config.borrow().clone());
        let upstream = upstream.clone();
        tokio::spawn(async move {
            let passed = async {
                let mut stream = acceptor.accept(stream).await?;
                let mut upstream = TcpStream::connect(&upstream).await?;
                copy_bidirectional(&mut stream, &mut upstream).await
            };
            // A connection that fails is its own: the others go on.
            if let Err(error) = passed.await {
                eprintln!("{peer}: {error}");
            }
        });
    }
}

/// Takes connections and passes each on to `server` over TLS, which is expected to be
/// `name`.
async fn forward(
    listener: TcpListener,
    server: String,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
) -> eyre::Result<()> {
    let connector = TlsConnector::from(config);
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let (connector, server, name) = (connector.clone(), server.clone(), name.clone());
        tokio::spawn(async move {
            let passed = async {
                let tcp = TcpStream::connect(&server).await?;
                let mut server = connector.connect(name, tcp).await?;
                copy_bidirectional(&mut stream, &mut server).await
            };
            if let Err(error) = passed.await {
                eprintln!("{peer}: {error}");
            }
        });
    }
}

/// A configuration with a new certificate, and how long until it is to be renewed.
async fn issue(name: &str, validity: Duration) -> eyre::Result<(Arc<ServerConfig>, Duration)> {
    let certificate = AttestedCertificate::issue(name, validity, &KernelReport::new()?).await?;
    let left = certificate.expires.duration_since(SystemTime::now());
    let wait = (left.unwrap_or_default() / 2).max(RETRY);
    Ok((Arc::new(certificate.server_config()?), wait))
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    match Command::parse() {
        Command::Server {
            listen,
            upstream,
            name,
            validity_hours,
        } => {
            let validity = Duration::from_secs(validity_hours * 3600);
            let (first, mut wait) = issue(&name, validity).await?;
            let (renewed, config) = watch::channel(first);
            let renew = async {
                loop {
                    tokio::time::sleep(wait).await;
                    wait = match issue(&name, validity).await {
                        Ok((config, wait)) => {
                            renewed.send_replace(config);
                            wait
                        }
                        Err(error) => {
                            eprintln!("the certificate is not renewed: {error}");
                            RETRY
                        }
                    };
                }
            };
            let listener = TcpListener::bind(&listen).await?;
            tokio::select! {
                served = serve(listener, upstream, config) => served,
                () = renew => Ok(()),
            }
        }
        Command::Client {
            listen,
            server,
            name,
            expect,
        } => {
            let host = server
                .rsplit_once(':')
                .map_or(server.as_str(), |(host, _)| host);
            let name = ServerName::try_from(name.unwrap_or(host.to_string()))?;
            let verifier = AttestedVerifier::new(policy(&expect));
            let config = Arc::new(verifier.client_config()?);
            forward(TcpListener::bind(&listen).await?, server, name, config).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const NAME: &str = "tee.test";

    /// The two ends, with a certificate that is trusted for itself: what the tunnel does
    /// with a connection is not about what the certificate carries.
    #[tokio::test]
    #[allow(deprecated)] // the builders with rustls's one provider here: see the library
    async fn a_connection_goes_through_the_two_ends() -> eyre::Result<()> {
        let local = || TcpListener::bind("127.0.0.1:0");
        let key = rcgen::KeyPair::generate()?;
        let certificate =
            rcgen::CertificateParams::new(vec![NAME.to_string()])?.self_signed(&key)?;
        let key: PrivateKeyDer = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
        let server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.der().clone())?;
        let client = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        // A server that answers what it is sent, in capitals.
        let upstream = local().await?;
        let upstream_at = upstream.local_addr()?.to_string();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = upstream.accept().await.unwrap();
                let mut asked = [0; 4];
                stream.read_exact(&mut asked).await.unwrap();
                stream.write_all(&asked.to_ascii_uppercase()).await.unwrap();
            }
        });
        let (inside, outside) = (local().await?, local().await?);
        let (inside_at, outside_at) = (inside.local_addr()?.to_string(), outside.local_addr()?);
        let (_renewed, config) = watch::channel(Arc::new(server));
        tokio::spawn(serve(inside, upstream_at, config));
        let name = ServerName::try_from(NAME)?;
        tokio::spawn(forward(
            outside,
            inside_at.clone(),
            name,
            Arc::new(client.clone()),
        ));

        for _ in 0..2 {
            let mut stream = TcpStream::connect(outside_at).await?;
            stream.write_all(b"ping").await?;
            let mut answered = [0; 4];
            stream.read_exact(&mut answered).await?;
            assert_eq!(&answered, b"PING");
        }

        // An end that expects another name gets nothing through.
        let outside = local().await?;
        let outside_at = outside.local_addr()?;
        let name = ServerName::try_from("other.test")?;
        tokio::spawn(forward(outside, inside_at, name, Arc::new(client)));
        let mut stream = TcpStream::connect(outside_at).await?;
        stream.write_all(b"ping").await?;
        // Closed or reset: no answer.
        assert!(!matches!(stream.read(&mut [0; 4]).await, Ok(read) if read > 0));
        Ok(())
    }

    #[test]
    fn what_is_expected_makes_the_policy() {
        let expected = |text: &str| Expected::from_str(text);
        let hex = |byte: u8| hex::encode([byte; 48]);
        let made = policy(&[
            expected(&format!("mrtd={}", hex(3))).unwrap(),
            expected(&format!("rtmr2={}", hex(5))).unwrap(),
            expected(&format!("measurement={}", hex(7))).unwrap(),
            expected(&format!("pcr4={}", hex(9))).unwrap(),
        ]);
        let said = Policy {
            mr_td: Some([3; 48]),
            rtmrs: [None, None, Some([5; 48]), None],
            measurement: Some([7; 48]),
            pcrs: [(4, [9; 48])].into(),
        };
        assert_eq!(made, said);
        assert_eq!(policy(&[]), Policy::default());

        for name in ["rtmr4", "pcr24", "pcr", "other"] {
            assert!(expected(&format!("{name}={}", hex(1))).is_err(), "{name}");
        }
        assert!(expected(&format!("mrtd={}", "00".repeat(32))).is_err());
    }
}
