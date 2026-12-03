//! Handshakes against OpenSSL, an implementation that shares no code with this
//! one.
//!
//! Every test in `handshake.rs` runs this provider against itself, so a mistake
//! both sides make alike -- the order of a hybrid share, or of the secret --
//! passes there. These run the same handshakes against OpenSSL's `s_server`
//! and `s_client`, which implement RFC 10024 independently, so an order or
//! size this crate gets wrong fails here.
//!
//! They need OpenSSL 3.5 or later, the first with the RFC 10024 groups, and
//! are ignored by default so that a build without it is not broken:
//!
//! ```console
//! $ IC_OPENSSL=/path/to/openssl cargo test -p ic-rustls --test openssl_interop -- --ignored
//! ```
//!
//! `IC_OPENSSL` names the binary; without it, `openssl` is looked up on
//! `PATH`, and if that is missing or older than 3.5 each test says so and
//! skips. An `IC_OPENSSL` that does not run, or is too old, fails instead: it
//! was asked for by name.
//!
//! The certificates are issued at run time by OpenSSL itself, so the chain
//! this crate verifies and the key it signs with also come from the other
//! implementation. Everything runs on loopback, on ports the system chooses,
//! and every child process is killed when its test ends, however it ends.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConfig, ServerConnection,
    StreamOwned,
};

type MlKem1024 = ic_mlkem::MlKem1024;
type MlKem768 = ic_mlkem::MlKem768;

/// How long any one step may take before the test gives up on it.
const TIMEOUT: Duration = Duration::from_secs(20);

/// One RFC 10024 group: OpenSSL's name for it, and what RFC 10024 says about
/// it, written out rather than read from this crate.
struct Group {
    name: &'static str,
    ours: &'static dyn SupportedKxGroup,
    /// The `NamedGroup` codepoint, §7.
    codepoint: u16,
    /// The client's and the server's key share sizes, §4.1 and §4.2.
    client_share: usize,
    server_share: usize,
}

fn groups() -> Vec<Group> {
    vec![
        Group {
            name: "SecP384r1MLKEM1024",
            ours: ic_rustls::secp384r1_mlkem1024::<MlKem1024>(),
            codepoint: 0x11ed,
            client_share: 97 + 1568,
            server_share: 97 + 1568,
        },
        #[cfg(not(ic_approved_only))]
        Group {
            name: "X25519MLKEM768",
            ours: ic_rustls::x25519_mlkem768::<MlKem768>(),
            codepoint: 0x11ec,
            client_share: 1184 + 32,
            server_share: 1088 + 32,
        },
        Group {
            name: "SecP256r1MLKEM768",
            ours: ic_rustls::secp256r1_mlkem768::<MlKem768>(),
            codepoint: 0x11eb,
            client_share: 65 + 1184,
            server_share: 65 + 1088,
        },
    ]
}

// ---------------------------------------------------------------------------
// Finding OpenSSL
// ---------------------------------------------------------------------------

struct OpenSsl {
    exe: PathBuf,
}

/// The OpenSSL to test against, or `None` with the reason printed.
fn openssl() -> Option<OpenSsl> {
    let named = std::env::var_os("IC_OPENSSL").map(PathBuf::from);
    let explicit = named.is_some();
    let exe = named.unwrap_or_else(|| PathBuf::from("openssl"));
    let unusable = |why: String| -> Option<OpenSsl> {
        if explicit {
            panic!("IC_OPENSSL={}: {why}", exe.display());
        }
        eprintln!(
            "SKIPPED: {why}. These tests need OpenSSL 3.5 or later: put it on PATH or set IC_OPENSSL."
        );
        None
    };

    let version = match Command::new(&exe).arg("version").output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_owned(),
        Ok(out) => return unusable(format!("`openssl version` exited with {}", out.status)),
        Err(e) => return unusable(format!("could not run {}: {e}", exe.display())),
    };
    // "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)"
    let mut words = version.split_whitespace();
    let numbers: Vec<u32> = match (words.next(), words.next()) {
        (Some("OpenSSL"), Some(v)) => v.split('.').map_while(|n| n.parse().ok()).collect(),
        _ => Vec::new(),
    };
    if numbers.len() < 2 || (numbers[0], numbers[1]) < (3, 5) {
        return unusable(format!("found {version:?}, older than 3.5 or not OpenSSL"));
    }

    let listed = Command::new(&exe)
        .args(["list", "-tls-groups"])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default();
    for group in groups() {
        if !listed.split(':').any(|g| g.trim() == group.name) {
            return unusable(format!(
                "{version} does not list the TLS group {}",
                group.name
            ));
        }
    }
    let help = Command::new(&exe)
        .args(["s_server", "-help"])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stderr).into_owned())
        .unwrap_or_default();
    if !help.contains("-trace") {
        return unusable(format!("{version} was built without -trace"));
    }

    eprintln!("testing against {version} at {}", exe.display());
    Some(OpenSsl { exe })
}

// ---------------------------------------------------------------------------
// Scratch space and child processes
// ---------------------------------------------------------------------------

/// A directory removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ic-rustls-openssl-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An OpenSSL child process whose output is collected as it arrives. It is
/// killed when dropped, so a failing test leaves nothing running.
struct Proc {
    child: Child,
    stdout: Arc<Mutex<String>>,
    stderr: Arc<Mutex<String>>,
    readers: Vec<JoinHandle<()>>,
}

fn collect(mut from: impl Read + Send + 'static, into: Arc<Mutex<String>>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = from.read(&mut buf) {
            into.lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    })
}

impl Proc {
    fn spawn(openssl: &OpenSsl, args: &[&str], stdin: Option<&[u8]>) -> Self {
        let mut child = Command::new(&openssl.exe)
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("could not start openssl {args:?}: {e}"));
        if let Some(input) = stdin {
            // Written whole and closed: s_client reads it, sends it once the
            // handshake is done, and with -ign_eof carries on reading.
            let mut pipe = child.stdin.take().unwrap();
            pipe.write_all(input).unwrap();
        }
        let stdout = Arc::new(Mutex::new(String::new()));
        let stderr = Arc::new(Mutex::new(String::new()));
        let out: ChildStdout = child.stdout.take().unwrap();
        let err: ChildStderr = child.stderr.take().unwrap();
        let readers = vec![
            collect(out, Arc::clone(&stdout)),
            collect(err, Arc::clone(&stderr)),
        ];
        Self {
            child,
            stdout,
            stderr,
            readers,
        }
    }

    fn exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    /// The port `s_server -accept 127.0.0.1:0` reports it is listening on.
    fn accept_port(&mut self) -> Result<u16, String> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let text = format!(
                "{}{}",
                self.stdout.lock().unwrap(),
                self.stderr.lock().unwrap()
            );
            if let Some(port) = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("ACCEPT 127.0.0.1:"))
                .and_then(|p| p.trim().parse().ok())
            {
                return Ok(port);
            }
            if self.exited() || Instant::now() > deadline {
                return Err("s_server never reported its port".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait for the process to exit, killing it at the deadline, and return
    /// everything it wrote: (stdout, stderr).
    fn finish(mut self) -> (String, String) {
        let deadline = Instant::now() + TIMEOUT;
        while !self.exited() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
        let out = self.stdout.lock().unwrap().clone();
        let err = self.stderr.lock().unwrap().clone();
        (out, err)
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run(openssl: &OpenSsl, args: &[&str]) {
    let out = Command::new(&openssl.exe).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------
// The certificates, issued by OpenSSL
// ---------------------------------------------------------------------------

/// A root and a leaf for `localhost` it issued, both made by OpenSSL, as PEM
/// files for OpenSSL and as DER for rustls.
struct Pki {
    dir: Scratch,
    root_pem: PathBuf,
    leaf_pem: PathBuf,
    leaf_key_pem: PathBuf,
    root: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    leaf_key: PrivateKeyDer<'static>,
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 temporary path")
}

fn der_from_pem(path: &Path, label: &str) -> Vec<u8> {
    let text = std::fs::read(path).unwrap();
    let mut der = vec![0u8; text.len()];
    let n = ic_pkix::pem::decode(label, &text, &mut der)
        .unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
    der.truncate(n);
    der
}

/// `curve` is an OpenSSL curve name such as `P-256`; `digest` signs both
/// certificates.
fn openssl_pki(openssl: &OpenSsl, curve: &str, digest: &str) -> Pki {
    let dir = Scratch::new();
    let (root_pem, root_key) = (dir.path("root.pem"), dir.path("root.key"));
    let (leaf_pem, leaf_key_pem) = (dir.path("leaf.pem"), dir.path("leaf.key"));
    let curve = format!("ec_paramgen_curve:{curve}");
    let digest = format!("-{digest}");
    run(
        openssl,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            &curve,
            "-noenc",
            "-days",
            "2",
            &digest,
            "-subj",
            "/CN=openssl interop root",
            "-keyout",
            path_str(&root_key),
            "-out",
            path_str(&root_pem),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ],
    );
    run(
        openssl,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            &curve,
            "-noenc",
            "-days",
            "2",
            &digest,
            "-subj",
            "/CN=localhost",
            "-CA",
            path_str(&root_pem),
            "-CAkey",
            path_str(&root_key),
            "-keyout",
            path_str(&leaf_key_pem),
            "-out",
            path_str(&leaf_pem),
            "-addext",
            "subjectAltName=DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=serverAuth",
        ],
    );
    let root = CertificateDer::from(der_from_pem(&root_pem, ic_pkix::pem::CERTIFICATE));
    let leaf = CertificateDer::from(der_from_pem(&leaf_pem, ic_pkix::pem::CERTIFICATE));
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_from_pem(
        &leaf_key_pem,
        ic_pkix::pem::PRIVATE_KEY,
    )));
    Pki {
        dir,
        root_pem,
        leaf_pem,
        leaf_key_pem,
        root,
        leaf,
        leaf_key,
    }
}

// ---------------------------------------------------------------------------
// The rustls side
// ---------------------------------------------------------------------------

/// A TLS 1.3 provider whose only key exchange is `group`.
fn only(group: &'static dyn SupportedKxGroup) -> Arc<CryptoProvider> {
    let mut p = ic_rustls::hybrid_provider::<MlKem1024, MlKem768>();
    p.kx_groups = vec![group];
    Arc::new(p)
}

fn client_config(provider: Arc<CryptoProvider>, pki: &Pki) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(pki.root.clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn server_config(provider: Arc<CryptoProvider>, pki: &Pki) -> ServerConfig {
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![pki.leaf.clone()], pki.leaf_key.clone_key())
        .unwrap()
}

/// One line of application data, without its line ending.
fn read_line(from: &mut impl Read) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < 256 {
        match from.read(&mut byte) {
            Ok(0) => return Err(format!("the peer closed after {line:?}")),
            Ok(_) if byte[0] == b'\n' => {
                return Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
            }
            Ok(_) => line.push(byte[0]),
            Err(e) => return Err(format!("reading application data: {e}")),
        }
    }
    Err("no line ending in 256 bytes".into())
}

fn loopback(stream: &TcpStream) {
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
}

/// Accept one connection, or give up when `peer` exits or time runs out.
fn accept(listener: &TcpListener, peer: &mut Proc) -> Result<TcpStream, String> {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                loopback(&stream);
                return Ok(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if peer.exited() || Instant::now() > deadline {
                    return Err("s_client never connected".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("accept: {e}")),
        }
    }
}

// ---------------------------------------------------------------------------
// What OpenSSL reports
// ---------------------------------------------------------------------------

/// From an OpenSSL `-trace`, each key_share extension in the order the
/// handshake carried them: the group it names and the extension's length.
fn key_shares(trace: &str) -> Vec<(String, usize)> {
    let mut shares = Vec::new();
    let mut lines = trace.lines();
    while let Some(line) = lines.next() {
        let Some(len) = line
            .split("extension_type=key_share(51), length=")
            .nth(1)
            .and_then(|n| n.trim().parse().ok())
        else {
            continue;
        };
        let group = lines
            .by_ref()
            .find_map(|l| l.trim().strip_prefix("NamedGroup: "))
            .unwrap_or("")
            .to_owned();
        shares.push((group, len));
    }
    shares
}

/// The key shares a full handshake on `group` carries, as OpenSSL's trace
/// prints them: the ClientHello's, a list of one entry (2 bytes of list
/// length, 2 of group, 2 of share length, then the share), and the
/// ServerHello's (2 of group, 2 of length, the share). The sizes are RFC
/// 10024's, so a share of the wrong size fails here even if it was accepted.
fn expected_key_shares(group: &Group) -> Vec<(String, usize)> {
    let named = format!("{} ({})", group.name, group.codepoint);
    vec![
        (named.clone(), 6 + group.client_share),
        (named, 4 + group.server_share),
    ]
}

fn report(what: &str, error: &str, out: &str, err: &str) -> String {
    format!("{what}: {error}\n--- openssl stdout ---\n{out}\n--- openssl stderr ---\n{err}")
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

/// rustls client, `s_server` echoing each line reversed. Returns the rustls
/// connection and what OpenSSL wrote.
fn rustls_client_to_s_server(
    openssl: &OpenSsl,
    pki: &Pki,
    provider: Arc<CryptoProvider>,
    server_args: &[&str],
) -> (Result<ClientConnection, String>, String, String) {
    rustls_client_to_s_server_with(
        openssl,
        pki,
        client_config(provider, pki),
        "-tls1_3",
        server_args,
    )
}

/// As [`rustls_client_to_s_server`], with the client configuration and the
/// s_server protocol flag given.
fn rustls_client_to_s_server_with(
    openssl: &OpenSsl,
    pki: &Pki,
    config: Arc<ClientConfig>,
    version: &str,
    server_args: &[&str],
) -> (Result<ClientConnection, String>, String, String) {
    let mut args = vec![
        "s_server",
        "-accept",
        "127.0.0.1:0",
        "-naccept",
        "1",
        "-rev",
        version,
        "-trace",
        "-cert",
        path_str(&pki.leaf_pem),
        "-key",
        path_str(&pki.leaf_key_pem),
    ];
    args.extend_from_slice(server_args);
    let mut server = Proc::spawn(openssl, &args, None);
    let result = (|| {
        let port = server.accept_port()?;
        let tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect: {e}"))?;
        loopback(&tcp);
        let conn = ClientConnection::new(config, ServerName::try_from("localhost").unwrap())
            .map_err(|e| e.to_string())?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"ping\n")
            .map_err(|e| format!("handshake or write: {e}"))?;
        let reply = read_line(&mut tls)?;
        if reply != "gnip" {
            return Err(format!("s_server -rev answered {reply:?}, not \"gnip\""));
        }
        tls.conn.send_close_notify();
        let _ = tls.flush();
        Ok(tls.conn)
    })();
    let (out, err) = server.finish();
    (result, out, err)
}

/// For each RFC 10024 group: this crate's client, offering that group alone,
/// completes a handshake with `openssl s_server -groups <group>` and carries
/// data both ways, and both sides report that group.
#[test]
#[ignore = "needs OpenSSL 3.5 or later: set IC_OPENSSL or put openssl on PATH"]
fn rustls_client_and_openssl_server_agree_on_each_hybrid_group() {
    let Some(openssl) = openssl() else { return };
    let pki = openssl_pki(&openssl, "P-256", "sha256");
    for group in groups() {
        let (result, out, err) =
            rustls_client_to_s_server(&openssl, &pki, only(group.ours), &["-groups", group.name]);
        let conn = result.unwrap_or_else(|e| panic!("{}", report(group.name, &e, &out, &err)));

        let ours = conn.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(u16::from(ours), group.codepoint, "{}: rustls", group.name);
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert!(
            err.contains(&format!("Peer Temp Key: {}", group.name)),
            "{}",
            report(group.name, "s_server did not report the group", &out, &err)
        );
        assert_eq!(
            key_shares(&out),
            expected_key_shares(&group),
            "{}",
            report(group.name, "the key shares OpenSSL saw", &out, &err)
        );
        eprintln!(
            "{}: rustls client -> s_server: ok; s_server: \"Peer Temp Key: {}\"; key_share {:?}",
            group.name,
            group.name,
            key_shares(&out)
        );
    }
}

/// What one `s_client` run against this crate's server produced.
struct ClientRun {
    result: Result<ServerConnection, String>,
    out: String,
    err: String,
}

/// `s_client` sends "ping"; this crate's server answers "pong" and closes.
fn s_client_to_rustls_server(
    openssl: &OpenSsl,
    pki: &Pki,
    server: Arc<ServerConfig>,
    client_args: &[&str],
) -> ClientRun {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connect = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let mut args = vec![
        "s_client",
        "-connect",
        &connect,
        "-servername",
        "localhost",
        "-tls1_3",
        "-trace",
        "-ign_eof",
        "-CAfile",
        path_str(&pki.root_pem),
        "-verify_return_error",
        "-verify_hostname",
        "localhost",
    ];
    args.extend_from_slice(client_args);
    let mut client = Proc::spawn(openssl, &args, Some(b"ping\n"));
    let result = (|| {
        let tcp = accept(&listener, &mut client)?;
        let conn = ServerConnection::new(server).map_err(|e| e.to_string())?;
        let mut tls = StreamOwned::new(conn, tcp);
        let line = read_line(&mut tls)?;
        if line != "ping" {
            return Err(format!("s_client sent {line:?}, not \"ping\""));
        }
        tls.write_all(b"pong\n")
            .map_err(|e| format!("writing: {e}"))?;
        tls.conn.send_close_notify();
        tls.flush().map_err(|e| format!("flushing: {e}"))?;
        Ok(tls.conn)
    })();
    let (out, err) = client.finish();
    ClientRun { result, out, err }
}

/// For each RFC 10024 group: `openssl s_client -groups <group>` completes a
/// handshake with this crate's hybrid server, verifies its chain, and carries
/// data both ways, and both sides report that group.
#[test]
#[ignore = "needs OpenSSL 3.5 or later: set IC_OPENSSL or put openssl on PATH"]
fn openssl_client_and_rustls_server_agree_on_each_hybrid_group() {
    let Some(openssl) = openssl() else { return };
    let pki = openssl_pki(&openssl, "P-256", "sha256");
    let server = Arc::new(server_config(
        ic_rustls::arc_hybrid_provider::<MlKem1024, MlKem768>(),
        &pki,
    ));
    for group in groups() {
        let run = s_client_to_rustls_server(
            &openssl,
            &pki,
            Arc::clone(&server),
            &["-groups", group.name],
        );
        let (out, err) = (&run.out, &run.err);
        let conn = run
            .result
            .unwrap_or_else(|e| panic!("{}", report(group.name, &e, out, err)));

        let ours = conn.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(u16::from(ours), group.codepoint, "{}: rustls", group.name);
        assert_eq!(conn.handshake_kind(), Some(HandshakeKind::Full));
        for evidence in [
            format!("Negotiated TLS1.3 group: {}", group.name),
            "Verify return code: 0 (ok)".to_owned(),
            "pong".to_owned(),
        ] {
            assert!(
                out.contains(&evidence),
                "{}",
                report(
                    group.name,
                    &format!("s_client did not print {evidence:?}"),
                    out,
                    err
                )
            );
        }
        assert_eq!(
            key_shares(out),
            expected_key_shares(&group),
            "{}",
            report(group.name, "the key shares OpenSSL saw", out, err)
        );
        eprintln!(
            "{}: s_client -> rustls server: ok; s_client: \"Negotiated TLS1.3 group: {}\"; key_share {:?}",
            group.name,
            group.name,
            key_shares(out)
        );
    }
}

/// An OpenSSL server with a P-521 key, under a P-521 root that signs with
/// SHA-512, authenticates itself to this crate's client: the chain verifies
/// with ecdsa-with-SHA512 and the handshake signature is
/// ecdsa_secp521r1_sha512 (0x0603). A client that does not offer 0x0603
/// cannot complete the same handshake, so the scheme is what carried it.
#[test]
#[ignore = "needs OpenSSL 3.5 or later: set IC_OPENSSL or put openssl on PATH"]
fn an_openssl_p521_server_authenticates_to_the_rustls_client() {
    let Some(openssl) = openssl() else { return };
    let pki = openssl_pki(&openssl, "P-521", "sha512");

    let (result, out, err) =
        rustls_client_to_s_server(&openssl, &pki, ic_rustls::arc_provider(), &[]);
    let conn = result.unwrap_or_else(|e| panic!("{}", report("P-521", &e, &out, &err)));
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let scheme = "Signature Algorithm: ecdsa_secp521r1_sha512 (0x0603)";
    assert!(
        out.contains(scheme),
        "{}",
        report("P-521", "s_server did not sign with 0x0603", &out, &err)
    );
    eprintln!("P-521: rustls client -> s_server: ok; s_server trace: \"{scheme}\"");

    let mut without = ic_rustls::provider();
    let mapping: Vec<_> = ic_rustls::SUPPORTED_SIG_ALGS
        .mapping
        .iter()
        .filter(|(scheme, _)| *scheme != rustls::SignatureScheme::ECDSA_NISTP521_SHA512)
        .copied()
        .collect();
    without.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
        all: ic_rustls::SUPPORTED_SIG_ALGS.all,
        mapping: Box::leak(mapping.into_boxed_slice()),
    };
    let (result, out, err) = rustls_client_to_s_server(&openssl, &pki, Arc::new(without), &[]);
    assert!(
        result.is_err(),
        "{}",
        report(
            "P-521",
            "a client without 0x0603 completed the handshake",
            &out,
            &err
        )
    );
}

/// `s_client` resumes from a ticket this crate's [`Ticketer`] issued, over a
/// hybrid handshake: the second connection reports "Reused", the server
/// reports a resumed handshake, and the hybrid group runs again (psk_dhe_ke).
///
/// [`Ticketer`]: ic_rustls::ticketer::Ticketer
#[test]
#[ignore = "needs OpenSSL 3.5 or later: set IC_OPENSSL or put openssl on PATH"]
fn openssl_client_resumes_from_a_rustls_ticket() {
    let Some(openssl) = openssl() else { return };
    let pki = openssl_pki(&openssl, "P-256", "sha256");
    let mut config = server_config(
        ic_rustls::arc_hybrid_provider::<MlKem1024, MlKem768>(),
        &pki,
    );
    config.ticketer = ic_rustls::ticketer::Ticketer::new().unwrap();
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let server = Arc::new(config);

    let session = pki.dir.path("session.pem");
    let session = path_str(&session);
    let group = "SecP384r1MLKEM1024";
    for (step, (flag, kind, printed)) in [
        ("-sess_out", HandshakeKind::Full, "New, TLSv1.3"),
        ("-sess_in", HandshakeKind::Resumed, "Reused, TLSv1.3"),
    ]
    .into_iter()
    .enumerate()
    {
        let run = s_client_to_rustls_server(
            &openssl,
            &pki,
            Arc::clone(&server),
            &["-groups", group, flag, session],
        );
        let (out, err) = (&run.out, &run.err);
        let what = format!("connection {} ({flag})", step + 1);
        let conn = run
            .result
            .unwrap_or_else(|e| panic!("{}", report(&what, &e, out, err)));
        assert_eq!(conn.handshake_kind(), Some(kind), "{what}: rustls");
        assert_eq!(
            u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
            0x11ed,
            "{what}: rustls"
        );
        for evidence in [printed, &format!("Negotiated TLS1.3 group: {group}")] {
            assert!(
                out.contains(evidence),
                "{}",
                report(
                    &what,
                    &format!("s_client did not print {evidence:?}"),
                    out,
                    err
                )
            );
        }
        eprintln!("{what}: s_client printed \"{printed}\"; rustls: {kind:?} on {group}");
    }
}

/// The exclusive CNSA 2.0 provider against OpenSSL, both ways, over an
/// OpenSSL-issued P-384 chain signed with SHA-384: the handshake runs on
/// SecP384r1MLKEM1024 and TLS_AES_256_GCM_SHA384 and is signed with
/// ecdsa_secp384r1_sha384 (0x0503), and each side reports so. Then the
/// refusals: an `s_server` that offers only X25519MLKEM768, or a P-256 chain,
/// and an `s_client` that offers only X25519 or only TLS_AES_128_GCM_SHA256,
/// cannot complete a handshake with it.
#[test]
#[ignore = "needs OpenSSL 3.5 or later: set IC_OPENSSL or put openssl on PATH"]
fn the_cnsa2_provider_interoperates_with_openssl_and_refuses_outsiders() {
    let Some(openssl) = openssl() else { return };
    let pki = openssl_pki(&openssl, "P-384", "sha384");
    let cnsa = || ic_rustls::arc_cnsa2_provider::<MlKem1024>();
    let group = "SecP384r1MLKEM1024";

    // OpenSSL 3.5's default groups leave SecP384r1MLKEM1024 out, so each
    // side is given it among others, and the CNSA side must pick it.
    let offered = ["-groups", "X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-384"];

    // rustls client -> s_server.
    let (result, out, err) = rustls_client_to_s_server(&openssl, &pki, cnsa(), &offered);
    let conn = result.unwrap_or_else(|e| panic!("{}", report("cnsa2 client", &e, &out, &err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x11ed
    );
    assert_eq!(
        conn.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
    for evidence in [
        "Signature Algorithm: ecdsa_secp384r1_sha384 (0x0503)",
        "TLS_AES_256_GCM_SHA384",
    ] {
        assert!(
            out.contains(evidence),
            "{}",
            report(
                "cnsa2 client",
                &format!("s_server did not print {evidence:?}"),
                &out,
                &err
            )
        );
    }
    assert!(
        err.contains(&format!("Peer Temp Key: {group}")),
        "{}",
        report(
            "cnsa2 client",
            "s_server did not report the group",
            &out,
            &err
        )
    );
    eprintln!("cnsa2: rustls client -> s_server: ok on {group}, AES-256-GCM, 0x0503");

    // s_client -> rustls server.
    let server = Arc::new(server_config(cnsa(), &pki));
    let run = s_client_to_rustls_server(&openssl, &pki, Arc::clone(&server), &offered);
    let (out, err) = (&run.out, &run.err);
    let conn = run
        .result
        .unwrap_or_else(|e| panic!("{}", report("cnsa2 server", &e, out, err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x11ed
    );
    for evidence in [
        format!("Negotiated TLS1.3 group: {group}"),
        "TLS_AES_256_GCM_SHA384".to_owned(),
        "Verify return code: 0 (ok)".to_owned(),
        "pong".to_owned(),
    ] {
        assert!(
            out.contains(&evidence),
            "{}",
            report(
                "cnsa2 server",
                &format!("s_client did not print {evidence:?}"),
                out,
                err
            )
        );
    }
    eprintln!("cnsa2: s_client -> rustls server: ok on {group}, AES-256-GCM");

    // Outsiders. A server offering only a category 3 hybrid.
    let (result, out, err) =
        rustls_client_to_s_server(&openssl, &pki, cnsa(), &["-groups", "X25519MLKEM768"]);
    assert!(
        result.is_err(),
        "{}",
        report("cnsa2 client", "negotiated X25519MLKEM768", &out, &err)
    );
    // A server whose chain is P-256: no CNSA signature verifies it.
    let p256 = openssl_pki(&openssl, "P-256", "sha256");
    let (result, out, err) = rustls_client_to_s_server(&openssl, &p256, cnsa(), &offered);
    assert!(
        result.is_err(),
        "{}",
        report("cnsa2 client", "accepted a P-256 chain", &out, &err)
    );
    // Clients offering only a classical group, or only AES-128.
    for args in [
        &["-groups", "X25519"][..],
        &[
            "-groups",
            "SecP384r1MLKEM1024",
            "-ciphersuites",
            "TLS_AES_128_GCM_SHA256",
        ][..],
    ] {
        let run = s_client_to_rustls_server(&openssl, &pki, Arc::clone(&server), args);
        assert!(
            run.result.is_err(),
            "{}",
            report(
                &format!("cnsa2 server, s_client {args:?}"),
                "completed a handshake",
                &run.out,
                &run.err
            )
        );
    }
    eprintln!("cnsa2: X25519MLKEM768, a P-256 chain, X25519 and AES-128 each refused");
}

/// The default provider against OpenSSL: CNSA 2.0 first, post-quantum
/// fallback, never classical.
///
/// Against an OpenSSL that offers SecP384r1MLKEM1024 (0x11ED) beside
/// X25519MLKEM768 it negotiates 0x11ED with TLS_AES_256_GCM_SHA384, as client
/// and as server, and the diagnostics report `cnsa-2.0`. Against one that
/// offers only X25519MLKEM768 it falls back to that, both ways, and the
/// diagnostics report the fallback and recommend 0x11ED. Against an
/// X25519-only peer it refuses, both ways; `compat_provider`, the named
/// opt-out, reaches that peer and is reported `classical`.
///
/// As a server it follows the client's order, as rustls 0.23 does: an
/// `s_client` that lists 0x11ED first gets it, and one that lists
/// X25519MLKEM768 first gets that, and the diagnostics report the fallback.
#[test]
#[ignore = "needs OpenSSL 3.5 or later: set IC_OPENSSL or put openssl on PATH"]
fn the_default_provider_prefers_cnsa_falls_back_to_a_hybrid_and_refuses_classical() {
    use ic_rustls::diagnostics::{assess, Outcome};

    let Some(openssl) = openssl() else { return };
    let pki = openssl_pki(&openssl, "P-384", "sha384");
    let both = ["-groups", "X25519MLKEM768:SecP384r1MLKEM1024"];
    let fallback = ["-groups", "X25519MLKEM768"];
    let classical = ["-groups", "X25519"];

    // rustls client -> s_server offering both: 0x11ED.
    let (result, out, err) =
        rustls_client_to_s_server(&openssl, &pki, ic_rustls::arc_provider(), &both);
    let conn = result.unwrap_or_else(|e| panic!("{}", report("default client", &e, &out, &err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x11ed
    );
    assert_eq!(
        conn.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
    let diag = assess(&conn);
    assert_eq!(diag.outcome, Outcome::Cnsa2, "{}", diag.to_json());
    assert!(
        err.contains("Peer Temp Key: SecP384r1MLKEM1024"),
        "{}",
        report(
            "default client",
            "s_server did not report 0x11ED",
            &out,
            &err
        )
    );
    eprintln!("default: rustls client -> s_server [X25519MLKEM768:SecP384r1MLKEM1024]: SecP384r1MLKEM1024, TLS_AES_256_GCM_SHA384; {}", diag.to_json());

    // s_client offering both, 0x11ED first -> rustls server: 0x11ED.
    let server = Arc::new(server_config(ic_rustls::arc_provider(), &pki));
    let cnsa_first = ["-groups", "SecP384r1MLKEM1024:X25519MLKEM768"];
    let run = s_client_to_rustls_server(&openssl, &pki, Arc::clone(&server), &cnsa_first);
    let (out, err) = (&run.out, &run.err);
    let conn = run
        .result
        .unwrap_or_else(|e| panic!("{}", report("default server", &e, out, err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x11ed
    );
    for evidence in [
        "Negotiated TLS1.3 group: SecP384r1MLKEM1024",
        "TLS_AES_256_GCM_SHA384",
        "Verify return code: 0 (ok)",
        "pong",
    ] {
        assert!(
            out.contains(evidence),
            "{}",
            report(
                "default server",
                &format!("s_client did not print {evidence:?}"),
                out,
                err
            )
        );
    }
    assert_eq!(assess(&conn).outcome, Outcome::Cnsa2);
    eprintln!("default: s_client [SecP384r1MLKEM1024:X25519MLKEM768] -> rustls server: SecP384r1MLKEM1024");

    // The same two groups, X25519MLKEM768 first: the server follows the
    // client's order, and says it fell back.
    let run = s_client_to_rustls_server(&openssl, &pki, Arc::clone(&server), &both);
    let (out, err) = (&run.out, &run.err);
    let conn = run
        .result
        .unwrap_or_else(|e| panic!("{}", report("default server", &e, out, err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x11ec
    );
    assert_eq!(assess(&conn).outcome, Outcome::PqFallback);
    eprintln!("default: s_client [X25519MLKEM768:SecP384r1MLKEM1024] -> rustls server: X25519MLKEM768 (client's order), reported pq-fallback");

    // rustls client -> s_server offering only X25519MLKEM768: the fallback.
    let (result, out, err) =
        rustls_client_to_s_server(&openssl, &pki, ic_rustls::arc_provider(), &fallback);
    let conn = result.unwrap_or_else(|e| panic!("{}", report("default client", &e, &out, &err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x11ec
    );
    let diag = assess(&conn);
    assert_eq!(diag.outcome, Outcome::PqFallback);
    let json = diag.to_json();
    assert!(json.contains("did not offer SecP384r1MLKEM1024"), "{json}");
    assert!(
        json.contains("The peer can enable SecP384r1MLKEM1024"),
        "{json}"
    );
    assert!(
        err.contains("Peer Temp Key: X25519MLKEM768"),
        "{}",
        report(
            "default client",
            "s_server did not report X25519MLKEM768",
            &out,
            &err
        )
    );
    eprintln!("default: rustls client -> s_server [X25519MLKEM768]: X25519MLKEM768; {json}");

    // s_client offering only X25519MLKEM768 -> rustls server: the fallback.
    let run = s_client_to_rustls_server(&openssl, &pki, Arc::clone(&server), &fallback);
    let (out, err) = (&run.out, &run.err);
    let conn = run
        .result
        .unwrap_or_else(|e| panic!("{}", report("default server", &e, out, err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x11ec
    );
    assert!(
        out.contains("Negotiated TLS1.3 group: X25519MLKEM768"),
        "{}",
        report("default server", "group", out, err)
    );
    assert_eq!(assess(&conn).outcome, Outcome::PqFallback);
    eprintln!("default: s_client [X25519MLKEM768] -> rustls server: X25519MLKEM768");

    // X25519 alone: refused both ways.
    let (result, out, err) =
        rustls_client_to_s_server(&openssl, &pki, ic_rustls::arc_provider(), &classical);
    assert!(
        result.is_err(),
        "{}",
        report(
            "default client",
            "negotiated with an X25519-only server",
            &out,
            &err
        )
    );
    let run = s_client_to_rustls_server(&openssl, &pki, Arc::clone(&server), &classical);
    assert!(
        run.result.is_err(),
        "{}",
        report(
            "default server",
            "accepted an X25519-only client",
            &run.out,
            &run.err
        )
    );
    eprintln!("default: an X25519-only s_server and an X25519-only s_client each refused");

    // The opt-out reaches that peer, and says it is classical.
    let (result, out, err) =
        rustls_client_to_s_server(&openssl, &pki, ic_rustls::arc_compat_provider(), &classical);
    let conn = result.unwrap_or_else(|e| panic!("{}", report("compat client", &e, &out, &err)));
    assert_eq!(
        u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
        0x001d
    );
    assert_eq!(assess(&conn).outcome, Outcome::NotQuantumSafe);
    eprintln!("compat: rustls client -> s_server [X25519]: x25519, reported not-quantum-safe");
}

/// The client-side default against classical-only OpenSSL servers (owner
/// amendment D5a): it connects, prefers TLS 1.3 and P-384, falls back to
/// TLS 1.2 with ECDHE and AES-256-GCM only for a TLS 1.2-only server, and
/// reports each connection `not-quantum-safe`. Against a server that offers
/// 0x11ED it still reaches CNSA 2.0. A server built from the default
/// provider refuses a classical-only `s_client`.
#[test]
#[ignore = "needs OpenSSL 3.5 or later: set IC_OPENSSL or put openssl on PATH"]
fn the_client_default_reaches_a_classical_server_flagged_and_servers_stay_pq_only() {
    use ic_rustls::diagnostics::{assess, Outcome};

    let Some(openssl) = openssl() else { return };
    let pki = openssl_pki(&openssl, "P-384", "sha384");
    let client = || {
        let mut roots = RootCertStore::empty();
        roots.add(pki.root.clone()).unwrap();
        Arc::new(
            ClientConfig::builder_with_provider(ic_rustls::arc_client_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    };

    // A server with 0x11ED: CNSA 2.0, as with the default provider.
    let (result, out, err) = rustls_client_to_s_server_with(
        &openssl,
        &pki,
        client(),
        "-tls1_3",
        &["-groups", "X25519MLKEM768:SecP384r1MLKEM1024:X25519"],
    );
    let conn = result.unwrap_or_else(|e| panic!("{}", report("client default", &e, &out, &err)));
    assert_eq!(assess(&conn).outcome, Outcome::Cnsa2);
    eprintln!("client default: s_server [X25519MLKEM768:SecP384r1MLKEM1024:X25519]: SecP384r1MLKEM1024, cnsa-2.0");

    // Classical groups only, TLS 1.3: P-384 is the client's first classical
    // choice, X25519 the next.
    for (groups, want, name) in [
        ("P-384:X25519:P-256", 0x0018u16, "secp384r1"),
        ("X25519", 0x001d, "x25519"),
    ] {
        let (result, out, err) = rustls_client_to_s_server_with(
            &openssl,
            &pki,
            client(),
            "-tls1_3",
            &["-groups", groups],
        );
        let conn =
            result.unwrap_or_else(|e| panic!("{}", report("client default", &e, &out, &err)));
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            u16::from(conn.negotiated_key_exchange_group().unwrap().name()),
            want
        );
        let diag = assess(&conn);
        assert_eq!(diag.outcome, Outcome::NotQuantumSafe, "{}", diag.to_json());
        assert_eq!(diag.quantum_safe(), Some(false));
        let json = diag.to_json();
        for evidence in [
            "\"outcome\":\"not-quantum-safe\"",
            "\"quantumSafe\":false",
            "Not quantum-safe",
            "offered none",
            "The peer can enable SecP384r1MLKEM1024",
        ] {
            assert!(json.contains(evidence), "{evidence}: {json}");
        }
        eprintln!("client default: s_server -tls1_3 [{groups}]: {name}; {json}");
    }

    // TLS 1.2 only: the last resort, ECDHE with AES-256-GCM.
    let (result, out, err) =
        rustls_client_to_s_server_with(&openssl, &pki, client(), "-tls1_2", &[]);
    let conn = result.unwrap_or_else(|e| panic!("{}", report("client default", &e, &out, &err)));
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    assert_eq!(
        conn.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    );
    let diag = assess(&conn);
    assert_eq!(diag.outcome, Outcome::NotQuantumSafe);
    let json = diag.to_json();
    assert!(json.contains("does not offer TLS 1.3"), "{json}");
    eprintln!("client default: s_server -tls1_2: TLSv1_2, ECDHE-ECDSA-AES256-GCM-SHA384; {json}");

    // The strict default as a client still refuses that server.
    let (result, out, err) = rustls_client_to_s_server(
        &openssl,
        &pki,
        ic_rustls::arc_provider(),
        &["-groups", "X25519"],
    );
    assert!(
        result.is_err(),
        "{}",
        report("default client", "connected classically", &out, &err)
    );

    // Servers stay post-quantum only: a classical-only s_client is refused.
    let server = Arc::new(server_config(ic_rustls::arc_provider(), &pki));
    for groups in ["P-384:X25519:P-256", "X25519"] {
        let run =
            s_client_to_rustls_server(&openssl, &pki, Arc::clone(&server), &["-groups", groups]);
        assert!(
            run.result.is_err(),
            "{}",
            report(
                "default server",
                "accepted a classical-only client",
                &run.out,
                &run.err
            )
        );
    }
    eprintln!("default server: classical-only s_client [P-384:X25519:P-256] and [X25519] refused");
}
