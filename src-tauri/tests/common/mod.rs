//! Local servers for the network tests: certificates made by openssl, `openssl s_server`, and
//! small in-test stubs. Nothing here reaches beyond 127.0.0.1.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

pub fn openssl(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("openssl").current_dir(dir).args(args).stdin(Stdio::null()).output().expect("openssl runs");
    assert!(out.status.success(), "openssl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Makes `<name>.pem` and `<name>.key`, self-signed or signed by `issuer`.
pub fn make(dir: &Path, name: &str, subject: &str, issuer: Option<&str>, extensions: &str) {
    let key = format!("{name}.key");
    openssl(dir, &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", &key]);
    std::fs::write(dir.join(format!("{name}.ext")), extensions).unwrap();
    let (cert, csr, ext) = (format!("{name}.pem"), format!("{name}.csr"), format!("{name}.ext"));
    openssl(dir, &["req", "-new", "-key", &key, "-subj", subject, "-out", &csr]);
    match issuer {
        None => openssl(dir, &["x509", "-req", "-in", &csr, "-signkey", &key, "-days", "20", "-extfile", &ext, "-out", &cert]),
        Some(ca) => openssl(dir, &["x509", "-req", "-in", &csr, "-CA", &format!("{ca}.pem"), "-CAkey", &format!("{ca}.key"), "-CAcreateserial", "-days", "10", "-extfile", &ext, "-out", &cert]),
    };
}

pub const CA_EXT: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n";

pub fn leaf_ext(sans: &str) -> String {
    format!("basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName={sans}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
}

/// A test root, a `localhost` server certificate and a client certificate under it.
pub fn pki() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    make(d, "ca", "/CN=Batch B Test Root", None, CA_EXT);
    make(d, "leaf", "/CN=localhost", Some("ca"), &leaf_ext("DNS:localhost,IP:127.0.0.1"));
    make(d, "client", "/CN=Test Client", Some("ca"), &leaf_ext("DNS:client.test"));
    dir
}

pub fn read(dir: &Path, file: &str) -> String {
    std::fs::read_to_string(dir.join(file)).unwrap()
}

/// The SHA-256 fingerprint openssl prints for a certificate file, as the app writes it.
pub fn fingerprint(dir: &Path, cert: &str) -> String {
    openssl(dir, &["x509", "-in", cert, "-noout", "-fingerprint", "-sha256"]).trim().split('=').nth(1).unwrap().to_string()
}

pub struct SServer {
    pub port: u16,
    child: Child,
    log: Arc<std::sync::Mutex<String>>,
}

impl SServer {
    /// `openssl s_server` on a free loopback port.
    pub fn start(dir: &Path, args: &[&str]) -> SServer {
        Self::start_with("openssl", dir, args)
    }

    pub fn start_with(program: &str, dir: &Path, args: &[&str]) -> SServer {
        let mut child = Command::new(program)
            .current_dir(dir)
            .arg("s_server")
            .args(["-accept", "127.0.0.1:0"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("openssl s_server starts");
        let log = Arc::new(std::sync::Mutex::new(String::new()));
        let (tx, rx) = std::sync::mpsc::channel();
        let streams: [Box<dyn Read + Send>; 2] = [Box::new(child.stdout.take().unwrap()), Box::new(child.stderr.take().unwrap())];
        for stream in streams {
            let (log, tx) = (log.clone(), tx.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut line = Vec::new();
                while reader.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                    let text = String::from_utf8_lossy(&line).into_owned();
                    log.lock().unwrap().push_str(&text);
                    if let Some(port) = text.strip_prefix("ACCEPT ").and_then(|rest| rest.trim().rsplit(':').next()?.parse::<u16>().ok()) {
                        let _ = tx.send(port);
                    }
                    line.clear();
                }
            });
        }
        let port = rx.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("s_server did not start: {}", log.lock().unwrap()));
        SServer { port, child, log }
    }

    /// Everything the server printed, once `needle` has appeared (or after five seconds).
    pub fn output_containing(&self, needle: &str) -> String {
        for _ in 0..100 {
            if self.log.lock().unwrap().contains(needle) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.log.lock().unwrap().clone()
    }
}

impl Drop for SServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A server on a loopback port that handles every connection with `handle`, for the life of the
/// test process.
pub fn stub(handle: impl Fn(TcpStream) + Send + Sync + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = Arc::new(handle);
    std::thread::spawn(move || {
        for sock in listener.incoming().flatten() {
            sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
            sock.set_write_timeout(Some(Duration::from_secs(10))).ok();
            let handle = handle.clone();
            std::thread::spawn(move || handle(sock));
        }
    });
    port
}

pub fn read_line(sock: &mut TcpStream) -> Option<String> {
    let mut line = Vec::new();
    let mut b = [0u8];
    while sock.read(&mut b).ok()? == 1 {
        if b[0] == b'\n' {
            return Some(String::from_utf8_lossy(&line).trim_end().to_string());
        }
        line.push(b[0]);
    }
    None
}

pub fn send(sock: &mut TcpStream, bytes: &[u8]) {
    let _ = sock.write_all(bytes);
}
