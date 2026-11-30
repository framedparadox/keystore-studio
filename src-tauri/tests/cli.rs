//! `kstudio` against openssl and keytool, through the same entry point as the binary.

mod common;

use common::{CA_EXT, SServer, leaf_ext, make, openssl, read};
use keystore_studio_lib::cli::{self, EXPIRED, EXPIRING, FAILED, OK, USAGE};
use std::path::Path;
use std::process::Command;

struct Run {
    code: u8,
    out: Vec<u8>,
    err: String,
}

impl Run {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }
}

fn kstudio(args: &[&str], stdin: &str) -> Run {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run(&args, &mut stdin.as_bytes(), &mut out, &mut err);
    Run { code, out, err: String::from_utf8_lossy(&err).into_owned() }
}

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

fn pki() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    make(d.path(), "ca", "/CN=CLI Root", None, CA_EXT);
    make(d.path(), "leaf", "/CN=cli.test", Some("ca"), &leaf_ext("DNS:cli.test,DNS:localhost"));
    d
}

#[test]
fn expiry_exit_codes_agree_with_openssl() {
    let d = pki();
    let dir = d.path();
    let leaf = path(dir, "leaf.pem");
    // The leaf lasts 10 days; `openssl x509 -checkend` answers the same question.
    for (days, expected) in [("5", OK), ("30", EXPIRING)] {
        let seconds = (days.parse::<u64>().unwrap() * 86_400).to_string();
        let soon = !Command::new("openssl").args(["x509", "-in", &leaf, "-checkend", &seconds, "-noout"]).status().unwrap().success();
        assert_eq!(soon, expected == EXPIRING);
        let r = kstudio(&["check-expiry", &leaf, "--days", days], "");
        assert_eq!(r.code, expected, "{}{}", r.text(), r.err);
        assert!(r.text().contains("CN=cli.test"));
    }
    // `openssl ca` takes fixed dates on every version; `req -not_after` needs OpenSSL 3.4.
    let config = "[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\nnew_certs_dir=.\ndefault_md=sha256\nrand_serial=yes\npolicy=p\n[p]\ncommonName=supplied\n";
    std::fs::write(dir.join("old.cnf"), config).unwrap();
    std::fs::write(dir.join("index.txt"), "").unwrap();
    openssl(dir, &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "old.key"]);
    openssl(dir, &["req", "-new", "-key", "old.key", "-subj", "/CN=old", "-out", "old.csr"]);
    openssl(
        dir,
        &["ca", "-config", "old.cnf", "-batch", "-notext", "-selfsign", "-keyfile", "old.key", "-in", "old.csr", "-startdate", "20200101000000Z", "-enddate", "20200201000000Z", "-out", "old.pem"],
    );
    let old = path(dir, "old.pem");
    let r = kstudio(&["check-expiry", &leaf, &old, "--days", "30", "--json"], "");
    assert_eq!(r.code, EXPIRED, "the worst result decides");
    let json: serde_json::Value = serde_json::from_slice(&r.out).unwrap();
    assert_eq!((json[0]["status"].as_str(), json[1]["status"].as_str()), (Some("expiring"), Some("expired")));
    // Unreadable beats expired: a check that was not made must not pass.
    assert_eq!(kstudio(&["check-expiry", &old, &path(dir, "missing.pem")], "").code, FAILED);
    assert_eq!(kstudio(&["check-expiry", &path(dir, "leaf.key")], "").code, FAILED);
    // A bundle: every certificate counts. And standard input.
    let bundle = format!("{}{}", read(dir, "leaf.pem"), read(dir, "ca.pem"));
    let r = kstudio(&["check-expiry", "-", "--days", "1"], &bundle);
    assert_eq!((r.code, r.text().lines().count()), (OK, 2));
    // A server.
    let server = SServer::start(dir, &["-cert", "leaf.pem", "-key", "leaf.key", "-www"]);
    let target = format!("127.0.0.1:{}", server.port);
    assert_eq!(kstudio(&["check-expiry", "--tls", &target, "--days", "5"], "").code, OK);
    assert_eq!(kstudio(&["check-expiry", "--tls", &target], "").code, EXPIRING);
    drop(server);
    assert_eq!(kstudio(&["check-expiry", "--tls", &target], "").code, FAILED);
    for bad in [&["check-expiry"][..], &["check-expiry", &leaf, "--days", "x"], &["check-expiry", &leaf, "--starttls", "smtp"]] {
        assert_ne!(kstudio(bad, "").code, OK);
    }
}

#[test]
fn passwords_come_from_the_environment_a_file_or_stdin_only() {
    let d = pki();
    let dir = d.path();
    openssl(dir, &["pkcs12", "-export", "-inkey", "leaf.key", "-in", "leaf.pem", "-certfile", "ca.pem", "-name", "web", "-passout", "pass:store-pw", "-out", "s.p12"]);
    let store = path(dir, "s.p12");
    for args in [["--password", "store-pw"], ["--password=store-pw", "--json"], ["-p", "store-pw"], ["--storepass", "store-pw"]] {
        let r = kstudio(&["inspect", &store, args[0], args[1]], "");
        assert_eq!(r.code, USAGE);
        assert!(r.err.contains("not accepted") && !r.err.contains("store-pw"), "{}", r.err);
    }
    std::fs::write(dir.join("pw.txt"), "store-pw\r\nsecond line\n").unwrap();
    // SAFETY: the variable is set before anything in this test reads it and no other test uses it.
    unsafe { std::env::set_var("KSTUDIO_TEST_PW", "store-pw") };
    for (args, stdin) in [(vec!["--password-env", "KSTUDIO_TEST_PW"], ""), (vec!["--password-file", &path(dir, "pw.txt")], ""), (vec!["--password-stdin"], "store-pw\n")] {
        let mut all = vec!["inspect", store.as_str()];
        all.extend(args);
        let r = kstudio(&all, stdin);
        assert_eq!(r.code, OK, "{}", r.err);
        assert!(r.text().contains("1 entries: web"), "{}", r.text());
    }
    let r = kstudio(&["check-expiry", &store, "--password-stdin", "--days", "1"], "store-pw\n");
    assert_eq!((r.code, r.text().lines().count()), (OK, 2), "{}{}", r.text(), r.err);
    assert_eq!(kstudio(&["check-expiry", &store], "").code, FAILED);
    assert_eq!(kstudio(&["inspect", &store, "--password-env", "KSTUDIO_NOT_SET"], "").code, FAILED);

    // Keystore conversion, read back by keytool; nothing is replaced silently.
    let jks = path(dir, "out.jks");
    let convert = ["convert", &store, "--to", "jks", "--out", &jks, "--password-stdin", "--out-password-file", &path(dir, "pw.txt")];
    let r = kstudio(&convert, "store-pw\n");
    assert_eq!(r.code, OK, "{}", r.err);
    let listed = Command::new("keytool").args(["-list", "-keystore", &jks, "-storetype", "JKS", "-storepass", "store-pw"]).env("JAVA_TOOL_OPTIONS", "").output().unwrap();
    assert!(listed.status.success() && String::from_utf8_lossy(&listed.stdout).contains("PrivateKeyEntry"), "{}", String::from_utf8_lossy(&listed.stdout));
    let again = kstudio(&convert, "store-pw\n");
    assert!(again.code == FAILED && again.err.contains("--force"), "{}", again.err);
    assert_eq!(kstudio(&["convert", &store, "--to", "jks", "--out", &store, "--force", "--password-stdin"], "store-pw\n").code, FAILED);
}

#[test]
fn inspect_and_convert_agree_with_openssl() {
    let d = pki();
    let dir = d.path();
    let leaf = path(dir, "leaf.pem");
    let r = kstudio(&["inspect", &leaf], "");
    assert_eq!(r.code, OK);
    let fingerprint = common::fingerprint(dir, "leaf.pem");
    assert!(r.text().contains(&fingerprint) && r.text().contains("DNS:cli.test"), "{}", r.text());
    // Certificates to standard output.
    let r = kstudio(&["convert", &leaf, "--to", "der"], "");
    assert!(r.code == FAILED && r.err.contains("--out"), "binary output is not sent to a terminal: {}", r.err);
    assert_eq!(kstudio(&["convert", &leaf, "--to", "der", "--out", &path(dir, "l.der")], "").code, OK);
    openssl(dir, &["x509", "-in", "leaf.pem", "-outform", "DER", "-out", "o.der"]);
    assert_eq!(std::fs::read(dir.join("l.der")).unwrap(), std::fs::read(dir.join("o.der")).unwrap());
    let public = kstudio(&["convert", &leaf, "--public", "--to", "pem"], "");
    assert_eq!(public.text().trim(), openssl(dir, &["x509", "-in", "leaf.pem", "-noout", "-pubkey"]).trim());
    // Private keys: only to a file, and never in what inspect prints.
    let key = path(dir, "leaf.key");
    let r = kstudio(&["convert", &key, "--to", "pkcs8_pem"], "");
    assert!(r.code == FAILED && r.out.is_empty() && r.err.contains("--out"), "{}", r.err);
    let r = kstudio(&["convert", &key, "--to", "pkcs8_encrypted_pem", "--out", &path(dir, "enc.key"), "--out-password-env", "KSTUDIO_OUT_PW"], "");
    assert_eq!(r.code, FAILED, "an unset variable is an error: {}", r.err);
    std::fs::write(dir.join("out.pw"), "new-pw").unwrap();
    assert_eq!(kstudio(&["convert", &key, "--to", "pkcs8_encrypted_pem", "--out", &path(dir, "enc.key"), "--out-password-file", &path(dir, "out.pw")], "").code, OK);
    openssl(dir, &["pkey", "-in", "enc.key", "-passin", "pass:new-pw", "-noout"]);
    for args in [vec!["inspect", key.as_str()], vec!["inspect", key.as_str(), "--json"]] {
        let r = kstudio(&args, "");
        assert!(r.code == OK && !r.text().contains("PRIVATE KEY-----"), "{}", r.text());
    }
    // Control characters from a file do not reach the terminal.
    let r = kstudio(&["inspect", "-"], "garbage \x1b[31m");
    assert_eq!(r.code, FAILED);
    assert!(!r.text().contains('\x1b'));
    assert_eq!(kstudio(&["help"], "").code, OK);
    for bad in [&["frobnicate"][..], &["inspect", &leaf, "--to", "pem"], &["inspect", &leaf, "--bogus"], &["convert", &leaf, "--tls", "x"]] {
        assert_eq!(kstudio(bad, "").code, USAGE, "{bad:?}");
    }
    assert_eq!(kstudio(&["convert", &leaf], "").code, FAILED);
}
