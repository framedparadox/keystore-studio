//! Certificate path validation judged against `openssl verify` on certificates `openssl` made.
//! Each test is skipped (with a message) if openssl is missing.

use keystore_studio_lib::x509;
use std::path::Path;
use std::process::Command;

fn have_openssl() -> bool {
    let found = Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success());
    if !found {
        eprintln!("skipping: openssl not installed");
    }
    found
}

fn openssl(dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new("openssl").args(args).current_dir(dir).output().expect("cannot run openssl");
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn must(dir: &Path, args: &[&str]) -> String {
    let (ok, out) = openssl(dir, args);
    assert!(ok, "openssl {args:?} failed:\n{out}");
    out
}

const CA: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n";
const LEAF: &str = "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n";

struct Issue<'a> {
    name: &'a str,
    subject: &'a str,
    /// None for a self-signed certificate.
    issuer: Option<&'a str>,
    extensions: String,
    digest: &'a str,
    /// Reuse another certificate's key (for a cross-signed copy).
    key_of: Option<&'a str>,
}

fn issue<'a>(name: &'a str, issuer: Option<&'a str>, extensions: impl Into<String>) -> Issue<'a> {
    Issue { name, subject: "", issuer, extensions: extensions.into(), digest: "-sha256", key_of: None }
}

fn make(dir: &Path, i: Issue) {
    let key = format!("{}.key", i.key_of.unwrap_or(i.name));
    if !dir.join(&key).exists() {
        must(dir, &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", &key]);
    }
    let subject = if i.subject.is_empty() { format!("/CN={}", i.name) } else { i.subject.to_string() };
    let csr = format!("{}.csr", i.name);
    let pem = format!("{}.pem", i.name);
    let ext = format!("{}.ext", i.name);
    must(dir, &["req", "-new", "-key", &key, "-subj", &subject, "-out", &csr]);
    std::fs::write(dir.join(&ext), &i.extensions).unwrap();
    let mut args = vec!["x509", "-req", i.digest, "-in", &csr, "-days", "90", "-extfile", &ext, "-out", &pem];
    let ca_pem;
    let ca_key;
    match i.issuer {
        Some(ca) => {
            ca_pem = format!("{ca}.pem");
            ca_key = format!("{ca}.key");
            args.extend(["-CA", &ca_pem, "-CAkey", &ca_key, "-CAcreateserial"]);
        }
        None => args.extend(["-signkey", &key]),
    }
    must(dir, &args);
}

fn der(dir: &Path, name: &str) -> Vec<u8> {
    let pem = std::fs::read(dir.join(format!("{name}.pem"))).unwrap();
    x509::certificates_from_bytes(&pem).unwrap().remove(0)
}

/// Runs `openssl verify` on `leaf`, checks that it answers `valid` and returns what it printed.
fn judge_with_openssl(dir: &Path, leaf: &str, untrusted: &[&str], anchors: &[&str], valid: bool) -> String {
    let bundle = |names: &[&str], file: &str| {
        let text: String = names.iter().map(|n| std::fs::read_to_string(dir.join(format!("{n}.pem"))).unwrap()).collect();
        std::fs::write(dir.join(file), text).unwrap();
    };
    bundle(anchors, "anchors.bundle");
    bundle(untrusted, "untrusted.bundle");
    let leaf_pem = format!("{leaf}.pem");
    let mut args = vec!["verify", "-auth_level", "2", "-no-CApath", "-no-CAstore", "-CAfile", "anchors.bundle"];
    if !untrusted.is_empty() {
        args.extend(["-untrusted", "untrusted.bundle"]);
    }
    args.push(&leaf_pem);
    let (openssl_valid, output) = openssl(dir, &args);
    assert_eq!(openssl_valid, valid, "openssl on {leaf}:\n{output}");
    output
}

/// Runs both verifiers on `leaf` with the given untrusted certificates and trust anchors, checks
/// that they agree with `valid`, and returns this app's problems.
fn judge(dir: &Path, leaf: &str, untrusted: &[&str], anchors: &[&str], valid: bool) -> Vec<String> {
    let output = judge_with_openssl(dir, leaf, untrusted, anchors, valid);
    let list = |names: &[&str]| names.iter().map(|n| der(dir, n)).collect::<Vec<_>>();
    let problems = x509::validate_chain(&der(dir, leaf), &list(untrusted), &list(anchors), None);
    assert_eq!(problems.is_empty(), valid, "Keystore Studio on {leaf}: {problems:?}\nopenssl said:\n{output}");
    problems
}

fn says(problems: &[String], needle: &str) {
    assert!(problems.iter().any(|p| p.contains(needle)), "expected '{needle}' in {problems:?}");
}

#[test]
fn a_cross_signed_copy_of_the_trusted_root_does_not_hide_the_path_to_it() {
    if !have_openssl() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let d = d.path();
    make(d, issue("old-root", None, CA));
    make(d, issue("new-root", None, CA));
    make(d, Issue { key_of: Some("new-root"), subject: "/CN=new-root", ..issue("cross", Some("old-root"), CA) });
    make(d, issue("inter", Some("new-root"), CA));
    make(d, issue("leaf", Some("inter"), LEAF));
    // The server still sends the old cross-signature, ahead of everything else.
    judge(d, "leaf", &["cross", "inter"], &["new-root"], true);
    // The same bundle also serves someone who only trusts the old root.
    judge(d, "leaf", &["cross", "inter"], &["old-root"], true);
    // And a root nobody trusts is still reported.
    make(d, issue("stranger", None, CA));
    says(&judge(d, "leaf", &["cross", "inter"], &["stranger"], false), "does not reach");
}

#[test]
fn unhandled_critical_extensions_are_rejected() {
    if !have_openssl() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let d = d.path();
    let odd = "1.3.6.1.4.1.99999.1=critical,ASN1:UTF8String:must understand\n";
    make(d, issue("root", None, CA));
    make(d, issue("plain", Some("root"), CA));
    make(d, issue("odd-inter", Some("root"), format!("{CA}{odd}")));
    make(d, issue("odd-leaf", Some("plain"), format!("{LEAF}{odd}")));
    make(d, issue("under-odd", Some("odd-inter"), LEAF));
    make(d, issue("noted", Some("plain"), format!("{LEAF}1.3.6.1.4.1.99999.1=ASN1:UTF8String:optional\n")));
    says(&judge(d, "odd-leaf", &["plain"], &["root"], false), "critical extension");
    says(&judge(d, "under-odd", &["odd-inter"], &["root"], false), "critical extension");
    judge(d, "noted", &["plain"], &["root"], true);
}

#[test]
fn name_constraints_cover_every_name_type_and_every_certificate_below() {
    if !have_openssl() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let d = d.path();
    let constraints = concat!(
        "nameConstraints=critical,",
        "permitted;DNS:example.com,permitted;email:example.com,permitted;URI:.example.com,permitted;IP:10.0.0.0/255.0.0.0,",
        "permitted;dirName:allowed,excluded;DNS:secret.example.com,excluded;email:root@example.com\n",
        "[allowed]\nO=Acme\n"
    );
    make(d, Issue { subject: "/O=Trust/CN=root", ..issue("root", None, CA) });
    make(d, Issue { subject: "/O=Acme/CN=constrained", ..issue("inter", Some("root"), CA) });
    // The constraints sit on a CA certificate between the root and the issuing CA.
    make(d, Issue { subject: "/O=Acme/CN=policy", ..issue("policy", Some("root"), format!("{CA}{constraints}")) });
    make(d, Issue { subject: "/O=Acme/CN=issuing", ..issue("issuing", Some("policy"), CA) });

    let leaf = |name: &str, subject: &str, san: &str| {
        let extensions = if san.is_empty() { LEAF.to_string() } else { format!("{LEAF}subjectAltName={san}\n") };
        make(d, Issue { subject, ..issue(name, Some("issuing"), extensions) });
    };
    let check = |name: &str, valid: bool| judge(d, name, &["policy", "issuing"], &["root"], valid);

    leaf("good", "/O=Acme/CN=good", "DNS:www.example.com,email:ops@example.com,URI:https://api.example.com/x,IP:10.1.2.3");
    check("good", true);
    // Case and spacing do not matter in directory names.
    leaf("folded", "/O=  ACME /CN=folded", "DNS:example.com");
    check("folded", true);
    for (name, subject, san, kind) in [
        ("dns", "/O=Acme/CN=a", "DNS:evil.test", "permitted DNS"),
        ("dns-excluded", "/O=Acme/CN=b", "DNS:db.secret.example.com", "excluded DNS"),
        ("mail", "/O=Acme/CN=c", "email:ops@evil.test", "permitted email"),
        ("mail-sub", "/O=Acme/CN=d", "email:ops@sub.example.com", "permitted email"),
        ("mail-excluded", "/O=Acme/CN=e", "email:root@example.com", "excluded email"),
        ("mail-in-subject", "/O=Acme/CN=f/emailAddress=ops@evil.test", "DNS:www.example.com", "permitted email"),
        ("uri", "/O=Acme/CN=g", "URI:https://evil.test/x", "permitted URI"),
        ("uri-bare-host", "/O=Acme/CN=h", "URI:https://example.com/x", "permitted URI"),
        ("ip", "/O=Acme/CN=i", "IP:192.168.0.1", "permitted IP"),
        ("dir", "/O=Other/CN=j", "DNS:www.example.com", "permitted directory name"),
    ] {
        leaf(name, subject, san);
        says(&check(name, false), kind);
    }

    // Stricter than current OpenSSL: a common name that looks like a host name is constrained
    // when there is no DNS name, because some TLS libraries still read it.
    leaf("cn-only", "/O=Acme/CN=www.evil.test", "");
    let list = |names: &[&str]| names.iter().map(|n| der(d, n)).collect::<Vec<_>>();
    says(&x509::validate_chain(&der(d, "cn-only"), &list(&["policy", "issuing"]), &list(&["root"]), None), "permitted DNS");

    // An intermediate's own names are constrained too, even when the leaf's are fine.
    make(d, Issue { subject: "/O=Acme/CN=rogue", ..issue("rogue", Some("policy"), format!("{CA}subjectAltName=DNS:ca.evil.test\n")) });
    make(d, Issue { subject: "/O=Acme/CN=ok", ..issue("under-rogue", Some("rogue"), format!("{LEAF}subjectAltName=DNS:www.example.com\n")) });
    says(&judge(d, "under-rogue", &["policy", "rogue"], &["root"], false), "permitted DNS");
    make(d, Issue { subject: "/O=Other/CN=elsewhere", ..issue("elsewhere", Some("policy"), CA) });
    make(d, Issue { subject: "/O=Acme/CN=ok2", ..issue("under-elsewhere", Some("elsewhere"), format!("{LEAF}subjectAltName=DNS:www.example.com\n")) });
    says(&judge(d, "under-elsewhere", &["policy", "elsewhere"], &["root"], false), "permitted directory name");
    // Certificates outside the constrained branch are unaffected.
    make(d, issue("free", Some("inter"), format!("{LEAF}subjectAltName=DNS:evil.test\n")));
    judge(d, "free", &["inter"], &["root"], true);
}

#[test]
fn sha1_signatures_in_the_path_are_reported() {
    if !have_openssl() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let d = d.path();
    // A trust anchor's own signature is not relied on, so a SHA-1 root is accepted.
    make(d, Issue { digest: "-sha1", ..issue("root", None, CA) });
    make(d, issue("inter", Some("root"), CA));
    make(d, issue("leaf", Some("inter"), LEAF));
    judge(d, "leaf", &["inter"], &["root"], true);
    make(d, Issue { digest: "-sha1", ..issue("weak-leaf", Some("inter"), LEAF) });
    says(&judge(d, "weak-leaf", &["inter"], &["root"], false), "SHA1with");
    make(d, Issue { digest: "-sha1", ..issue("weak-inter", Some("root"), CA) });
    make(d, issue("under-weak", Some("weak-inter"), LEAF));
    says(&judge(d, "under-weak", &["weak-inter"], &["root"], false), "SHA1with");
}

/// A deliberate difference from OpenSSL, which compares `*.example.com` with an excluded subtree
/// as an ordinary name and accepts it, although the certificate then answers for the excluded host.
#[test]
fn a_wildcard_covering_an_excluded_host_is_rejected_although_openssl_accepts_it() {
    if !have_openssl() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let d = d.path();
    make(d, issue("root", None, CA));
    let constrained = format!("{CA}nameConstraints=critical,excluded;DNS:secret.example.com,excluded;DNS:a.b.example.com\n");
    make(d, issue("inter", Some("root"), constrained));
    let leaf = |name: &str, san: &str| make(d, issue(name, Some("inter"), format!("{LEAF}subjectAltName={san}\n")));

    leaf("covers", "DNS:*.example.com");
    judge_with_openssl(d, "covers", &["inter"], &["root"], true);
    let list = |names: &[&str]| names.iter().map(|n| der(d, n)).collect::<Vec<_>>();
    let problems = x509::validate_chain(&der(d, "covers"), &list(&["inter"]), &list(&["root"]), None);
    says(&problems, "excluded DNS");
    says(&problems, "wildcard");

    // A wildcard stands for one label only: it cannot answer for a.b.example.com from example.org,
    // and a wildcard beside the excluded name is fine. Both tools agree.
    leaf("elsewhere", "DNS:*.example.org");
    judge(d, "elsewhere", &["inter"], &["root"], true);
    leaf("beside", "DNS:*.public.example.com");
    judge(d, "beside", &["inter"], &["root"], true);
    // Inside the excluded subtree, both reject, and the wildcard note is not needed.
    leaf("inside", "DNS:*.secret.example.com");
    let problems = judge(d, "inside", &["inter"], &["root"], false);
    says(&problems, "excluded DNS");
    assert!(!problems.iter().any(|p| p.contains("wildcard")), "{problems:?}");
}
