//! `kstudio`: inspect, convert and check expiry from a script, over the same engine as the app.
//!
//! Passwords are never taken from the command line, where other users and shell history can read
//! them: they come from an environment variable, the first line of a file, or standard input.

use crate::util::{Res, now_ts, write_atomic};
use crate::{convert, detect, keystore, tls};
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use zeroize::Zeroizing;

/// Everything asked for was done and nothing was found.
pub const OK: u8 = 0;
/// A certificate expires within the warning period.
pub const EXPIRING: u8 = 1;
/// A certificate has expired (or is not yet valid).
pub const EXPIRED: u8 = 2;
/// The command line could not be understood.
pub const USAGE: u8 = 3;
/// The command failed: unreadable input, wrong password, unreachable server.
pub const FAILED: u8 = 4;

const MAX_INPUT: u64 = 64 * 1024 * 1024;

const HELP: &str = "kstudio: certificates and keystores from the command line

USAGE
  kstudio inspect FILE [--json] [PASSWORD]
  kstudio convert FILE --to FORMAT [--public] [--out FILE] [--force] [--comment TEXT] [PASSWORD] [OUTPUT PASSWORD]
  kstudio check-expiry FILE... [--days N] [--json] [PASSWORD]
  kstudio check-expiry --tls HOST[:PORT]... [--starttls PROTOCOL] [--days N] [--json]
  kstudio help | version

FILE may be - for standard input.

PASSWORD (to read the input), one of
  --password-env NAME      the value of an environment variable
  --password-file PATH     the first line of a file
  --password-stdin         the first line of standard input
OUTPUT PASSWORD (to protect what convert writes)
  --out-password-env NAME  or  --out-password-file PATH
There is no option that takes a password itself.

FORMAT
  certificates   pem der pkcs7_pem pkcs7_der pkipath text
  private keys   pkcs8_pem pkcs8_der pkcs8_encrypted_pem pkcs8_encrypted_der
                 pkcs8_encrypted_3des_pem traditional_pem traditional_der openssh ppk ppk2 pvk jwk
  public keys    (with --public) pem der pkcs1_pem openssh ssh2 jwk
  keystores      pkcs12 jks jceks bks uber bcfks   (--out required)

Private keys and keystores are written only to a file given with --out. An existing file is not
replaced without --force.

check-expiry looks at dates only, not at trust or host names.

EXIT CODES
  0 success   1 expiring within --days (default 30)   2 expired or not yet valid
  3 usage error   4 failure
";

#[derive(Default)]
struct Args {
    command: String,
    files: Vec<String>,
    options: HashMap<String, String>,
    tls: Vec<String>,
    flags: Vec<String>,
}

const WITH_VALUE: [&str; 9] = ["--to", "--out", "--comment", "--days", "--starttls", "--password-env", "--password-file", "--out-password-env", "--out-password-file"];
const FLAGS: [&str; 4] = ["--json", "--public", "--force", "--password-stdin"];

fn parse(args: &[String]) -> Res<Args> {
    let mut parsed = Args { command: args.first().cloned().unwrap_or_else(|| "help".into()), ..Default::default() };
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        // Named without echoing what followed: it may be a real password.
        if ["--password", "--pass", "-p", "--out-password", "--storepass", "--keypass", "--passin", "--passout"].contains(&name) {
            return Err(format!("{name} is not accepted: a password on the command line is visible to others. Use --password-env, --password-file or --password-stdin."));
        }
        if name == "--tls" {
            parsed.tls.push(inline.or_else(|| rest.next().cloned()).ok_or("--tls needs HOST[:PORT]")?);
        } else if WITH_VALUE.contains(&name) {
            let value = inline.or_else(|| rest.next().cloned()).ok_or_else(|| format!("{name} needs a value"))?;
            if parsed.options.insert(name.to_string(), value).is_some() {
                return Err(format!("{name} is given twice"));
            }
        } else if FLAGS.contains(&name) && inline.is_none() {
            parsed.flags.push(name.to_string());
        } else if name.starts_with('-') && name != "-" {
            return Err(format!("unknown option {name}"));
        } else {
            parsed.files.push(arg.clone());
        }
    }
    Ok(parsed)
}

impl Args {
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }

    fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    /// Refuses options that mean nothing for this command, so that none is silently ignored.
    fn only(&self, allowed: &[&str]) -> Res<()> {
        match self.options.keys().chain(self.flags.iter()).find(|o| !allowed.contains(&o.as_str())) {
            Some(extra) => Err(format!("{extra} does not apply to {}", self.command)),
            None => Ok(()),
        }
    }
}

fn first_line(mut text: String) -> Zeroizing<String> {
    let end = text.find(['\n', '\r']).unwrap_or(text.len());
    text.truncate(end);
    Zeroizing::new(text)
}

/// A password from the environment, a file or standard input.
fn password(args: &Args, prefix: &str, stdin: &mut dyn BufRead) -> Res<Option<Zeroizing<String>>> {
    let env = args.option(&format!("--{prefix}password-env"));
    let file = args.option(&format!("--{prefix}password-file"));
    let piped = prefix.is_empty() && args.flag("--password-stdin");
    if usize::from(env.is_some()) + usize::from(file.is_some()) + usize::from(piped) > 1 {
        return Err("give the password one way only".into());
    }
    if let Some(name) = env {
        return std::env::var(name).map(|v| Some(Zeroizing::new(v))).map_err(|_| format!("the environment variable {name} is not set"));
    }
    if let Some(path) = file {
        return std::fs::read_to_string(path).map(|t| Some(first_line(t))).map_err(|err| format!("cannot read {path}: {err}"));
    }
    if piped {
        let mut line = String::new();
        stdin.read_line(&mut line).map_err(|err| format!("cannot read the password: {err}"))?;
        return Ok(Some(first_line(line)));
    }
    Ok(None)
}

fn read_input(path: &str, stdin: &mut dyn BufRead) -> Res<Vec<u8>> {
    let mut data = Vec::new();
    if path == "-" {
        stdin.take(MAX_INPUT + 1).read_to_end(&mut data).map_err(|err| format!("cannot read standard input: {err}"))?;
    } else {
        let file = std::fs::File::open(path).map_err(|err| format!("cannot read {path}: {err}"))?;
        file.take(MAX_INPUT + 1).read_to_end(&mut data).map_err(|err| format!("cannot read {path}: {err}"))?;
    }
    if data.len() as u64 > MAX_INPUT {
        return Err(format!("{path} is larger than 64 MB"));
    }
    Ok(data)
}

/// Text from a file or a server, for a terminal: escape sequences in it do nothing.
fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { '\u{fffd}' } else { c }).collect()
}

fn line(out: &mut dyn Write, text: impl AsRef<str>) -> Res<()> {
    writeln!(out, "{}", printable(text.as_ref())).map_err(|err| err.to_string())
}

fn inspect(args: &Args, stdin: &mut dyn BufRead, out: &mut dyn Write) -> Res<u8> {
    let [file] = args.files.as_slice() else { return Err("usage: inspect FILE".into()) };
    let secret = password(args, "", stdin)?;
    let data = read_input(file, stdin)?;
    let result = detect::examine(&data, secret.as_deref().map(String::as_str))?;
    if args.flag("--json") {
        writeln!(out, "{}", serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    } else {
        line(out, format!("{} ({})", result.title, result.format))?;
        line(out, &result.summary)?;
        for c in &result.certificates {
            line(out, format!("\ncertificate: {}", c.subject))?;
            line(out, format!("  issuer:    {}", c.issuer))?;
            line(out, format!("  valid:     {} to {}", c.valid_from, c.valid_to))?;
            line(out, format!("  key:       {} {}", c.public_key_algorithm, c.key_size))?;
            line(out, format!("  signature: {}", c.signature_algorithm))?;
            if !c.sans.is_empty() {
                line(out, format!("  names:     {}", c.sans.join(", ")))?;
            }
            line(out, format!("  sha256:    {}", c.sha256_fingerprint))?;
        }
        if let Some(key) = &result.key {
            line(out, format!("public key sha256: {}", key.public_key_sha256.as_deref().unwrap_or("unknown")))?;
        }
        for w in &result.warnings {
            line(out, format!("warning: {w}"))?;
        }
    }
    // Not recognised is a failure: a script asked what this is.
    Ok(if result.kind == "unknown" { FAILED } else { OK })
}

fn convert_command(args: &Args, stdin: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write) -> Res<u8> {
    let [file] = args.files.as_slice() else { return Err("usage: convert FILE --to FORMAT".into()) };
    let target = args.option("--to").ok_or("convert needs --to FORMAT")?;
    let output = args.option("--out");
    let secret = password(args, "", stdin)?;
    let secret = secret.as_deref().map(String::as_str);
    let new_secret = password(args, "out-", stdin)?;
    let new_secret = new_secret.as_deref().map(String::as_str).filter(|p| !p.is_empty());
    let data = read_input(file, stdin)?;
    if let Some(path) = output {
        if std::path::Path::new(path).exists() && !args.flag("--force") {
            return Err(format!("{path} exists; use --force to replace it"));
        }
        let same = matches!((std::fs::canonicalize(file), std::fs::canonicalize(path)), (Ok(a), Ok(b)) if a == b);
        if same {
            return Err("write the result to another file than the input".into());
        }
    }
    if !args.flag("--public")
        && let Ok(format) = keystore::Format::parse(target)
    {
        let path = output.ok_or("a keystore is written to a file: give --out")?;
        let password = secret.ok_or("give the keystore's password")?;
        let store = keystore::decode(&data, password, &HashMap::new())?;
        // Saving would leave these behind or fail half way: say so first.
        let secrets = store.entries.iter().filter(|e| e.entry_type == "SecretKey").count();
        if format == keystore::Format::Jks && secrets > 0 {
            return Err(format!("JKS cannot hold the {secrets} secret key(s) in this store"));
        }
        for note in &store.notes {
            line(err, format!("note: {note}"))?;
        }
        if store.omitted > 0 && !args.flag("--force") {
            return Err(format!("{} entries of this store cannot be carried over (see the notes); use --force to convert without them", store.omitted));
        }
        let entries = store.entries.len();
        let converted = crate::model::KeystoreFile { entries: store.entries, ..Default::default() };
        keystore::save(&converted, path, new_secret.unwrap_or(password), format)?;
        line(err, format!("wrote {path}: {} keystore, {entries} entries", format.name()))?;
        return Ok(OK);
    }
    let result = if args.flag("--public") {
        convert::public_key(&data, secret, target, args.option("--comment").unwrap_or(""))?
    } else if convert::KEY_TARGETS.contains(&target) {
        convert::private_key(&data, secret, target, new_secret, args.option("--comment").unwrap_or(""))?
    } else {
        convert::certificates(&data, target, false)?
    };
    for note in &result.notes {
        line(err, format!("note: {note}"))?;
    }
    match output {
        Some(path) => {
            write_atomic(std::path::Path::new(path), &result.bytes)?;
            line(err, format!("wrote {path}: {}", result.format))?;
        }
        None if result.sensitive => return Err("a private key is written only to a file: give --out".into()),
        None if !result.text => return Err("this format is binary: give --out".into()),
        None => out.write_all(&result.bytes).map_err(|e| e.to_string())?,
    }
    Ok(OK)
}

#[derive(serde::Serialize)]
struct Expiry {
    source: String,
    subject: Option<String>,
    valid_to: Option<String>,
    days_remaining: Option<i64>,
    /// "ok", "expiring", "expired", "not-yet-valid" or "error".
    status: &'static str,
    error: Option<String>,
}

fn judge(source: &str, c: &crate::model::CertificateInfo, warn_days: i64) -> Expiry {
    let now = now_ts();
    let status = if c.not_after < now {
        "expired"
    } else if c.not_before > now {
        "not-yet-valid"
    } else if c.not_after - now < warn_days.saturating_mul(86_400) {
        "expiring"
    } else {
        "ok"
    };
    Expiry { source: source.into(), subject: Some(c.subject.clone()), valid_to: Some(c.valid_to.clone()), days_remaining: Some(c.days_remaining), status, error: None }
}

fn failed(source: &str, error: String) -> Expiry {
    Expiry { source: source.into(), subject: None, valid_to: None, days_remaining: None, status: "error", error: Some(error) }
}

/// Every certificate of a file: all of a bundle, or every entry's chain in a keystore.
fn certificates_of(data: &[u8], password: Option<&str>) -> Res<Vec<crate::model::CertificateInfo>> {
    if keystore::detect(data).is_some() {
        let password = password.ok_or("this is a keystore: give its password")?;
        let store = keystore::decode(data, password, &HashMap::new())?;
        return Ok(store.entries.iter().flat_map(|e| e.certificate_chain.clone()).collect());
    }
    convert::read_certificates(data)?.iter().map(|d| crate::x509::parse_certificate(d)).collect()
}

fn check_expiry(args: &Args, stdin: &mut dyn BufRead, out: &mut dyn Write) -> Res<u8> {
    if args.files.is_empty() && args.tls.is_empty() {
        return Err("usage: check-expiry FILE... or --tls HOST[:PORT]".into());
    }
    let days: i64 = match args.option("--days") {
        Some(d) => d.parse().ok().filter(|d| (0..=36_500).contains(d)).ok_or("--days is a number from 0 to 36500")?,
        None => 30,
    };
    let starttls = args.option("--starttls");
    if starttls.is_some() && args.tls.is_empty() {
        return Err("--starttls applies to --tls".into());
    }
    let secret = password(args, "", stdin)?;
    let secret = secret.as_deref().map(String::as_str);
    let mut results = Vec::new();
    for file in &args.files {
        match read_input(file, stdin).and_then(|data| certificates_of(&data, secret)) {
            Ok(certs) if certs.is_empty() => results.push(failed(file, "no certificate found".into())),
            Ok(certs) => results.extend(certs.iter().map(|c| judge(file, c, days))),
            Err(err) => results.push(failed(file, err)),
        }
    }
    for target in &args.tls {
        // HOST, HOST:PORT or [IPv6]:PORT.
        let (host, port) = match target.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, p.parse::<u16>().map_err(|_| format!("'{p}' is not a port"))?),
            _ => (target.as_str(), 443),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let options: tls::TlsOptions = serde_json::from_value(match starttls {
            Some(protocol) => serde_json::json!({ "starttls": protocol }),
            None => serde_json::json!({}),
        })
        .map_err(|_| "unknown STARTTLS protocol".to_string())?;
        match tls::inspect_with(host, port, &options, None) {
            // The whole chain the server sent: an expired intermediate breaks it just the same.
            Ok(r) if !r.certificates.is_empty() => results.extend(r.certificates.iter().map(|c| judge(target, c, days))),
            Ok(_) => results.push(failed(target, "the server sent no certificate".into())),
            Err(err) => results.push(failed(target, err)),
        }
    }
    if args.flag("--json") {
        writeln!(out, "{}", serde_json::to_string_pretty(&results).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    } else {
        for r in &results {
            match &r.error {
                Some(err) => line(out, format!("{:13} {}: {err}", r.status, r.source))?,
                None => {
                    line(out, format!("{:13} {}: {} days, until {}, {}", r.status, r.source, r.days_remaining.unwrap_or(0), r.valid_to.as_deref().unwrap_or(""), r.subject.as_deref().unwrap_or("")))?
                }
            }
        }
    }
    // The worst finding decides, and a check that could not be made is worse than any date.
    let has = |s: &str| results.iter().any(|r| r.status == s);
    Ok(if has("error") {
        FAILED
    } else if has("expired") || has("not-yet-valid") {
        EXPIRED
    } else if has("expiring") {
        EXPIRING
    } else {
        OK
    })
}

/// Runs one command and returns the exit code.
pub fn run(args: &[String], stdin: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let parsed = match parse(args) {
        Ok(p) => p,
        Err(message) => {
            let _ = line(err, format!("error: {message}"));
            return USAGE;
        }
    };
    const INPUT: [&str; 3] = ["--password-env", "--password-file", "--password-stdin"];
    let allowed = |extra: &[&'static str]| -> Vec<&'static str> { INPUT.iter().chain(extra).copied().collect() };
    let checked = match parsed.command.as_str() {
        "inspect" => parsed.only(&allowed(&["--json"])),
        "convert" => parsed.only(&allowed(&["--to", "--out", "--public", "--force", "--comment", "--out-password-env", "--out-password-file"])),
        "check-expiry" => parsed.only(&allowed(&["--json", "--days", "--starttls"])),
        "help" | "--help" | "-h" => return if line(out, HELP).is_ok() { OK } else { FAILED },
        "version" | "--version" => return if line(out, format!("kstudio {}", env!("CARGO_PKG_VERSION"))).is_ok() { OK } else { FAILED },
        other => Err(format!("unknown command '{other}' (try: kstudio help)")),
    }
    .and_then(|()| if parsed.command != "check-expiry" && !parsed.tls.is_empty() { Err("--tls applies to check-expiry".into()) } else { Ok(()) });
    if let Err(message) = checked {
        let _ = line(err, format!("error: {message}"));
        return USAGE;
    }
    let result = match parsed.command.as_str() {
        "inspect" => inspect(&parsed, stdin, out),
        "convert" => convert_command(&parsed, stdin, out, err),
        _ => check_expiry(&parsed, stdin, out),
    };
    result.unwrap_or_else(|message| {
        let _ = line(err, format!("error: {message}"));
        if message.starts_with("usage:") { USAGE } else { FAILED }
    })
}
