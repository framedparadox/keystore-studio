//! Certificate Transparency search: the certificates logged for a domain, as reported by crt.sh
//! (a third-party service run by Sectigo). The domain searched for is sent to it, so this runs
//! only when the user has agreed and asks. The reply is untrusted: bounded, parsed leniently and
//! never treated as proof of anything.

use crate::util::*;
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const CRT_SH: &str = "https://crt.sh";
const MAX_RESPONSE: u64 = 12 * 1024 * 1024;
const MAX_ENTRIES: usize = 1000;
const MAX_NAMES: usize = 100;
const MAX_TEXT: usize = 300;
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CtEntry {
    /// crt.sh's own id of one logged certificate or pre-certificate.
    pub id: u64,
    pub serial: String,
    pub common_name: String,
    pub names: Vec<String>,
    pub issuer: String,
    /// "YYYY-MM-DD HH:MM:SS", UTC.
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CtSearch {
    pub domain: String,
    /// The address that was fetched.
    pub query_url: String,
    /// Rows in the reply, before certificate and pre-certificate pairs were merged.
    pub rows: usize,
    pub entries: Vec<CtEntry>,
    /// More certificates were returned than are listed.
    pub truncated: bool,
    pub searched_at: String,
}

/// A domain name worth sending: letters, digits, hyphens and underscores in at least two labels.
pub fn check_domain(input: &str) -> Res<String> {
    let domain = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && !l.starts_with('-') && !l.ends_with('-');
    let labels: Vec<&str> = domain.split('.').collect();
    if domain.len() > 253 || labels.len() < 2 || !labels.iter().all(|l| label(l)) || labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return Err("enter a domain name such as example.com (internationalised names in their xn-- form)".into());
    }
    Ok(domain)
}

#[derive(Deserialize)]
struct Row {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    issuer_ca_id: Option<i64>,
    #[serde(default)]
    issuer_name: Option<String>,
    #[serde(default)]
    common_name: Option<String>,
    #[serde(default)]
    name_value: Option<String>,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    not_before: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
}

fn clean(text: Option<String>) -> String {
    text.unwrap_or_default().chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect()
}

/// Reads crt.sh's JSON, merging rows that describe the same certificate (it is usually logged
/// twice, as pre-certificate and certificate). Returns the entries, newest first, the number of
/// rows read and whether the list was cut.
pub fn parse_reply(body: &[u8], now: i64) -> Res<(Vec<CtEntry>, usize, bool)> {
    let rows: Vec<Row> = serde_json::from_slice(body).map_err(|_| "crt.sh did not return a list of certificates (it is often overloaded; try again later)".to_string())?;
    let count = rows.len();
    let today = fmt_ts(now);
    let mut index = std::collections::HashMap::new();
    let mut entries: Vec<CtEntry> = Vec::new();
    for row in rows {
        let serial = clean(row.serial_number);
        let key = (row.issuer_ca_id, if serial.is_empty() { format!("id {}", row.id) } else { serial.clone() });
        let names = clean_names(row.name_value.as_deref().unwrap_or(""));
        match index.get(&key) {
            Some(&at) => {
                let e: &mut CtEntry = &mut entries[at];
                e.id = e.id.min(row.id);
                for n in names {
                    if e.names.len() < MAX_NAMES && !e.names.contains(&n) {
                        e.names.push(n);
                    }
                }
            }
            None => {
                let date = |d: Option<String>| clean(d).replace('T', " ").chars().take(19).collect::<String>();
                let not_after = date(row.not_after);
                index.insert(key, entries.len());
                entries.push(CtEntry {
                    id: row.id,
                    serial,
                    common_name: clean(row.common_name),
                    names,
                    issuer: clean(row.issuer_name),
                    not_before: date(row.not_before),
                    // Both are "YYYY-MM-DD HH:MM:SS" first, so they compare as text.
                    expired: !not_after.is_empty() && not_after.as_str() < today.get(..19).unwrap_or(&today),
                    not_after,
                });
            }
        }
    }
    entries.sort_by(|a, b| b.not_before.cmp(&a.not_before).then(b.id.cmp(&a.id)));
    let truncated = entries.len() > MAX_ENTRIES;
    entries.truncate(MAX_ENTRIES);
    Ok((entries, count, truncated))
}

fn clean_names(value: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in value.split('\n') {
        let name = clean(Some(line.trim().to_string()));
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
            if names.len() >= MAX_NAMES {
                break;
            }
        }
    }
    names
}

pub fn search(domain: &str, include_expired: bool) -> Res<CtSearch> {
    search_at(CRT_SH, domain, include_expired)
}

/// [`search`] against another base address: the tests use a local server with recorded replies.
pub fn search_at(base: &str, domain: &str, include_expired: bool) -> Res<CtSearch> {
    let domain = check_domain(domain)?;
    // check_domain leaves nothing that needs escaping in a query.
    let url = format!("{base}/?q={domain}&output=json{}", if include_expired { "" } else { "&exclude=expired" });
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .https_only(base.starts_with("https://"))
        .user_agent(concat!("keystore-studio/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let mut response = agent.get(&url).header("Accept", "application/json").call().map_err(|err| format!("cannot reach crt.sh: {err}"))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(match status {
            429 => "crt.sh is refusing more requests for now (it allows only a few per minute); wait and try again".into(),
            502..=504 => format!("crt.sh is overloaded (HTTP {status}); try again later"),
            _ => format!("crt.sh answered HTTP {status}"),
        });
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE)
        .read_to_vec()
        .map_err(|err| format!("cannot read the reply from crt.sh (limit {} MB; try without expired certificates): {err}", MAX_RESPONSE / 1024 / 1024))?;
    let now = now_ts();
    let (entries, rows, truncated) = parse_reply(&body, now)?;
    Ok(CtSearch { domain, query_url: url, rows, entries, truncated, searched_at: fmt_ts(now) })
}
