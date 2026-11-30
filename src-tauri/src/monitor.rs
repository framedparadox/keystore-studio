//! Expiry checks over a list of endpoints: each is inspected like a single TLS inspection, a few
//! at a time, and only when asked. Nothing is scheduled and no client certificate is ever sent.

use crate::tls::{self, TlsOptions};
use crate::util::*;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Most endpoints checked in one call.
pub const MAX_ENDPOINTS: usize = 200;
/// Connections open at the same time.
const WORKERS: usize = 6;

#[derive(Debug, Clone, Deserialize)]
pub struct Endpoint {
    /// The caller's own key, returned with the result.
    pub id: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub starttls: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct EndpointCheck {
    pub id: String,
    pub host: String,
    pub port: u16,
    /// Why nothing could be inspected; the certificate fields are then empty.
    pub error: Option<String>,
    pub address: Option<String>,
    pub protocol: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub sha256: Option<String>,
    /// The server certificate's expiry.
    pub not_after: Option<String>,
    pub days_remaining: Option<i64>,
    /// The certificate in the presented chain that expires first, when that is not the server's.
    pub chain_first_expiry: Option<String>,
    pub chain_first_expiry_days: Option<i64>,
    pub chain_first_expiry_subject: Option<String>,
    pub trusted: Option<bool>,
    pub verification_error: Option<String>,
    pub hostname_matches: Option<bool>,
    pub checked_at: String,
}

fn check_one(endpoint: &Endpoint, anchors_pem: Option<&str>, timeout_secs: u64) -> EndpointCheck {
    let mut check = EndpointCheck { id: endpoint.id.clone(), host: endpoint.host.clone(), port: endpoint.port, checked_at: fmt_ts(now_ts()), ..Default::default() };
    let options =
        TlsOptions { starttls: endpoint.starttls.clone(), trust_anchors_pem: anchors_pem.map(String::from), include_system_roots: true, timeout_secs: Some(timeout_secs), ..Default::default() };
    match tls::inspect_with(&endpoint.host, endpoint.port, &options, None) {
        Err(error) => check.error = Some(error),
        Ok(r) => {
            let leaf = &r.certificates[0];
            check.address = Some(r.address);
            check.protocol = Some(r.protocol);
            check.subject = Some(leaf.subject.clone());
            check.issuer = Some(leaf.issuer.clone());
            check.sha256 = Some(leaf.sha256_fingerprint.clone());
            check.not_after = Some(leaf.valid_to.clone());
            check.days_remaining = Some(leaf.days_remaining);
            if let Some(first) = r.certificates.iter().skip(1).min_by_key(|c| c.not_after).filter(|c| c.not_after < leaf.not_after) {
                check.chain_first_expiry = Some(first.valid_to.clone());
                check.chain_first_expiry_days = Some(first.days_remaining);
                check.chain_first_expiry_subject = Some(first.subject.clone());
            }
            check.trusted = Some(r.trusted);
            check.verification_error = r.verification_error;
            check.hostname_matches = Some(r.hostname_matches);
        }
    }
    check
}

/// Checks every endpoint, a few at a time, and returns the results in the order given.
/// `anchors_pem` adds trust anchors to this computer's own.
pub fn check_all(endpoints: &[Endpoint], anchors_pem: Option<&str>, timeout_secs: u64) -> Res<Vec<EndpointCheck>> {
    if endpoints.len() > MAX_ENDPOINTS {
        return Err(format!("at most {MAX_ENDPOINTS} endpoints can be checked at once"));
    }
    let anchors = anchors_pem.filter(|a| !a.trim().is_empty());
    if let Some(pem) = anchors {
        crate::x509::certificates_from_bytes(pem.as_bytes()).map_err(|err| format!("invalid trust anchor certificate(s): {err}"))?;
    }
    let next = AtomicUsize::new(0);
    let results: Vec<Mutex<Option<EndpointCheck>>> = endpoints.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(endpoints.len()) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(endpoint) = endpoints.get(i) else { break };
                    // A panic while reading one server's reply must not lose the others.
                    let check = std::panic::catch_unwind(|| check_one(endpoint, anchors, timeout_secs)).unwrap_or_else(|_| EndpointCheck {
                        id: endpoint.id.clone(),
                        host: endpoint.host.clone(),
                        port: endpoint.port,
                        error: Some("the check failed unexpectedly".into()),
                        checked_at: fmt_ts(now_ts()),
                        ..Default::default()
                    });
                    *results[i].lock().unwrap_or_else(|p| p.into_inner()) = Some(check);
                }
            });
        }
    });
    Ok(results.into_iter().filter_map(|r| r.into_inner().unwrap_or_else(|p| p.into_inner())).collect())
}
