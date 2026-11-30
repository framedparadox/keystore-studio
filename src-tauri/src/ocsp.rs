//! RFC 6960 OCSP: live revocation checking against a certificate's AIA OCSP responder.
//!
//! A CRL (`x509::parse_crl`, `ops::generate_crl`) is a periodic, signed list the issuer publishes;
//! OCSP answers one question — "is this exact certificate revoked?" — against a responder's
//! current state, which is what browsers and `openssl ocsp` check in real time. This module builds
//! the request, POSTs it to a URL from the certificate's `ocsp_urls` (or one the caller supplies),
//! and decides how far the answer can be believed. OCSP usually travels over plain HTTP, so both
//! of these must hold before "good" is reported (RFC 6960 §3.2 and §4.2.2.2):
//!
//! * it is signed by the issuer's own key, or by a certificate that the issuer signed, that is
//!   inside its validity period and carries the `id-kp-OCSPSigning` extended key usage;
//! * it is current: `thisUpdate` is not in the future, `nextUpdate` has not passed, and when there
//!   is no `nextUpdate` the answer is either recent or echoes the nonce that was sent.
//!
//! This is the second outbound network request the app makes, after RFC 3161 timestamping; same
//! `ureq` + `rustls` agent, same one-shot blocking POST, no retries.

use crate::keys::{self, SigAlg};
use crate::oids::{self, oid};
use crate::util::*;
use crate::x509;
use std::time::Duration;
use x509_parser::prelude::{FromDer, X509Certificate};
use yasna::Tag;

/// Media types fixed by RFC 6960 appendix A.1/A.2.
const REQUEST_TYPE: &str = "application/ocsp-request";
const MAX_RESPONSE: u64 = 256 * 1024;
/// Allowed difference between this computer's clock and the responder's.
const CLOCK_SKEW: i64 = 5 * 60;
/// How old `thisUpdate` may be in an answer that has neither a `nextUpdate` nor our nonce. Such a
/// response says newer information is always available (RFC 6960 §2.4), so an old one is a replay.
const MAX_AGE_WITHOUT_NEXT_UPDATE: i64 = 60 * 60;

/// What the responder said about one certificate, for display.
#[derive(Debug, Clone)]
pub struct OcspResult {
    /// "good", "revoked" or "unknown". This is the verdict, not just what the response says: an
    /// answer that is unsigned, signed by someone not authorised for this issuer, or out of date
    /// is "unknown".
    pub status: String,
    pub responder: String,
    pub produced_at: String,
    pub this_update: String,
    pub next_update: Option<String>,
    pub revocation_time: Option<String>,
    pub revocation_reason: Option<String>,
    /// True once the responder's signature was checked against a certificate we trust for it.
    pub signature_valid: bool,
    /// Set when the signature does not verify under a key authorised to answer for this issuer.
    pub signature_warning: Option<String>,
    /// Set when the response is signed correctly but is not current.
    pub freshness_warning: Option<String>,
    pub url: String,
}

impl OcspResult {
    pub fn info(&self) -> crate::model::OcspInfo {
        crate::model::OcspInfo {
            status: self.status.clone(),
            responder: self.responder.clone(),
            produced_at: self.produced_at.clone(),
            this_update: self.this_update.clone(),
            next_update: self.next_update.clone(),
            revocation_time: self.revocation_time.clone(),
            revocation_reason: self.revocation_reason.clone(),
            signature_valid: self.signature_valid,
            signature_warning: self.signature_warning.clone(),
            freshness_warning: self.freshness_warning.clone(),
            url: self.url.clone(),
        }
    }
}

/// `CertID`: issuer name hash, issuer key hash and the serial number being asked about.
struct CertId {
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    serial: Vec<u8>,
}

fn build_cert_id(subject_der: &[u8], issuer_der: &[u8]) -> Res<CertId> {
    let subject = x509::cert_summary(subject_der)?;
    let issuer = x509::cert_summary(issuer_der)?;
    // RFC 6960 §4.1.1: issuerKeyHash is the SHA-1 of the issuer's subjectPublicKey BIT STRING
    // contents (not the whole SubjectPublicKeyInfo), matching every CA and responder in practice.
    let key_bits = yasna::parse_der(&issuer.spki, |r| {
        r.read_sequence(|r| {
            r.next().read_der()?;
            r.next().read_bitvec_bytes().map(|(b, _)| b)
        })
    })
    .map_err(|err| format!("cannot read the issuer's public key: {err}"))?;
    Ok(CertId { issuer_name_hash: sha1(&issuer.subject_raw), issuer_key_hash: sha1(&key_bits), serial: subject.serial })
}

/// Writes one `Request ::= SEQUENCE { reqCert CertID }` into a `requestList` writer.
fn write_request(w: &mut yasna::DERWriterSeq, id: &CertId) {
    w.next().write_sequence(|w| {
        // reqCert: CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
        w.next().write_sequence(|w| {
            w.next().write_sequence(|w| {
                w.next().write_oid(&oid(oids::SHA1));
                w.next().write_null();
            });
            w.next().write_bytes(&id.issuer_name_hash);
            w.next().write_bytes(&id.issuer_key_hash);
            w.next().write_bigint_bytes(&id.serial, true);
        });
    });
}

/// Builds a DER `OCSPRequest` for one certificate, with a random nonce extension (RFC 8954) so a
/// replayed response is detected when we check it back.
fn build_request(id: &CertId, nonce: &[u8]) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            // TBSRequest
            w.next().write_sequence(|w| {
                // requestList: one Request, no requestorName, no singleRequestExtensions.
                w.next().write_sequence_of(|w| write_request(w, id));
                // requestExtensions [2]: the nonce (id-pkix-ocsp-nonce).
                w.next().write_tagged(Tag::context(2), |w| {
                    w.write_sequence_of(|w| {
                        w.next().write_sequence(|w| {
                            w.next().write_oid(&oid(oids::OCSP_NONCE));
                            w.next().write_bytes(&yasna::construct_der(|w| w.write_bytes(nonce)));
                        });
                    });
                });
            });
            // optionalSignature: omitted (anonymous request, which every public responder accepts).
        })
    })
}

/// `OCSPResponseStatus` (RFC 6960 §4.2.1).
fn response_status_text(code: u8) -> &'static str {
    match code {
        0 => "successful",
        1 => "malformed request",
        2 => "internal error",
        3 => "try later",
        5 => "signature required",
        6 => "unauthorized",
        _ => "unknown status",
    }
}

/// GeneralizedTime content octets (no tag/length).
fn parse_generalized_time(body: &[u8]) -> Option<Civil> {
    let text = std::str::from_utf8(body).ok()?;
    let trimmed = text.trim_end_matches('Z');
    let whole = trimmed.split('.').next()?;
    parse_compact(whole)
}

/// Reads a `Time` (GeneralizedTime, tag+length included). None if unreadable.
fn read_time(der: &[u8]) -> Option<Civil> {
    parse_generalized_time(der.get(2..).unwrap_or(&[]))
}

/// `"YYYY-MM-DD HH:MM:SS UTC"`, or "" if the time was unreadable.
fn show_time(time: &Option<Civil>) -> String {
    time.as_ref().map(Civil::display).unwrap_or_default()
}

fn read_cert_id(r: &mut yasna::BERReaderSeq) -> yasna::ASN1Result<CertId> {
    r.next().read_sequence(|r| {
        r.next().read_oid()?;
        r.read_optional(|r| r.read_null()).map(|_| ())
    })?;
    let issuer_name_hash = r.next().read_bytes()?;
    let issuer_key_hash = r.next().read_bytes()?;
    let serial = r.next().read_bigint_bytes()?.0;
    Ok(CertId { issuer_name_hash, issuer_key_hash, serial })
}

/// One `SingleResponse`; `matches` is set when its `CertId` is the one we asked about.
struct SingleResponse {
    matches: bool,
    status: String,
    revocation_time: Option<String>,
    revocation_reason: Option<String>,
    this_update: Option<Civil>,
    /// Absent, or present (and then possibly unreadable).
    next_update: Option<Option<Civil>>,
}

fn read_single_response(r: yasna::BERReader, want: &CertId) -> yasna::ASN1Result<SingleResponse> {
    r.read_sequence(|r| {
        let got_id = r.next().read_sequence(read_cert_id)?;
        let matches = got_id.issuer_name_hash == want.issuer_name_hash && got_id.issuer_key_hash == want.issuer_key_hash && trim_leading_zeros(&got_id.serial) == trim_leading_zeros(&want.serial);
        // CertStatus ::= CHOICE { good [0] IMPLICIT NULL, revoked [1] IMPLICIT RevokedInfo,
        //                         unknown [2] IMPLICIT UnknownInfo }
        let tag = r.next().lookahead_tag()?.tag_number;
        let (status, revocation_time, revocation_reason) = match tag {
            0 => {
                r.next().read_tagged_implicit(Tag::context(0), |r| r.read_null())?;
                ("good".to_string(), None, None)
            }
            1 => {
                // RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime,
                //                            revocationReason [0] EXPLICIT CRLReason OPTIONAL }
                // The outer [1] on RevokedInfo is IMPLICIT (read_sequence works directly on a
                // constructed IMPLICIT tag's content), but revocationReason's [0] is EXPLICIT.
                let (time, reason) = r.next().read_tagged_implicit(Tag::context(1), |r| {
                    r.read_sequence(|r| {
                        let time = r.next().read_der()?;
                        let reason = r.read_optional(|r| r.read_tagged(Tag::context(0), |r| r.read_enum()))?;
                        Ok((time, reason))
                    })
                })?;
                ("revoked".to_string(), Some(show_time(&read_time(&time))), reason.map(|c| x509::reason_name(c as u8).to_string()))
            }
            _ => {
                r.next().read_tagged_implicit(Tag::context(2), |r| r.read_der())?;
                ("unknown".to_string(), None, None)
            }
        };
        let this_update = r.next().read_der()?;
        // nextUpdate [0] EXPLICIT GeneralizedTime: an explicit tag wraps a nested TLV, so this
        // reads the [0] wrapper itself (read_tagged) rather than treating [0] as the GeneralizedTime
        // tag in place of 0x18 (which read_tagged_implicit would, and silently misread the bytes).
        let next_update = r.read_optional(|r| r.read_tagged(Tag::context(0), |r| r.read_der()))?;
        if r.read_optional(|r| r.read_tagged(Tag::context(1), |r| r.read_der()))?.is_some() {
            // singleExtensions [1]: read and discarded above, not needed for display.
        }
        Ok(SingleResponse { matches, status, revocation_time, revocation_reason, this_update: read_time(&this_update), next_update: next_update.map(|d| read_time(&d)) })
    })
}

/// A parsed `BasicOCSPResponse`, with only the single response that answers about our certificate.
struct Parsed {
    tbs_raw: Vec<u8>,
    responder: String,
    produced_at: String,
    matched: Option<SingleResponse>,
    nonce_echoed: Option<Vec<u8>>,
    sig_oid: Vec<u64>,
    signature: Vec<u8>,
    certs: Vec<Vec<u8>>,
}

fn read_responder_id(r: yasna::BERReader) -> yasna::ASN1Result<String> {
    // ResponderID ::= CHOICE { byName [1] Name, byKey [2] KeyHash }
    match r.lookahead_tag()?.tag_number {
        1 => r.read_tagged(Tag::context(1), |r| r.read_der()).map(|d| x509::name_der_to_string(&d)),
        _ => r.read_tagged_implicit(Tag::context(2), |r| r.read_bytes()).map(|_| "(identified by key hash)".to_string()),
    }
}

fn parse_basic_response(basic_der: &[u8], want: &CertId) -> Res<Parsed> {
    yasna::parse_ber(basic_der, |r| {
        r.read_sequence(|r| {
            let tbs_raw = r.next().read_der()?;
            let (responder, produced_at, matched, nonce_echoed) = yasna::parse_ber(&tbs_raw, |r| {
                r.read_sequence(|r| {
                    // version [0] DEFAULT v1
                    if r.next().lookahead_tag()?.tag_number == 0 {
                        r.next().read_der()?;
                    }
                    let responder = read_responder_id(r.next())?;
                    let produced_at = show_time(&read_time(&r.next().read_der()?));
                    let mut matched = None;
                    r.next().read_sequence_of(|r| {
                        let single = read_single_response(r, want)?;
                        if single.matches && matched.is_none() {
                            matched = Some(single);
                        }
                        Ok(())
                    })?;
                    let mut nonce_echoed = None;
                    r.read_optional(|r| {
                        r.read_tagged(Tag::context(1), |r| {
                            r.read_sequence_of(|r| {
                                r.read_sequence(|r| {
                                    let oid = r.next().read_oid()?;
                                    r.read_optional(|r| r.read_bool())?;
                                    let value = r.next().read_bytes()?;
                                    if oid.components().as_slice() == oids::OCSP_NONCE {
                                        nonce_echoed = yasna::parse_der(&value, |r| r.read_bytes()).ok();
                                    }
                                    Ok(())
                                })
                            })
                        })
                    })?;
                    Ok((responder, produced_at, matched, nonce_echoed))
                })
            })
            .map_err(|_| yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid))?;
            let sig_oid = r.next().read_sequence(|r| {
                let oid = r.next().read_oid()?.components().to_vec();
                let _ = r.read_optional(|r| r.read_der());
                Ok(oid)
            })?;
            let signature = r.next().read_bitvec_bytes().map(|(b, _)| b)?;
            let mut certs = Vec::new();
            r.read_optional(|r| {
                r.read_tagged(Tag::context(0), |r| {
                    r.read_sequence_of(|r| {
                        certs.push(r.read_der()?);
                        Ok(())
                    })
                })
            })?;
            Ok(Parsed { tbs_raw, responder, produced_at, matched, nonce_echoed, sig_oid, signature, certs })
        })
    })
    .map_err(|err| format!("the OCSP response body is malformed: {err}"))
}

/// Requests revocation status for `subject_der`, issued by `issuer_der`, from `url`.
pub fn check(url: &str, subject_der: &[u8], issuer_der: &[u8]) -> Res<OcspResult> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("this certificate carries no OCSP responder URL".into());
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(format!("'{trimmed}' is not an http:// or https:// OCSP URL"));
    }
    let id = build_cert_id(subject_der, issuer_der)?;
    let nonce = random_bytes(16);
    let request = build_request(&id, &nonce);

    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(20))).user_agent(concat!("keystore-studio/", env!("CARGO_PKG_VERSION"))).build().into();
    let mut response =
        agent.post(trimmed).content_type(REQUEST_TYPE).send(&request[..]).map_err(|err| format!("cannot reach the OCSP responder at {trimmed}: {}", tidy_network_error(&err.to_string())))?;

    let status = response.status();
    let body = response.body_mut().with_config().limit(MAX_RESPONSE).read_to_vec().map_err(|err| format!("cannot read the OCSP responder's reply: {err}"))?;
    if !status.is_success() {
        return Err(format!("the OCSP responder answered HTTP {status}{}", http_body_hint(&body)));
    }

    evaluate(&body, &id, issuer_der, Some(&nonce), now_ts(), trimmed)
}

/// Judges an OCSP response a TLS server stapled to its handshake, by the same rules as a fetched
/// one. No request was made, so there is no nonce to compare.
pub fn evaluate_stapled(response: &[u8], subject_der: &[u8], issuer_der: &[u8]) -> Res<OcspResult> {
    if response.len() as u64 > MAX_RESPONSE {
        return Err("the stapled response is too large".into());
    }
    check_der_lengths(response)?;
    let id = build_cert_id(subject_der, issuer_der)?;
    evaluate(response, &id, issuer_der, None, now_ts(), "stapled to the TLS handshake")
}

/// Decides what the response body in answer to our request (`id`, `nonce`) establishes at `now`.
fn evaluate(body: &[u8], id: &CertId, issuer_der: &[u8], nonce: Option<&[u8]>, now: i64, url: &str) -> Res<OcspResult> {
    let (resp_status, basic_der) = yasna::parse_ber(body, |r| {
        r.read_sequence(|r| {
            let status = r.next().read_enum()? as u8;
            let basic = r.read_optional(|r| {
                r.read_tagged(Tag::context(0), |r| {
                    r.read_sequence(|r| {
                        let oid = r.next().read_oid()?;
                        if oid.components().as_slice() != oids::PKIX_OCSP_BASIC {
                            return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
                        }
                        r.next().read_bytes()
                    })
                })
            })?;
            Ok((status, basic))
        })
    })
    .map_err(|err| format!("the OCSP responder returned a malformed response: {err}"))?;

    if resp_status != 0 {
        return Err(format!("the OCSP responder declined the request: {}", response_status_text(resp_status)));
    }
    let basic_der = basic_der.ok_or("the OCSP responder reported success but included no response data")?;

    let parsed = parse_basic_response(&basic_der, id)?;
    let single = parsed.matched.as_ref().ok_or("the OCSP response does not answer about this certificate")?;
    if let (Some(echoed), Some(sent)) = (&parsed.nonce_echoed, nonce)
        && echoed != sent
    {
        return Err("the OCSP response echoed a different nonce than the one sent; discarding a possibly replayed response".into());
    }

    let signature_warning = verify_signer(&parsed, issuer_der, now).err();
    let signature_valid = signature_warning.is_none();
    let freshness_warning = if signature_valid { check_freshness(single, nonce.is_some() && parsed.nonce_echoed.is_some(), now).err() } else { None };
    // An old "revoked" answer is still reported: revocation is not undone by the passage of time,
    // and ignoring it would fail open. Nothing from an unauthorised signer is believed.
    let revoked = signature_valid && single.status == "revoked";
    let status = if signature_valid && (freshness_warning.is_none() || revoked) { single.status.clone() } else { "unknown".to_string() };

    Ok(OcspResult {
        status,
        responder: parsed.responder.clone(),
        produced_at: parsed.produced_at.clone(),
        this_update: show_time(&single.this_update),
        next_update: single.next_update.as_ref().map(show_time),
        revocation_time: single.revocation_time.clone().filter(|_| revoked),
        revocation_reason: single.revocation_reason.clone().filter(|_| revoked),
        signature_valid,
        signature_warning,
        freshness_warning,
        url: url.to_string(),
    })
}

/// Ok when the response is signed by the issuer itself, or by a delegated OCSP-signing
/// certificate that the issuer signed (RFC 6960 §4.2.2.2). Certificates carried in the response
/// are untrusted input: matching the issuer's name proves nothing.
fn verify_signer(parsed: &Parsed, issuer_der: &[u8], now: i64) -> Result<(), String> {
    let sig_alg = SigAlg::from_oid(&parsed.sig_oid).ok_or_else(|| format!("the response uses an unsupported signature algorithm ({})", oids::signature_algorithm_name(&parsed.sig_oid)))?;
    let signed_by = |spki: &[u8]| keys::verify(spki, sig_alg, &parsed.tbs_raw, &parsed.signature);
    let issuer = x509::cert_summary(issuer_der)?;
    let mut why = match signed_by(&issuer.spki) {
        Ok(true) => return Ok(()),
        Ok(false) => "the signature was not made with the issuer's key, and the response carries no certificate authorised to answer for the issuer".to_string(),
        Err(err) => err,
    };
    for der in &parsed.certs {
        let Ok((_, cert)) = X509Certificate::from_der(der) else { continue };
        if !matches!(signed_by(cert.public_key().raw), Ok(true)) {
            continue;
        }
        if !x509::issued_by(der, issuer_der) {
            why = "the certificate that signed the response was not issued by the certificate's issuer".into();
        } else if !cert.extended_key_usage().ok().flatten().is_some_and(|eku| eku.value.ocsp_signing) {
            why = "the certificate that signed the response is not allowed to sign OCSP responses (no OCSP Signing extended key usage)".into();
        } else if cert.validity().not_before.timestamp() > now + CLOCK_SKEW || cert.validity().not_after.timestamp() < now - CLOCK_SKEW {
            why = "the certificate that signed the response has expired or is not valid yet".into();
        } else {
            return Ok(());
        }
    }
    Err(why)
}

/// Ok when the signed answer describes the present.
fn check_freshness(single: &SingleResponse, nonce_echoed: bool, now: i64) -> Result<(), String> {
    let this_update = single.this_update.as_ref().ok_or("the response has no readable thisUpdate time")?;
    if this_update.ts() > now + CLOCK_SKEW {
        return Err(format!("the response is dated in the future (thisUpdate {})", this_update.display()));
    }
    match &single.next_update {
        Some(None) => Err("the response has an unreadable nextUpdate time".into()),
        Some(Some(next)) if next.ts() < now - CLOCK_SKEW => Err(format!("the response is out of date (its next update was due {})", next.display())),
        Some(Some(_)) => Ok(()),
        None if nonce_echoed || this_update.ts() >= now - MAX_AGE_WITHOUT_NEXT_UPDATE => Ok(()),
        None => Err(format!("the response is old (thisUpdate {}), names no next update and does not echo the request's nonce, so it may be a replay", this_update.display())),
    }
}

fn http_body_hint(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let snippet: String = text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(120).collect();
    if snippet.trim().is_empty() { String::new() } else { format!(": {snippet}") }
}

fn tidy_network_error(err: &str) -> String {
    let lower = err.to_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        "the request timed out after 20 seconds".into()
    } else if lower.contains("dns") || lower.contains("resolve") {
        "the host name could not be resolved".into()
    } else if lower.contains("certificate") || lower.contains("tls") || lower.contains("handshake") {
        format!("the TLS connection failed ({err})")
    } else {
        err.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PrivateKey;

    #[test]
    fn request_has_the_shape_rfc6960_requires() {
        let id = CertId { issuer_name_hash: sha1(b"issuer"), issuer_key_hash: sha1(b"key"), serial: vec![0x01, 0x02, 0x03] };
        let nonce = random_bytes(8);
        let req = build_request(&id, &nonce);
        // TBSRequest ::= SEQUENCE { requestList SEQUENCE OF Request, requestExtensions [2] ... }
        let (cert_id, nonce_ext_present) = yasna::parse_der(&req, |r| {
            r.read_sequence(|r| {
                r.next().read_sequence(|r| {
                    let mut cert_id = None;
                    r.next().read_sequence_of(|r| {
                        r.read_sequence(|r| {
                            cert_id = Some(r.next().read_sequence(read_cert_id)?);
                            Ok(())
                        })
                    })?;
                    let ext = r.next().read_tagged(Tag::context(2), |r| r.read_der())?;
                    Ok((cert_id.take().unwrap(), !ext.is_empty()))
                })
            })
        })
        .expect("request must be valid DER");
        assert_eq!(cert_id.issuer_name_hash, id.issuer_name_hash);
        assert_eq!(cert_id.issuer_key_hash, id.issuer_key_hash);
        assert_eq!(cert_id.serial, id.serial);
        assert!(nonce_ext_present);
    }

    #[test]
    fn response_status_text_covers_rfc_values() {
        assert_eq!(response_status_text(0), "successful");
        assert_eq!(response_status_text(6), "unauthorized");
        assert_eq!(response_status_text(99), "unknown status");
    }

    /// Manual, one-off check against a real `openssl ocsp` responder (not run in CI): start
    ///   cd /tmp/ocsp-live && openssl ocsp -port 38080 -index index.txt -CA root.pem -rkey root.key -rsigner root.pem -nmin 60 -text
    /// signing for the leaf whose AIA points at 127.0.0.1:38080 (index.txt's first column, `V` or
    /// `R`, decides whether the answer is "good" or "revoked"), then run with
    ///   cargo test --lib ocsp::tests::live_responder_round_trip -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_responder_round_trip() {
        let leaf = std::fs::read_to_string("/tmp/ocsp-live/leaf.pem").expect("leaf.pem (see docstring for setup)");
        let root = std::fs::read_to_string("/tmp/ocsp-live/root.pem").expect("root.pem");
        let leaf_der = x509::certificates_from_bytes(leaf.as_bytes()).unwrap().remove(0);
        let root_der = x509::certificates_from_bytes(root.as_bytes()).unwrap().remove(0);
        let result = check("http://127.0.0.1:38080", &leaf_der, &root_der).expect("the live responder answered");
        println!("{result:#?}");
        assert!(matches!(result.status.as_str(), "good" | "revoked"), "unexpected status {}", result.status);
        assert!(result.next_update.as_deref().is_some_and(|t| !t.is_empty()), "nextUpdate should parse to a real timestamp, not empty");
        if result.status == "revoked" {
            assert!(result.revocation_time.as_deref().is_some_and(|t| !t.is_empty()));
            assert_eq!(result.revocation_reason.as_deref(), Some("keyCompromise"));
        }
        assert!(result.signature_valid, "responder signature should verify against the root CA");
        assert!(result.signature_warning.is_none());
    }

    // ---------------------------------------------------------------------------------------------
    // What a response establishes. Built here so forged, delegated and stale answers can be made.
    // ---------------------------------------------------------------------------------------------

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    struct Party {
        key: PrivateKey,
        cert: Vec<u8>,
    }

    /// A certificate for `cn`, signed by `by` (self-signed when None).
    fn party(cn: &str, by: Option<&Party>, eku: &[&str], not_after: i64) -> Party {
        let key = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
        let mut extensions = vec![x509::ext_basic_constraints(by.is_none(), None)];
        extensions.extend(x509::ext_extended_key_usage(&eku.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap());
        let signing = by.map(|p| &p.key).unwrap_or(&key);
        let cert = x509::build_certificate(
            x509::CertTemplate {
                serial: random_serial(),
                subject_der: x509::encode_dn(&x509::parse_dn(&format!("CN={cn}")).unwrap()),
                not_before: NOW - 30 * DAY,
                not_after,
                spki_der: key.public_key_der().unwrap(),
                extensions,
            },
            &x509::Signer { key: signing, cert_der: by.map(|p| p.cert.as_slice()), sig_alg: signing.default_sig_alg(None).unwrap() },
        )
        .unwrap();
        Party { key, cert }
    }

    struct Answer {
        status: u64,
        this_update: i64,
        next_update: Option<i64>,
        nonce: Option<Vec<u8>>,
    }

    fn fresh() -> Answer {
        Answer { status: 0, this_update: NOW - 60, next_update: Some(NOW + DAY), nonce: None }
    }

    fn respond(id: &CertId, signer: &Party, certs: &[&[u8]], answer: &Answer) -> Vec<u8> {
        let alg = signer.key.default_sig_alg(None).unwrap();
        let tbs = yasna::construct_der(|w| {
            w.write_sequence(|w| {
                w.next().write_tagged(Tag::context(1), |w| w.write_der(&x509::cert_summary(&signer.cert).unwrap().subject_raw));
                w.next().write_der(&generalized_time_der(answer.this_update));
                w.next().write_sequence(|w| {
                    w.next().write_sequence(|w| {
                        w.next().write_sequence(|w| {
                            w.next().write_sequence(|w| {
                                w.next().write_oid(&oid(oids::SHA1));
                                w.next().write_null();
                            });
                            w.next().write_bytes(&id.issuer_name_hash);
                            w.next().write_bytes(&id.issuer_key_hash);
                            w.next().write_bigint_bytes(&id.serial, true);
                        });
                        match answer.status {
                            0 => w.next().write_tagged_implicit(Tag::context(0), |w| w.write_null()),
                            _ => w.next().write_tagged_implicit(Tag::context(1), |w| w.write_sequence(|w| w.next().write_der(&generalized_time_der(NOW - DAY)))),
                        }
                        w.next().write_der(&generalized_time_der(answer.this_update));
                        if let Some(next) = answer.next_update {
                            w.next().write_tagged(Tag::context(0), |w| w.write_der(&generalized_time_der(next)));
                        }
                    });
                });
                if let Some(nonce) = &answer.nonce {
                    w.next().write_tagged(Tag::context(1), |w| {
                        w.write_sequence(|w| {
                            w.next().write_sequence(|w| {
                                w.next().write_oid(&oid(oids::OCSP_NONCE));
                                w.next().write_bytes(&yasna::construct_der(|w| w.write_bytes(nonce)));
                            })
                        })
                    });
                }
            })
        });
        let signature = signer.key.sign(alg, &tbs).unwrap();
        let basic = yasna::construct_der(|w| {
            w.write_sequence(|w| {
                w.next().write_der(&tbs);
                alg.write_algorithm_id(w.next());
                w.next().write_bitvec_bytes(&signature, signature.len() * 8);
                if !certs.is_empty() {
                    w.next().write_tagged(Tag::context(0), |w| {
                        w.write_sequence(|w| {
                            for c in certs {
                                w.next().write_der(c);
                            }
                        })
                    });
                }
            })
        });
        yasna::construct_der(|w| {
            w.write_sequence(|w| {
                w.next().write_enum(0);
                w.next().write_tagged(Tag::context(0), |w| {
                    w.write_sequence(|w| {
                        w.next().write_oid(&oid(oids::PKIX_OCSP_BASIC));
                        w.next().write_bytes(&basic);
                    })
                });
            })
        })
    }

    struct Case {
        ca: Party,
        id: CertId,
    }

    fn case() -> Case {
        let ca = party("OCSP Test CA", None, &[], NOW + 365 * DAY);
        let leaf = party("leaf.test", Some(&ca), &["serverAuth"], NOW + 30 * DAY);
        let id = build_cert_id(&leaf.cert, &ca.cert).unwrap();
        Case { ca, id }
    }

    fn verdict(c: &Case, body: &[u8]) -> OcspResult {
        evaluate(body, &c.id, &c.ca.cert, Some(b"our-nonce"), NOW, "http://ocsp.test").unwrap()
    }

    #[test]
    fn the_issuer_may_answer_directly_even_when_it_sends_certificates() {
        let c = case();
        let direct = verdict(&c, &respond(&c.id, &c.ca, &[], &fresh()));
        assert_eq!((direct.status.as_str(), direct.signature_valid), ("good", true), "{direct:?}");
        let unrelated = party("someone else", None, &[], NOW + DAY);
        let with_certs = verdict(&c, &respond(&c.id, &c.ca, &[&unrelated.cert, &c.ca.cert], &fresh()));
        assert_eq!((with_certs.status.as_str(), with_certs.signature_valid), ("good", true), "{with_certs:?}");
    }

    #[test]
    fn a_self_signed_impostor_with_the_issuers_name_is_not_believed() {
        let c = case();
        let impostor = party("OCSP Test CA", None, &["OCSPSigning"], NOW + DAY);
        for status in [0, 1] {
            let r = verdict(&c, &respond(&c.id, &impostor, &[&impostor.cert], &Answer { status, ..fresh() }));
            assert_eq!((r.status.as_str(), r.signature_valid), ("unknown", false), "{r:?}");
            assert!(r.revocation_time.is_none() && r.signature_warning.is_some(), "{r:?}");
        }
    }

    #[test]
    fn a_delegated_signer_needs_the_eku_the_issuers_signature_and_current_validity() {
        let c = case();
        let delegate = party("responder", Some(&c.ca), &["OCSPSigning"], NOW + DAY);
        let ok = verdict(&c, &respond(&c.id, &delegate, &[&delegate.cert], &fresh()));
        assert_eq!((ok.status.as_str(), ok.signature_valid), ("good", true), "{ok:?}");

        // Any ordinary certificate the CA issued, such as a web server's.
        let web = party("www", Some(&c.ca), &["serverAuth"], NOW + DAY);
        let r = verdict(&c, &respond(&c.id, &web, &[&web.cert], &fresh()));
        assert_eq!(r.status, "unknown");
        assert!(r.signature_warning.as_deref().is_some_and(|w| w.contains("OCSP Signing")), "{r:?}");

        let expired = party("old responder", Some(&c.ca), &["OCSPSigning"], NOW - DAY);
        let r = verdict(&c, &respond(&c.id, &expired, &[&expired.cert], &fresh()));
        assert_eq!(r.status, "unknown");
        assert!(r.signature_warning.as_deref().is_some_and(|w| w.contains("expired")), "{r:?}");

        // A delegate of another CA.
        let other = party("other CA", None, &[], NOW + DAY);
        let foreign = party("responder", Some(&other), &["OCSPSigning"], NOW + DAY);
        let r = verdict(&c, &respond(&c.id, &foreign, &[&foreign.cert], &fresh()));
        assert_eq!(r.status, "unknown");

        // The authorised certificate attached, but somebody else's signature.
        let r = verdict(&c, &respond(&c.id, &web, &[&delegate.cert], &fresh()));
        assert_eq!(r.status, "unknown");
    }

    #[test]
    fn stale_and_replayed_good_answers_are_unknown() {
        let c = case();
        let judge = |answer: Answer| verdict(&c, &respond(&c.id, &c.ca, &[], &answer));
        let expired = judge(Answer { this_update: NOW - 10 * DAY, next_update: Some(NOW - DAY), ..fresh() });
        assert_eq!(expired.status, "unknown");
        assert!(expired.signature_valid && expired.freshness_warning.as_deref().is_some_and(|w| w.contains("out of date")), "{expired:?}");
        // An echoed nonce does not revive a response past its own nextUpdate.
        let echoed = judge(Answer { this_update: NOW - 10 * DAY, next_update: Some(NOW - DAY), nonce: Some(b"our-nonce".to_vec()), ..fresh() });
        assert_eq!(echoed.status, "unknown");
        let future = judge(Answer { this_update: NOW + DAY, next_update: Some(NOW + 2 * DAY), ..fresh() });
        assert_eq!(future.status, "unknown");
        let no_next_old = judge(Answer { this_update: NOW - 2 * DAY, next_update: None, ..fresh() });
        assert_eq!(no_next_old.status, "unknown");
        assert_eq!(judge(Answer { this_update: NOW - 60, next_update: None, ..fresh() }).status, "good");
        assert_eq!(judge(Answer { this_update: NOW - 2 * DAY, next_update: None, nonce: Some(b"our-nonce".to_vec()), ..fresh() }).status, "good");
        // Small clock differences are tolerated.
        assert_eq!(judge(Answer { this_update: NOW + 120, ..fresh() }).status, "good");
        assert_eq!(judge(Answer { next_update: Some(NOW - 120), ..fresh() }).status, "good");
        // Old evidence of revocation still counts.
        let revoked = judge(Answer { status: 1, this_update: NOW - 10 * DAY, next_update: Some(NOW - DAY), nonce: None });
        assert_eq!(revoked.status, "revoked");
        assert!(revoked.revocation_time.is_some() && revoked.freshness_warning.is_some(), "{revoked:?}");
        // A different nonce is refused outright.
        let body = respond(&c.id, &c.ca, &[], &Answer { nonce: Some(b"other".to_vec()), ..fresh() });
        assert!(evaluate(&body, &c.id, &c.ca.cert, Some(b"our-nonce"), NOW, "http://ocsp.test").unwrap_err().contains("nonce"));
    }
}
