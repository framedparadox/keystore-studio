/* Types mirrored from src-tauri/src/model.rs (snake_case over IPC). */

export type TabType =
  | "home"
  | "keystores"
  | "certificates"
  | "workspaces"
  | "examine"
  | "ca_signing"
  | "toolbox"
  | "convert"
  | "scanner"
  | "vault"
  | "settings";

/** Formats Keystore Studio can open and save. */
export type KeystoreFormat = "PKCS12" | "JKS" | "JCEKS" | "BKS" | "UBER" | "BCFKS";
/** Every format, in the order the format pickers list them: the common three, then Bouncy Castle's. */
export const KEYSTORE_FORMATS: KeystoreFormat[] = ["PKCS12", "JKS", "JCEKS", "BKS", "UBER", "BCFKS"];
/** How a PKCS#12 file is protected: the default, PBMAC1 (RFC 9579), or the pre-PBES2 legacy profile. */
export type Pkcs12Profile = "pkcs12" | "pbmac1" | "legacy";

export type EntryType = "KeyPair" | "TrustedCertificate" | "SecretKey";

export interface X509ExtensionInfo {
  oid: string;
  name: string;
  critical: boolean;
  value: string;
  /** Decoded signed certificate timestamps, on the CT extension only. */
  scts?: SctInfo[];
}

export interface SctInfo {
  version: number;
  log_id: string;
  log_id_base64: string;
  timestamp: string;
  signature_algorithm: string;
  signature: string;
  extensions: string;
}

export interface CertificateInfo {
  version: number;
  serial_number: string;
  signature_algorithm: string;
  subject: string;
  issuer: string;
  valid_from: string;
  valid_to: string;
  not_before: number;
  not_after: number;
  days_remaining: number;
  is_ca: boolean;
  path_len?: number | null;
  self_signed: boolean;
  /** Names itself as issuer with a signature the engine cannot compute (Ed448). */
  self_signature_unverified?: boolean;
  public_key_algorithm: string;
  key_size: number;
  curve?: string | null;
  sans: string[];
  key_usage: string[];
  extended_key_usage: string[];
  extensions: X509ExtensionInfo[];
  subject_key_id?: string | null;
  authority_key_id?: string | null;
  sha256_fingerprint: string;
  sha1_fingerprint: string;
  /** SHA-256 of the subjectPublicKeyInfo, for pinning. */
  spki_sha256?: string;
  crl_distribution_points?: string[];
  ocsp_urls?: string[];
  ca_issuer_urls?: string[];
  /** Reasons the public key can be factored (ROCA, close primes, small factor). */
  key_weaknesses?: string[];
  pem: string;
}

export interface KeystoreEntry {
  id: string;
  alias: string;
  entry_type: EntryType;
  algorithm: string;
  key_size: number;
  curve?: string | null;
  creation_date: string;
  expiry_date: string;
  subject: string;
  issuer: string;
  serial_number: string;
  sha256_fingerprint: string;
  sha1_fingerprint: string;
  chain_length: number;
  certificate_chain: CertificateInfo[];
  private_key_pem?: string | null;
  public_key_pem?: string | null;
  secret_key_hex?: string | null;
  /** Private key could not be decrypted with the store password (separate key password). */
  locked: boolean;
  protected_key?: string | null;
  /** Present when this key is re-wrapped with a password other than the store password. */
  key_password?: string | null;
  labels: string[];
  is_expired: boolean;
  is_weak: boolean;
  weak_reasons: string[];
  is_post_quantum: boolean;
}

export interface KeystoreFile {
  id: string;
  name: string;
  format: KeystoreFormat;
  /** Absolute path; empty until the keystore is saved for the first time. */
  path: string;
  description: string;
  password_protected: boolean;
  created_at: string;
  updated_at: string;
  /** File mtime in unix milliseconds, captured when the file was opened. */
  source_mtime_ms?: number | null;
  entries: KeystoreEntry[];
  /** What the engine found that the entry list does not show (entries it cannot model, weak integrity). */
  notes?: string[];
  /** Entries in the file the app could not represent. Saving over the file drops them. */
  omitted_entries?: number;
  /** How the file on disk protects its contents; set on open and save, never persisted. */
  container?: ContainerReport | null;
}

export interface ContainerReport {
  format: string;
  sections: { title: string; rows: { label: string; value: string }[] }[];
  findings: { severity: "high" | "medium" | "low"; title: string; detail: string }[];
  notes: string[];
}

/** A keystore as held by the UI. */
export interface OpenKeystore extends KeystoreFile {
  /** Unsaved changes. */
  dirty: boolean;
  /** Known from the last session but not opened yet (password needed). */
  sealed: boolean;
}

/**
 * A certificate opened on its own (from a .pem/.crt/.cer/.der/.p7b file, pasted, or kept from
 * Examine), listed on the Certificates page. Not part of any keystore.
 */
export interface OpenCertificate {
  /** `cert::<sha256>`: see certificateId in lib/certificates. */
  id: string;
  /** The file it was read from; empty when it was pasted or kept from Examine. */
  path: string;
  /** Where it came from, for display: the file name, "Pasted" or a TLS endpoint. */
  source: string;
  opened_at: string;
  /** The certificate as a trusted-certificate entry, so the entry atoms and metrics apply. */
  entry: KeystoreEntry;
}

export interface Workspace {
  id: string;
  name: string;
  description: string;
  environment: "Production" | "Staging" | "Development" | "Compliance";
  created_at: string;
  updated_at: string;
  /** Entry keys: `${keystorePathOrId}::${alias}`, or `cert::<sha256>` for a certificate on the Certificates page. */
  entryIds: string[];
  /** A folder workspace: keys and certificates found under this folder join it. */
  folder?: string;
  /** Folder workspaces only: ids removed by hand, which the folder does not add again. */
  excludedIds?: string[];
}

export interface FolderFile {
  path: string;
  name: string;
  kind: "keystore" | "certificate";
  keystore_format?: string | null;
}

export interface FolderScan {
  files: FolderFile[];
  /** A scan limit was reached, so some files may be missing. */
  truncated: boolean;
}

export interface GenerateKeyPairInput {
  alias: string;
  algorithm: "RSA" | "ECDSA" | "Ed25519" | "DSA" | "X25519";
  key_size: number;
  curve?: string | null;
  signature_hash?: string | null;
  subject_dn: string;
  common_name?: string;
  organization?: string;
  organizational_unit?: string;
  locality?: string;
  state?: string;
  country?: string;
  email?: string;
  validity_days: number;
  is_ca: boolean;
  path_len?: number | null;
  sans: string[];
  key_usage: string[];
  extended_key_usage: string[];
  labels: string[];
  not_before?: string;
  not_after?: string;
  crl_distribution_points?: string[];
  ocsp_urls?: string[];
  ca_issuer_urls?: string[];
  extra?: IssueExtensions;
}

/** Optional extensions on an issued certificate. */
export interface IssueExtensions {
  permitted_names: string[];
  excluded_names: string[];
  policies: string[];
  must_staple: boolean;
  custom: CustomExtension[];
}

export interface CustomExtension {
  oid: string;
  critical: boolean;
  der_hex: string;
}

export interface GenerateSecretKeyInput {
  alias: string;
  algorithm: string;
  key_size: number;
  custom_hex?: string | null;
  labels: string[];
}

export interface CsrOptions {
  subject_dn?: string | null;
  /** Omitted or null: the certificate's own names, unchanged. */
  sans?: string[] | null;
  signature_hash?: string | null;
  /** PKCS#9 challengePassword; stored in the request in clear text. */
  challenge_password?: string | null;
}

export interface CsrResult {
  alias: string;
  subject: string;
  algorithm: string;
  csr_pem: string;
  sha256_digest: string;
}

export interface CsrInfo {
  subject: string;
  public_key_algorithm: string;
  key_size: number;
  curve?: string | null;
  signature_algorithm: string;
  signature_valid: boolean;
  /** False when the signature uses an algorithm the engine cannot verify; signature_valid then says nothing. */
  signature_checked?: boolean;
  sans: string[];
  /** Builder ids requested by the CSR (`digitalSignature`, …). */
  key_usage: string[];
  /** Builder ids requested by the CSR (`serverAuth`, `codeSigning`, …). */
  extended_key_usage: string[];
  extensions: X509ExtensionInfo[];
  /** True when the request carries a challengePassword attribute. */
  challenge_password?: boolean;
  public_key_sha256: string;
  pem: string;
}

export interface SignCsrInput {
  csr_pem: string;
  subject_override?: string | null;
  validity_days: number;
  is_ca: boolean;
  path_len?: number | null;
  sans: string[];
  key_usage: string[];
  extended_key_usage: string[];
  copy_requested_sans?: boolean;
  /** When true (default), key usage comes from the CSR. When false, the lists above are written as given. */
  copy_requested_usages?: boolean;
  not_before?: string;
  not_after?: string;
  crl_distribution_points?: string[];
  ocsp_urls?: string[];
  ca_issuer_urls?: string[];
  signature_hash?: string | null;
  /** Renewal: the certificate this one replaces; its extensions are carried over unchanged. */
  renew_from_pem?: string | null;
  extra?: IssueExtensions;
}

export interface SignedCertificateResult {
  certificate: CertificateInfo;
  chain_pem: string;
  /** Set when the requested lifetime was shortened to the CA certificate's expiry. */
  validity_note?: string | null;
  /** Extensions the CSR asked for that the certificate does not carry. */
  not_copied?: string[];
}

/** Key pair from the engine, plus a note when the CA expiry shortened the lifetime. */
export type GeneratedKeyPair = KeystoreEntry & { validity_note?: string | null };

export interface RevokedCertEntry {
  serial_number: string;
  revocation_date: string;
  reason: string;
}

export interface CrlInfo {
  issuer: string;
  this_update: string;
  next_update: string;
  crl_number?: string | null;
  signature_algorithm: string;
  revoked_entries: RevokedCertEntry[];
  extensions: X509ExtensionInfo[];
  sha256_fingerprint: string;
  pem: string;
  signature_valid?: boolean | null;
}

/** An RFC 6960 OCSP revocation check for one certificate. */
export interface OcspInfo {
  /** "good", "revoked" or "unknown". */
  status: "good" | "revoked" | "unknown";
  responder: string;
  produced_at: string;
  this_update: string;
  next_update?: string | null;
  revocation_time?: string | null;
  revocation_reason?: string | null;
  signature_valid: boolean;
  signature_warning?: string | null;
  freshness_warning?: string | null;
  url: string;
}

/** An RFC 3161 trusted timestamp. */
export interface TimestampInfo {
  time: string;
  authority: string;
  serial_number: string;
  hash_algorithm: string;
  policy?: string | null;
  valid: boolean;
  error?: string | null;
  /** Set only when a TSA trust bundle was configured. */
  chain_trusted?: boolean | null;
}

export interface CmsSignResult {
  signer_alias: string;
  algorithm: string;
  detached: boolean;
  content_sha256: string;
  cms_pem: string;
  byte_length: number;
  signed_at: string;
  timestamp?: TimestampInfo | null;
}

export interface CmsSignerInfo {
  subject: string;
  issuer: string;
  serial_number: string;
  digest_algorithm: string;
  signature_algorithm: string;
  signing_time?: string | null;
  signature_valid: boolean;
  content_digest_valid?: boolean | null;
  timestamp?: TimestampInfo | null;
  error?: string | null;
}

export interface CmsVerifyResult {
  valid: boolean;
  detached: boolean;
  content_available: boolean;
  content_text?: string | null;
  content_sha256?: string | null;
  signers: CmsSignerInfo[];
  certificates: CertificateInfo[];
  message: string;
}

export interface JwtInfo {
  header_json: string;
  payload_json: string;
  algorithm: string;
  key_id?: string | null;
  issued_at?: string | null;
  not_before?: string | null;
  expires_at?: string | null;
  expired?: boolean | null;
  signature_b64url: string;
}

/** What the JWT debugger signs an edited token with. */
export type JwtSigningKey =
  | { kind: "secret"; secret: string; base64: boolean }
  | { kind: "private"; data: DataSource; password: string | null }
  | { kind: "entry"; entry: KeystoreEntry };

/** A throwaway token and the new key it was signed with. HS has a secret, the others a key pair. */
export interface JwtExample {
  token: string;
  secret: string | null;
  private_key_pem: string | null;
  public_key_pem: string | null;
}

export interface JwtVerifyResult {
  valid: boolean;
  message: string;
  info: JwtInfo;
}

export interface DhParamsResult {
  bit_size: number;
  group: string;
  prime_hex: string;
  generator: number;
  pem: string;
  generated_at: string;
}

/** How to inspect a TLS server. Mirrors TlsOptions in src-tauri/src/tls.rs. */
export interface TlsOptions {
  server_name?: string | null;
  no_sni?: boolean;
  address?: string | null;
  trust_anchors_pem?: string | null;
  include_system_roots?: boolean;
  /** null offers the default list; an empty list offers none. */
  alpn?: string[] | null;
  version?: "1.2" | "1.3" | null;
  starttls?: StartTlsProtocol | null;
  timeout_secs?: number | null;
}

export type StartTlsProtocol = "smtp" | "imap" | "pop3" | "ftp" | "ldap" | "postgres" | "mysql" | "xmpp" | "xmpp-server";

export interface TlsInspectionResult {
  host: string;
  port: number;
  address: string;
  addresses: string[];
  server_name: string;
  sni_sent?: string | null;
  starttls?: StartTlsProtocol | null;
  starttls_transcript: string[];
  protocol: string;
  cipher_suite: string;
  alpn?: string | null;
  alpn_offered: string[];
  trusted: boolean;
  verification_error?: string | null;
  trust_source: string;
  hostname_matches: boolean;
  certificates: CertificateInfo[];
  client_auth: {
    requested: boolean;
    acceptable_issuers: string[];
    offered: boolean;
    sent_subject?: string | null;
    rejected?: string | null;
  };
  stapled_ocsp?: { byte_length: number; info?: OcspInfo | null; error?: string | null } | null;
  handshake_ms: number;
  inspected_at: string;
}

export type TlsVersionId = "ssl3" | "tls1.0" | "tls1.1" | "tls1.2" | "tls1.3";

export interface ScanOptions {
  server_name?: string | null;
  address?: string | null;
  starttls?: StartTlsProtocol | null;
  delay_ms?: number | null;
  timeout_secs?: number | null;
  scan_id?: number | null;
}

export interface ScanSuite {
  code: string;
  name: string;
  rating: "good" | "legacy" | "weak" | "insecure";
  problems: string[];
}

export interface ScanVersionResult {
  version: TlsVersionId;
  label: string;
  status: "supported" | "not-supported" | "inconclusive";
  detail: string;
  suites: ScanSuite[];
  complete: boolean;
  server_preference?: boolean | null;
  secure_renegotiation?: boolean | null;
  compression: boolean;
  dh_bits?: number | null;
  curve?: string | null;
  connections: number;
  address: string;
}

export interface ScanAssessment {
  grade: "A" | "B" | "C" | "D" | "F" | "?";
  findings: { severity: "critical" | "high" | "medium" | "low" | "info"; title: string; detail: string }[];
}

export interface ChainRepair {
  chain: CertificateInfo[];
  downloaded: string[];
  fetches: { url: string; wanted_by: string; status: "added" | "rejected" | "blocked" | "failed"; detail: string }[];
  complete: boolean;
  anchor?: string | null;
  problems: string[];
}

export interface CtEntry {
  id: number;
  serial: string;
  common_name: string;
  names: string[];
  issuer: string;
  not_before: string;
  not_after: string;
  expired: boolean;
}

export interface CtSearch {
  domain: string;
  query_url: string;
  rows: number;
  entries: CtEntry[];
  truncated: boolean;
  searched_at: string;
}

export interface DnsRecord {
  zone: string;
  generic: string;
  note: string;
}

export interface TlsaInput {
  host: string;
  port: number;
  protocol: "tcp" | "udp" | "sctp";
  usage: number;
  selector: number;
  matching: number;
}

export interface CaaEntry {
  critical: boolean;
  tag: "issue" | "issuewild" | "iodef";
  value: string;
}

/** A server saved for expiry checks. */
export interface MonitoredEndpoint {
  id: string;
  host: string;
  port: number;
  starttls?: StartTlsProtocol | null;
}

export interface EndpointCheck {
  id: string;
  host: string;
  port: number;
  error?: string | null;
  address?: string | null;
  protocol?: string | null;
  subject?: string | null;
  issuer?: string | null;
  sha256?: string | null;
  not_after?: string | null;
  days_remaining?: number | null;
  chain_first_expiry?: string | null;
  chain_first_expiry_days?: number | null;
  chain_first_expiry_subject?: string | null;
  trusted?: boolean | null;
  verification_error?: string | null;
  hostname_matches?: boolean | null;
  checked_at: string;
}

/** One TCP connect attempt to one resolved address. */
export interface ConnectAttempt {
  address: string;
  succeeded: boolean;
  error?: string | null;
  elapsed_ms: number;
}

/** A TCP reachability test, the check `Test-NetConnection -Port` makes (src-tauri/src/netcheck.rs). */
export interface ConnectionTest {
  computer_name: string;
  remote_port: number;
  name_resolution: string[];
  resolve_ms: number;
  remote_address?: string | null;
  source_address?: string | null;
  interface_alias?: string | null;
  tcp_test_succeeded: boolean;
  tcp_ms?: number | null;
  attempts: ConnectAttempt[];
  failure?: "name-resolution" | "refused" | "timed-out" | "unreachable" | "error" | null;
  hint?: string | null;
  tested_at: string;
}

export interface KeyInfo {
  kind: "private" | "public" | "secret";
  algorithm: string;
  key_size: number;
  curve?: string | null;
  encrypted: boolean;
  format: string;
  public_key_sha256?: string | null;
  public_key_pem?: string | null;
}

export type DetectionKind =
  | "certificate"
  | "certificate_chain"
  | "csr"
  | "crl"
  | "private_key"
  | "public_key"
  | "jwt"
  | "pkcs7"
  | "keystore"
  | "dh_params"
  | "unknown";

export interface DetectionResult {
  kind: DetectionKind;
  title: string;
  format: string;
  summary: string;
  certificates: CertificateInfo[];
  csr?: CsrInfo | null;
  crl?: CrlInfo | null;
  key?: KeyInfo | null;
  jwt?: JwtInfo | null;
  ssh_certificate?: SshCertificate | null;
  keystore_format?: string | null;
  warnings: string[];
  sha256: string;
  byte_length: number;
}

export interface ExportResult {
  path: string;
  format: string;
  byte_length: number;
  text?: string | null;
}

export interface JarSignResult {
  output_path: string;
  signer_alias: string;
  signature_algorithm: string;
  digest_algorithm: string;
  entries_signed: number;
  /** Earlier signature files that were removed. */
  removed_signatures?: string[];
  manifest_preview: string;
  signature_file_name: string;
  signed_at: string;
  timestamp?: TimestampInfo | null;
}

/** Result of a conversion command (src-tauri/src/convert.rs). */
export interface ConvertResult {
  /** Where the output was written; null for a preview. */
  path: string | null;
  format: string;
  /** Suggested file extension, without the dot. */
  extension: string;
  byte_length: number;
  count: number;
  /** The output itself, for text that holds no private key material. */
  text: string | null;
  sensitive: boolean;
  notes: string[];
  sha256: string;
}

export interface PemBundleOptions {
  certificates: "chain" | "leaf" | "none";
  keys: "none" | "pkcs8" | "encrypted" | "traditional";
  password?: string | null;
  /** Precede each entry with an OpenSSL-style "Bag Attributes / friendlyName" header. */
  annotate: boolean;
}

export interface FileProbe {
  path: string;
  name: string;
  size: number;
  kind: DetectionKind | "jar" | "apk";
  keystore_format?: string | null;
}

export interface SaveResult {
  path: string;
  name: string;
  format: KeystoreFormat;
  byte_length: number;
  mtime_ms?: number | null;
  container?: ContainerReport | null;
}

export interface VaultStatus {
  exists: boolean;
  unlocked: boolean;
  secret_count: number;
}

export interface SecretSummary {
  id: string;
  label: string;
  updated_at: string;
}

export interface AppInfo {
  version: string;
  data_dir: string;
  platform: string;
  home_dir: string;
  e2e: boolean;
}

export interface TerminalOutput {
  stdout: string;
  stderr: string;
  code: number;
  cwd: string;
  timed_out: boolean;
  truncated: boolean;
}

/** An external CLI tool Keystore Studio's workflows refer to (java, keytool, openssl), and whether it's on PATH. */
/** One OCSP responder's or CRL's answer about one certificate. */
export interface RevocationMethodResult {
  method: "ocsp" | "crl";
  url: string;
  status: "good" | "revoked" | "unknown";
  detail?: string | null;
}

export interface ToolStatus {
  id: string;
  name: string;
  description: string;
  /** "java", "openssl" or "ssh": the family the Tools page groups it under. */
  group: string;
  /** What in Keystore Studio refers to the tool. */
  used_by: string[];
  available: boolean;
  /** The version number alone, parsed from the tool's output; null when it could not be read. */
  version: string | null;
  /** Who built it (OpenJDK, Temurin, LibreSSL …), when the output says so. */
  vendor?: string | null;
  /** The tool's first version line, unparsed. */
  version_line?: string | null;
  path: string | null;
  /** How it was found: on PATH, in a well-known install folder, or at the location the user chose. */
  source?: "path" | "detected" | "custom" | null;
  /** The location the user chose, echoed back even when nothing was found there. */
  custom_location?: string | null;
}

/** Input from a file path, pasted text or base64 bytes. */
export interface DataSource {
  path?: string;
  text?: string;
  base64?: string;
}

/** Toolbox: which of several files hold the same public key. */
export interface MatchItem {
  name: string;
  source?: string | null;
  subject?: string | null;
  algorithm?: string | null;
  key_size: number;
  curve?: string | null;
  spki_sha256?: string | null;
  group?: number | null;
  error?: string | null;
}

export interface MatchResult {
  items: MatchItem[];
  pairs: { a: number; b: number; matches: boolean }[];
  all_match: boolean;
  message: string;
}

/** Toolbox: one value of an ASN.1 structure. Offsets are into the decoded bytes. */
export interface Asn1Node {
  offset: number;
  depth: number;
  header_len: number;
  length: number;
  constructed: boolean;
  indefinite: boolean;
  class: string;
  tag: number;
  name: string;
  value?: string | null;
  note?: string | null;
  encapsulates: boolean;
  hidden: boolean;
}

export interface Asn1Tree {
  nodes: Asn1Node[];
  total_bytes: number;
  format: string;
  blocks: string[];
  block: number;
  hex: string;
  contains_private_key: boolean;
  warnings: string[];
}

export type LintProfile = "auto" | "web" | "private";

export interface LintReport {
  profile: "web" | "private";
  subject: string;
  kind: string;
  findings: { id: string; severity: "error" | "warning" | "notice"; title: string; detail: string; reference: string }[];
}

export interface NameList {
  count: number;
  names: string[];
}

export interface JarSigner {
  signature_file: string;
  block_file?: string | null;
  valid: boolean;
  message: string;
  signature_algorithm: string;
  digest_algorithm: string;
  signing_time?: string | null;
  timestamp?: TimestampInfo | null;
  certificates: CertificateInfo[];
  warnings: string[];
  entries_covered: number;
}

export interface JarVerification {
  status: "verified" | "incomplete" | "unsigned" | "failed";
  message: string;
  signers: JarSigner[];
  total_files: number;
  signed: number;
  unsigned: NameList;
  modified: NameList;
  missing: NameList;
  ambiguous: NameList;
  warnings: string[];
}

export interface FileDigests {
  size: number;
  md5: string;
  sha1: string;
  sha256: string;
  sha384: string;
  sha512: string;
}

export interface FileSignResult {
  path: string;
  algorithm: string;
  byte_length: number;
  base64: boolean;
  openssl_check: string;
}

export interface FileVerifyResult {
  valid: boolean;
  algorithm: string;
  message: string;
}

/** An OpenSSH certificate, as `ssh-keygen -L` describes one. */
export interface SshCertificate {
  key_type: string;
  certificate_type: string;
  public_key_fingerprint: string;
  key_id: string;
  serial: string;
  valid_after: string;
  valid_before: string;
  validity: "current" | "expired" | "not-yet-valid";
  principals: string[];
  critical_options: { name: string; value: string }[];
  extensions: { name: string; value: string }[];
  ca_key_type: string;
  ca_fingerprint: string;
  signature_algorithm: string;
  signature_valid?: boolean | null;
  comment: string;
}

/** Reusable issuance settings: everything about a certificate but its identity. */
export interface IssuanceTemplate {
  id: string;
  name: string;
  /** "RSA:2048", "ECDSA:P-256", "Ed25519:0", or empty to keep the form's key. */
  key: string;
  validity_days: number;
  is_ca: boolean;
  path_len?: number | null;
  key_usage: string[];
  extended_key_usage: string[];
  organization: string;
  organizational_unit: string;
  locality: string;
  state: string;
  country: string;
  crl_distribution_points: string[];
  ocsp_urls: string[];
  ca_issuer_urls: string[];
  extra: IssueExtensions;
}

export interface TemplateFromCertificate {
  template: Omit<IssuanceTemplate, "id">;
  notes: string[];
}

// ---------------------------------------------------------------- CMS encryption

export type CmsForm = "der" | "pem" | "smime";

export interface CmsEncryptOptions {
  cipher: "aes-256-cbc" | "aes-128-cbc" | "aes-256-gcm" | "aes-128-gcm";
  /** RSA-OAEP with SHA-256 instead of PKCS#1 v1.5. */
  oaep: boolean;
}

export interface CmsRecipient {
  kind: string;
  algorithm: string;
  issuer: string | null;
  serial_number: string | null;
  key_id: string | null;
}

export interface CmsEnvelopeInfo {
  content_cipher: string;
  authenticated: boolean;
  encrypted_bytes: number;
  recipients: CmsRecipient[];
}

export interface CmsEncrypted {
  path: string;
  byte_length: number;
  info: CmsEnvelopeInfo;
  warnings: string[];
}

export interface CmsDecrypted {
  path: string;
  byte_length: number;
}

/** Re-issue an existing certificate under a CA: same subject, key and extensions. */
export interface CrossSignInput {
  certificate_pem: string;
  /** Days from now; null keeps the certificate's dates. */
  validity_days: number | null;
  path_len: number | null;
  signature_hash: string | null;
  crl_distribution_points: string[];
  ocsp_urls: string[];
  ca_issuer_urls: string[];
}

// ---------------------------------------------------------------- operating system stores

export interface OsStore {
  id: string;
  name: string;
  description: string;
}

export interface OsStoreContents {
  store: OsStore;
  certificates: { certificate: CertificateInfo; has_private_key: boolean | null }[];
  unreadable: number;
}

// ---------------------------------------------------------------- app signatures

export interface ApkSigner {
  certificates: CertificateInfo[];
  algorithms: string[];
  min_sdk: number | null;
  max_sdk: number | null;
  lineage: string[];
}

export interface ApkScheme {
  scheme: "v1" | "v2" | "v3" | "v3.1";
  status: "verified" | "failed" | "absent";
  problems: string[];
  signers: ApkSigner[];
}

export interface PeSignature {
  verified: boolean;
  expired: boolean;
  problems: string[];
  digest_algorithm: string;
  signed_digest: string;
  file_digest: string;
  signer_subject: string;
  signature_algorithm: string;
  certificates: CertificateInfo[];
  timestamp: TimestampInfo | null;
  notes: string[];
  nested: boolean;
}

export type AppSignatureReport =
  | { format: "apk"; verified: boolean; message: string; schemes: ApkScheme[]; warnings: string[] }
  | { format: "pe"; kind: string; status: "verified" | "expired" | "failed" | "unsigned"; message: string; signatures: PeSignature[] };
