/** The tools on the Toolbox page, shared by the dashboard, the tool pages and the command palette. */
export type ToolboxId = "match" | "asn1" | "container" | "lint" | "jar" | "jwt" | "files" | "dns" | "stores" | "apps";

export const TOOLBOX_GROUPS = ["Tokens and keys", "Inspect", "Verify and sign files", "System and network"] as const;

export const TOOLBOX_TOOLS: { id: ToolboxId; group: (typeof TOOLBOX_GROUPS)[number]; title: string; short: string }[] = [
  { id: "jwt", group: "Tokens and keys", title: "JWT encoder and decoder", short: "Decode, verify and create JSON Web Tokens: HS, RS, PS, ES and EdDSA" },
  { id: "match", group: "Tokens and keys", title: "Match key, certificate and request", short: "Do these files belong together?" },
  { id: "asn1", group: "Inspect", title: "ASN.1 / DER viewer", short: "Tags, offsets and OIDs of any DER file" },
  { id: "container", group: "Inspect", title: "Keystore container report", short: "MAC, encryption and iteration counts" },
  { id: "lint", group: "Inspect", title: "Certificate checks (selected rules)", short: "Common mistakes, public or private PKI" },
  { id: "jar", group: "Verify and sign files", title: "Verify a JAR signature", short: "Signers, certificates and unsigned files" },
  { id: "apps", group: "Verify and sign files", title: "Verify an APK or Authenticode signature", short: "Android schemes v1 to v3.1, Windows PE signatures" },
  { id: "files", group: "Verify and sign files", title: "Hash, sign and verify files", short: "Checksums and detached signatures" },
  { id: "stores", group: "System and network", title: "Operating system certificate stores", short: "Keychains, Windows stores and trust bundles, read only" },
  { id: "dns", group: "System and network", title: "TLSA and CAA records", short: "DANE records from a certificate, CAA issuer rules" },
];

/** Key groups are named A, B, C… so two matching files are visibly the same. */
export const groupLetter = (group: number) => String.fromCharCode(64 + group);

/** The rows of an ASN.1 tree that are visible when the nodes at the indices in `closed` are folded. */
export function visibleNodes(nodes: { depth: number }[], closed: ReadonlySet<number>): number[] {
  const out: number[] = [];
  let hideBelow = Infinity;
  nodes.forEach((n, i) => {
    if (n.depth > hideBelow) return;
    out.push(i);
    hideBelow = closed.has(i) ? n.depth : Infinity;
  });
  return out;
}

/** The hex of one value, header included (`whole`) or its content only. */
export const nodeHex = (hex: string, n: { offset: number; header_len: number; length: number }, whole: boolean) =>
  hex.slice(2 * (n.offset + (whole ? 0 : n.header_len)), 2 * (n.offset + n.header_len + n.length));

/** Badge tone of a finding's severity. */
export const findingTone = (severity: string): "danger" | "warning" | "neutral" => (severity === "high" || severity === "critical" ? "danger" : severity === "medium" ? "warning" : "neutral");

/** Headline and colour of a JAR verification status. */
export const jarStatusView = (status: "verified" | "incomplete" | "unsigned" | "failed") =>
  ({
    verified: { tone: "success", title: "Verified" },
    incomplete: { tone: "warning", title: "Partly signed" },
    unsigned: { tone: "warning", title: "Unsigned" },
    failed: { tone: "danger", title: "Verification failed" },
  } as const)[status];

/** Which of a file's digests equals what the user expects. Spaces, colons and case do not matter. */
export function matchingDigest(digests: Record<string, string | number>, expected: string): string | null {
  // "sha256:abc…", "abc…  file.tar.gz" and "AB:C…" are all ways a checksum is published.
  const wanted = expected.trim().replace(/^(sha-?(1|256|384|512)|md5):/i, "").split(/\s{2,}|\s+\*/)[0].replace(/[\s:]/g, "").toLowerCase();
  if (!wanted) return null;
  return Object.entries(digests).find(([k, v]) => k !== "size" && v === wanted)?.[0] ?? null;
}

/** Store certificates matching what was typed, in subject, issuer, serial, names or fingerprints. */
export function filterStoreCertificates<T extends { certificate: { subject: string; issuer: string; serial_number: string; sans: string[]; sha256_fingerprint: string; sha1_fingerprint: string } }>(all: T[], filter: string): T[] {
  const wanted = filter.trim().toLowerCase();
  if (!wanted) return all;
  // Fingerprints and serials are typed with or without colons.
  const hex = wanted.replace(/[:\s]/g, "");
  return all.filter(({ certificate: c }) => {
    if ([c.subject, c.issuer, ...c.sans].some((v) => v.toLowerCase().includes(wanted))) return true;
    return /^[0-9a-f]{6,}$/.test(hex) && [c.serial_number, c.sha256_fingerprint, c.sha1_fingerprint].some((v) => v.replace(/:/g, "").toLowerCase().includes(hex));
  });
}

/** Headline and colour of an app signature report. */
export const appVerdictView = (r: { format: "apk"; verified: boolean; schemes: { status: string }[] } | { format: "pe"; status: "verified" | "expired" | "failed" | "unsigned" }) => {
  if (r.format === "apk") {
    if (r.verified) return { tone: "success", title: "Verified" } as const;
    return r.schemes.every((s) => s.status === "absent") ? ({ tone: "warning", title: "Unsigned" } as const) : ({ tone: "danger", title: "Verification failed" } as const);
  }
  return ({ verified: { tone: "success", title: "Verified" }, expired: { tone: "warning", title: "Intact, certificate expired" }, failed: { tone: "danger", title: "Verification failed" }, unsigned: { tone: "warning", title: "Unsigned" } } as const)[r.status];
};
