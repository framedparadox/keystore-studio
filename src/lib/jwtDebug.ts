/** Offline JWT reading for the debugger. Nothing here checks a signature; the backend does. */

export interface JwtPart {
  /** The decoded text, laid out for reading. Empty when it could not be decoded. */
  json: string;
  value: Record<string, unknown> | null;
  error: string | null;
}

export interface DecodedJwt {
  segments: string[];
  header: JwtPart;
  payload: JwtPart;
  /** The header's `alg`, or "" when it has none. */
  algorithm: string;
}

/** A token as copied from a log or an HTTP header: without "Bearer", quotes or line breaks. */
export const cleanToken = (text: string) =>
  text
    .trim()
    .replace(/^(authorization\s*:\s*)?bearer\s+/i, "")
    .replace(/\s+/g, "")
    .replace(/^["']|["'],?$/g, "");

/**
 * Indents valid JSON without parsing it into values, so member order and long numbers stay exactly
 * as the token has them.
 */
export function indentJson(text: string): string {
  const tokens = text.match(/"(?:\\.|[^"\\])*"|[{}[\]:,]|[^\s{}[\]:,"]+/g) ?? [];
  let out = "";
  let depth = 0;
  const line = () => "\n" + "  ".repeat(depth);
  tokens.forEach((t, i) => {
    if (t === "{" || t === "[") {
      out += t;
      depth++;
      if (tokens[i + 1] !== "}" && tokens[i + 1] !== "]") out += line();
    } else if (t === "}" || t === "]") {
      depth--;
      if (tokens[i - 1] !== "{" && tokens[i - 1] !== "[") out += line();
      out += t;
    } else if (t === ",") out += t + line();
    else if (t === ":") out += ": ";
    else out += t;
  });
  return out;
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function decodePart(segment: string, what: string): JwtPart {
  const fail = (error: string, json = ""): JwtPart => ({ json, value: null, error });
  let text: string;
  try {
    const base64 = segment.replace(/=+$/, "");
    if (!base64 || !/^[A-Za-z0-9_-]+$/.test(base64)) return fail(`The ${what} is not valid base64url.`);
    const bytes = Uint8Array.from(atob(base64.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return fail(`The ${what} is not valid base64url text.`);
  }
  try {
    const value: unknown = JSON.parse(text);
    return isObject(value) ? { json: indentJson(text), value, error: null } : fail(`The ${what} is not a JSON object.`, text);
  } catch {
    return fail(`The ${what} is not valid JSON.`, text);
  }
}

/** Null for empty input. A malformed token still decodes as far as it can. */
export function decodeJwt(input: string): DecodedJwt | null {
  const token = cleanToken(input);
  if (!token) return null;
  const segments = token.split(".");
  const header = decodePart(segments[0], "header");
  const payload = decodePart(segments[1] ?? "", "payload");
  const alg = header.value?.alg;
  return { segments, header, payload, algorithm: typeof alg === "string" ? alg : "" };
}

/** A signed JWT in shape: three base64url parts, a JSON header with an `alg`, a JSON payload. */
export const isWellFormed = (jwt: DecodedJwt) => jwt.segments.length === 3 && !!jwt.header.value && !!jwt.payload.value && !!jwt.algorithm && /^[A-Za-z0-9_-]*=*$/.test(jwt.segments[2]);

/** Why `text` cannot be a header or payload, or null when it is a JSON object. */
export function jsonObjectProblem(text: string): string | null {
  try {
    return isObject(JSON.parse(text)) ? null : "Not a JSON object.";
  } catch (err) {
    return err instanceof Error ? err.message : "Not valid JSON.";
  }
}

/** What is wrong with the token's shape, apart from parts that do not decode. */
export function shapeProblem(jwt: DecodedJwt): string | null {
  if (jwt.segments.length === 5) return "This is an encrypted token (JWE, five parts). Its payload cannot be read without decrypting it.";
  if (jwt.segments.length !== 3) return `A signed JWT has three dot-separated parts; this has ${jwt.segments.length}.`;
  if (jwt.header.value && !jwt.algorithm) return 'The header has no "alg".';
  if (jwt.algorithm.toLowerCase() === "none") return 'Unsigned token (alg "none"). Anyone can create or change it.';
  return null;
}

const CLAIM_NAMES: Record<string, string> = {
  alg: "Signing algorithm",
  typ: "Token type",
  cty: "Content type",
  kid: "Key ID",
  jku: "Key set address",
  jwk: "Embedded key",
  x5u: "Certificate address",
  x5c: "Certificate chain",
  x5t: "Certificate thumbprint (SHA-1)",
  "x5t#S256": "Certificate thumbprint (SHA-256)",
  crit: "Critical extensions",
  iss: "Issuer",
  sub: "Subject",
  aud: "Audience",
  exp: "Expires",
  nbf: "Not before",
  iat: "Issued at",
  jti: "Token ID",
  auth_time: "Signed in at",
  updated_at: "Profile updated",
  azp: "Authorized party",
  client_id: "Client ID",
  scope: "Scopes",
  scp: "Scopes",
  roles: "Roles",
  groups: "Groups",
  nonce: "Nonce",
  sid: "Session ID",
  amr: "Authentication methods",
  acr: "Authentication level",
  at_hash: "Access token hash",
  cnf: "Key confirmation",
  name: "Name",
  email: "Email",
  email_verified: "Email verified",
  preferred_username: "Username",
  tid: "Tenant ID",
};

const TIME_CLAIMS = new Set(["exp", "nbf", "iat", "auth_time", "updated_at"]);

/** "in 5 minutes", "3 days ago". Both arguments are in seconds. */
export function relativeTime(at: number, now: number): string {
  const delta = Math.round(at - now);
  const abs = Math.abs(delta);
  if (abs < 1) return "now";
  const [size, unit] = ([[31_536_000, "year"], [86_400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]] as const).find(([s]) => abs >= s)!;
  const n = Math.floor(abs / size);
  const text = `${n} ${unit}${n === 1 ? "" : "s"}`;
  return delta > 0 ? `in ${text}` : `${text} ago`;
}

export interface ClaimRow {
  name: string;
  label: string;
  value: string;
  note: string | null;
  tone: "danger" | "warning" | null;
}

/** "HMAC with SHA-256" for "HS256"; null for a name RFC 7518 and 8037 do not define. */
export function algorithmName(algorithm: string): string | null {
  if (algorithm === "EdDSA") return "Edwards-curve signature (Ed25519)";
  const [, family, bits] = /^(HS|RS|PS|ES)(256|384|512)$/.exec(algorithm) ?? [];
  const name = { HS: "HMAC", RS: "RSA PKCS#1 v1.5", PS: "RSA-PSS", ES: "ECDSA" }[family];
  return name ? `${name} with SHA-${bits}` : null;
}

/** Header members or payload claims with their meaning; times are in UTC and relative to `now` (seconds). */
export function describeClaims(payload: Record<string, unknown>, now: number): ClaimRow[] {
  return Object.entries(payload).map(([name, raw]) => {
    const row: ClaimRow = { name, label: Object.prototype.hasOwnProperty.call(CLAIM_NAMES, name) ? CLAIM_NAMES[name] : "", value: typeof raw === "string" ? raw : JSON.stringify(raw), note: null, tone: null };
    if (name === "alg") return { ...row, note: algorithmName(row.value) };
    if (!TIME_CLAIMS.has(name)) return row;
    const date = typeof raw === "number" ? new Date(raw * 1000) : null;
    if (typeof raw !== "number" || !date || Number.isNaN(date.getTime())) return { ...row, note: "Not a time: seconds since 1970 expected.", tone: "danger" };
    row.value = `${date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "")} UTC`;
    row.note = relativeTime(raw, now);
    // 1e11 seconds is the year 5138: a value that large is milliseconds.
    if (raw > 1e11) return { ...row, note: "Looks like milliseconds; JWT times are in seconds.", tone: "warning" };
    if (name === "exp" && raw < now) return { ...row, note: `Expired ${row.note}`, tone: "danger" };
    if (name === "nbf" && raw > now) return { ...row, note: `Not valid until ${row.note}`, tone: "warning" };
    return row;
  });
}

/** RFC 7518 §3.2: an HMAC key at least as long as the hash. Null when long enough or not HMAC. */
export function secretWarning(algorithm: string, secret: string, base64: boolean): string | null {
  const bits = /^HS(256|384|512)$/.exec(algorithm)?.[1];
  if (!bits || !secret) return null;
  const length = base64 ? Math.floor((secret.replace(/[\s=]/g, "").length * 3) / 4) : new TextEncoder().encode(secret).length;
  const needed = Number(bits) / 8;
  return length < needed ? `This secret is ${length} bytes. ${algorithm} needs at least ${needed}; shorter secrets can be guessed.` : null;
}

export const JWS_ALGORITHMS = ["HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"];

/** A header and payload to start a new token from, valid for an hour from `now` (seconds). */
export const sampleToken = (now: number) => ({
  header: indentJson(JSON.stringify({ alg: "HS256", typ: "JWT" })),
  payload: indentJson(JSON.stringify({ sub: "user-123", iat: now, exp: now + 3600 })),
});

/** The header with another `alg`, or null when the header is not a JSON object. */
export function withAlgorithm(header: string, algorithm: string): string | null {
  try {
    const value: unknown = JSON.parse(header);
    return isObject(value) ? indentJson(JSON.stringify({ ...value, alg: algorithm })) : null;
  } catch {
    return null;
  }
}
