import type { IssuanceTemplate } from "../types/crypto";
import { EXTENDED_KEY_USAGES, KEY_USAGES } from "./keystore";

export const MAX_TEMPLATES = 100;
const FILE_MARK = "keystore-studio-templates";
const KEYS = ["", "RSA:2048", "RSA:3072", "RSA:4096", "ECDSA:P-256", "ECDSA:P-384", "ECDSA:P-521", "Ed25519:0", "ECDSA:secp256k1", "DSA:2048", "DSA:3072"];

/** The text of a template export. Templates hold no key material and no passwords. */
export const templatesFile = (templates: IssuanceTemplate[]) => `${JSON.stringify({ [FILE_MARK]: 1, templates }, null, 2)}\n`;

const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/**
 * One template from untrusted JSON (an imported file or saved state), or an error saying what is
 * wrong with it. Unknown properties are dropped.
 */
export function readTemplate(raw: unknown, id: string): IssuanceTemplate {
  if (!isRecord(raw)) throw new Error("A template is not an object.");
  const name = typeof raw.name === "string" ? raw.name.trim().slice(0, 100) : "";
  if (!name) throw new Error("A template has no name.");
  const fail = (what: string): never => {
    throw new Error(`Template “${name}”: ${what}.`);
  };
  const text = (v: unknown, field: string) => (v === undefined || v === null ? "" : typeof v === "string" && v.length <= 4096 ? v : fail(`${field} is not text`));
  const list = (v: unknown, field: string): string[] =>
    v === undefined || v === null ? [] : Array.isArray(v) && v.length <= 64 && v.every((x) => typeof x === "string" && x.length <= 4096) ? (v as string[]) : fail(`${field} is not a list of text`);
  const flag = (v: unknown, field: string) => (v === undefined ? false : typeof v === "boolean" ? v : fail(`${field} is not true or false`));
  const days = raw.validity_days;
  if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 36500) fail("validity_days must be 1 to 36500");
  const pathLen = raw.path_len;
  if (pathLen !== undefined && pathLen !== null && !(typeof pathLen === "number" && Number.isInteger(pathLen) && pathLen >= 0 && pathLen <= 255)) fail("path_len must be 0 to 255");
  const key = text(raw.key, "key");
  if (!KEYS.includes(key)) fail(`“${key}” is not a key type`);
  const keyUsage = list(raw.key_usage, "key_usage");
  const unknownUsage = keyUsage.find((u) => !KEY_USAGES.some((k) => k.id === u));
  if (unknownUsage) fail(`“${unknownUsage}” is not a key usage`);
  const eku = list(raw.extended_key_usage, "extended_key_usage");
  const unknownEku = eku.find((u) => !EXTENDED_KEY_USAGES.some((k) => k.id === u) && u !== "anyExtendedKeyUsage" && !/^\d+(\.\d+)+$/.test(u));
  if (unknownEku) fail(`“${unknownEku}” is not an extended key usage`);
  const extra = raw.extra === undefined ? {} : isRecord(raw.extra) ? raw.extra : fail("extra is not an object");
  const custom = extra.custom === undefined ? [] : Array.isArray(extra.custom) && extra.custom.length <= 64 ? extra.custom : fail("custom is not a list");
  return {
    id,
    name,
    key,
    validity_days: days as number,
    is_ca: flag(raw.is_ca, "is_ca"),
    path_len: (pathLen as number | undefined) ?? null,
    key_usage: keyUsage,
    extended_key_usage: eku,
    organization: text(raw.organization, "organization"),
    organizational_unit: text(raw.organizational_unit, "organizational_unit"),
    locality: text(raw.locality, "locality"),
    state: text(raw.state, "state"),
    country: text(raw.country, "country").slice(0, 2),
    crl_distribution_points: list(raw.crl_distribution_points, "crl_distribution_points"),
    ocsp_urls: list(raw.ocsp_urls, "ocsp_urls"),
    ca_issuer_urls: list(raw.ca_issuer_urls, "ca_issuer_urls"),
    extra: {
      permitted_names: list(extra.permitted_names, "permitted_names"),
      excluded_names: list(extra.excluded_names, "excluded_names"),
      policies: list(extra.policies, "policies"),
      must_staple: flag(extra.must_staple, "must_staple"),
      custom: (custom as unknown[]).map((c) => {
        if (!isRecord(c) || typeof c.oid !== "string" || typeof c.der_hex !== "string" || c.oid.length > 256 || c.der_hex.length > 200_000) return fail("a custom extension needs an oid and der_hex");
        return { oid: c.oid, critical: c.critical === true, der_hex: c.der_hex };
      }),
    },
  };
}

/** Every template of an export file; one bad template rejects the file, so nothing is half imported. */
export function parseTemplatesFile(content: string, newId: () => string): IssuanceTemplate[] {
  let data: unknown;
  try {
    data = JSON.parse(content);
  } catch {
    throw new Error("The file is not JSON.");
  }
  if (!isRecord(data) || data[FILE_MARK] !== 1 || !Array.isArray(data.templates)) throw new Error("This is not a Keystore Studio template file.");
  if (data.templates.length > MAX_TEMPLATES) throw new Error(`The file holds more than ${MAX_TEMPLATES} templates.`);
  return data.templates.map((t) => readTemplate(t, newId()));
}

/** Saved templates read back from the app state; an unreadable one is skipped. */
export const restoreTemplates = (raw: unknown, newId: () => string): IssuanceTemplate[] =>
  (Array.isArray(raw) ? raw.slice(0, MAX_TEMPLATES) : []).flatMap((t) => {
    try {
      return [readTemplate(t, isRecord(t) && typeof t.id === "string" ? t.id : newId())];
    } catch {
      return [];
    }
  });

/**
 * `incoming` added to `existing`: a template of the same name is replaced, as saving over it
 * would. Anything beyond the limit is left out.
 */
export function mergeTemplates(existing: IssuanceTemplate[], incoming: IssuanceTemplate[]): IssuanceTemplate[] {
  const out = [...existing];
  for (const t of incoming) {
    const at = out.findIndex((x) => x.name.toLowerCase() === t.name.toLowerCase());
    if (at >= 0) out[at] = { ...t, id: out[at].id };
    else if (out.length < MAX_TEMPLATES) out.push(t);
  }
  return out;
}
