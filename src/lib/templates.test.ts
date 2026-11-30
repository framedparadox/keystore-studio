import { describe, expect, it } from "vitest";
import type { IssuanceTemplate } from "../types/crypto";
import { emptyIssueForm, fromExtensions, issueFormCount, lines, toExtensions } from "./issuance";
import { MAX_TEMPLATES, mergeTemplates, parseTemplatesFile, readTemplate, restoreTemplates, templatesFile } from "./templates";

const template = (name: string, patch: Partial<IssuanceTemplate> = {}): IssuanceTemplate => ({
  id: name,
  name,
  key: "ECDSA:P-256",
  validity_days: 90,
  is_ca: false,
  path_len: null,
  key_usage: ["digitalSignature"],
  extended_key_usage: ["serverAuth", "1.3.6.1.4.1.311.20.2.2"],
  organization: "Org",
  organizational_unit: "",
  locality: "",
  state: "",
  country: "US",
  crl_distribution_points: ["http://crl.example/a.crl"],
  ocsp_urls: [],
  ca_issuer_urls: [],
  extra: { permitted_names: [], excluded_names: [], policies: ["1.2.3"], must_staple: true, custom: [{ oid: "1.2.3.4", critical: false, der_hex: "0500" }] },
  ...patch,
});

let n = 0;
const newId = () => `new-${++n}`;

describe("issuance form", () => {
  it("splits lines but not commas", () => {
    expect(lines("dirName:CN=a, O=b\n\n  upn:x@y  ")).toEqual(["dirName:CN=a, O=b", "upn:x@y"]);
  });

  it("sends name constraints only for a CA and must-staple only for a leaf", () => {
    const form = { ...emptyIssueForm(), permitted: "DNS:a.example", mustStaple: true, custom: [{ oid: " ", critical: true, der_hex: "" }] };
    expect(toExtensions(form, false)).toEqual({ permitted_names: [], excluded_names: [], policies: [], must_staple: true, custom: [] });
    expect(toExtensions(form, true)).toEqual({ permitted_names: ["DNS:a.example"], excluded_names: [], policies: [], must_staple: false, custom: [] });
    expect([issueFormCount(form, false), issueFormCount(form, true)]).toEqual([1, 1]);
  });

  it("round trips a template's extensions", () => {
    const extra = template("t").extra;
    expect(toExtensions(fromExtensions(extra), false)).toEqual(extra);
  });
});

describe("issuance templates", () => {
  it("round trips an export file, with new ids", () => {
    const all = [template("a"), template("b", { is_ca: true, path_len: 0, key: "" })];
    const read = parseTemplatesFile(templatesFile(all), newId);
    expect(read.map((t) => ({ ...t, id: "" }))).toEqual(all.map((t) => ({ ...t, id: "" })));
    expect(new Set(read.map((t) => t.id)).size).toBe(2);
  });

  it("rejects a file with anything wrong in it", () => {
    const bad: [string, unknown][] = [
      ["no name", { name: " " }],
      ["days", { validity_days: 0 }],
      ["days type", { validity_days: "90" }],
      ["path", { path_len: -1 }],
      ["key", { key: "RSA:1024" }],
      ["usage", { key_usage: ["everything"] }],
      ["eku", { extended_key_usage: ["rootAccess"] }],
      ["list", { ocsp_urls: [1] }],
      ["flag", { is_ca: "yes" }],
      ["extra", { extra: [] }],
      ["custom", { extra: { custom: [{ oid: 1 }] } }],
    ];
    for (const [what, patch] of bad) {
      expect(() => readTemplate({ ...template("x"), ...(patch as object) }, "i"), what).toThrow();
    }
    for (const content of ["", "[]", "{}", '{"keystore-studio-templates":2,"templates":[]}', '{"keystore-studio-templates":1,"templates":[null]}']) {
      expect(() => parseTemplatesFile(content, newId), content).toThrow();
    }
    const many = Array.from({ length: MAX_TEMPLATES + 1 }, (_, i) => template(`${i}`));
    expect(() => parseTemplatesFile(templatesFile(many), newId)).toThrow(/more than/);
  });

  it("skips unreadable saved templates and drops unknown properties", () => {
    const restored = restoreTemplates([{ ...template("ok"), password: "x" }, { name: "broken" }, 5], newId);
    expect(restored.map((t) => t.name)).toEqual(["ok"]);
    expect(restored[0]).not.toHaveProperty("password");
    expect(restored[0].id).toBe("ok");
    expect(restoreTemplates(undefined, newId)).toEqual([]);
  });

  it("replaces by name, keeping the id, and stops at the limit", () => {
    const merged = mergeTemplates([template("a")], [template("A", { id: "other", validity_days: 5 }), template("b")]);
    expect(merged.map((t) => [t.id, t.validity_days])).toEqual([["a", 5], ["b", 90]]);
    const full = Array.from({ length: MAX_TEMPLATES }, (_, i) => template(`${i}`));
    expect(mergeTemplates(full, [template("extra")])).toHaveLength(MAX_TEMPLATES);
  });
});
