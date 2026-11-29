import { describe, expect, it } from "vitest";
import { algorithmName, cleanToken, decodeJwt, describeClaims, indentJson, isWellFormed, jsonObjectProblem, relativeTime, secretWarning, shapeProblem, withAlgorithm } from "./jwtDebug";

const part = (text: string) => btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const token = (header: string, payload: string) => `${part(header)}.${part(payload)}.c2ln`;

describe("jwt debugger", () => {
  it("takes a token as copied from a header or a log", () => {
    expect(cleanToken("  Authorization: Bearer aaa.bbb\n.ccc ")).toBe("aaa.bbb.ccc");
    expect(cleanToken('"aaa.bbb.ccc",')).toBe("aaa.bbb.ccc");
    expect(decodeJwt("   ")).toBeNull();
  });

  it("keeps member order, long numbers and braces inside strings", () => {
    const jwt = decodeJwt(token('{"alg":"HS256"}', '{"z":12345678901234567890,"a":"{,: }","e":[],"o":{}}'))!;
    expect(jwt.algorithm).toBe("HS256");
    expect(jwt.payload.json).toBe('{\n  "z": 12345678901234567890,\n  "a": "{,: }",\n  "e": [],\n  "o": {}\n}');
    expect(shapeProblem(jwt)).toBeNull();
    expect(indentJson('{"a":"\\"}"}')).toBe('{\n  "a": "\\"}"\n}');
  });

  it("decodes what it can of a bad token", () => {
    const jwt = decodeJwt(`${part('{"alg":"none"}')}.!!`)!;
    expect(jwt.header.value).toEqual({ alg: "none" });
    expect(jwt.payload.error).toContain("base64url");
    expect(shapeProblem(jwt)).toContain("three");
    expect(shapeProblem(decodeJwt(token('{"alg":"none"}', "{}"))!)).toContain("Unsigned");
    expect(shapeProblem(decodeJwt("a.b.c.d.e")!)).toContain("JWE");
    expect(decodeJwt(token('{"alg":"HS256"}', "[1]"))!.payload.error).toContain("not a JSON object");
  });

  it("explains time claims and flags the bad ones", () => {
    const rows = describeClaims({ iss: "me", exp: 100, nbf: 5000, iat: "1", auth_time: 1_700_000_000_000, toString: 1 }, 1000);
    const by = Object.fromEntries(rows.map((r) => [r.name, r]));
    expect(by.iss).toMatchObject({ label: "Issuer", value: "me", tone: null });
    expect(by.exp).toMatchObject({ value: "1970-01-01 00:01:40 UTC", note: "Expired 15 minutes ago", tone: "danger" });
    expect(by.nbf.tone).toBe("warning");
    expect(by.iat.tone).toBe("danger");
    expect(by.auth_time.note).toContain("milliseconds");
    expect(by["toString"].label).toBe("");
    expect(relativeTime(1001, 1000)).toBe("in 1 second");
  });

  it("warns about short HMAC secrets only", () => {
    expect(secretWarning("HS256", "short", false)).toContain("5 bytes");
    expect(secretWarning("HS256", "x".repeat(32), false)).toBeNull();
    expect(secretWarning("HS512", btoa("x".repeat(64)), true)).toBeNull();
    expect(secretWarning("RS256", "short", false)).toBeNull();
  });

  it("tells a well formed token and JSON object from a broken one", () => {
    expect(isWellFormed(decodeJwt(token('{"alg":"HS256"}', "{}"))!)).toBe(true);
    for (const bad of [token("{}", "{}"), token('{"alg":"HS256"}', "[1]"), "a.b", `${token('{"alg":"HS256"}', "{}")}!`]) {
      expect(isWellFormed(decodeJwt(bad)!), bad).toBe(false);
    }
    expect(jsonObjectProblem('{"a":1}')).toBeNull();
    expect(jsonObjectProblem("[1]")).toBe("Not a JSON object.");
    expect(jsonObjectProblem("{")).toBeTruthy();
  });

  it("names algorithms and header members", () => {
    expect(algorithmName("PS384")).toBe("RSA-PSS with SHA-384");
    expect(algorithmName("none")).toBeNull();
    expect(describeClaims({ alg: "HS256", kid: "k1" }, 0)).toMatchObject([
      { label: "Signing algorithm", note: "HMAC with SHA-256" },
      { label: "Key ID", note: null },
    ]);
  });

  it("changes the algorithm of a header", () => {
    expect(withAlgorithm('{"alg":"HS256","kid":"a"}', "RS256")).toBe('{\n  "alg": "RS256",\n  "kid": "a"\n}');
    expect(withAlgorithm("{", "RS256")).toBeNull();
  });
});
