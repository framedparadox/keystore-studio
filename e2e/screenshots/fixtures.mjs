// Demo data for the screenshots, made fresh on every run with openssl, keytool, jar, jarsigner and
// ssh-keygen. Every name is invented (acme.example, Globex) and every key is thrown away with the
// folder, so nothing from the machine that runs this can end up in a picture.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const PW = "studio-demo-1";

/**
 * @param {object} o
 * @param {string} o.root   the repository, for the public test files it already carries
 * @param {string} o.work   an empty folder; it is also the HOME of every child process
 * @param {NodeJS.ProcessEnv} o.env  the sanitised environment
 * @param {Record<string, number>} o.ports  local ports that end up inside certificates
 */
export function makeFixtures({ root, work, env, ports }) {
  const p = (...parts) => path.join(work, ...parts);
  for (const d of ["keystores", "certs", "keys", "requests", "ssh", "artifacts", "out", "net", "projects/payments-gateway"]) fs.mkdirSync(p(d), { recursive: true });

  const run = (cmd, args, opts = {}) => {
    const r = spawnSync(cmd, args, { cwd: work, env, encoding: "utf8", input: opts.input ?? "", ...opts });
    // The command line is not echoed: it holds the demo passwords and file paths.
    if (r.status !== 0) throw new Error(`${cmd} ${args[0]} failed:\n${r.stdout}${r.stderr}`);
    return r.stdout;
  };
  const ssl = (...args) => run("openssl", args);
  const read = (f) => fs.readFileSync(f, "utf8");
  const write = (f, text) => (fs.writeFileSync(f, text), f);
  const cat = (f, ...parts) => write(f, parts.map(read).join(""));

  // ---- Keys and certificates ------------------------------------------------------------------

  const KEYS = {
    rsa2048: ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    rsa3072: ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
    rsa4096: ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"],
    rsa1024: ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"],
    pss: ["-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:3072"],
    p256: ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    p384: ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    p521: ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"],
    k256: ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1"],
    ed25519: ["-algorithm", "ED25519"],
    ed448: ["-algorithm", "ED448"],
    x25519: ["-algorithm", "X25519"],
    mldsa: ["-algorithm", "ML-DSA-65"],
    slhdsa: ["-algorithm", "SLH-DSA-SHA2-128s"],
    mlkem: ["-algorithm", "ML-KEM-768"],
  };
  const newKey = (name, kind) => {
    const out = p("keys", `${name}.key`);
    if (kind === "dsa") {
      const params = p("keys", "dsa.params");
      ssl("genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:2048", "-out", params);
      ssl("genpkey", "-paramfile", params, "-out", out);
    } else ssl("genpkey", ...KEYS[kind], "-out", out);
    return out;
  };

  const certs = {};
  let serial = 0x1000;
  /** One certificate. Without `issuer` it signs itself. */
  const cert = (name, { kind = "p256", subject, issuer, days = 397, age = 0, from, to, ext = [], sections = [], digest }) => {
    const key = newKey(name, kind);
    const out = p("certs", `${name}.pem`);
    const signs = kind !== "x25519" && kind !== "mlkem";
    const csrKey = signs ? key : newKey(`${name}-carrier`, "p256");
    const csr = p("requests", `${name}.csr`);
    ssl("req", "-new", "-key", csrKey, "-subj", subject, "-out", csr);
    const extFile = write(p("requests", `${name}.ext`), [...ext, "subjectKeyIdentifier=hash", ...(issuer ? ["authorityKeyIdentifier=keyid"] : []), ...sections].join("\n") + "\n");
    const id = ++serial;
    const args = ["x509", "-req", "-in", csr, "-extfile", extFile, "-set_serial", `0x${id.toString(16)}`, "-out", out];
    if (issuer) args.push("-CA", certs[issuer].pem, "-CAkey", certs[issuer].key);
    else args.push("-signkey", key);
    // `age` backdates the certificate, so key ages and "life used" are not all zero.
    const at = (offset) => new Date(Date.now() + offset * 86400_000).toISOString().replace(/[-:T]/g, "").slice(0, 14) + "Z";
    if (from) args.push("-not_before", from, "-not_after", to);
    else args.push("-not_before", at(-age), "-not_after", at(days - age));
    if (!signs) {
      const pub = p("keys", `${name}.pub`);
      ssl("pkey", "-in", key, "-pubout", "-out", pub);
      args.push("-force_pubkey", pub);
    }
    if (digest) args.push(`-${digest}`);
    ssl(...args);
    certs[name] = { name, pem: out, key, csr, subject, serial: id.toString(16).toUpperCase(), issuer };
    return certs[name];
  };

  const CA = (pathlen) => [`basicConstraints=critical,CA:TRUE${pathlen === undefined ? "" : `,pathlen:${pathlen}`}`, "keyUsage=critical,keyCertSign,cRLSign"];
  const leaf = (eku, san, ku = "digitalSignature") => ["basicConstraints=critical,CA:FALSE", `keyUsage=critical,${ku}`, ...(eku ? [`extendedKeyUsage=${eku}`] : []), ...(san ? [`subjectAltName=${san}`] : [])];
  const dn = (cn, extra = "") => `/C=US/O=Acme Corp${extra}/CN=${cn}`;
  const http = `http://127.0.0.1:${ports.web}`;
  const ocsp = `http://127.0.0.1:${ports.ocsp}`;
  const fromIssuing = [`crlDistributionPoints=URI:${http}/issuing.crl`, `authorityInfoAccess=OCSP;URI:${ocsp},caIssuers;URI:${http}/issuing.crt`];

  cert("acme-root-ca", { kind: "rsa4096", subject: dn("Acme Root CA G1"), days: 7300, age: 1130, ext: CA() });
  // A constrained issuing CA: name constraints and a certificate policy.
  cert("acme-issuing-ca", {
    kind: "p384", subject: dn("Acme Issuing CA E1", "/OU=PKI Operations"), issuer: "acme-root-ca", days: 1825, age: 640,
    ext: [
      ...CA(0),
      "nameConstraints=critical,permitted;DNS:acme.example,permitted;DNS:localhost,permitted;email:acme.example,permitted;IP:127.0.0.0/255.0.0.0,permitted;IP:10.0.0.0/255.0.0.0,excluded;DNS:acme-lab.example",
      "certificatePolicies=@policy",
      `crlDistributionPoints=URI:${http}/root.crl`,
      `authorityInfoAccess=caIssuers;URI:${http}/root.crt`,
    ],
    sections: ["[policy]", "policyIdentifier=1.3.6.1.4.1.99999.1.1", "CPS.1=https://pki.acme.example/cps"],
  });

  // Two signed certificate timestamps with made-up log ids, so the decoded list has something to show.
  const sctExtension = () => {
    const sized = (b) => Buffer.concat([Buffer.from([b.length >> 8, b.length & 255]), b]);
    const one = (fill) => {
      const when = Buffer.alloc(8);
      when.writeBigUInt64BE(BigInt(Date.now() - 3600_000));
      return sized(Buffer.concat([Buffer.from([0]), Buffer.alloc(32, fill), when, Buffer.from([0, 0, 4, 3]), sized(Buffer.alloc(70, 9))]));
    };
    const list = sized(Buffer.concat([one(0x5a), one(0xc3)]));
    return `1.3.6.1.4.1.11129.2.4.2=DER:${Buffer.concat([Buffer.from([0x04, 0x81, list.length]), list]).toString("hex")}`;
  };

  cert("www.acme.example", {
    subject: dn("www.acme.example", "/OU=Web Platform"), issuer: "acme-issuing-ca", days: 197, age: 34,
    ext: [...leaf("serverAuth,clientAuth", "DNS:www.acme.example,DNS:acme.example,DNS:shop.acme.example,DNS:account.acme.example,DNS:static.acme.example,DNS:cdn.acme.example,DNS:status.acme.example,DNS:docs.acme.example,DNS:www.localhost,DNS:localhost,IP:127.0.0.1,IP:10.20.0.15"), ...fromIssuing, sctExtension()],
  });
  cert("api.acme.example", { kind: "rsa2048", subject: dn("api.acme.example", "/OU=API"), issuer: "acme-issuing-ca", days: 397, age: 385, ext: [...leaf("serverAuth", "DNS:api.acme.example,DNS:api.localhost", "digitalSignature,keyEncipherment"), ...fromIssuing] });
  cert("wildcard.acme.example", { kind: "rsa3072", subject: dn("*.acme.example"), issuer: "acme-issuing-ca", days: 396, age: 128, ext: [...leaf("serverAuth", "DNS:*.acme.example,DNS:*.eu.acme.example", "digitalSignature,keyEncipherment"), ...fromIssuing] });
  cert("mtls-client", { subject: dn("orders-service", "/OU=Service Mesh"), issuer: "acme-issuing-ca", days: 365, age: 96, ext: [...leaf("clientAuth", "email:orders@acme.example,URI:spiffe://acme.example/ns/prod/sa/orders"), ...fromIssuing] });
  cert("code-signing", { kind: "rsa3072", subject: dn("Acme Release Signing"), issuer: "acme-issuing-ca", days: 1095, age: 310, ext: leaf("codeSigning") });
  cert("smime-ops", { subject: `${dn("Acme Operations Mail")}/emailAddress=ops@acme.example`, issuer: "acme-issuing-ca", days: 730, age: 415, ext: leaf("emailProtection", "email:ops@acme.example", "digitalSignature,keyAgreement") });
  cert("ocsp-responder", { subject: dn("Acme OCSP Responder"), issuer: "acme-issuing-ca", days: 397, age: 60, ext: [...leaf("OCSPSigning"), "noCheck=ignored"] });
  cert("timestamping", { kind: "rsa3072", subject: dn("Acme Timestamp Authority"), issuer: "acme-issuing-ca", days: 1825, age: 720, ext: ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=critical,timeStamping"] });
  cert("old-portal.acme.example", { subject: dn("old-portal.acme.example"), issuer: "acme-issuing-ca", from: "20250101000000Z", to: "20260101000000Z", ext: leaf("serverAuth", "DNS:old-portal.acme.example,DNS:legacy.localhost") });
  cert("revoked.acme.example", { subject: dn("compromised.acme.example"), issuer: "acme-issuing-ca", days: 365, age: 65, ext: [...leaf("serverAuth", "DNS:compromised.acme.example"), ...fromIssuing] });
  cert("lan.localhost", { subject: dn("mail.localhost"), issuer: "acme-issuing-ca", days: 180, age: 20, ext: leaf("serverAuth", "DNS:mail.localhost,DNS:localhost,IP:127.0.0.1") });

  // Last year's certificate for the same key, to compare with the current one.
  const previous = p("certs", "www-previous.pem");
  ssl("x509", "-req", "-in", certs["www.acme.example"].csr, "-extfile", write(p("requests", "www-previous.ext"), [...leaf("serverAuth", "DNS:www.acme.example,DNS:acme.example"), "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"].join("\n") + "\n"), "-CA", certs["acme-issuing-ca"].pem, "-CAkey", certs["acme-issuing-ca"].key, "-set_serial", "0x0fff", "-not_before", "20251001000000Z", "-not_after", "20261215000000Z", "-out", previous);

  // A partner PKI.
  cert("globex-root-ca", { kind: "rsa3072", subject: "/C=DE/O=Globex Corporation/CN=Globex Partner Root CA", days: 3650, age: 870, ext: CA() });
  cert("globex-gateway", { kind: "p256", subject: "/C=DE/O=Globex Corporation/CN=gateway.globex.example", issuer: "globex-root-ca", days: 397, age: 352, ext: leaf("serverAuth", "DNS:gateway.globex.example") });

  // One self-signed certificate per kind of key.
  const self = (name, kind, cn, extra = {}) => cert(name, { kind, subject: dn(cn), days: 730, age: 150, ext: leaf("serverAuth", `DNS:${name}.acme.example`), ...extra });
  self("rsa-pss", "pss", "RSA-PSS Signing Service");
  self("ecdsa-p521", "p521", "ECDSA P-521 Archive");
  self("ecdsa-secp256k1", "k256", "secp256k1 Ledger Node");
  self("ed25519", "ed25519", "Ed25519 Deploy Agent");
  self("ed448", "ed448", "Ed448 Research Node");
  self("dsa-2048", "dsa", "DSA Legacy Gateway");
  self("ml-dsa-65", "mldsa", "ML-DSA-65 Post-Quantum Root", { ext: CA() });
  self("slh-dsa", "slhdsa", "SLH-DSA Post-Quantum Root", { ext: CA() });
  cert("ml-kem-768", { kind: "mlkem", subject: dn("ML-KEM-768 Key Agreement"), issuer: "ml-dsa-65", days: 365, ext: leaf(null, "DNS:kem.acme.example", "keyEncipherment") });
  cert("x25519", { kind: "x25519", subject: dn("X25519 Key Agreement"), issuer: "acme-root-ca", days: 365, ext: leaf(null, null, "keyAgreement") });
  cert("legacy-sha1", { kind: "rsa1024", subject: "/O=Acme Corp/CN=intranet.acme.example", days: 3650, age: 2900, digest: "sha1", ext: leaf("serverAuth", "DNS:intranet.acme.example") });
  cert("expired-vpn", { kind: "rsa2048", subject: dn("vpn.acme.example"), from: "20240301000000Z", to: "20250301000000Z", ext: leaf("serverAuth", "DNS:vpn.acme.example") });
  fs.copyFileSync(path.join(root, "src-tauri/tests/fixtures/weakkeys/badkeys-rsa-fermat.crt"), p("certs", "weak-fermat.pem"));

  // Chains and bundles.
  const rootPem = certs["acme-root-ca"].pem;
  const issuingPem = certs["acme-issuing-ca"].pem;
  const chain = cat(p("certs", "www-fullchain.pem"), certs["www.acme.example"].pem, issuingPem, rootPem);
  const caBundle = cat(p("certs", "acme-ca-bundle.pem"), issuingPem, rootPem);
  const mailChain = cat(p("certs", "mail-fullchain.pem"), certs["lan.localhost"].pem, issuingPem);
  const trustBundle = cat(p("certs", "trust-anchors.pem"), rootPem, certs["globex-root-ca"].pem);
  const p7b = p("certs", "globex-partner.p7b");
  ssl("crl2pkcs7", "-nocrl", "-certfile", certs["globex-gateway"].pem, "-certfile", certs["globex-root-ca"].pem, "-out", p7b);

  // ---- Revocation: index, CRLs, DER copies for the local web server ----------------------------

  const stamp = (d) => d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z";
  const later = new Date(Date.now() + 300 * 86400_000);
  const index = (names, revoked = []) =>
    names.map((n) => {
      const c = certs[n];
      const r = revoked.includes(n);
      return [r ? "R" : "V", stamp(later), r ? `${stamp(new Date(Date.now() - 5 * 86400_000))},keyCompromise` : "", c.serial.padStart(c.serial.length + (c.serial.length % 2), "0"), "unknown", c.subject].join("\t");
    }).join("\n") + "\n";
  const crl = (label, ca, indexText) => {
    const idx = write(p("net", `${label}.index`), indexText);
    write(p("net", `${label}.number`), "1007\n");
    const conf = write(p("net", `${label}.cnf`), `[ca]\ndefault_ca=d\n[d]\ndatabase=${idx}\ncrlnumber=${p("net", `${label}.number`)}\ndefault_md=sha256\ndefault_crl_days=30\n`);
    const pem = p("certs", `${label}.crl.pem`);
    ssl("ca", "-gencrl", "-config", conf, "-cert", certs[ca].pem, "-keyfile", certs[ca].key, "-out", pem);
    ssl("crl", "-in", pem, "-outform", "DER", "-out", p("net", `${label}.crl`));
    return { pem, idx };
  };
  const issued = Object.values(certs).filter((c) => c.issuer === "acme-issuing-ca").map((c) => c.name);
  const issuingCrl = crl("issuing", "acme-issuing-ca", index(issued, ["revoked.acme.example"]));
  crl("root", "acme-root-ca", index(["acme-issuing-ca"]));
  ssl("x509", "-in", issuingPem, "-outform", "DER", "-out", p("net", "issuing.crt"));
  ssl("x509", "-in", rootPem, "-outform", "DER", "-out", p("net", "root.crt"));
  // A stapled answer for the main TLS server.
  const staple = p("net", "www.ocsp.der");
  ssl("ocsp", "-index", issuingCrl.idx, "-CA", issuingPem, "-rsigner", certs["ocsp-responder"].pem, "-rkey", certs["ocsp-responder"].key, "-issuer", issuingPem, "-cert", certs["www.acme.example"].pem, "-no_nonce", "-ndays", "7", "-respout", staple);

  // ---- Keystores -------------------------------------------------------------------------------

  const ks = (name) => p("keystores", name);
  const keytool = (args, input) => run("keytool", args, { input });
  const on = (file, type) => ["-keystore", file, "-storepass", PW, "-storetype", type];
  const addPair = (file, type, alias, name, chainNames) => {
    const tmp = p("net", `${alias}.p12`);
    const extra = chainNames.length ? ["-certfile", cat(p("net", `${alias}.chain.pem`), ...chainNames.map((n) => certs[n].pem))] : [];
    ssl("pkcs12", "-export", "-name", alias, "-inkey", certs[name].key, "-in", certs[name].pem, ...extra, "-passout", `pass:${PW}`, "-out", tmp);
    keytool(["-importkeystore", "-noprompt", "-srckeystore", tmp, "-srcstoretype", "PKCS12", "-srcstorepass", PW, "-destkeystore", file, "-deststoretype", type, "-deststorepass", PW, "-destkeypass", PW]);
  };
  const addCert = (file, type, alias, pem) => keytool(["-importcert", "-noprompt", "-alias", alias, "-file", pem, ...on(file, type)]);
  const addSecret = (file, type, alias, alg, bits) => keytool(["-genseckey", "-alias", alias, "-keyalg", alg, "-keysize", String(bits), ...on(file, type), "-keypass", PW]);
  const addPassword = (file, type, alias, value) => keytool(["-importpass", "-alias", alias, ...on(file, type), "-keypass", PW], `${value}\n${value}\n`);
  const issuedChain = ["acme-issuing-ca", "acme-root-ca"];

  const PROD = ks("acme-production.p12");
  for (const [alias, name] of [["www.acme.example", "www.acme.example"], ["api.acme.example", "api.acme.example"], ["wildcard.acme.example", "wildcard.acme.example"], ["orders-mtls-client", "mtls-client"], ["release-signing", "code-signing"]]) addPair(PROD, "PKCS12", alias, name, issuedChain);
  addPair(PROD, "PKCS12", "deploy-agent-ed25519", "ed25519", []);
  addCert(PROD, "PKCS12", "acme-root-ca", rootPem);
  addCert(PROD, "PKCS12", "globex-partner-root", certs["globex-root-ca"].pem);
  addSecret(PROD, "PKCS12", "session-hmac", "HmacSHA256", 256);
  addSecret(PROD, "PKCS12", "payload-aes", "AES", 256);
  addPassword(PROD, "PKCS12", "orders-db-password", "demo-only-Pa55word");

  const CAKS = ks("acme-ca.p12");
  addPair(CAKS, "PKCS12", "acme-issuing-ca", "acme-issuing-ca", ["acme-root-ca"]);
  addPair(CAKS, "PKCS12", "acme-root-ca", "acme-root-ca", []);

  const TRUST = ks("partner-truststore.jks");
  for (const [alias, name] of [["acme-root-ca", "acme-root-ca"], ["acme-issuing-ca", "acme-issuing-ca"], ["globex-partner-root", "globex-root-ca"], ["globex-gateway", "globex-gateway"], ["pq-root-ml-dsa", "ml-dsa-65"], ["ledger-node-secp256k1", "ecdsa-secp256k1"]]) addCert(TRUST, "JKS", alias, certs[name].pem);

  const JCE = ks("app-secrets.jceks");
  addSecret(JCE, "JCEKS", "tokens-aes-256", "AES", 256);
  addSecret(JCE, "JCEKS", "webhooks-hmac-sha512", "HmacSHA512", 512);
  addSecret(JCE, "JCEKS", "backup-aes-128", "AES", 128);
  addPassword(JCE, "JCEKS", "smtp-password", "demo-only-smtp-Pa55");
  addPair(JCE, "JCEKS", "mail-relay", "smime-ops", issuedChain);
  addCert(JCE, "JCEKS", "acme-root-ca", rootPem);

  const LEGACY = ks("legacy-intranet.jks");
  addPair(LEGACY, "JKS", "intranet-rsa1024", "legacy-sha1", []);
  addPair(LEGACY, "JKS", "vpn-gateway", "expired-vpn", []);
  addPair(LEGACY, "JKS", "old-portal", "old-portal.acme.example", issuedChain);
  addPair(LEGACY, "JKS", "api-expiring", "api.acme.example", issuedChain);
  addCert(LEGACY, "JKS", "dsa-gateway", certs["dsa-2048"].pem);

  // ---- Requests, tokens, archives, SSH ---------------------------------------------------------

  const request = (name, cn, sans, key = newKey(name, "p256")) => {
    const out = p("requests", `${name}.csr`);
    ssl("req", "-new", "-key", key, "-subj", dn(cn, "/OU=Payments"), "-addext", `subjectAltName=${sans}`, "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth", "-out", out);
    return { csr: out, key };
  };
  const payments = request("payments", "payments.acme.example", "DNS:payments.acme.example,DNS:pay.acme.example");
  const wwwRenewal = request("www-renewal", "www.acme.example", "DNS:www.acme.example", certs["www.acme.example"].key);

  const sshDir = (n) => p("ssh", n);
  const keygen = (name, args, comment) => run("ssh-keygen", ["-q", ...args, "-C", comment, "-N", "", "-f", sshDir(name)]);
  keygen("acme_ssh_ca", ["-t", "ed25519"], "ssh-ca@acme.example");
  keygen("id_ed25519", ["-t", "ed25519"], "deploy@acme.example");
  keygen("id_rsa", ["-t", "rsa", "-b", "3072"], "backup@acme.example");
  keygen("id_ecdsa", ["-t", "ecdsa", "-b", "256"], "ci@acme.example");
  keygen("bastion_host", ["-t", "ed25519"], "bastion.acme.example");
  run("ssh-keygen", ["-q", "-s", sshDir("acme_ssh_ca"), "-I", "deploy@acme.example", "-n", "deploy,ops", "-V", "+30d", "-z", "4207", "-O", "source-address=10.0.0.0/8", "-O", "force-command=/usr/local/bin/deploy", sshDir("id_ed25519.pub")]);
  run("ssh-keygen", ["-q", "-s", sshDir("acme_ssh_ca"), "-I", "bastion", "-h", "-n", "bastion.acme.example", "-V", "+52w", "-z", "4208", sshDir("bastion_host.pub")]);

  const art = (n) => p("artifacts", n);
  const app = p("artifacts", "app");
  fs.mkdirSync(path.join(app, "com/acme/orders"), { recursive: true });
  write(path.join(app, "com/acme/orders/application.properties"), "server.port=8443\nspring.application.name=orders\n");
  write(path.join(app, "com/acme/orders/messages.properties"), "greeting=Hello\n");
  write(path.join(app, "README.txt"), "Orders service\n");
  run("jar", ["--create", "--file", art("orders-service.jar"), "-C", app, "."]);
  fs.copyFileSync(art("orders-service.jar"), art("orders-service-signed.jar"));
  // The one-entry PKCS#12 made while filling the keystores holds the code-signing pair.
  run("jarsigner", ["-keystore", p("net", "release-signing.p12"), "-storepass", PW, art("orders-service-signed.jar"), "release-signing"]);
  fs.rmSync(app, { recursive: true });
  fs.copyFileSync(path.join(root, "src-tauri/tests/fixtures/apk/golden-aligned-v1v2v3-lineage-out.apk"), art("mobile-banking.apk"));
  fs.copyFileSync(path.join(root, "src-tauri/tests/fixtures/pe/tiny64.signed.efi"), art("boot-loader.efi"));
  write(art("release-notes.txt"), "Orders service 4.2.0\n- TLS 1.3 only\n- Rotated signing key\n".repeat(40));

  // A token signed outside the app, to verify with a pasted public key.
  const part = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const jwtKey = newKey("jwt-issuer", "rsa2048");
  const jwtPub = p("keys", "jwt-issuer.pub");
  ssl("pkey", "-in", jwtKey, "-pubout", "-out", jwtPub);
  const now = Math.floor(Date.now() / 1000);
  const input = `${part({ alg: "PS256", typ: "JWT", kid: "acme-2026" })}.${part({ iss: "https://auth.acme.example", sub: "orders-service", aud: "https://api.acme.example", scope: "orders:read orders:write", iat: now, exp: now + 3600 })}`;
  const inputFile = write(p("net", "jwt.input"), input);
  ssl("dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", "-sign", jwtKey, "-out", p("net", "jwt.sig"), inputFile);
  const token = `${input}.${fs.readFileSync(p("net", "jwt.sig")).toString("base64url")}`;

  // A folder a workspace can follow.
  const project = p("projects", "payments-gateway");
  for (const f of [TRUST, CAKS, chain, p7b, payments.csr]) fs.copyFileSync(f, path.join(project, path.basename(f)));
  fs.copyFileSync(path.join(root, "src-tauri/tests/fixtures/sample.bks"), path.join(project, "sample.bks"));
  // The PKCS#12 files used only to fill the keystores are not part of the demo folder.
  for (const f of fs.readdirSync(p("net"))) if (f.endsWith(".p12") || f.endsWith(".chain.pem") || f.startsWith("jwt.")) fs.rmSync(p("net", f));

  return {
    p, certs, previous, chain, caBundle, mailChain, trustBundle, p7b, staple, issuingCrl,
    stores: { PROD, CAKS, TRUST, JCE, LEGACY, BKS: ks("mobile-backend.bks"), UBER: ks("android-release.uber"), BCFKS: ks("fips-services.bcfks") },
    payments, wwwRenewal, token, jwtPub, project,
  };
}
