// Captures every screenshot in docs/screenshots/ (the README and the website use them).
//
// Like e2e/headless-ui.mjs, this drives the real production `dist/` bundle in headless Chrome
// against the real Rust engine (examples/ui_bridge.rs). Everything shown is made during the run
// (e2e/screenshots/fixtures.mjs), and the network screens talk to servers on 127.0.0.1.
//
//   pnpm screenshots            (pnpm build && node e2e/readme-screenshots.mjs)
//
// Needs openssl 3.5 or newer (post-quantum keys), a JDK (keytool, jar, jarsigner) and ssh-keygen.
// The System stores picture is taken on macOS only, and shows the public system roots.
//
// XKS_SCREENSHOTS=<dir>  writes somewhere else
// XKS_CHROME=<channel>   Chrome for Testing channel or version; "system" uses the installed Chrome.
//                        The default is beta: stable 158 drops a headless session after ~28 s.
// XKS_MANIFEST=<file>    also writes the list of pictures (name, group, caption) as JSON
//
// Before each picture the page is checked for the user name, home folder, host name and git identity
// of whoever runs this; a hit fails the run and the picture is not written. When every scene works,
// pictures in the output folder that the run no longer makes are deleted.

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Builder, By, until } from "selenium-webdriver";
import chrome from "selenium-webdriver/chrome.js";
import { PW, makeFixtures } from "./screenshots/fixtures.mjs";
import { ESC, buildEngine, cleanEnv, freePort, helpers, log, privateWords, repackPng, services, sleep, startEngine, startPage } from "./screenshots/harness.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST = path.join(ROOT, "dist");
const OUT = path.resolve(process.env.XKS_SCREENSHOTS || path.join(ROOT, "docs/screenshots"));
const [W, H] = [1320, 860]; // the app's default window size (tauri.conf.json)

/**
 * A short, user-neutral folder, the same on every run, because its paths show in the pictures
 * (os.tmpdir() is a long per-user path on macOS). A folder of that name that this script did not
 * make is left alone and a random one used instead.
 */
function scratchFolder() {
  const base = process.platform === "win32" ? os.tmpdir() : "/tmp";
  const fixed = path.join(base, "ks-demo");
  const marker = path.join(fixed, ".keystore-studio-screenshots");
  if (fs.existsSync(marker)) fs.rmSync(fixed, { recursive: true, force: true });
  const dir = fs.existsSync(fixed) ? fs.mkdtempSync(path.join(base, "ks-demo-")) : (fs.mkdirSync(fixed), fixed);
  fs.writeFileSync(path.join(dir, ".keystore-studio-screenshots"), "");
  return dir;
}

const TMP = scratchFolder();
const WORK = path.join(TMP, "acme-pki"); // also the HOME of the engine and of every tool
const APPDATA = path.join(TMP, "appdata");
fs.mkdirSync(WORK);
fs.mkdirSync(APPDATA);
const env = cleanEnv(WORK, APPDATA);

let driver, ui, fx, svc, ports, bridge, page, engineUrl;
const shots = [];
const failures = [];
const forbidden = privateWords();

const invoke = async (cmd, args = {}) => {
  const r = await (await fetch(engineUrl, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cmd, args }) })).json();
  if (r.error) throw new Error(`${cmd}: ${r.error}`);
  return r.ok;
};
const read = (f) => fs.readFileSync(f, "utf8");
const pem = (name) => read(fx.certs[name].pem);
const out = (name) => path.join(WORK, "out", name);

// ---- Taking a picture ---------------------------------------------------------------------------

async function shot(name, group, caption) {
  // Nothing half-done: wait for every spinner to stop.
  await driver.wait(async () => !(await ui.js(`return !!document.querySelector(".animate-spin")`)), 60000, `${name}: still busy`);
  await sleep(200);
  const errors = await ui.js(`return [...document.querySelectorAll('[data-testid="toast-error"]')].map((t) => t.innerText)`);
  if (errors.length) throw new Error(`${name}: error toast: ${errors.join(" / ")}`);
  await ui.dismissToasts();
  await sleep(450);
  const text = (await ui.js(`return [document.body.innerText, document.title, ...[...document.querySelectorAll("input, textarea, select, [title]")].flatMap((el) => [el.value ?? "", el.title ?? ""])].join("\\n")`)).toLowerCase();
  const hit = forbidden.find((w) => text.includes(w));
  if (hit) throw new Error(`${name}: the page shows something private; no picture written`);
  const file = path.join(OUT, `${name}.png`);
  fs.writeFileSync(file, repackPng(Buffer.from(await driver.takeScreenshot(), "base64")));
  shots.push({ name: `${name}.png`, group, caption });
  log(`saved ${name}.png`);
}

/** One part of the tour. A failure is reported, the page tidied, and the rest still runs. */
async function scene(name, fn) {
  try {
    await ui.scrollTop();
    await fn();
  } catch (err) {
    failures.push(name);
    log(`FAILED ${name}: ${err?.message ?? err}`);
    if (process.env.XKS_FAILURES) {
      fs.mkdirSync(process.env.XKS_FAILURES, { recursive: true });
      fs.writeFileSync(path.join(process.env.XKS_FAILURES, `${name.replace(/\W+/g, "-")}.png`), await driver.takeScreenshot(), "base64");
    }
    try { await ui.dismissToasts(); await ui.closeAll(); } catch { /* the next scene says what is wrong */ }
  }
}

/** Sizes the window so the page itself is W×H (a headless window frame still takes some height). */
async function setViewport() {
  await driver.manage().window().setRect({ width: W, height: H });
  const [iw, ih] = await driver.executeScript("return [window.innerWidth, window.innerHeight]");
  await driver.manage().window().setRect({ width: W + (W - iw), height: H + (H - ih) });
}

/** The theme setting defaults to System, so this switches the app the way the OS would. */
async function colorScheme(value) {
  await driver.sendDevToolsCommand("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value }, { name: "prefers-reduced-motion", value: "reduce" }] });
  await sleep(400);
}

// ---- Shared steps -------------------------------------------------------------------------------

const nav = async (id) => {
  await ui.click(`nav-${id}`);
  await sleep(350);
  await ui.scrollTop();
};
const openFile = async (file) => {
  await ui.queueOpen(file);
  await ui.click("header-open");
  await sleep(500);
};
const openKeystore = async (file, { remember = false, picture } = {}) => {
  await openFile(file);
  await ui.setField("open-password", PW);
  if (remember && (await ui.present("remember-password"))) await ui.click("remember-password");
  if (picture) await shot(...picture);
  await ui.click("open-submit");
  await ui.gone("open-submit");
};
const ksTab = async (file) => {
  await nav("keystores");
  await ui.click(`ks-tab-${path.basename(file)}`);
  await sleep(300);
  await ui.scrollTop();
};
const unlockAll = async (picture) => {
  if (!(await ui.present("unlock-all"))) return;
  await ui.click("unlock-all");
  await ui.setField("unlock-key-password", PW);
  if (picture) await shot(...picture);
  await ui.click("unlock-key-submit");
  await ui.gone("unlock-key-submit", 60000);
};
const rowMenu = async (alias, item) => {
  await ui.click(`row-menu-${alias}`);
  if (item) await ui.click(item);
};
const addEntry = async (item) => {
  await ui.click("ks-add-entry");
  await ui.click(item);
};
/** Opens the inspector of an entry of the keystore on show (other keystores reuse the aliases). */
const inspectEntry = async (alias) => {
  await driver.wait(
    () =>
      ui.js(
        `const rows = [...document.querySelectorAll('[data-testid="keystore-detail"] tbody tr')];
         const row = rows.find((tr) => tr.querySelector('[data-testid="entry-alias"]')?.textContent.trim() === arguments[0]);
         if (row) row.click(); return !!row;`, alias),
    15000, `no row for ${alias}`);
  await ui.find("entry-inspector");
};
/** Opens the inspector of a certificate listed on the Certificates page. */
const certRow = async (name) => {
  await driver.wait(
    () =>
      ui.js(
        `const rows = [...document.querySelectorAll('[data-testid="certificates-page"] tbody tr')];
         const row = rows.find((tr) => tr.querySelector('[data-testid="entry-alias"]')?.textContent.trim() === arguments[0]);
         if (row) row.click(); return !!row;`, name),
    15000, `no certificate row ${name}`);
  await ui.find("certificate-inspector");
};
const examine = async (mode) => {
  await nav("examine");
  await ui.clickText(mode);
};
const tool = async (id) => {
  await nav("toolbox");
  await ui.click(`toolbox-tile-${id}`);
};
const signing = async (label) => {
  await nav("ca_signing");
  await ui.clickText(label);
};
const settings = async (section) => {
  await ui.click("nav-settings");
  await ui.click(`settings-tab-${section}`);
  await ui.scrollTop();
};

// ---- The tour -----------------------------------------------------------------------------------

async function welcomeAndVault() {
  await scene("welcome", async () => {
    await shot("welcome", "Start", "First launch: create or open a keystore, build a PKCS#12, or convert files");
  });
  await scene("new keystore", async () => {
    await ui.click("header-new");
    await ui.setField("new-keystore-name", "payments-prod");
    await ui.click("format-PKCS12");
    await ui.setField("new-keystore-password", "Correct-Horse-42-Battery");
    await ui.setField("new-keystore-password-confirm", "Correct-Horse-42-Battery");
    await shot("new-keystore", "Keystores", "New keystore dialog with all six formats: PKCS#12, JKS, JCEKS, BKS, UBER and BCFKS");
    await ui.closeAll();
  });
  await scene("vault setup", async () => {
    await nav("vault");
    await ui.setField("vault-key", "correct horse battery staple");
    await ui.setField("vault-key-confirm", "correct horse battery staple");
    await shot("vault-setup", "Vault", "Setting the master key of the encrypted password vault");
    await ui.click("vault-submit");
    await ui.find("vault-lock");
  });
}

async function keystores() {
  const s = fx.stores;
  await scene("open keystores", async () => {
    await nav("keystores");
    await openKeystore(s.PROD, { remember: true });
    await openKeystore(s.TRUST, { remember: true });
    await openKeystore(s.JCE);
    await openKeystore(s.BKS);
    await openKeystore(s.UBER);
    await openKeystore(s.BCFKS, { remember: true, picture: ["open-keystore", "Keystores", "Opening a BCFKS keystore, with the option to remember its password in the vault"] });
    await openKeystore(s.LEGACY);
    await openKeystore(s.CAKS);
  });
  await scene("unlock", async () => {
    await ksTab(s.PROD);
    await unlockAll(["unlock-keys", "Keystores", "Unlocking the private keys of a keystore with the key password"]);
    for (const f of [s.CAKS, s.LEGACY, s.JCE, s.BKS, s.UBER, s.BCFKS]) {
      await ksTab(f);
      await unlockAll();
    }
    await ksTab(s.PROD);
    await shot("keystores", "Keystores", "A PKCS#12 keystore with key pairs, trusted certificates, secret keys and a stored password");
  });
  const formats = [
    [s.TRUST, "keystores-jks", "A JKS truststore of root, intermediate, partner, post-quantum and secp256k1 certificates"],
    [s.JCE, "keystores-jceks", "A JCEKS keystore with AES and HMAC secret keys, a password entry and a key pair"],
    [s.BKS, "keystores-bks", "A Bouncy Castle BKS keystore with key pairs, trusted certificates and secret keys"],
    [s.UBER, "keystores-uber", "A Bouncy Castle UBER keystore"],
    [s.BCFKS, "keystores-bcfks", "A FIPS-style BCFKS keystore with RSA key pairs, a trust anchor and secret keys"],
    [s.LEGACY, "keystores-legacy", "A legacy JKS keystore with expired, expiring and weak entries flagged"],
  ];
  for (const [file, name, caption] of formats) {
    await scene(name, async () => {
      await ksTab(file);
      await shot(name, "Keystores", caption);
    });
  }

  await scene("entry inspector", async () => {
    await ksTab(s.PROD);
    await inspectEntry("www.acme.example");
    await shot("entry-inspector", "Entry inspector", "Key pair overview: subject, validity, key, names and fingerprints");
    const tab = (t) => ui.clickText(t, "entry-inspector");
    await tab("Chain");
    await shot("entry-chain", "Entry inspector", "The key pair's chain: leaf, issuing CA and root");
    await tab("Extensions");
    await shot("entry-extensions", "Entry inspector", "Every X.509 extension of the certificate, decoded");
    await tab("Verify");
    await ui.clickText("Its root", "entry-inspector");
    await ui.setField("verify-hostname", "shop.acme.example");
    await ui.click("verify-run");
    await ui.find("verify-trusted");
    await shot("entry-verify", "Entry inspector", "Chain validated against its root for a host name");
    await tab("Public key");
    await shot("entry-public-key", "Entry inspector", "The public key in PEM, ready to copy or save");
    await tab("Private key");
    await shot("entry-private-key", "Entry inspector", "The private key stays hidden until you choose to reveal it");
    await ui.closeAll();
  });
  await scene("secret entries", async () => {
    await ksTab(s.PROD);
    await inspectEntry("orders-db-password");
    await ui.clickText("Key material", "entry-inspector");
    await ui.click("reveal-key");
    await ui.click("confirm-ok");
    await ui.find("stored-password");
    await shot("entry-password", "Entry inspector", "A password entry (keytool -importpass) revealed on request; demo value");
    await ui.closeAll();
    await inspectEntry("session-hmac");
    await shot("entry-secret-key", "Entry inspector", "A secret key entry: algorithm and size, with the key material behind its own tab");
    await ui.closeAll();
  });

  await scene("menus", async () => {
    await ksTab(s.PROD);
    await ui.click("ks-add-entry");
    await shot("add-entry-menu", "Keystores", "Add entry: generate key pairs, CAs and secret keys, or import certificates, keys and keystores");
    await ui.press(ESC);
    await rowMenu("www.acme.example");
    await shot("entry-menu", "Keystores", "Actions on one entry: export, CSR, CA reply, rename, labels, clone, copy and delete");
    await ui.press(ESC);
    await ui.click("ks-more");
    await shot("keystore-menu", "Keystores", "Keystore actions: save as, convert, container details, compare, export inventory and lock");
    await ui.press(ESC);
  });

  await scene("generate key pair", async () => {
    await ksTab(s.CAKS);
    await addEntry("add-keypair");
    await ui.setField("kp-alias", "checkout.acme.example");
    await ui.setField("kp-cn", "checkout.acme.example");
    await ui.setLabelled("Organization (O)", "Acme Corp");
    await ui.setLabelled("Org. unit (OU)", "Checkout");
    await ui.setField("kp-sans", "checkout.acme.example, pay.acme.example");
    await ui.setField("kp-labels", "production, payments");
    await ui.choose("kp-signer", "acme-issuing-ca");
    await ui.scrollTo("kp-key", 70);
    await shot("generate-key-pair", "Dialogs", "Generate a key pair signed by an open CA, with profile, names and revocation addresses");
    await ui.closeAll();
  });
  await scene("generate CA", async () => {
    await ksTab(s.CAKS);
    await addEntry("add-ca");
    await ui.setField("kp-alias", "acme-eu-issuing-ca");
    await ui.setField("kp-cn", "Acme EU Issuing CA R2");
    await ui.setLabelled("Organization (O)", "Acme Corp");
    await ui.choose("kp-key", "RSA:3072");
    await ui.choose("kp-signer", "acme-root-ca");
    await ui.choose("kp-signature", "SHA256-PSS");
    await ui.click("ext-toggle");
    await ui.setField("ext-permitted", "DNS:eu.acme.example\nIP:10.20.0.0/16");
    await ui.setField("ext-excluded", "DNS:lab.eu.acme.example");
    await ui.setField("ext-policies", "1.3.6.1.4.1.99999.1.2");
    await ui.click("template-save");
    await ui.setField("template-name", "Constrained issuing CA");
    await ui.click("template-name-ok");
    await ui.scrollTo("ext-section", 90);
    await shot("generate-ca", "Dialogs", "A CA with RSA-PSS signature, name constraints, policies and a saved issuance template");
    await ui.click("template-manage");
    await ui.queueOpen(fx.certs["mtls-client"].pem);
    await ui.click("templates-from-certificate");
    await ui.textIncludes("templates-list", "orders-service");
    await shot("templates", "Dialogs", "Issuance templates, including one made from an existing certificate");
    await ui.closeAll();
  });
  await scene("secret key dialog", async () => {
    await ksTab(s.PROD);
    await addEntry("add-secret");
    await ui.setField("sk-alias", "reporting-db-password");
    await ui.choose("sk-algorithm", "PBEWithMD5AndDES");
    await ui.setField("sk-password", "demo-only-password");
    await ui.setField("sk-password-confirm", "demo-only-password");
    await shot("secret-key", "Dialogs", "Storing a password as a secret key entry that Java reads back");
    await ui.closeAll();
  });
  await scene("import certificate", async () => {
    await ksTab(s.TRUST);
    await addEntry("add-cert");
    await ui.setField("import-cert-alias", "globex-gateway-2027");
    await ui.setField("import-cert-text", read(fx.p("certs", "acme-ca-bundle.pem")));
    await shot("import-certificate", "Dialogs", "Importing trusted certificates from PEM, DER or a PKCS#7 bundle");
    await ui.closeAll();
  });
  await scene("import key pair", async () => {
    await ksTab(s.PROD);
    await addEntry("add-importkp");
    await ui.setField("import-kp-alias", "smime-operations");
    await ui.setField("import-kp-key", read(fx.certs["smime-ops"].key));
    await ui.setField("import-kp-certs", pem("smime-ops") + pem("acme-issuing-ca"));
    await shot("import-key-pair", "Dialogs", "Importing a private key with its certificate chain (throwaway demo key)");
    await ui.closeAll();
  });
  await scene("create pkcs12", async () => {
    await nav("home");
    await ui.click("open-palette");
    await ui.setField("palette-input", "Create PKCS#12");
    await (await ui.find("palette-input")).sendKeys("");
    await ui.setField("build-p12-cert", pem("code-signing") + pem("acme-issuing-ca"));
    await ui.setField("build-p12-key", read(fx.certs["code-signing"].key));
    await ui.setField("build-p12-pass", "Correct-Horse-42-Battery");
    await ui.setField("build-p12-pass-confirm", "Correct-Horse-42-Battery");
    await ui.setField("build-p12-alias", "release-signing");
    await shot("create-pkcs12", "Dialogs", "Create a PKCS#12 from a certificate and key (throwaway demo key)");
    await ui.closeAll();
  });
  await scene("csr dialog", async () => {
    await ksTab(s.PROD);
    await rowMenu("www.acme.example", "menu-csr");
    await ui.click("csr-generate");
    await ui.find("csr-output");
    await ui.scrollTo("csr-output", 120);
    await shot("csr-dialog", "Dialogs", "Certificate signing request generated from a key pair");
    await ui.closeAll();
  });
  await scene("ca reply", async () => {
    await ksTab(s.PROD);
    await rowMenu("www.acme.example", "menu-reply");
    await ui.setField("ca-reply-text", read(fx.chain));
    await shot("ca-reply", "Dialogs", "Installing the certificate chain a CA sent back");
    await ui.closeAll();
  });
  await scene("export", async () => {
    await ksTab(s.PROD);
    await rowMenu("www.acme.example", "menu-export");
    await ui.find("export-dialog");
    await shot("export-entry", "Dialogs", "Export an entry: certificate formats, with or without the chain");
    await ui.click("export-tab-Private key");
    await shot("export-private-key", "Dialogs", "Private key export formats, including PKCS#8, OpenSSH, PuTTY and PVK");
    await ui.closeAll();
  });
  await scene("save as", async () => {
    await ksTab(s.PROD);
    await ui.click("ks-more");
    await ui.click("ks-save-as");
    await ui.choose("save-format", "JCEKS");
    await ui.setField("save-password", "Correct-Horse-42-Battery");
    await ui.setField("save-password-confirm", "Correct-Horse-42-Battery");
    await shot("save-keystore", "Dialogs", "Save a keystore in another format with a new password");
    await ui.closeAll();
  });
  await scene("container details", async () => {
    await ksTab(s.PROD);
    await ui.click("ks-more");
    await ui.click("ks-container");
    await ui.textIncludes("ks-container-dialog", "PBES2");
    await shot("container-dialog", "Dialogs", "How the file on disk is protected: MAC, encryption and iteration counts");
    await ui.closeAll();
  });
}

async function certificates() {
  await scene("open certificates", async () => {
    await nav("certificates");
    const singles = ["ml-kem-768", "slh-dsa", "ml-dsa-65", "x25519", "ed448", "ed25519", "ecdsa-secp256k1", "ecdsa-p521", "dsa-2048", "rsa-pss", "legacy-sha1", "expired-vpn", "old-portal.acme.example", "timestamping", "ocsp-responder", "smime-ops", "code-signing", "mtls-client", "wildcard.acme.example", "api.acme.example", "revoked.acme.example"];
    // The list shows the newest first, so the two bundles are opened last.
    await openFile(fx.p("certs", "weak-fermat.pem"));
    for (const name of singles) await openFile(fx.certs[name].pem);
    await openFile(fx.p7b);
    await openFile(fx.chain);
    await ui.find("certificates-page");
    await sleep(800);
  });
  await scene("certificates list", async () => {
    await nav("certificates");
    await shot("certificates", "Certificates", "Opened certificates with type, algorithm, expiry and status; bundles collapse to their leaf");
    await ui.click("cert-expand-www.acme.example");
    await shot("certificates-tree", "Certificates", "A bundle opened into its chain: root, issuing CA and leaf");
    await ui.js(`[...document.querySelectorAll('[data-testid="certificates-page"] tbody tr')].find((tr) => tr.innerText.includes("RSA-PSS Signing")).scrollIntoView({ block: "start" })`);
    await sleep(300);
    await shot("certificates-algorithms", "Certificates", "Many kinds of keys side by side: RSA, RSA-PSS, DSA, ECDSA, EdDSA, X25519 and post-quantum");
  });
  const inspect = async (name) => {
    await nav("certificates");
    await certRow(name);
  };
  const tab = (t) => ui.clickText(t, "certificate-inspector");
  await scene("certificate inspector", async () => {
    await inspect("www.acme.example");
    await shot("certificate-inspector", "Certificate inspector", "A server certificate with many subject alternative names");
    await tab("Chain");
    await shot("certificate-chain", "Certificate inspector", "Chain tab: the issuers found among the open certificates");
    await tab("Extensions");
    await ui.scrollTo("sct-list", 90);
    await shot("certificate-scts", "Certificate inspector", "Decoded extensions and signed certificate timestamps (demo log ids)");
    await tab("Verify");
    await ui.clickText("Its root", "certificate-inspector");
    await ui.setField("verify-hostname", "www.acme.example");
    await ui.click("verify-revocation-toggle");
    await ui.click("verify-run");
    await ui.find("verify-trusted", 30000);
    if (await ui.present("verify-revocation-all")) await ui.click("verify-revocation-all");
    else await ui.click("verify-revocation-run-0");
    await driver.wait(async () => ((await ui.textOf("verify-certificate")).match(/\bGood\b|Not revoked/g) ?? []).length >= 2, 30000, "no revocation answers");
    await ui.scrollTo("verify-run", 110);
    await shot("certificate-verify", "Certificate inspector", "Chain validated for a host name, with live OCSP and CRL answers from a local CA");
    await tab("Public key");
    await shot("certificate-public-key", "Certificate inspector", "Public key tab");
    await tab("PEM");
    await shot("certificate-pem", "Certificate inspector", "The certificate as PEM text");
    await ui.closeAll();
  });
  await scene("constrained CA", async () => {
    await inspect("Acme Issuing CA E1");
    await tab("Extensions");
    await ui.textIncludes("extensions-list", "acme.example");
    await shot("certificate-name-constraints", "Certificate inspector", "An issuing CA with name constraints and a certificate policy");
    await ui.closeAll();
  });
  await scene("revoked", async () => {
    await inspect("compromised.acme.example");
    await tab("Verify");
    await ui.clickText("Its root", "certificate-inspector");
    await ui.click("verify-revocation-toggle");
    await ui.click("verify-run");
    await ui.textIncludes("verify-problems", "evok", 30000);
    // The header badge follows the answer: never "Healthy" beside a revocation.
    await ui.textIncludes("certificate-inspector", "Revoked", 5000);
    await ui.scrollTo("verify-run", 150);
    await shot("certificate-revoked", "Certificate inspector", "A revoked certificate reported by chain validation with revocation checks");
    await ui.closeAll();
  });
  await scene("weak key", async () => {
    await nav("certificates");
    await certRow("badkeys");
    await ui.find("cert-weak-key");
    await shot("certificate-weak-key", "Certificate inspector", "A factorable RSA key is called out in the inspector");
    await ui.closeAll();
  });
  await scene("post-quantum certificate", async () => {
    await inspect("ML-DSA-65 Post-Quantum Root");
    await ui.find("cert-pqc");
    await shot("certificate-post-quantum", "Certificate inspector", "A post-quantum ML-DSA-65 certificate (experimental support)");
    await ui.closeAll();
  });
  await scene("expired certificate", async () => {
    await inspect("vpn.acme.example");
    await shot("certificate-expired", "Certificate inspector", "An expired certificate");
    await ui.closeAll();
  });
  await scene("verify dialog", async () => {
    await nav("certificates");
    await ui.click("cert-menu-www.acme.example");
    await ui.clickText("Verify");
    await ui.find("verify-dialog");
    await ui.clickText("Its root", "verify-dialog");
    await ui.setField("verify-hostname", "intranet.acme.example");
    await ui.click("verify-run");
    await ui.find("verify-problems");
    await ui.scrollTo("verify-run", 150);
    await shot("verify-dialog", "Dialogs", "Verifying a chain against a root for a host name the certificate does not cover");
    await ui.closeAll();
  });
  await scene("paste certificates", async () => {
    await nav("certificates");
    await ui.click("cert-paste");
    await ui.setField("cert-paste-input", pem("globex-gateway") + pem("globex-root-ca"));
    await shot("paste-certificates", "Dialogs", "Pasting PEM certificates onto the Certificates page");
    await ui.closeAll();
  });
}

async function network() {
  const tlsResult = async () => {
    await ui.click("tls-run");
    await ui.find("tls-result", 30000);
  };
  await scene("tls server", async () => {
    await examine("TLS server");
    await ui.setField("tls-host", "www.localhost");
    await ui.setField("tls-port", ports.www);
    await ui.click("tls-options-toggle");
    await ui.setField("tls-anchors", pem("acme-root-ca"));
    await tlsResult();
    await ui.click("tls-options-toggle");
    await ui.textIncludes("tls-result", "Chain is trusted");
    await ui.textIncludes("tls-ocsp", "Not revoked");
    await shot("examine-tls", "Examine", "TLS inspection of a local server: trust verdict, protocol, cipher and certificate chain");
    await ui.scrollTo("tls-ocsp", 330);
    await shot("examine-tls-chain", "Examine", "Stapled OCSP answer, client certificate request and the served chain");
  });
  await scene("tls options", async () => {
    await examine("TLS server");
    await ui.setField("tls-host", "127.0.0.1");
    await ui.choose("tls-starttls", "smtp");
    await ui.setField("tls-port", ports.smtp);
    await ui.click("tls-options-toggle");
    await ui.setField("tls-sni", "mail.localhost");
    await ui.setField("tls-anchors", pem("acme-root-ca"));
    await ui.click("tls-resolve");
    await ui.choose("tls-client-entry", "orders-mtls-client");
    await shot("examine-tls-options", "Examine", "TLS options: STARTTLS, server name, address, ALPN, trust anchors and a client certificate");
    await tlsResult();
    await ui.click("tls-options-toggle");
    await ui.textIncludes("tls-client-auth", "Sent:");
    await ui.scrollTo("tls-client-auth", 200);
    await shot("examine-starttls", "Examine", "SMTP STARTTLS with a client certificate sent when the server asked for it");
  });
  await scene("endpoints", async () => {
    await examine("Endpoints");
    await ui.setField("endpoint-input", [`www.localhost:${ports.www}`, `api.localhost:${ports.expiring}`, `legacy.localhost:${ports.expired}`, `mail.localhost:${ports.smtp} smtp`, `down.localhost:${ports.closed}`].join("\n"));
    await ui.click("endpoint-add");
    await ui.click("endpoint-anchors-toggle");
    await ui.setField("endpoint-anchors", pem("acme-root-ca"));
    await ui.click("endpoint-check-all");
    await ui.textIncludes("endpoint-summary", "5 checked", 60000);
    await ui.click("endpoint-anchors-toggle");
    await shot("examine-endpoints", "Examine", "Expiry check of saved endpoints: valid, expiring, expired, STARTTLS and unreachable");
  });
  await scene("tls scan", async () => {
    await examine("TLS scan");
    await ui.setField("scan-host", "legacy.localhost");
    await ui.setField("scan-port", ports.scan);
    await ui.choose("scan-delay", "100");
    await ui.click("scan-allowed");
    await ui.click("scan-run");
    await ui.find("scan-assessment", 120000);
    await ui.scrollTo("scan-assessment", 70);
    await shot("examine-tls-scan", "Examine", "TLS configuration scan of a local legacy server with grade and findings");
    await ui.js(`document.querySelector('[data-testid="scan-version-tls1.2"] summary').click()`);
    await ui.scrollTo("scan-version-tls1.2", 20);
    await shot("examine-tls-scan-suites", "Examine", "Accepted protocol versions and cipher suites");
  });
  await scene("connection", async () => {
    await examine("Connection");
    await ui.setField("conn-host", "www.localhost");
    await ui.setField("conn-port", ports.www);
    await ui.click("conn-run");
    await ui.find("conn-result", 30000);
    await shot("examine-connection", "Examine", "Connection test: name resolution and TCP connect");
  });
  await scene("ct search", async () => {
    await examine("CT search");
    await ui.setField("ct-domain", "example.com");
    await ui.click("ct-allow");
    await ui.click("ct-run");
    await ui.textIncludes("ct-result", "*.example.com");
    await shot("examine-ct-search", "Examine", "Certificate Transparency search for example.com (a recorded crt.sh reply)");
  });
  await scene("chain repair", async () => {
    await examine("TLS server");
    await ui.choose("tls-starttls", "");
    await ui.setField("tls-host", "www.localhost");
    await ui.setField("tls-port", ports.short);
    await tlsResult();
    await ui.textIncludes("tls-result", "Not trusted");
    await ui.click("aia-open");
    await ui.click("aia-private");
    await ui.click("aia-fetch");
    await ui.textIncludes("aia-result", "signed it", 30000);
    await ui.scrollTo("aia-panel", 60);
    await shot("examine-chain-repair", "Examine", "Fetching the missing intermediates a server did not send, after confirming the addresses");
  });
}

async function decoding() {
  const decode = async (file, name, caption, ready) => {
    await examine("Decode");
    await openFile(file);
    await examine("Decode");
    if (ready) await ready();
    else await ui.find("decode-title");
    await ui.scrollTop();
    await shot(name, "Examine", caption);
  };
  const paste = async (text, name, caption, ready) => {
    await examine("Decode");
    if (await ui.js(`return !document.querySelector('[data-testid="decode-input"]')`)) await ui.clickText("Clear");
    await ui.setField("decode-input", text);
    await ui.click("decode-run");
    if (ready) await ready();
    else await ui.find("decode-title");
    await ui.scrollTop();
    await shot(name, "Examine", caption);
  };
  await scene("decode csr", () => paste(read(fx.payments.csr), "examine-decode-csr", "Decoding a certificate signing request"));
  await scene("decode crl", () => paste(read(fx.issuingCrl.pem), "examine-decode-crl", "Decoding a certificate revocation list with a revoked serial"));
  await scene("decode pkcs7", () => paste(read(fx.p7b), "examine-decode-pkcs7", "Decoding a PKCS#7 certificate bundle"));
  await scene("decode jwt", () => paste(fx.token, "examine-decode-jwt", "Decoding a JSON Web Token's header and claims"));
  await scene("decode ssh certificate", () => paste(read(fx.p("ssh", "id_ed25519-cert.pub")), "examine-ssh-certificate", "An OpenSSH user certificate: principals, validity, options and CA signature", () => ui.find("ssh-certificate")));
  await scene("decode ssh host certificate", () => paste(read(fx.p("ssh", "bastion_host-cert.pub")), "examine-ssh-host-certificate", "An OpenSSH host certificate", () => ui.textIncludes("ssh-certificate", "bastion.acme.example")));
  await scene("decode ppk", async () => {
    const ppk = fx.p("ssh", "deploy.ppk");
    await invoke("convert_private_key", { data: { path: fx.p("ssh", "id_ed25519") }, password: null, target: "ppk", outPassword: "demo-ppk-pass", comment: "deploy@acme.example", path: ppk });
    await paste(read(ppk), "examine-decode-ppk", "Reading a PuTTY .ppk: the public key and comment without the passphrase");
  });
  await scene("decode post-quantum", () => paste(pem("slh-dsa"), "examine-post-quantum", "An SLH-DSA post-quantum certificate decoded (experimental)", () => ui.find("cert-pqc")));
  await scene("decode file", () => decode(fx.wwwRenewal.csr, "examine-decode-file", "A dropped or opened file is identified and decoded"));
  await scene("compare", async () => {
    await examine("Compare");
    await ui.clickText("Paste PEM");
    await ui.js(`[...document.querySelectorAll("button, [role=tab]")].filter((b) => b.innerText.trim() === "Paste PEM")[1].click()`);
    await sleep(200);
    const areas = await driver.findElements(By.css('textarea[placeholder="-----BEGIN CERTIFICATE-----"]'));
    for (const [i, text] of [read(fx.previous), pem("www.acme.example")].entries()) {
      await ui.js(
        `const el = arguments[0]; Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(el, arguments[1]); el.dispatchEvent(new Event("input", { bubbles: true }));`,
        areas[i], text);
    }
    await sleep(200);
    await ui.js(`[...document.querySelectorAll("button")].filter((b) => b.innerText.trim() === "Parse").forEach((b) => b.click())`);
    await ui.waitText("Different certificates");
    await ui.js(`const b = [...document.querySelectorAll("span, div")].find((e) => e.textContent.trim() === "Different certificates"); b.scrollIntoView({ block: "start" });`);
    await shot("examine-compare", "Examine", "Comparing last year's certificate with its renewal, field by field");
  });
}

async function caAndSigning() {
  await scene("sign csr", async () => {
    await signing("Sign CSR");
    await ui.choose("csr-ca", "acme-issuing-ca");
    await ui.setField("sign-csr-input", read(fx.payments.csr));
    await ui.clickText("Inspect CSR");
    await ui.waitText("Signature valid");
    await ui.click("sign-csr-submit");
    await ui.find("issued-chain", 30000);
    await shot("ca-signing", "CA & Signing", "Signing a certificate request with an issuing CA");
  });
  await scene("reissue", async () => {
    await signing("Re-issue");
    await ui.choose("reissue-ca", "acme-root-ca");
    await ui.setField("reissue-input", pem("globex-root-ca"));
    await ui.click("reissue-submit");
    await ui.textIncludes("reissue-result", "Globex Partner Root CA");
    await shot("ca-reissue", "CA & Signing", "Cross-signing a partner root under your own CA");
  });
  await scene("crl", async () => {
    await signing("Issue CRL");
    await ui.choose("crl-ca", "acme-issuing-ca");
    await sleep(600);
    await ui.setField("crl-serial", fx.certs["revoked.acme.example"].serial);
    await ui.click("crl-add");
    await ui.setField("crl-serial", fx.certs["old-portal.acme.example"].serial);
    await ui.click("crl-add");
    await ui.click("crl-generate");
    await ui.find("crl-output", 30000);
    await shot("ca-crl", "CA & Signing", "Issuing a CRL, with the ledger of certificates this CA has issued");
  });
  await scene("cms sign", async () => {
    const content = "Release 4.2.0 approved for production.\n";
    await signing("CMS / PKCS#7");
    await ui.choose("cms-signer", "release-signing");
    await ui.setField("cms-content", content);
    await ui.click("cms-sign");
    await ui.find("cms-output", 30000);
    await shot("ca-cms-sign", "CA & Signing", "A detached CMS signature over text or any file");
    const signature = await ui.js(`const el = document.querySelector('[data-testid="cms-output"]'); return (el.querySelector("pre, code, textarea") ?? el).textContent`);
    await ui.clickText("Verify");
    await ui.setField("cms-signature", signature.slice(signature.indexOf("-----BEGIN")));
    await ui.setLabelled("Signed content", content);
    await ui.click("cms-verify");
    await ui.textIncludes("cms-verify-result", "Valid signature");
    await shot("ca-cms-verify", "CA & Signing", "Verifying a CMS signature and its signer");
    await ui.clickText("Sign");
  });
  await scene("cms encrypt", async () => {
    await signing("Encrypt");
    await ui.setField("cmsenc-input", "Quarterly settlement figures: for the operations team only.\n");
    await ui.choose("cmsenc-add-entry", "www.acme.example");
    await ui.queueOpen(fx.certs["wildcard.acme.example"].pem);
    await ui.click("cmsenc-add-file");
    await ui.queueSave(out("settlement.p7m"));
    await ui.click("cmsenc-run");
    await ui.textIncludes("cmsenc-result", "2 recipient");
    await shot("ca-encrypt", "CA & Signing", "CMS encryption to an elliptic-curve and an RSA recipient");
    await ui.click("cmsenc-mode-decrypt");
    await ui.setField("cmsenc-input", read(out("settlement.p7m")));
    await ui.click("cmsenc-inspect");
    await ui.textIncludes("cmsenc-info", "AES-256");
    await ui.choose("cmsenc-key", "www.acme.example");
    await ui.queueSave(out("settlement.txt"));
    await ui.click("cmsenc-decrypt");
    await ui.textIncludes("cmsenc-decrypted", "Decrypted");
    await shot("ca-decrypt", "CA & Signing", "Decrypting a CMS message with a keystore key");
  });
  await scene("jwt", async () => {
    await signing("JWT");
    await ui.choose("jwt-signer", "www.acme.example");
    await sleep(500);
    await ui.setLabelled("Issuer (iss)", "https://auth.acme.example");
    await ui.setLabelled("Subject (sub)", "orders-service");
    await ui.setLabelled("Audience (aud)", "https://api.acme.example");
    await ui.setLabelled("Additional claims", '{\n  "scope": "orders:read orders:write"\n}');
    await ui.click("jwt-sign");
    await ui.waitText("Valid ES256 signature");
    await shot("ca-jwt", "CA & Signing", "Signing and verifying a JSON Web Token with a keystore key");
  });
  await scene("sign jar", async () => {
    await signing("Sign JAR");
    await ui.choose("jar-signer", "release-signing");
    await ui.queueOpen(fx.p("artifacts", "orders-service.jar"));
    await ui.clickText("Choose archive");
    await ui.queueSave(out("orders-service-signed.jar"));
    await ui.click("jar-sign");
    await ui.waitText("Archive signed", 30000);
    await shot("ca-sign-jar", "CA & Signing", "Signing a JAR with a code-signing key");
  });
  await scene("dh", async () => {
    await signing("DH parameters");
    await ui.clickText("Get parameters");
    await ui.find("dh-output");
    await shot("ca-dh", "CA & Signing", "Diffie-Hellman parameters from the RFC 7919 groups");
  });
}

async function toolbox() {
  const art = (n) => fx.p("artifacts", n);
  await scene("match", async () => {
    await tool("match");
    await ui.setField("match-input-0", pem("www.acme.example"));
    await ui.setField("match-input-1", read(fx.certs["www.acme.example"].key));
    await ui.click("match-add");
    await ui.setField("match-input-2", read(fx.wwwRenewal.csr));
    await ui.click("match-run");
    await ui.find("match-verdict");
    await ui.scrollTo("match-verdict", 330);
    await shot("toolbox-match", "Toolbox", "Do these belong together? Certificate, private key and request compared");
  });
  await scene("asn1", async () => {
    await tool("asn1");
    await ui.setField("asn1-input", pem("www.acme.example"));
    await ui.click("asn1-run");
    await ui.find("asn1-tree");
    await ui.js(`const n = [...document.querySelectorAll('[data-testid="asn1-node"]')]; (n.find((e) => e.innerText.includes("OBJECT")) ?? n[3]).click()`);
    await ui.scrollTo("asn1-summary", 40);
    await shot("toolbox-asn1", "Toolbox", "ASN.1/DER viewer with offsets, tags and object identifiers");
  });
  await scene("container", async () => {
    await tool("container");
    await ui.queueOpen(fx.stores.PROD);
    await ui.click("container-file");
    await ui.setField("container-password", PW);
    await ui.click("container-run");
    await ui.textIncludes("container-report", "PBES2");
    await shot("toolbox-container", "Toolbox", "Container report of a PKCS#12: MAC, encryption schemes and iteration counts");
  });
  await scene("lint", async () => {
    await tool("lint");
    await ui.setField("lint-input", pem("legacy-sha1"));
    await ui.choose("lint-profile", "Public Web PKI");
    await ui.click("lint-run");
    await ui.find("lint-report");
    await ui.scrollTo("lint-report", 60);
    await shot("toolbox-lint", "Toolbox", "Selected certificate checks on a weak legacy certificate");
  });
  await scene("jar verify", async () => {
    await tool("jar");
    await ui.queueOpen(art("orders-service-signed.jar"));
    await ui.click("jarverify-file");
    await ui.click("jarverify-run");
    await ui.textIncludes("jarverify-verdict", "Verified");
    await shot("toolbox-jar", "Toolbox", "Verifying a JAR signature and its signer");
  });
  const app = (file, verdict, name, caption) =>
    scene(name, async () => {
      await tool("apps");
      if (await ui.js(`return [...document.querySelectorAll("button")].some((b) => b.innerText.trim() === "Clear")`)) await ui.clickText("Clear");
      await ui.queueOpen(art(file));
      await ui.click("appsig-file");
      await ui.click("appsig-run");
      await ui.textIncludes("appsig-verdict", verdict);
      await shot(name, "Toolbox", caption);
    });
  await app("mobile-banking.apk", "Verified", "toolbox-apk", "Verifying an Android APK across signature schemes v1 to v3.1 (public test file)");
  await app("boot-loader.efi", "Intact", "toolbox-authenticode", "Verifying a Windows Authenticode signature (public test file)");
  await scene("jwt verify", async () => {
    await tool("jwt");
    await ui.setField("jwtkey-token", fx.token);
    await ui.setField("jwtkey-key", read(fx.jwtPub));
    await ui.textIncludes("jwtkey-verdict", "Valid PS256 signature");
    await shot("toolbox-jwt", "Toolbox", "The JWT decoder verifying a token with a pasted public key");
  });
  await scene("files", async () => {
    await tool("files");
    await ui.queueOpen(art("release-notes.txt"));
    await ui.click("files-input");
    await ui.click("files-hash-run");
    await ui.find("files-sha256");
    const digest = (await ui.textOf("files-sha256")).match(/[0-9a-f]{64}/i)?.[0];
    if (digest) await ui.setField("files-expected", digest);
    await ui.textIncludes("files-compare", "Matches");
    await shot("toolbox-files", "Toolbox", "Checksums of a file compared with an expected value");
    await ui.click("files-mode-sign");
    await ui.choose("files-signer", "release-signing");
    await ui.queueSave(out("release-notes.sig"));
    await ui.click("files-sign-run");
    await ui.textIncludes("files-signed", "File signed");
    await ui.click("files-mode-verify");
    await ui.queueOpen(out("release-notes.sig"));
    await ui.click("files-signature-file");
    await ui.setField("files-key", pem("code-signing"));
    await ui.click("files-verify-run");
    await ui.textIncludes("files-verdict", "Valid");
    await shot("toolbox-files-verify", "Toolbox", "Verifying a detached file signature with a certificate");
  });
  await scene("system stores", async () => {
    // Only the public roots macOS ships. The other stores hold the owner's own certificates.
    if (process.platform !== "darwin") return log("system stores: skipped, only the macOS system roots are pictured");
    await tool("stores");
    await ui.choose("stores-select", "macos-system-roots");
    await ui.click("stores-open");
    await ui.textIncludes("stores-count", "certificates", 30000);
    await ui.setField("stores-filter", "Apple Root");
    await ui.click("stores-row");
    await ui.textIncludes("stores-detail", "Apple");
    await shot("toolbox-system-stores", "Toolbox", "Browsing the operating system's public root certificates, read only");
  });
  await scene("dns", async () => {
    await tool("dns");
    await ui.setField("dns-tlsa-input", pem("www.acme.example"));
    await ui.setField("dns-tlsa-host", "www.acme.example");
    await ui.click("dns-tlsa-run");
    await ui.textIncludes("dns-tlsa-result", "IN TLSA");
    await ui.setField("dns-caa-domain", "acme.example");
    await ui.setField("dns-caa-value-0", "ca.example.net");
    await ui.click("dns-caa-add");
    await ui.choose("dns-caa-tag-1", "iodef");
    await ui.setField("dns-caa-value-1", "mailto:pki@acme.example");
    await ui.click("dns-caa-run");
    await ui.textIncludes("dns-caa-result", "IN CAA");
    await shot("toolbox-dns", "Toolbox", "TLSA (DANE) record from a certificate");
    await ui.scrollTo("dns-caa-result", 300);
    await shot("toolbox-dns-caa", "Toolbox", "CAA records that name the issuers allowed for a domain");
  });
}

async function conversions() {
  const go = async (id) => {
    await nav("convert");
    if (await ui.present("convert-back")) await ui.click("convert-back");
    await ui.click(`convert-tile-${id}`);
  };
  const result = async () => {
    await ui.find("convert-result", 30000);
    await driver.wait(() => ui.present("convert-format"), 30000, "no conversion result");
  };
  await scene("convert", async () => {
    await nav("convert");
    if (await ui.present("convert-back")) await ui.click("convert-back");
    await shot("convert", "Convert", "All conversions: certificates, keys, keystores, truststores and encodings");
  });
  await scene("convert certificate", async () => {
    await go("certificate");
    await ui.setField("convert-input", pem("www.acme.example"));
    await ui.click("convert-chain-find");
    await ui.click("convert-target-pkcs7_pem");
    await ui.click("convert-preview");
    await result();
    await shot("convert-certificate", "Convert", "A certificate with its found chain turned into a PKCS#7 bundle");
    await ui.click("convert-target-text");
    await ui.click("convert-preview");
    await ui.textIncludes("convert-output", "Signature Algorithm");
    await shot("convert-certificate-text", "Convert", "Full text description of a certificate, in openssl x509 -text layout");
  });
  await scene("convert truststore", async () => {
    await go("truststore");
    await ui.setField("convert-input", read(fx.trustBundle) + pem("acme-issuing-ca"));
    await ui.click("convert-trust-format-JKS");
    await ui.setField("convert-trust-password", "trust-demo-1");
    await ui.setField("convert-trust-password-confirm", "trust-demo-1");
    await ui.queueSave(out("company-trust.jks"));
    await ui.click("convert-save");
    await result();
    await shot("convert-truststore", "Convert", "A CA bundle written as a truststore in any keystore format");
  });
  await scene("convert private key", async () => {
    await go("private_key");
    await ui.setField("convert-input", read(fx.certs["wildcard.acme.example"].key));
    await ui.click("convert-target-openssh");
    await ui.setField("convert-comment", "deploy@acme.example");
    await ui.setField("convert-out-password", "demo-ssh-pass");
    await ui.setField("convert-out-password-confirm", "demo-ssh-pass");
    await ui.queueSave(out("id_rsa_acme"));
    await ui.click("convert-save");
    await result();
    await shot("convert-private-key", "Convert", "A private key rewritten as PKCS#8, PKCS#1/SEC1, OpenSSH, PuTTY, PVK, DER or JWK (demo key)");
    await ui.click("convert-target-ppk");
    await ui.setField("convert-out-password", "demo-ppk-pass");
    await ui.setField("convert-out-password-confirm", "demo-ppk-pass");
    await ui.queueSave(out("deploy.ppk"));
    await ui.click("convert-save");
    await ui.textIncludes("convert-format", "PuTTY", 30000);
    await ui.scrollTo("convert-target-ppk", 260);
    await shot("convert-ppk", "Convert", "Writing a PuTTY .ppk file");
  });
  await scene("convert public key", async () => {
    await go("public_key");
    await ui.setField("convert-input", read(fx.p("ssh", "id_rsa.pub")));
    await ui.click("convert-target-jwk");
    await ui.click("convert-preview");
    await result();
    await shot("convert-public-key", "Convert", "A public key as PEM, OpenSSH, SSH2, JWK or DER");
  });
  await scene("convert keystore", async () => {
    await go("keystore");
    await ui.choose("convert-ks-open", "acme-production.p12");
    await ui.click("convert-format-BCFKS");
    await ui.clickText("Use the source keystore's password");
    await ui.setField("convert-ks-new-password", "Correct-Horse-42-Battery");
    await ui.setField("convert-ks-new-password-confirm", "Correct-Horse-42-Battery");
    // A password entry has no BCFKS form, so the page says it cannot be written.
    await ui.textIncludes("converter-keystore", "BCFKS cannot store password entries");
    await ui.scrollTo("convert-format-JCEKS", 20);
    await shot("convert-keystore", "Convert", "Converting a keystore between the six formats; what the target format cannot hold is spelled out");
  });
  await scene("convert keystore result", async () => {
    await go("keystore");
    await ui.choose("convert-ks-open", "partner-truststore.jks");
    await ui.click("convert-format-PKCS12");
    await ui.clickText("Use the source keystore's password");
    await ui.setField("convert-ks-new-password", "Correct-Horse-42-Battery");
    await ui.setField("convert-ks-new-password-confirm", "Correct-Horse-42-Battery");
    await ui.queueSave(out("partner-truststore.p12"));
    await ui.click("convert-save");
    await ui.find("convert-open-result", 30000);
    await shot("convert-keystore-result", "Convert", "A JKS truststore converted to PKCS#12");
  });
  await scene("convert pkcs12", async () => {
    await go("pkcs12");
    await ui.setField("convert-p12-cert", pem("mtls-client") + pem("acme-issuing-ca"));
    await ui.setField("convert-p12-key", read(fx.certs["mtls-client"].key));
    await ui.setField("convert-p12-pass", "Correct-Horse-42-Battery");
    await ui.setField("convert-p12-pass-confirm", "Correct-Horse-42-Battery");
    await ui.setField("convert-p12-alias", "orders-mtls-client");
    await shot("convert-pkcs12", "Convert", "Building a PKCS#12 from a certificate and key (demo key)");
  });
  await scene("convert extract", async () => {
    await go("extract");
    await ui.choose("convert-ks-open", "partner-truststore.jks");
    await ui.choose("convert-extract-keys", "none");
    await ui.click("convert-preview");
    await result();
    await shot("convert-extract", "Convert", "Extracting certificates and keys from a keystore as one PEM file");
  });
  await scene("convert encoding", async () => {
    await go("encoding");
    await ui.setField("convert-input", pem("acme-root-ca"));
    await ui.find("convert-direction");
    await ui.queueSave(out("acme-root-ca.der"));
    await ui.click("convert-save");
    await result();
    await shot("convert-encoding", "Convert", "PEM to DER and back");
  });
}

async function workspacesAndAudit() {
  const newWorkspace = async (name, description, environment) => {
    await ui.click("workspace-new");
    await ui.setField("workspace-name", name);
    await ui.setLabelled("Description", description);
    if (environment) await ui.js(`const s = document.querySelector('[data-testid="workspace-dialog"] select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(s, arguments[0]); s.dispatchEvent(new Event("change", { bubbles: true }));`, environment);
  };
  const pick = (names) =>
    ui.js(
      `const names = arguments[0];
       const items = [...document.querySelectorAll('ul[aria-label="Entries and certificates"] button')];
       for (const name of names) {
         const hit = items.find((b) => b.innerText.split("\\n")[0].trim() === name);
         if (!hit) throw new Error("no picker row " + name + " in " + items.map((b) => b.innerText.split("\\n")[0]).join("|"));
         hit.click();
       }`, names);
  await scene("workspace folder", async () => {
    await nav("workspaces");
    await ui.queueOpen(fx.project);
    await ui.click("workspace-folder");
    await ui.find("folder-files");
    await ui.click("folder-open-sample.bks");
    await ui.setField("open-password", "samplepass");
    await ui.click("open-submit").catch(() => undefined);
    await sleep(1500);
    if (await ui.present("open-password-dialog")) await ui.closeAll();
    await nav("workspaces");
  });
  await scene("workspaces", async () => {
    await nav("workspaces");
    await newWorkspace("Payments mTLS", "Certificates and keys behind the payments services.", "Production");
    await shot("workspace-dialog", "Workspaces", "Creating a workspace for a project, environment or audit scope");
    await ui.click("workspace-save");
    await ui.click("workspace-assign");
    await pick(["www.acme.example", "api.acme.example", "orders-mtls-client", "session-hmac", "orders-db-password", "intranet-rsa1024"]);
    await shot("workspace-assign", "Workspaces", "Adding keystore entries and certificates to a workspace");
    await ui.clickText("Done");
    await shot("workspaces", "Workspaces", "A workspace across several keystores with its health at a glance");
  });
  await scene("folder workspace view", async () => {
    await nav("workspaces");
    await ui.clickText("payments-gateway");
    await ui.find("folder-files");
    await ui.scrollTo("folder-files", 120);
    await shot("workspace-folder", "Workspaces", "A workspace that follows a folder and lists its keystores and certificates");
  });
  await scene("security audit", async () => {
    await nav("scanner");
    await ui.find("chain-notes", 60000);
    await shot("security-audit", "Security audit", "Health score, expired, expiring and weak keys, and chains that do not validate");
    await ui.scrollTo("audit-container", 80);
    await shot("security-audit-containers", "Security audit", "Weak container protection found in the open keystore files");
  });
  await scene("rotate", async () => {
    await nav("scanner");
    const id = await ui.js(`return document.querySelector('[data-testid^="rotate-"]')?.dataset.testid ?? null`);
    if (!id) throw new Error("nothing to rotate");
    await ui.click(id);
    await ui.find("rotate-submit");
    await shot("rotate-key", "Security audit", "Replacing a weak or expiring key, re-issued by its CA when it is open");
    await ui.closeAll();
  });
}

async function chromeScreens() {
  await scene("vault", async () => {
    await nav("vault");
    await shot("vault", "Vault", "Saved keystore passwords, encrypted under your master key");
  });
  await scene("vault prompt", async () => {
    await nav("vault");
    await ui.click("vault-lock");
    await sleep(400);
    await shot("vault-locked", "Vault", "The locked vault");
    await nav("home");
    await ui.click("open-palette");
    await ui.setField("palette-input", "Unlock vault");
    await (await ui.find("palette-input")).sendKeys("");
    await ui.setField("vault-prompt-key", "correct horse battery staple");
    await shot("vault-unlock", "Vault", "Unlocking the vault from anywhere in the app");
    await ui.click("vault-prompt-submit");
    await ui.gone("vault-prompt");
  });
  await scene("dashboard", async () => {
    await nav("home");
    await shot("dashboard", "Dashboard", "Security posture, expiry horizon, key ages and algorithms across open keystores");
    await ui.js(`const box = [...document.querySelectorAll("main *")].find((e) => e.scrollHeight > e.clientHeight + 50 && /auto|scroll/.test(getComputedStyle(e).overflowY)); if (box) box.scrollTop = box.scrollHeight;`);
    await sleep(300);
    await shot("dashboard-expirations", "Dashboard", "Upcoming expirations, quick actions and open keystores");
  });
  await scene("terminal", async () => {
    await ksTab(fx.stores.PROD);
    await ui.click("header-terminal");
    const input = await driver.wait(until.elementLocated(By.css('[data-testid="terminal"] input')), 10000);
    for (const [command, expected] of [
      ["keytool -list -keystore ~/keystores/app-secrets.jceks -storepass " + PW, "Your keystore contains"],
      ["openssl x509 -in ~/certs/www.acme.example.pem -noout -subject -issuer -enddate -ext extendedKeyUsage", "notAfter="],
    ]) {
      await input.sendKeys(command, "");
      await ui.waitText(expected, 30000);
    }
    await shot("terminal", "Terminal", "The built-in terminal running keytool and openssl next to the keystore");
    await ui.click("header-terminal");
  });
  await scene("command palette", async () => {
    await nav("home");
    await ui.click("open-palette");
    await ui.find("palette-input");
    await shot("command-palette", "Command palette", "Every action, page, keystore and entry from one search box");
    await ui.setField("palette-input", "acme");
    await shot("command-palette-search", "Command palette", "Searching entries and certificates in the command palette");
    await ui.closeAll();
  });
  const sections = [
    ["general", "Appearance, defaults for new keystores and expiry warnings"],
    ["security", "Key locking and vault auto-lock"],
    ["signing", "Timestamp authority for signatures"],
    ["terminal", "Terminal settings"],
    ["tools", "Detected command-line tools: Java, OpenSSL and SSH"],
    ["shortcuts", "Keyboard shortcuts"],
    ["data", "Where app data lives, and how to clear it"],
    ["help", "Built-in help with search and an icon legend"],
    ["about", "About Keystore Studio"],
  ];
  for (const [id, caption] of sections) {
    await scene(`settings ${id}`, async () => {
      await settings(id);
      if (id === "tools") await ui.find("settings-tools-summary", 60000);
      await shot(`settings-${id}`, "Settings", caption);
      if (id === "tools") {
        await ui.scrollTo("css:#tools-group-openssl", 90);
        await shot("settings-tools-openssl", "Settings", "OpenSSL and SSH tools, with install help for a missing one");
      }
    });
  }
  await scene("privacy policy", async () => {
    await settings("about");
    await ui.scrollTo("privacy-policy", 40);
    await shot("privacy-policy", "Settings", "The privacy policy, readable inside the app");
  });
}

async function dark() {
  await colorScheme("dark");
  await scene("dark dashboard", async () => {
    await nav("home");
    await shot("dashboard-dark", "Dark theme", "Dashboard in dark theme");
  });
  await scene("dark keystores", async () => {
    await ksTab(fx.stores.PROD);
    await shot("keystores-dark", "Dark theme", "Keystores in dark theme");
    await inspectEntry("www.acme.example");
    await ui.clickText("Chain", "entry-inspector");
    await shot("entry-chain-dark", "Dark theme", "Entry inspector chain in dark theme");
    await ui.closeAll();
  });
  await scene("dark certificates", async () => {
    await nav("certificates");
    await shot("certificates-dark", "Dark theme", "Certificates in dark theme");
  });
  await scene("dark tls", async () => {
    await examine("TLS server");
    await ui.setField("tls-host", "www.localhost");
    await ui.setField("tls-port", ports.www);
    await ui.click("tls-options-toggle");
    await ui.setField("tls-anchors", pem("acme-root-ca"));
    await ui.click("tls-run");
    await ui.find("tls-result", 30000);
    await ui.click("tls-options-toggle");
    await shot("examine-tls-dark", "Dark theme", "TLS inspection in dark theme");
  });
  await scene("dark toolbox", async () => {
    await tool("asn1");
    await ui.setField("asn1-input", pem("acme-root-ca"));
    await ui.click("asn1-run");
    await ui.find("asn1-tree");
    await ui.scrollTo("asn1-summary", 40);
    await shot("toolbox-asn1-dark", "Dark theme", "ASN.1 viewer in dark theme");
  });
  await scene("dark audit", async () => {
    await nav("scanner");
    await sleep(800);
    await shot("security-audit-dark", "Dark theme", "Security audit in dark theme");
  });
  await colorScheme("light");
}

/** Runs after everything else: it leaves a keystore with an unsaved change, which shows app-wide. */
async function compare() {
  await scene("compare keystore", async () => {
    await ksTab(fx.stores.JCE);
    await addEntry("add-secret");
    await ui.setField("sk-alias", "invoices-aes-256");
    await ui.click("secret-key-submit");
    await ui.gone("secret-key-dialog");
    await ui.dismissToasts();
    await ui.click("ks-more");
    await ui.click("ks-compare");
    await ui.click("diff-disk");
    await ui.textIncludes("diff-result", "invoices-aes-256");
    await shot("compare-keystore", "Dialogs", "Comparing an edited keystore with the file on disk");
    await ui.closeAll();
  });
}

// ---- Run ----------------------------------------------------------------------------------------

async function run() {
  const program = buildEngine(ROOT);
  ports = {};
  for (const [name, wanted] of Object.entries({ web: 8480, ocsp: 8481, www: 8443, expiring: 8444, expired: 8445, scan: 8446, short: 8447, smtp: 2525, closed: 8449, ct: 8482 })) ports[name] = await freePort(wanted);
  log("making the demo keys, certificates and keystores");
  fx = makeFixtures({ root: ROOT, work: WORK, env, ports });

  svc = services(WORK, env);
  await svc.files(ports.web, fx.p("net"));
  await svc.ct(ports.ct, path.join(ROOT, "src-tauri/tests/fixtures/crtsh-example.com.json"));
  const c = fx.certs;
  const issuing = c["acme-issuing-ca"].pem;
  const rootPem = c["acme-root-ca"].pem;
  await svc.ocsp(ports.ocsp, ["-index", fx.issuingCrl.idx, "-CA", issuing, "-rsigner", c["ocsp-responder"].pem, "-rkey", c["ocsp-responder"].key]);
  const server = (port, name, extra = []) => svc.tls(port, ["-cert", c[name].pem, "-key", c[name].key, "-cert_chain", fx.caBundle, "-www", ...extra]);
  await server(ports.www, "www.acme.example", ["-status_file", fx.staple, "-verify", "3", "-CAfile", fx.caBundle]);
  await server(ports.expiring, "api.acme.example");
  await server(ports.expired, "old-portal.acme.example");
  await server(ports.scan, "api.acme.example", ["-min_protocol", "TLSv1", "-cipher", "ALL:!aNULL:!eNULL:@SECLEVEL=0"]);
  await svc.tls(ports.short, ["-cert", c["www.acme.example"].pem, "-key", c["www.acme.example"].key, "-www"]);
  await svc.smtp(ports.smtp, c["lan.localhost"].key, fx.mailChain, rootPem);

  bridge = await startEngine(program, WORK, { ...env, XKS_CT_BASE: `http://127.0.0.1:${ports.ct}` });
  engineUrl = `http://127.0.0.1:${bridge.port}/`;

  // The three Bouncy Castle formats are written by the app's own engine from the PKCS#12.
  const source = await invoke("open_keystore", { path: fx.stores.PROD, password: PW });
  const full = await invoke("open_keystore", { path: fx.stores.PROD, password: PW, keyPasswords: Object.fromEntries(source.entries.map((e) => [e.alias, PW])) });
  const extra = async (alias, algorithm, key_size) => invoke("generate_secret_key", { input: { alias, algorithm, key_size, custom_hex: null, labels: [] } });
  const write = async (file, format, aliases, more = []) => {
    const entries = aliases.map((a) => {
      const e = full.entries.find((x) => x.alias === a);
      if (!e) throw new Error(`no entry ${a}`);
      return e;
    });
    await invoke("save_keystore", { ks: { ...full, entries: [...entries, ...more] }, path: file, password: PW, format });
  };
  await write(fx.stores.BKS, "BKS", ["www.acme.example", "orders-mtls-client", "acme-root-ca", "globex-partner-root", "session-hmac"], [await extra("device-aes-256", "AES", 256)]);
  await write(fx.stores.UBER, "UBER", ["release-signing", "orders-mtls-client", "acme-root-ca", "payload-aes"]);
  await write(fx.stores.BCFKS, "BCFKS", ["api.acme.example", "wildcard.acme.example", "acme-root-ca", "payload-aes"], [await extra("ledger-hmac-sha384", "HmacSHA384", 384)]);

  fs.mkdirSync(OUT, { recursive: true });
  page = await startPage(DIST, bridge.port);
  const opts = new chrome.Options().addArguments("--headless=new", "--disable-gpu", "--no-sandbox", "--force-device-scale-factor=1.5", "--hide-scrollbars");
  if (process.env.XKS_CHROME !== "system") opts.setBrowserVersion(process.env.XKS_CHROME || "beta");
  driver = await new Builder().forBrowser("chrome").setChromeOptions(opts).build();
  ui = helpers(driver);
  await setViewport();
  await colorScheme("light");
  await driver.get(`http://127.0.0.1:${page.address().port}/`);
  await ui.waitText("Welcome to Keystore Studio", 30000);

  for (const part of [welcomeAndVault, keystores, certificates, network, decoding, caAndSigning, toolbox, conversions, workspacesAndAudit, chromeScreens, dark, compare]) await part();
}

try {
  await run();
} catch (err) {
  failures.push("setup");
  log(`FAILED: ${err?.stack ?? err}`);
} finally {
  await driver?.quit().catch(() => {});
  page?.close();
  bridge?.child.kill();
  svc?.stop();
  fs.rmSync(TMP, { recursive: true, force: true });
}

if (!failures.length) {
  const made = new Set(shots.map((s) => s.name));
  for (const f of fs.readdirSync(OUT)) {
    // The System stores picture is made on macOS only; other systems leave it as it is.
    if (!f.endsWith(".png") || made.has(f) || (process.platform !== "darwin" && f === "toolbox-system-stores.png")) continue;
    fs.rmSync(path.join(OUT, f));
    log(`removed obsolete ${f}`);
  }
}
if (process.env.XKS_MANIFEST) fs.writeFileSync(process.env.XKS_MANIFEST, JSON.stringify({ shots, failures }, null, 2));
log(`${shots.length} screenshots in ${path.relative(ROOT, OUT) || OUT}`);
if (failures.length) log(`${failures.length} scene(s) failed: ${failures.join(", ")}`);
process.exit(failures.length ? 1 : 0);
