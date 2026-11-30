// What the screenshot run needs around the scenes: the engine, the local servers the network screens
// talk to, the browser helpers, a privacy check before every picture and a lossless PNG repack.

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import zlib from "node:zlib";
import { By, until } from "selenium-webdriver";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const log = (...a) => console.log("[shots]", ...a);

// ---- A clean environment ------------------------------------------------------------------------

/**
 * What child processes get: no variable of the person running this, and no PATH entry inside their
 * home folder, so the terminal, Settings → Tools and the tools themselves cannot show their name.
 */
export function cleanEnv(work, tmp) {
  const home = os.homedir();
  const PATH = (process.env.PATH ?? "").split(path.delimiter).filter((d) => d && !d.startsWith(home)).join(path.delimiter);
  const keep = Object.fromEntries(["SystemRoot", "ComSpec", "PATHEXT"].filter((k) => process.env[k]).map((k) => [k, process.env[k]]));
  return { ...keep, PATH, HOME: work, USERPROFILE: work, TMPDIR: tmp, TEMP: tmp, TMP: tmp, LANG: "en_US.UTF-8", USER: "demo", LOGNAME: "demo", SHELL: "/bin/sh" };
}

// ---- Engine and page ----------------------------------------------------------------------------

/** Builds examples/ui_bridge.rs with the normal environment and returns the program's path. */
export function buildEngine(root) {
  const r = spawnSync("cargo", ["build", "--manifest-path", "src-tauri/Cargo.toml", "--example", "ui_bridge", "--no-default-features", "--message-format=json-render-diagnostics"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "inherit"] });
  if (r.status !== 0) throw new Error("the engine did not build");
  for (const line of r.stdout.split("\n")) {
    if (!line.includes('"ui_bridge"')) continue;
    const message = JSON.parse(line);
    if (message.reason === "compiler-artifact" && message.executable) return message.executable;
  }
  throw new Error("cargo named no ui_bridge program");
}

export function startEngine(program, work, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(program, [], { cwd: work, env, stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    child.stdout.on("data", (d) => {
      out += d.toString();
      const m = out.match(/(\d{3,5})\n/);
      if (m) resolve({ child, port: Number(m[1]) });
    });
    child.once("exit", (c) => reject(new Error(`engine exited ${c}`)));
  });
}

/** Serves dist/ with the Tauri shim injected (see e2e/headless-ui.mjs, which this mirrors). */
export async function startPage(dist, engine) {
  const shim = `
    window.__TAURI_INTERNALS__ = {
      metadata: { currentWindow: { label: "main" }, currentWebview: { windowLabel: "main", label: "main" } },
      invoke: (cmd, args) =>
        cmd.startsWith("plugin:")
          ? Promise.resolve(null)
          : fetch("http://127.0.0.1:${engine}/", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cmd, args: args || {} }) })
              .then((r) => r.json())
              .then((r) => { if (r.error) throw new Error(r.error); return r.ok; }),
      transformCallback: (cb) => { const id = Math.random(); window[id] = cb; return id; },
      unregisterCallback: (id) => { delete window[id]; },
    };
    window.__xksStub = { open: [], save: [] };
  `;
  const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2" };
  const server = http.createServer((req, res) => {
    let file = req.url.split("?")[0];
    if (file === "/") file = "/index.html";
    const full = path.join(dist, file);
    if (!full.startsWith(dist) || !fs.existsSync(full)) return res.writeHead(404).end();
    let body = fs.readFileSync(full);
    if (file === "/index.html") body = Buffer.from(body.toString().replace("<head>", `<head><script>${shim}</script>`));
    res.writeHead(200, { "Content-Type": MIME[path.extname(full)] ?? "application/octet-stream" }).end(body);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return server;
}

// ---- Local servers ------------------------------------------------------------------------------

const listens = (port) =>
  new Promise((r) => {
    const s = net.createServer();
    s.once("error", () => r(false));
    s.listen(port, "127.0.0.1", () => s.close(() => r(true)));
  });

/** The wanted port, which keeps the pictures the same from run to run, or any free one. */
export async function freePort(wanted) {
  if (wanted && (await listens(wanted))) return wanted;
  return new Promise((r) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => r(port));
    });
  });
}

/** Local servers and child processes, closed together at the end. */
export function services(work, env) {
  const stop = [];
  const listen = async (server, port) => {
    await new Promise((r) => server.listen(port, "127.0.0.1", r));
    const sockets = new Set();
    server.on("connection", (s) => (sockets.add(s), s.on("close", () => sockets.delete(s))));
    stop.push(() => {
      for (const s of sockets) s.destroy();
      server.close();
    });
    return server;
  };
  /** `openssl <args>`, resolved once it prints `ready`. */
  const openssl = (args, ready) =>
    new Promise((resolve, reject) => {
      const child = spawn("openssl", args, { cwd: work, env, stdio: ["pipe", "pipe", "pipe"] });
      stop.push(() => child.kill("SIGKILL"));
      let out = "";
      const timer = setTimeout(() => reject(new Error(`openssl ${args[0]} did not start:\n${out}`)), 15000);
      const watch = (d) => {
        if (out.length < 4000) out += d.toString();
        if (out.includes(ready)) (clearTimeout(timer), resolve(child));
      };
      child.stdout.on("data", watch);
      child.stderr.on("data", watch);
    });
  return {
    /** The CA's web server: certificates and CRLs by file name from one folder. */
    files: (port, folder) =>
      listen(
        http.createServer((req, res) => {
          const file = path.join(folder, path.basename(req.url.split("?")[0]));
          if (!fs.existsSync(file)) return res.writeHead(404).end();
          res.writeHead(200, { "Content-Type": "application/octet-stream" }).end(fs.readFileSync(file));
        }),
        port
      ),
    /** crt.sh, replaced by the recorded reply for example.com that the tests use. */
    ct: (port, fixture) => listen(http.createServer((req, res) => res.writeHead(200, { "Content-Type": "application/json" }).end(fs.readFileSync(fixture))), port),
    ocsp: (port, args) => openssl(["ocsp", "-port", String(port), "-nmin", "60", ...args], "waiting for OCSP"),
    tls: (port, args) => openssl(["s_server", "-accept", `127.0.0.1:${port}`, ...args], "ACCEPT"),
    /** A mail server that only knows how to start TLS, and asks for a client certificate. */
    smtp: (port, key, cert, ca) => {
      const secureContext = tls.createSecureContext({ key: fs.readFileSync(key), cert: fs.readFileSync(cert), ca: fs.readFileSync(ca) });
      return listen(
        net.createServer((sock) => {
          let buffered = "";
          sock.on("error", () => {});
          sock.write("220 mail.localhost ESMTP\r\n");
          const onData = (d) => {
            buffered += d.toString();
            let at;
            while ((at = buffered.indexOf("\n")) >= 0) {
              const line = buffered.slice(0, at).trim();
              buffered = buffered.slice(at + 1);
              if (line.startsWith("EHLO")) sock.write("250-mail.localhost\r\n250-SIZE 10240000\r\n250 STARTTLS\r\n");
              else if (line === "STARTTLS") {
                sock.off("data", onData);
                sock.write("220 2.0.0 Ready to start TLS\r\n", () => {
                  // Server side of a throwaway stub on 127.0.0.1: it asks for a client certificate so the
                  // report can show the request, and must let a client without one finish.
                  const secure = new tls.TLSSocket(sock, { isServer: true, secureContext, requestCert: true, rejectUnauthorized: false });
                  secure.on("error", () => {});
                });
              }
            }
          };
          sock.on("data", onData);
        }),
        port
      );
    },
    stop: () => stop.splice(0).forEach((f) => f()),
  };
}

// ---- Browser helpers ----------------------------------------------------------------------------

export const ESC = "";

export function helpers(driver) {
  const byTest = (id) => By.css(`[data-testid="${id}"]`);
  const js = (script, ...args) => driver.executeScript(script, ...args);
  const find = (id, timeout = 20000) => driver.wait(until.elementLocated(byTest(id)), timeout, `no [data-testid="${id}"]`);
  const present = async (id) => (await driver.findElements(byTest(id))).length > 0;
  const click = async (id) => {
    const el = await find(id);
    await driver.wait(until.elementIsEnabled(el), 20000, `${id} stayed disabled`);
    await js("arguments[0].click()", el);
    await sleep(120);
  };
  const setField = async (id, value) => {
    await js(
      `const el = arguments[0], v = arguments[1];
       const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
       Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
       el.dispatchEvent(new Event("input", { bubbles: true }));
       el.dispatchEvent(new Event("change", { bubbles: true }));`,
      await find(id), String(value));
  };
  /** Types into the field under a visible label, for fields without a test id. */
  const setLabelled = (label, value) =>
    js(
      `const [text, v] = arguments;
       const hit = [...document.querySelectorAll("input, textarea")].find((el) => el.getAttribute("aria-label")?.startsWith(text) || [...(el.labels ?? [])].some((l) => l.innerText.trim().startsWith(text)));
       if (!hit) throw new Error("no field labelled " + text);
       Object.getOwnPropertyDescriptor(Object.getPrototypeOf(hit), "value").set.call(hit, v);
       hit.dispatchEvent(new Event("input", { bubbles: true }));`,
      label, String(value));
  /** Picks the option whose value is `wanted`, or whose text starts with it. */
  const choose = async (id, wanted) => {
    const el = await find(id);
    await js(
      `const [el, wanted] = arguments;
       const select = el instanceof HTMLSelectElement ? el : el.querySelector("select");
       const option = [...select.options].find((o) => o.value === wanted) ?? [...select.options].find((o) => o.text.startsWith(wanted)) ?? [...select.options].find((o) => o.text.includes(wanted));
       if (!option) throw new Error("no option " + wanted + " in " + [...select.options].map((o) => o.text).join(" | "));
       Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, option.value);
       select.dispatchEvent(new Event("change", { bubbles: true }));`,
      el, wanted);
    await sleep(150);
  };
  /** Clicks a button or tab by its visible text, inside `within` (a test id) when given. */
  const clickText = async (text, within) => {
    await driver.wait(
      () =>
        js(
          `const [text, within] = arguments;
           const root = within ? document.querySelector('[data-testid="' + within + '"]') : document;
           if (!root) return false;
           const all = [...root.querySelectorAll('button, [role=tab], [role=menuitem], summary, label')].filter((b) => !b.disabled);
           const norm = (b) => b.innerText.replace(/\\s+/g, " ").trim();
           const hit = all.find((b) => norm(b) === text) ?? all.find((b) => norm(b).startsWith(text));
           if (hit) hit.click();
           return !!hit;`,
          text, within ?? null),
      15000, `no button "${text}"${within ? ` in ${within}` : ""}`);
    await sleep(200);
  };
  const textOf = (id) => js(`return document.querySelector('[data-testid="' + arguments[0] + '"]')?.innerText ?? ""`, id);
  const textIncludes = (id, text, timeout = 20000) => driver.wait(async () => (await textOf(id)).includes(text), timeout, `${id} never showed "${text}"`);
  const waitText = (text, timeout = 20000) => driver.wait(async () => (await driver.findElement(By.tagName("body")).getText()).includes(text), timeout, `never saw "${text}"`);
  const gone = (id, timeout = 30000) => driver.wait(async () => !(await present(id)), timeout, `${id} never closed`);
  const press = async (key) => {
    await driver.actions().sendKeys(key).perform();
    await sleep(200);
  };
  const dialogOpen = () => js(`return !!document.querySelector('[role="dialog"], [role="alertdialog"]')`);
  /** Escape until no dialog or menu is left; a confirmation to discard is accepted. */
  const closeAll = async () => {
    for (let i = 0; i < 6; i++) {
      if (!(await dialogOpen()) && !(await js(`return !!document.querySelector('[role="menu"]')`))) return;
      await press(ESC);
      if (await present("confirm-ok")) await click("confirm-ok");
    }
    if (await dialogOpen()) throw new Error("a dialog would not close");
  };
  const queueOpen = (file) => js("window.__xksStub.open.push(arguments[0])", file);
  const queueSave = (file) => js("window.__xksStub.save.push(arguments[0])", file);
  const dismissToasts = () => js(`document.querySelectorAll('[data-testid^="toast-"] button[aria-label="Dismiss"]').forEach((b) => b.click())`);
  /** Scrolls whatever holds the element so that it starts `offset` pixels below the top of it. */
  const scrollTo = async (target, offset = 70) => {
    const css = target.startsWith("css:") ? target.slice(4) : `[data-testid="${target}"]`;
    await driver.wait(until.elementLocated(By.css(css)), 20000, `no ${css} to scroll to`);
    await js(
      `const el = document.querySelector(arguments[0]);
       for (let box = el.parentElement; box; box = box.parentElement) {
         if (box.scrollHeight > box.clientHeight + 2 && /auto|scroll/.test(getComputedStyle(box).overflowY)) {
           box.scrollTop += el.getBoundingClientRect().top - box.getBoundingClientRect().top - arguments[1];
           break;
         }
       }`,
      css, offset);
    await sleep(250);
  };
  const scrollTop = () => js(`document.querySelectorAll("*").forEach((el) => { if (el.scrollTop) el.scrollTop = 0; })`);
  return { byTest, js, find, present, click, setField, setLabelled, choose, clickText, textOf, textIncludes, waitText, gone, press, closeAll, queueOpen, queueSave, dismissToasts, scrollTo, scrollTop };
}

// ---- Privacy ------------------------------------------------------------------------------------

/** Words that must never be in a picture: who runs this, their folder and their machine's name. */
export function privateWords() {
  const words = new Set([os.homedir(), os.userInfo().username, os.hostname(), os.hostname().replace(/\.(local|lan|home)$/i, "")]);
  for (const key of ["user.name", "user.email"]) {
    const r = spawnSync("git", ["config", "--get", key], { encoding: "utf8" });
    if (r.status === 0) words.add(r.stdout.trim());
  }
  // Very short or generic names would match ordinary text (a CI user called "runner", for one).
  return [...words].filter((w) => w.length >= 4 && !["root", "user", "demo", "admin", "runner", "localhost"].includes(w.toLowerCase())).map((w) => w.toLowerCase());
}

// ---- PNG ----------------------------------------------------------------------------------------

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const chunk = (type, data) => {
  const out = Buffer.alloc(data.length + 12);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, "latin1");
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
};

/**
 * The same pixels in fewer bytes: the opaque alpha channel dropped, each row filtered for the best
 * compression and packed hard. Returns the input when it is not the plain 8-bit PNG Chrome writes.
 */
export function repackPng(png) {
  const width = png.readUInt32BE(16);
  const height = png.readUInt32BE(20);
  const [depth, colour, , , interlace] = png.subarray(24, 29);
  if (depth !== 8 || interlace !== 0 || (colour !== 2 && colour !== 6)) return png;
  const parts = [];
  for (let at = 8; at < png.length; ) {
    const size = png.readUInt32BE(at);
    if (png.toString("latin1", at + 4, at + 8) === "IDAT") parts.push(png.subarray(at + 8, at + 8 + size));
    at += size + 12;
  }
  const raw = zlib.inflateSync(Buffer.concat(parts));
  const bpp = colour === 6 ? 4 : 3;
  const stride = width * bpp;
  const pixels = Buffer.alloc(stride * height);
  const paeth = (a, b, c) => {
    const pa = Math.abs(b - c);
    const pb = Math.abs(a - c);
    const pc = Math.abs(a + b - 2 * c);
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
  };
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const from = y * (stride + 1) + 1;
    const row = y * stride;
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? pixels[row + x - bpp] : 0;
      const b = y ? pixels[row + x - stride] : 0;
      const c = x >= bpp && y ? pixels[row + x - stride - bpp] : 0;
      const add = filter === 0 ? 0 : filter === 1 ? a : filter === 2 ? b : filter === 3 ? (a + b) >> 1 : paeth(a, b, c);
      pixels[row + x] = (raw[from + x] + add) & 255;
    }
  }
  let opaque = bpp === 4;
  for (let i = 3; opaque && i < pixels.length; i += 4) opaque = pixels[i] === 255;
  const n = opaque ? 3 : bpp;
  const line = width * n;
  const image = opaque ? Buffer.alloc(line * height) : pixels;
  if (opaque) for (let i = 0, j = 0; i < pixels.length; i += 4, j += 3) pixels.copy(image, j, i, i + 3);
  // Filtering choices to try; whichever packs smallest wins.
  const filtered = (pick) => {
    const out = Buffer.alloc((line + 1) * height);
    const trial = [0, 1, 2, 3, 4].map(() => Buffer.alloc(line));
    for (let y = 0; y < height; y++) {
      const row = y * line;
      let best = 0;
      let score = Infinity;
      for (const f of pick) {
        let sum = 0;
        for (let x = 0; x < line; x++) {
          const a = x >= n ? image[row + x - n] : 0;
          const b = y ? image[row + x - line] : 0;
          const c = x >= n && y ? image[row + x - line - n] : 0;
          const sub = f === 0 ? 0 : f === 1 ? a : f === 2 ? b : f === 3 ? (a + b) >> 1 : paeth(a, b, c);
          const v = (image[row + x] - sub) & 255;
          trial[f][x] = v;
          sum += v < 128 ? v : 256 - v;
        }
        if (sum < score) [best, score] = [f, sum];
      }
      out[y * (line + 1)] = best;
      trial[best].copy(out, y * (line + 1) + 1);
    }
    return out;
  };
  const packed = [[0], [2], [0, 1, 2, 3, 4]].map((pick) => zlib.deflateSync(filtered(pick), { level: 9 })).sort((a, b) => a.length - b.length)[0];
  const header = Buffer.from(png.subarray(16, 29));
  header[9] = n === 3 ? 2 : 6;
  const out = Buffer.concat([png.subarray(0, 8), chunk("IHDR", header), chunk("IDAT", packed), chunk("IEND", Buffer.alloc(0))]);
  return out.length < png.length ? out : png;
}
