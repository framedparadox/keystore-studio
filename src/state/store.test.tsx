// @vitest-environment jsdom
/*
 * StoreProvider behaviour that only shows up across async boundaries: a save that resolves after
 * an edit, files dropped while a password prompt is up, and the inactivity auto-lock. The engine
 * (lib/api) is mocked with promises each test resolves by hand.
 */
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { KeystoreEntry, KeystoreFile } from "../types/crypto";

type Deferred<T> = { promise: Promise<T>; resolve: (v: T) => void; reject: (e: unknown) => void };
const deferred = <T,>(): Deferred<T> => {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
};

const api = vi.hoisted(() => ({
  appInfo: vi.fn(),
  vaultStatus: vi.fn(),
  loadAppState: vi.fn(),
  saveAppState: vi.fn(),
  probeFile: vi.fn(),
  openKeystore: vi.fn(),
  saveKeystore: vi.fn(),
  vaultLock: vi.fn(),
  vaultGetSecret: vi.fn(),
  vaultStoreSecret: vi.fn(),
  importTrustedCertificates: vi.fn(),
  examineData: vi.fn(),
}));

vi.mock("../lib/api", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/api")>();
  return { ...real, api, isDesktop: () => true };
});
// The window theme is applied through Tauri in the desktop app; nothing to do in a test.
vi.mock("@tauri-apps/api/window", () => ({ getCurrentWindow: () => ({ setTheme: async () => undefined, onCloseRequested: async () => () => undefined }) }));

import { StoreProvider, useStore } from "./store";
import { ConfirmProvider, ToastProvider } from "../components/ui";
import { ConvertView } from "../views/ConvertView";

type Store = ReturnType<typeof useStore>;
let store!: Store;
let renderConverter = false;
const Probe: React.FC = () => {
  store = useStore();
  return renderConverter && store.tab === "convert" ? <ConvertView /> : null;
};

let root: Root;
let container: HTMLDivElement;

const flush = async () => {
  await act(async () => {
    for (let i = 0; i < 5; i++) await Promise.resolve();
  });
};

const keyPair = (alias: string): KeystoreEntry =>
  ({
    id: alias,
    alias,
    entry_type: "KeyPair",
    algorithm: "ECDSA",
    key_size: 256,
    creation_date: "2026-01-01",
    expiry_date: "2027-01-01",
    subject: `CN=${alias}`,
    issuer: `CN=${alias}`,
    serial_number: "01",
    sha256_fingerprint: "",
    sha1_fingerprint: "",
    chain_length: 0,
    certificate_chain: [],
    locked: false,
    labels: [],
    is_expired: false,
    is_weak: false,
    weak_reasons: [],
    is_post_quantum: false,
    private_key_pem: "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
  }) as KeystoreEntry;

const file = (path: string, entries: KeystoreEntry[] = []): KeystoreFile => ({
  id: `file-${path}`,
  name: path.split("/").pop()!,
  format: "PKCS12",
  path,
  description: "PKCS12 keystore",
  password_protected: true,
  created_at: "",
  updated_at: "",
  entries,
});

beforeEach(async () => {
  Object.values(api).forEach((f) => f.mockReset());
  api.appInfo.mockResolvedValue({ version: "test", data_dir: "/tmp", platform: "macos", home_dir: "/tmp", e2e: false });
  api.vaultStatus.mockResolvedValue({ exists: false, unlocked: false, secret_count: 0 });
  api.loadAppState.mockResolvedValue(null);
  api.saveAppState.mockResolvedValue(undefined);
  api.vaultLock.mockResolvedValue(undefined);
  api.probeFile.mockImplementation(async (path: string) => ({ path, name: path.split("/").pop(), size: 10, kind: "keystore", keystore_format: "PKCS12" }));
  (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  await mount();
});

/** Renders a fresh StoreProvider (again, after fake timers are on, so its interval uses them). */
async function mount() {
  if (root) await act(async () => root.unmount());
  container?.remove();
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
  await act(async () => {
    root.render(
      <ToastProvider>
        <ConfirmProvider>
          <StoreProvider>
            <Probe />
          </StoreProvider>
        </ConfirmProvider>
      </ToastProvider>
    );
  });
  await flush();
  expect(store.ready).toBe(true);
}

afterEach(async () => {
  await act(async () => root.unmount());
  renderConverter = false;
  root = undefined as unknown as Root;
  container.remove();
  vi.useRealTimers();
});

/** Opens `path` through the password prompt, as the user would. */
async function openWithPassword(path: string, entries: KeystoreEntry[] = []) {
  api.openKeystore.mockResolvedValueOnce(file(path, entries));
  await act(async () => void store.openFiles([path]));
  await flush();
  expect(store.pendingOpen?.path).toBe(path);
  await act(async () => void (await store.submitOpenPassword("pw", false)));
  await flush();
  return store.keystores.find((k) => k.path === path)!;
}

describe("store: converter navigation", () => {
  it("prefills each selected certificate once without reusing it on later navigation", async () => {
    renderConverter = true;
    await act(async () => store.openConverter("certificate", "first certificate"));
    expect(store.tab).toBe("convert");
    expect(store.convertMode).toBe("certificate");
    expect(store.converterInput).toBeNull();
    expect(container.querySelector<HTMLTextAreaElement>('[data-testid="convert-input"]')?.value).toBe("first certificate");

    await act(async () => store.setTab("certificates"));
    await act(async () => store.openConverter("certificate"));
    expect(container.querySelector<HTMLTextAreaElement>('[data-testid="convert-input"]')?.value).toBe("");
    await act(async () => store.setTab("certificates"));
    await act(async () => store.openConverter("certificate", "second certificate"));
    expect(container.querySelector<HTMLTextAreaElement>('[data-testid="convert-input"]')?.value).toBe("second certificate");
    await act(async () => store.openConverter("truststore", "ignored"));
    expect(store.converterInput).toBeNull();
  });
});

describe("store: save", () => {
  it("keeps an edit made while the save was still running", async () => {
    const ks = await openWithPassword("/tmp/a.p12");
    const saving = deferred<{ path: string; name: string; format: string; byte_length: number; mtime_ms: number }>();
    api.saveKeystore.mockReturnValueOnce(saving.promise);

    let done!: Promise<void>;
    await act(async () => {
      done = store.save(ks.id);
    });
    // The user adds an entry before the engine reports the save.
    await act(async () => void store.addEntries(ks.id, [keyPair("late")]));
    await act(async () => {
      saving.resolve({ path: "/tmp/a.p12", name: "a.p12", format: "PKCS12", byte_length: 100, mtime_ms: 1 });
      await done;
    });

    const after = store.keystores.find((k) => k.id === ks.id)!;
    expect(after.entries.map((e) => e.alias)).toEqual(["late"]);
    expect(after.dirty).toBe(true);
    expect(after.path).toBe("/tmp/a.p12");
  });

  it("marks the keystore saved when nothing changed during the save", async () => {
    const ks = await openWithPassword("/tmp/b.p12");
    api.saveKeystore.mockResolvedValueOnce({ path: "/tmp/b.p12", name: "b.p12", format: "PKCS12", byte_length: 100, mtime_ms: 1 });
    await act(async () => void store.addEntries(ks.id, [keyPair("x")]));
    expect(store.keystores[0].dirty).toBe(true);
    await act(async () => store.save(ks.id));
    expect(store.keystores[0].dirty).toBe(false);
    expect(store.keystores[0].entries.map((e) => e.alias)).toEqual(["x"]);
  });
});

describe("store: opening several files", () => {
  it("queues a file dropped while a password prompt is up instead of replacing the prompt", async () => {
    await act(async () => void store.openFiles(["/tmp/first.p12"]));
    await flush();
    expect(store.pendingOpen?.path).toBe("/tmp/first.p12");

    await act(async () => void store.openFiles(["/tmp/second.p12"]));
    await flush();
    expect(store.pendingOpen?.path).toBe("/tmp/first.p12");

    await act(async () => store.cancelOpen());
    await flush();
    expect(store.pendingOpen?.path).toBe("/tmp/second.p12");

    api.openKeystore.mockResolvedValueOnce(file("/tmp/second.p12"));
    await act(async () => void (await store.submitOpenPassword("pw", false)));
    await flush();
    expect(store.pendingOpen).toBeNull();
    expect(store.keystores.map((k) => k.path)).toEqual(["/tmp/second.p12"]);
  });
});

describe("store: inactivity auto-lock", () => {
  it("locks key pairs unlocked this session, not only the vault", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    await mount();
    await act(async () => {
      store.updateSettings({ autoLockMinutes: 5, requireKeyUnlock: true });
    });
    let ks!: ReturnType<Store["createKeystore"]>;
    await act(async () => {
      ks = store.createKeystore({ name: "new.p12", format: "PKCS12", password: "pw", remember: false, initialEntry: keyPair("signer") });
    });
    const signer = () => store.keystores.find((k) => k.id === ks.id)!.entries[0];
    // Made in this session, so usable right away.
    expect(store.isKeyLocked(signer())).toBe(false);

    await act(async () => {
      vi.advanceTimersByTime(4 * 60_000);
    });
    expect(store.isKeyLocked(signer())).toBe(false);

    await act(async () => {
      vi.advanceTimersByTime(2 * 60_000);
    });
    expect(store.isKeyLocked(signer())).toBe(true);
  });

  it("leaves keys alone when auto-lock is off", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    await mount();
    await act(async () => store.updateSettings({ autoLockMinutes: 0 }));
    let ks!: ReturnType<Store["createKeystore"]>;
    await act(async () => {
      ks = store.createKeystore({ name: "n.p12", format: "PKCS12", password: "pw", remember: false, initialEntry: keyPair("k") });
    });
    await act(async () => {
      vi.advanceTimersByTime(120 * 60_000);
    });
    expect(store.isKeyLocked(store.keystores.find((k) => k.id === ks.id)!.entries[0])).toBe(false);
  });
});

describe("store: session persistence", () => {
  it("says so, once, when the session cannot be saved", async () => {
    vi.useFakeTimers();
    await mount();
    api.saveAppState.mockRejectedValue("the open certificates and settings are too large to remember");
    const change = async (days: number) => {
      await act(async () => store.updateSettings({ autoLockMinutes: days } as never));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(500);
      });
    };
    await change(7);
    await change(9);
    const shown = document.body.textContent?.match(/Your session is not being saved/g) ?? [];
    expect(shown).toHaveLength(1);
  });
});

describe("converter: added chain certificates", () => {
  it("are dropped when the input changes", async () => {
    const cert = (name: string) => ({
      subject: `CN=${name}`, issuer: `CN=${name}`, sha256_fingerprint: name, pem: name, self_signed: true, is_ca: false, public_key_algorithm: "ECDSA", key_size: 256, valid_to: "", not_before: 0, not_after: 4102444800, days_remaining: 900, extensions: [], extended_key_usage: [], key_usage: [], sans: [],
    });
    api.examineData.mockImplementation(async (source: { text?: string }) => ({ kind: "certificate", format: "PEM", certificates: [cert(source.text ?? "")], warnings: [], details: [] }));
    renderConverter = true;
    vi.useFakeTimers();
    await mount();
    await act(async () => store.openConverter("certificate", "first-leaf"));
    const settle = async () => {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000);
      });
    };
    await settle();
    const type = async (testId: string, value: string) => {
      const field = container.querySelector<HTMLTextAreaElement>(`[data-testid="${testId}"]`)!;
      await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(field, value);
        field.dispatchEvent(new Event("input", { bubbles: true }));
      });
    };
    const click = async (testId: string) => act(async () => container.querySelector<HTMLButtonElement>(`[data-testid="${testId}"]`)!.click());
    await click("convert-chain-paste");
    await type("convert-chain-text", "extra-root");
    await click("convert-chain-add");
    await settle();
    const added = () => container.querySelector('[aria-label="Added certificates"]')?.textContent ?? "";
    expect(added()).toContain("extra-root");
    await type("convert-input", "second-leaf");
    await settle();
    expect(added()).toBe("");
  });
});

describe("issuance templates", () => {
  it("are saved with the app state and removed by Reset app data", async () => {
    const settle = async () => {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 450));
      });
    };
    act(() => {
      store.saveTemplates([
        { name: "Web server", key: "", validity_days: 90, is_ca: false, path_len: null, key_usage: [], extended_key_usage: ["serverAuth"], organization: "", organizational_unit: "", locality: "", state: "", country: "", crl_distribution_points: [], ocsp_urls: [], ca_issuer_urls: [], extra: { permitted_names: [], excluded_names: [], policies: [], must_staple: false, custom: [] } },
      ]);
    });
    await settle();
    expect(api.saveAppState.mock.lastCall?.[0].templates.map((t: { name: string }) => t.name)).toEqual(["Web server"]);
    await act(async () => {
      await store.resetAppData();
    });
    await settle();
    expect(store.templates).toEqual([]);
    expect(api.saveAppState.mock.lastCall?.[0]?.templates ?? []).toEqual([]);
  });
});

describe("saved endpoints and the crt.sh permission", () => {
  const settle = async () => {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 450));
    });
  };
  it("are saved without results, and removed by Reset app data", async () => {
    expect(store.settings.ctSearchAllowed).toBe(false);
    let added = 0;
    act(() => {
      added = store.addEndpoints([{ host: "a.test", port: 443 }, { host: "mail.test", port: 25, starttls: "smtp" }, { host: "a.test", port: 443 }]);
      store.updateSettings({ ctSearchAllowed: true });
    });
    expect(added).toBe(2);
    const [first] = store.endpoints;
    act(() => {
      store.recordEndpointChecks([
        { id: first.id, host: "a.test", port: 443, checked_at: "now", days_remaining: 3 },
        { id: "not-listed", host: "x", port: 1, checked_at: "now" },
      ]);
    });
    expect(Object.keys(store.endpointChecks)).toEqual([first.id]);
    await settle();
    const saved = api.saveAppState.mock.lastCall?.[0];
    expect(saved.endpoints.map((e: { host: string }) => e.host)).toEqual(["a.test", "mail.test"]);
    expect(saved.settings.ctSearchAllowed).toBe(true);
    expect(JSON.stringify(saved)).not.toContain("days_remaining");
    act(() => store.removeEndpoint(first.id));
    expect(store.endpointChecks).toEqual({});
    await act(async () => {
      await store.resetAppData();
    });
    await settle();
    expect(store.endpoints).toEqual([]);
    expect(store.settings.ctSearchAllowed).toBe(false);
    const after = api.saveAppState.mock.lastCall?.[0];
    expect(after?.endpoints ?? []).toEqual([]);
    expect(after?.settings?.ctSearchAllowed ?? false).toBe(false);
  });
});
