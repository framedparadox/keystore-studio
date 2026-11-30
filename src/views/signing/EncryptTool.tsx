import React, { useState } from "react";
import { FolderOpen, Lock, Plus, Search, Trash2, Unlock } from "lucide-react";
import type { CmsDecrypted, CmsEncrypted, CmsEncryptOptions, CmsEnvelopeInfo, CmsForm, KeystoreEntry } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, baseName, pickFile, pickSavePath } from "../../lib/files";
import { cnOf } from "../../lib/keystore";
import { useStore } from "../../state/store";
import { Alert, Badge, Button, Checkbox, IconButton, PathText, Segmented, Select, Spinner, useToast } from "../../components/ui";
import { FileOrPaste, ResultPane } from "../../components/FileInput";
import { SignerSelect, useSelected, useSigners } from "../../components/SignerSelect";
import { TerminalHint } from "../../components/Terminal";

const CIPHERS: { id: CmsEncryptOptions["cipher"]; label: string }[] = [
  { id: "aes-256-cbc", label: "AES-256-CBC (most compatible)" },
  { id: "aes-128-cbc", label: "AES-128-CBC" },
  { id: "aes-256-gcm", label: "AES-256-GCM (detects changes)" },
  { id: "aes-128-gcm", label: "AES-128-GCM" },
];

const FORMS: { id: CmsForm; label: string; ext: string }[] = [
  { id: "pem", label: "PEM", ext: "pem" },
  { id: "der", label: "DER (.p7m)", ext: "p7m" },
  { id: "smime", label: "S/MIME message", ext: "eml" },
];

/** A certificate of an open entry, or one read from a file. */
interface Recipient {
  key: string;
  name: string;
  data: { path: string } | { text: string };
}

const canReceive = (e: KeystoreEntry) => e.entry_type !== "SecretKey" && !!e.certificate_chain[0] && ["RSA", "ECDSA"].includes(e.certificate_chain[0].public_key_algorithm);
const canDecrypt = (e: KeystoreEntry) => e.entry_type === "KeyPair" && !e.locked && !!e.private_key_pem && ["RSA", "ECDSA"].includes(e.algorithm);

const EnvelopeView: React.FC<{ info: CmsEnvelopeInfo }> = ({ info }) => (
  <div className="space-y-2" data-testid="cmsenc-info">
    <div className="flex items-center gap-2 text-[13px]">
      <Badge tone="brand">{info.content_cipher}</Badge>
      <span className="text-muted">
        {info.encrypted_bytes} encrypted bytes{info.authenticated ? ", authenticated" : ""}
      </span>
    </div>
    <ul className="space-y-1.5">
      {info.recipients.map((r, i) => (
        <li key={i} className="rounded-control border border-line bg-surface p-2.5 text-[12.5px]" data-testid="cmsenc-recipient-info">
          <div className="font-medium text-ink">
            {r.kind}
            {r.algorithm ? `: ${r.algorithm}` : ""}
          </div>
          {r.issuer && (
            <div className="text-muted break-all">
              {r.issuer}, serial <span className="font-mono">{r.serial_number}</span>
            </div>
          )}
          {r.key_id && <div className="text-muted break-all">Subject key id <span className="font-mono">{r.key_id}</span></div>}
        </li>
      ))}
    </ul>
  </div>
);

export const EncryptTool: React.FC = () => {
  const { keystores } = useStore();
  const toast = useToast();
  const [mode, setMode] = useState<"encrypt" | "decrypt">("encrypt");
  const [path, setPath] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [recipients, setRecipients] = useState<Recipient[]>([]);
  const [cipher, setCipher] = useState<CmsEncryptOptions["cipher"]>("aes-256-cbc");
  const [oaep, setOaep] = useState(true);
  const [form, setForm] = useState<CmsForm>("pem");
  const [busy, setBusy] = useState(false);
  const [encrypted, setEncrypted] = useState<CmsEncrypted | null>(null);
  const [info, setInfo] = useState<CmsEnvelopeInfo | null>(null);
  const [decrypted, setDecrypted] = useState<CmsDecrypted | null>(null);
  const signers = useSigners(canDecrypt);
  const [signer, signerId, setSignerId] = useSelected(signers);
  const entries = keystores.flatMap((ks) => ks.entries.filter(canReceive).map((e) => ({ e, ks })));
  const clear = () => {
    setEncrypted(null);
    setInfo(null);
    setDecrypted(null);
  };
  const source = path ? { path } : { text };
  const hasSource = !!path || !!text;
  const add = (r: Recipient) => {
    clear();
    setRecipients((all) => (all.some((x) => x.key === r.key) ? all : [...all, r]));
  };
  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } catch (err) {
      clear();
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const encrypt = () =>
    run(async () => {
      const ext = FORMS.find((f) => f.id === form)!.ext;
      const out = await pickSavePath("Save encrypted message", `${path ? baseName(path) : "message"}.${ext}`);
      if (!out) return;
      setEncrypted(await api.cmsEncrypt(source, recipients.map((r) => r.data), out, form, { cipher, oaep }));
    });
  const inspect = () =>
    run(async () => {
      clear();
      setInfo(await api.cmsEnvelopeInfo(source));
    });
  const decrypt = () =>
    run(async () => {
      if (!signer) return;
      const out = await pickSavePath("Save decrypted content", path ? baseName(path).replace(/\.(p7m|pem|eml|der|cms)$/i, "") || "decrypted" : "decrypted");
      if (!out) return;
      setDecrypted(await api.cmsDecrypt(source, signer.entry, out));
    });
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-5 space-y-4">
        <Segmented
          label="Encryption mode"
          value={mode}
          onChange={(m) => {
            setMode(m);
            setPath(null);
            setText("");
            clear();
          }}
          options={[
            { value: "encrypt", label: "Encrypt", testId: "cmsenc-mode-encrypt" },
            { value: "decrypt", label: "Decrypt", testId: "cmsenc-mode-decrypt" },
          ]}
        />
        <FileOrPaste
          label={mode === "encrypt" ? "Content to encrypt" : "Encrypted message (CMS, S/MIME)"}
          path={path}
          setPath={(p) => (setPath(p), clear())}
          text={text}
          setText={(t) => (setText(t), clear())}
          placeholder={mode === "encrypt" ? "Text to encrypt, or choose any file" : "-----BEGIN CMS----- or an S/MIME message, or choose the .p7m file"}
          filters={mode === "encrypt" ? [FILTERS.any] : [FILTERS.cms, FILTERS.any]}
          rows={5}
          testId="cmsenc-input"
        />
        {mode === "encrypt" ? (
          <>
            <div className="space-y-2">
              <span className="label">Recipients</span>
              {recipients.map((r) => (
                <div key={r.key} className="flex items-center gap-2 rounded-control border border-line bg-surface px-3 py-1.5 text-[13px]" data-testid="cmsenc-recipient">
                  <span className="flex-1 truncate" title={r.name}>
                    {r.name}
                  </span>
                  <IconButton icon={Trash2} tone="danger" label={`Remove ${r.name}`} onClick={() => (clear(), setRecipients((all) => all.filter((x) => x.key !== r.key)))} />
                </div>
              ))}
              <Select
                aria-label="Add a recipient from an open keystore"
                value=""
                data-testid="cmsenc-add-entry"
                onChange={(ev) => {
                  const found = entries.find((x) => x.e.id === ev.target.value);
                  if (found) add({ key: found.e.id, name: `${found.e.alias} — ${cnOf(found.e.subject)}`, data: { text: found.e.certificate_chain[0].pem } });
                }}
              >
                <option value="">Add a certificate from an open keystore…</option>
                {entries.map(({ e, ks }) => (
                  <option key={e.id} value={e.id}>
                    {e.alias} — {cnOf(e.subject)} ({e.certificate_chain[0].public_key_algorithm}) · {ks.name}
                  </option>
                ))}
              </Select>
              <Button
                icon={FolderOpen}
                size="sm"
                data-testid="cmsenc-add-file"
                onClick={async () => {
                  const p = await pickFile("Select a recipient certificate", [FILTERS.certificates]).catch(() => null);
                  if (p) add({ key: p, name: baseName(p), data: { path: p } });
                }}
              >
                Add certificate file…
              </Button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <Select label="Content cipher" value={cipher} onChange={(ev) => (clear(), setCipher(ev.target.value as CmsEncryptOptions["cipher"]))} data-testid="cmsenc-cipher">
                {CIPHERS.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.label}
                  </option>
                ))}
              </Select>
              <Select label="Output" value={form} onChange={(ev) => (clear(), setForm(ev.target.value as CmsForm))} data-testid="cmsenc-form">
                {FORMS.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.label}
                  </option>
                ))}
              </Select>
            </div>
            <Checkbox checked={oaep} onChange={(v) => (clear(), setOaep(v))} label="RSA recipients: use OAEP (SHA-256)" hint="Turn off only for software that reads nothing but PKCS#1 v1.5." testId="cmsenc-oaep" />
            <Button variant="primary" className="w-full" icon={Lock} onClick={encrypt} disabled={busy || !hasSource || !recipients.length} data-testid="cmsenc-run">
              {busy && <Spinner />} Encrypt and save…
            </Button>
            <TerminalHint command="openssl cms -decrypt -in message.pem -inform PEM -recip certificate.pem -inkey key.pem" label="Decrypt with OpenSSL" />
          </>
        ) : (
          <>
            <Button className="w-full" icon={Search} onClick={inspect} disabled={busy || !hasSource} data-testid="cmsenc-inspect">
              Show recipients
            </Button>
            <SignerSelect label="Decryption key" candidates={signers} value={signerId} onChange={setSignerId} emptyHint="Open a keystore with the recipient's RSA or ECDSA key pair." testId="cmsenc-key" />
            <Button variant="primary" className="w-full" icon={Unlock} onClick={decrypt} disabled={busy || !hasSource || !signer} data-testid="cmsenc-decrypt">
              {busy && <Spinner />} Decrypt and save…
            </Button>
            <TerminalHint command="openssl cms -cmsout -print -inform PEM -in message.pem" label="Inspect with OpenSSL" />
          </>
        )}
      </div>
      <ResultPane empty={mode === "encrypt" ? "Encrypt a file or text so that only the holders of the recipients' private keys can read it (CMS, as in S/MIME)." : "See who a CMS or S/MIME message is encrypted to, and decrypt it with a key from your keystores."}>
        {mode === "encrypt" && encrypted && (
          <div className="space-y-3" data-testid="cmsenc-result">
            <Alert tone="success" title={`Encrypted to ${encrypted.info.recipients.length} recipient(s)`}>
              {encrypted.byte_length} bytes written.
            </Alert>
            <PathText path={encrypted.path} />
            {encrypted.warnings.map((w) => (
              <Alert key={w} tone="warning">
                {w}
              </Alert>
            ))}
            <EnvelopeView info={encrypted.info} />
          </div>
        )}
        {mode === "decrypt" && decrypted && (
          <div className="space-y-3" data-testid="cmsenc-decrypted">
            <Alert tone="success" title="Decrypted">
              {decrypted.byte_length} bytes written. CBC messages carry no integrity check: a signature is what shows who wrote the content and that it is unchanged.
            </Alert>
            <PathText path={decrypted.path} />
          </div>
        )}
        {mode === "decrypt" && info && <EnvelopeView info={info} />}
      </ResultPane>
    </div>
  );
};
