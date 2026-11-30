import React, { useEffect, useState } from "react";
import { Sparkles } from "lucide-react";
import { errorMessage } from "../../lib/api";
import { FILTERS } from "../../lib/files";
import { JWS_ALGORITHMS, secretWarning } from "../../lib/jwtDebug";
import { Alert, Button, Checkbox, CopyButton, Segmented, Select, Spinner, TextInput } from "../../components/ui";
import { FileOrPaste } from "../../components/FileInput";
import { SignerSelect, type Candidate } from "../../components/SignerSelect";

export type KeySource = "key" | "secret" | "entry";

/** Header, payload and signature, in the colours of their blocks. */
export const SEGMENT_TONES = ["text-danger", "text-warning", "text-success"];

export const ColouredToken: React.FC<{ text: string }> = ({ text }) => (
  <>
    {text.split(".").map((s, i) => (
      <React.Fragment key={i}>
        {i > 0 && <span className="text-faint">.</span>}
        <span className={SEGMENT_TONES[i] ?? "text-muted"}>{s}</span>
      </React.Fragment>
    ))}
  </>
);

/** A titled box with a copy button, the frame of every block of the encoder and decoder. */
export const Panel: React.FC<{ title: React.ReactNode; copy?: string; actions?: React.ReactNode; children: React.ReactNode }> = ({ title, copy, actions, children }) => (
  <section className="rounded-card border border-line bg-surface-2 min-w-0">
    <div className="flex items-center justify-between gap-2 border-b border-line px-3 min-h-10 py-1">
      <h2 className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-faint">{title}</h2>
      <div className="flex items-center gap-1.5">
        {actions}
        {copy && <CopyButton value={copy} label="Copy to clipboard" />}
      </div>
    </div>
    <div className="p-3 space-y-3">{children}</div>
  </section>
);

/**
 * The result of `run` for the inputs that `inputs` describes, worked out a moment after they stop
 * changing. Null while there is nothing to do or the answer for these inputs is not in yet.
 */
export function useLive<T>(inputs: string | null, run: () => Promise<T>): { value?: T; error?: string } | null {
  const [done, setDone] = useState<{ of: string; value?: T; error?: string } | null>(null);
  useEffect(() => {
    if (inputs === null) return;
    let current = true;
    const timer = window.setTimeout(() => {
      run().then(
        (value) => current && setDone({ of: inputs, value }),
        (err) => current && setDone({ of: inputs, error: errorMessage(err) })
      );
    }, 250);
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [inputs]); // eslint-disable-line react-hooks/exhaustive-deps
  return inputs !== null && done?.of === inputs ? done : null;
}

export const ExamplePicker: React.FC<{ algorithm: string; busy: boolean; onGenerate: (algorithm: string) => void }> = ({ algorithm, busy, onGenerate }) => {
  const [chosen, setChosen] = useState("HS256");
  return (
    <div className="flex shrink-0 items-center gap-2">
      <Select aria-label="Example algorithm" className="!w-28" value={chosen} onChange={(e) => setChosen(e.target.value)} data-testid="jwt-example-algorithm">
        {JWS_ALGORITHMS.map((a) => (
          <option key={a}>{a}</option>
        ))}
      </Select>
      <Button icon={Sparkles} onClick={() => onGenerate(chosen)} disabled={busy} data-testid="jwt-example" title={algorithm ? "Replaces the token and the keys below" : undefined}>
        {busy && <Spinner />} Generate example
      </Button>
    </div>
  );
};

/** The key of one side: which kind, and the fields of that kind. */
export interface KeyChoice {
  path: string | null;
  setPath: (p: string | null) => void;
  text: string;
  setText: (t: string) => void;
  entries: Candidate[];
  entryId: string;
  setEntryId: (id: string) => void;
}

export interface SecretChoice {
  secret: string;
  setSecret: (s: string) => void;
  base64: boolean;
  setBase64: (b: boolean) => void;
}

export const KeyFields: React.FC<{
  signing: boolean;
  sources: KeySource[];
  source: KeySource;
  setSource: (s: KeySource) => void;
  algorithm: string;
  choice: KeyChoice;
  shared: SecretChoice;
  password?: { value: string; set: (v: string) => void };
}> = ({ signing, sources, source, setSource, algorithm, choice, shared, password }) => {
  const id = signing ? "jwtenc" : "jwtkey";
  const names: Record<KeySource, string> = { key: signing ? "Private key" : "Public key", secret: "Shared secret", entry: "Keystore entry" };
  const warning = source === "secret" ? secretWarning(algorithm, shared.secret, shared.base64) : null;
  return (
    <div className="space-y-3">
      <div className="overflow-x-auto">
        <Segmented<KeySource> label="Kind of key" value={source} onChange={setSource} options={sources.map((s) => ({ value: s, label: names[s], testId: `${id}-source-${s}` }))} />
      </div>
      {source === "key" && (
        <>
          <FileOrPaste
            label={signing ? "Private key (PEM, DER or JWK)" : "Public key, certificate, JWK or JWKS"}
            path={choice.path}
            setPath={choice.setPath}
            text={choice.text}
            setText={choice.setText}
            placeholder={signing ? "-----BEGIN PRIVATE KEY-----" : '-----BEGIN PUBLIC KEY----- or {"keys":[…]}'}
            filters={signing ? [FILTERS.keys] : [FILTERS.keys, FILTERS.certificates]}
            rows={6}
            testId={`${id}-key`}
          />
          {password && <TextInput label="Key password" type="password" autoComplete="off" value={password.value} onChange={(e) => password.set(e.target.value)} hint="Only for an encrypted key." data-testid={`${id}-password`} />}
        </>
      )}
      {source === "secret" && (
        <>
          <TextInput label="Shared secret" type="password" autoComplete="off" value={shared.secret} onChange={(e) => shared.setSecret(e.target.value)} data-testid={`${id}-secret`} />
          <Checkbox checked={shared.base64} onChange={shared.setBase64} label="The secret is Base64 or Base64URL encoded" />
          {warning && (
            <Alert tone="warning" testId={`${id}-secret-warning`}>
              {warning}
            </Alert>
          )}
        </>
      )}
      {source === "entry" && (
        <SignerSelect
          label="Key"
          candidates={choice.entries}
          value={choice.entryId}
          onChange={choice.setEntryId}
          emptyHint={signing ? "Open a keystore with a key pair (RS, PS, ES, EdDSA) or a secret key (HS)." : "Open a keystore with a key pair or a secret key."}
          testId={`${id}-entry`}
          publicOnly={!signing}
        />
      )}
    </div>
  );
};
