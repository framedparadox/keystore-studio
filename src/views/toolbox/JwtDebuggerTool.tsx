import React, { useState } from "react";
import type { KeystoreEntry } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { decodeJwt, sampleToken } from "../../lib/jwtDebug";
import { Segmented, useToast } from "../../components/ui";
import { usableKeyPair, useSelected, useSigners } from "../../components/SignerSelect";
import { JwtDecoder } from "./JwtDecoder";
import { JwtEncoder } from "./JwtEncoder";
import { ExamplePicker, type KeyChoice, type KeySource } from "./jwtShared";

type Tab = "decoder" | "encoder";

const isMacKey = (e: KeystoreEntry) => e.entry_type === "SecretKey" && !e.locked && (e.algorithm.startsWith("Hmac") || e.algorithm === "AES" || e.algorithm === "Generic");

/** One side's key: a file or pasted text, or a keystore entry that `filter` accepts. */
function useKeyChoice(filter: (e: KeystoreEntry) => boolean) {
  const [source, setSource] = useState<KeySource | null>(null);
  const [path, setPath] = useState<string | null>(null);
  const [text, setText] = useState("");
  const entries = useSigners(filter);
  const [, entryId, setEntryId] = useSelected(entries);
  const choice: KeyChoice = { path, setPath, text, setText, entries, entryId, setEntryId };
  return { source, setSource, choice };
}

/** The decoder and encoder, as on jwt.io. Their contents are kept while switching between them. */
export const JwtDebuggerTool: React.FC = () => {
  const toast = useToast();
  const [tab, setTab] = useState<Tab>("decoder");
  const [token, setToken] = useState("");
  const [start] = useState(() => sampleToken(Math.floor(Date.now() / 1000)));
  const [header, setHeader] = useState(start.header);
  const [payload, setPayload] = useState(start.payload);
  const [secret, setSecret] = useState("");
  const [base64, setBase64] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const verifying = useKeyChoice((e) => isMacKey(e) || (e.entry_type === "KeyPair" && !!e.public_key_pem));
  const signing = useKeyChoice((e) => isMacKey(e) || usableKeyPair(e));
  // One secret serves both sides: it is the same key.
  const shared = { secret, setSecret, base64, setBase64 };

  const example = async (algorithm: string) => {
    setBusy(true);
    try {
      const made = await api.jwtExample(algorithm);
      const jwt = decodeJwt(made.token)!;
      setToken(made.token);
      setHeader(jwt.header.json);
      setPayload(jwt.payload.json);
      setSecret(made.secret ?? "");
      setBase64(false);
      setPassword("");
      for (const [side, pem] of [[verifying, made.public_key_pem], [signing, made.private_key_pem]] as const) {
        side.setSource(null);
        side.choice.setPath(null);
        side.choice.setText(pem ?? "");
      }
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const edit = (nextHeader: string, nextPayload: string) => {
    setHeader(nextHeader);
    setPayload(nextPayload);
    setTab("encoder");
  };

  /** Shows a new token in the decoder, set up to verify it with the key that signed it. */
  const decode = (next: string, source: KeySource) => {
    setToken(next);
    // For a typed secret or key the algorithm picks the kind again, also for the next token pasted.
    verifying.setSource(source === "entry" ? "entry" : null);
    if (source === "entry") verifying.choice.setEntryId(signing.choice.entryId);
    // The decoder takes the public half of a private key; it cannot open an encrypted one.
    if (source === "key" && !password) {
      verifying.choice.setPath(signing.choice.path);
      verifying.choice.setText(signing.choice.text);
    }
    setTab("decoder");
  };

  let currentAlgorithm = decodeJwt(token)?.algorithm ?? "";
  if (tab === "encoder") {
    try {
      currentAlgorithm = String(JSON.parse(header)?.alg ?? "");
    } catch {
      // The encoder reports invalid header JSON beside its editor.
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-3">
        <Segmented<Tab>
          label="JWT encoder or decoder"
          value={tab}
          onChange={setTab}
          options={[
            { value: "decoder", label: "Decoder", testId: "jwt-tab-decoder" },
            { value: "encoder", label: "Encoder", testId: "jwt-tab-encoder" },
          ]}
        />
        <ExamplePicker algorithm={currentAlgorithm} busy={busy} onGenerate={example} />
      </div>
      {tab === "decoder" ? (
        <JwtDecoder token={token} setToken={setToken} chosenSource={verifying.source} setSource={verifying.setSource} choice={verifying.choice} shared={shared} onEdit={edit} />
      ) : (
        <JwtEncoder
          header={header}
          setHeader={setHeader}
          payload={payload}
          setPayload={setPayload}
          chosenSource={signing.source}
          setSource={signing.setSource}
          choice={signing.choice}
          shared={shared}
          password={{ value: password, set: setPassword }}
          onDecode={decode}
        />
      )}
    </div>
  );
};
