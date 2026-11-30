import React, { useState } from "react";
import { PenLine, SearchCode } from "lucide-react";
import type { JwtSigningKey } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { JWS_ALGORITHMS, jsonObjectProblem, withAlgorithm } from "../../lib/jwtDebug";
import { Alert, Badge, Button, Select, TextArea, useToast } from "../../components/ui";
import { ColouredToken, KeyFields, Panel, SEGMENT_TONES, useLive, type KeyChoice, type KeySource, type SecretChoice } from "./jwtShared";

const JsonEditor: React.FC<{ title: string; tone: string; value: string; onChange: (v: string) => void; rows: number; testId: string }> = ({ title, tone, value, onChange, rows, testId }) => {
  const problem = jsonObjectProblem(value);
  return (
    <Panel
      title={<span className={tone}>{title}</span>}
      copy={value}
      actions={
        <Badge tone={problem ? "danger" : "success"} dot>
          {problem ? `Invalid ${title.toLowerCase()}` : `Valid ${title.toLowerCase()}`}
        </Badge>
      }
    >
      <TextArea aria-label={`${title} (JSON)`} mono rows={rows} value={value} onChange={(e) => onChange(e.target.value)} data-testid={testId} />
      {problem && <p className="text-[12px] text-danger">{problem}</p>}
    </Panel>
  );
};

export const JwtEncoder: React.FC<{
  header: string;
  setHeader: (v: string) => void;
  payload: string;
  setPayload: (v: string) => void;
  chosenSource: KeySource | null;
  setSource: (s: KeySource) => void;
  choice: KeyChoice;
  shared: SecretChoice;
  password: { value: string; set: (v: string) => void };
  onDecode: (token: string, source: KeySource) => void;
}> = ({ header, setHeader, payload, setPayload, chosenSource, setSource, choice, shared, password, onDecode }) => {
  const toast = useToast();
  let algorithm = "";
  try {
    algorithm = String(JSON.parse(header)?.alg ?? "");
  } catch {
    // The editor says what is wrong with the header.
  }
  const sources: KeySource[] = [algorithm.startsWith("HS") ? "secret" : "key", "entry"];
  const source = chosenSource && sources.includes(chosenSource) ? chosenSource : sources[0];
  const picked = choice.entries.find((c) => c.entry.id === choice.entryId);
  // A locked key signs nothing; SignerSelect offers to unlock it.
  const entry = picked && !picked.entry.locked ? picked.entry : undefined;
  const keyReady = source === "entry" ? !!entry : source === "secret" ? !!shared.secret : !!choice.path || !!choice.text.trim();
  const ready = keyReady && !jsonObjectProblem(header) && !jsonObjectProblem(payload);
  const inputs = ready ? JSON.stringify([header, payload, source, source === "key" ? [choice.path, choice.text, password.value] : source === "secret" ? [shared.secret, shared.base64] : entry?.id]) : null;

  const signingKey = (): JwtSigningKey =>
    source === "entry"
      ? { kind: "entry", entry: entry! }
      : source === "secret"
        ? { kind: "secret", secret: shared.secret, base64: shared.base64 }
        : { kind: "private", data: choice.path ? { path: choice.path } : { text: choice.text }, password: password.value || null };

  // A typed secret or pasted key signs as you type. A keystore key signs only when asked.
  const live = useLive(source === "entry" ? null : inputs, () => api.jwtEncode(header, payload, signingKey()));
  const [asked, setAsked] = useState<{ of: string; value?: string; error?: string } | null>(null);
  const output = source !== "entry" ? live : asked && asked.of === inputs ? asked : null;

  const signWithEntry = async () => {
    const of = inputs!;
    try {
      setAsked({ of, value: await api.jwtEncode(header, payload, signingKey()) });
    } catch (err) {
      setAsked({ of, error: errorMessage(err) });
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-start">
      <div className="space-y-4 min-w-0">
        <JsonEditor title="Header" tone={SEGMENT_TONES[0]} value={header} onChange={setHeader} rows={5} testId="jwtenc-header" />
        <JsonEditor title="Payload" tone={SEGMENT_TONES[1]} value={payload} onChange={setPayload} rows={9} testId="jwtenc-payload" />
        <Panel title="Sign">
          <Select
            label="Algorithm"
            value={JWS_ALGORITHMS.includes(algorithm) ? algorithm : ""}
            onChange={(e) => {
              const next = withAlgorithm(header, e.target.value);
              if (next) setHeader(next);
              else toast.error("Fix the header JSON first.");
            }}
            data-testid="jwtenc-algorithm"
          >
            <option value="" disabled>
              Choose…
            </option>
            {JWS_ALGORITHMS.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </Select>
          <KeyFields signing sources={sources} source={source} setSource={setSource} algorithm={algorithm} choice={choice} shared={shared} password={password} />
          {source === "entry" && (
            <Button variant="primary" className="w-full" icon={PenLine} onClick={signWithEntry} disabled={!inputs} data-testid="jwtenc-sign">
              {entry ? `Sign with '${entry.alias}'` : "Sign with the keystore key"}
            </Button>
          )}
        </Panel>
      </div>
      <div className="space-y-4 min-w-0 lg:sticky lg:top-4">
        <Panel title="JSON Web Token" copy={output?.value}>
          {output?.value ? (
            <>
              <div className="rounded-control border border-line bg-surface p-3 max-h-64 overflow-auto font-mono text-[12.5px] leading-relaxed break-all select-text" data-testid="jwtenc-output">
                <ColouredToken text={output.value} />
              </div>
              <Button icon={SearchCode} onClick={() => onDecode(output.value!, source)} data-testid="jwtenc-to-decoder">
                Open in decoder
              </Button>
            </>
          ) : output?.error ? (
            <Alert tone="danger" testId="jwtenc-error">
              {output.error}
            </Alert>
          ) : (
            <p className="text-[12.5px] text-faint" data-testid="jwtenc-empty">
              {!keyReady ? "Add a key to sign the token." : !ready ? "Fix the header and payload to sign the token." : source === "entry" ? "Press Sign to make the token." : "Signing…"}
            </p>
          )}
        </Panel>
        <p className="text-[12px] text-faint">The header and payload are signed as written: no claim is added or changed. Nothing is sent anywhere.</p>
      </div>
    </div>
  );
};
