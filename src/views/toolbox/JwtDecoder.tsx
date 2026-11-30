import React, { useState } from "react";
import { PenLine } from "lucide-react";
import { api } from "../../lib/api";
import { cleanToken, decodeJwt, describeClaims, isWellFormed, shapeProblem, type JwtPart } from "../../lib/jwtDebug";
import { Alert, Badge, Button, CopyButton, Segmented } from "../../components/ui";
import { ColouredToken, KeyFields, Panel, SEGMENT_TONES, useLive, type KeyChoice, type KeySource, type SecretChoice } from "./jwtShared";

const ClaimTable: React.FC<{ value: Record<string, unknown>; testId: string }> = ({ value, testId }) => (
  <div className="rounded-control border border-line bg-surface overflow-x-auto">
    <table className="w-full text-[12.5px]" data-testid={testId}>
      <thead>
        <tr className="text-left text-faint border-b border-line">
          <th scope="col" className="px-3 py-1.5 font-medium">Claim</th>
          <th scope="col" className="px-3 py-1.5 font-medium">Value</th>
        </tr>
      </thead>
      <tbody>
        {describeClaims(value, Math.floor(Date.now() / 1000)).map((c) => (
          <tr key={c.name} className="border-b border-line last:border-0 align-top">
            <th scope="row" className="px-3 py-1.5 text-left font-normal">
              <span className="font-mono text-ink">{c.name}</span>
              {c.label && <span className="block text-faint">{c.label}</span>}
            </th>
            <td className="px-3 py-1.5">
              <span className="font-mono break-all text-ink">{c.value}</span>
              {c.note && <span className={`block ${c.tone === "danger" ? "text-danger" : c.tone === "warning" ? "text-warning" : "text-faint"}`}>{c.note}</span>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

type View = "json" | "claims";

const DecodedPart: React.FC<{ title: string; tone: string; part: JwtPart | null; testId: string }> = ({ title, tone, part, testId }) => {
  const [view, setView] = useState<View>("json");
  return (
    <Panel
      title={<span className={tone}>{title}</span>}
      copy={part?.json || undefined}
      actions={
        <Segmented<View>
          label={`${title} view`}
          value={view}
          onChange={setView}
          options={[
            { value: "json", label: "JSON", testId: `${testId}-view-json` },
            { value: "claims", label: "Claims", testId: `${testId}-view-claims` },
          ]}
        />
      }
    >
      {!part && <p className="text-[12.5px] text-faint">Nothing to decode yet.</p>}
      {part?.error && <Alert tone="danger">{part.error}</Alert>}
      {part && view === "claims" && part.value && <ClaimTable value={part.value} testId={`${testId}-claims`} />}
      {part?.json && (view === "json" || !part.value) && (
        <pre data-testid={testId} className="bg-term-bg text-term-fg p-3.5 rounded-control font-mono text-[12px] leading-relaxed overflow-auto max-h-80 whitespace-pre-wrap break-all select-text">
          {part.json}
        </pre>
      )}
    </Panel>
  );
};

export const JwtDecoder: React.FC<{
  token: string;
  setToken: (t: string) => void;
  chosenSource: KeySource | null;
  setSource: (s: KeySource) => void;
  choice: KeyChoice;
  shared: SecretChoice;
  onEdit: (header: string, payload: string) => void;
}> = ({ token, setToken, chosenSource, setSource, choice, shared, onEdit }) => {
  const jwt = decodeJwt(token);
  const algorithm = jwt?.algorithm ?? "";
  // Until the user picks a kind of key, the algorithm suggests one.
  const source = chosenSource ?? (algorithm.startsWith("HS") ? "secret" : "key");
  // Verifying needs no private key, so a locked key pair will do.
  const entry = choice.entries.find((c) => c.entry.id === choice.entryId)?.entry;
  const keyReady = source === "entry" ? !!entry : source === "secret" ? !!shared.secret : !!choice.path || !!choice.text.trim();
  const clean = cleanToken(token);

  const verdict = useLive(
    clean && keyReady ? JSON.stringify([clean, source, source === "key" ? [choice.path, choice.text] : source === "secret" ? [shared.secret, shared.base64] : entry?.id]) : null,
    () => (source === "entry" ? api.jwtVerify(clean, entry!) : source === "secret" ? api.jwtVerifySecret(clean, shared.secret, shared.base64) : api.jwtVerifyKey(clean, choice.path ? { path: choice.path } : { text: choice.text }))
  );

  const wellFormed = !!jwt && isWellFormed(jwt);
  const problem = jwt ? shapeProblem(jwt) : null;
  const encrypted = jwt?.segments.length === 5;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-start">
      <div className="space-y-4 min-w-0">
        <Panel
          title="Encoded token"
          actions={
            <>
              <Button size="sm" variant="ghost" onClick={() => setToken("")} disabled={!token} data-testid="jwtkey-clear">
                Clear
              </Button>
              {clean && <CopyButton value={clean} label="Copy token" />}
            </>
          }
        >
          {/* The coloured text sits under a see-through textarea of the same font and size, which
              grows with it; the box around both does the scrolling, so they cannot drift apart. */}
          <div className="max-h-64 overflow-auto rounded-control border border-line bg-surface focus-within:border-brand">
            <div className="grid font-mono text-[12.5px] leading-relaxed">
              <pre aria-hidden className="[grid-area:1/1] m-0 p-3 min-h-32 whitespace-pre-wrap break-all font-[inherit] pointer-events-none">
                <ColouredToken text={token} />
                {"​"}
              </pre>
              <textarea
                aria-label="Encoded token"
                spellCheck={false}
                autoComplete="off"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste a token: eyJhbGciOi…"
                data-testid="jwtkey-token"
                className="[grid-area:1/1] w-full h-full resize-none overflow-hidden bg-transparent p-3 whitespace-pre-wrap break-all text-transparent caret-ink outline-none placeholder:text-subtle"
              />
            </div>
          </div>
          {jwt && (
            <div className="flex flex-wrap items-center gap-2" data-testid="jwtkey-format">
              <Badge tone={wellFormed ? "success" : "danger"} dot>
                {wellFormed ? "Valid JWT" : "Invalid JWT"}
              </Badge>
              {algorithm && <Badge>{algorithm}</Badge>}
            </div>
          )}
          {problem && (
            <Alert tone="warning" testId="jwtkey-problem">
              {problem}
            </Alert>
          )}
        </Panel>
        <Panel title="Signature verification">
          <KeyFields signing={false} sources={["key", "secret", "entry"]} source={source} setSource={setSource} algorithm={algorithm} choice={choice} shared={shared} />
          {verdict?.value ? (
            <Alert tone={verdict.value.valid ? "success" : "danger"} testId="jwtkey-verdict">
              {verdict.value.message}
            </Alert>
          ) : verdict?.error ? (
            <Alert tone="warning" testId="jwtkey-verdict">
              {verdict.error}
            </Alert>
          ) : (
            <p className="text-[12.5px] text-faint" data-testid="jwtkey-unverified">
              {clean && keyReady ? "Checking…" : "Signature not checked. Add a token and its key."}
            </p>
          )}
        </Panel>
      </div>
      <div className="space-y-4 min-w-0">
        <DecodedPart title="Decoded header" tone={SEGMENT_TONES[0]} part={jwt?.header ?? null} testId="jwtkey-header" />
        {!encrypted && <DecodedPart title="Decoded payload" tone={SEGMENT_TONES[1]} part={jwt?.payload ?? null} testId="jwtkey-payload" />}
        <Button icon={PenLine} onClick={() => onEdit(jwt!.header.json, jwt!.payload.json)} disabled={!jwt?.header.value || !jwt.payload.value} data-testid="jwtkey-to-encoder">
          Edit in encoder
        </Button>
      </div>
    </div>
  );
};
