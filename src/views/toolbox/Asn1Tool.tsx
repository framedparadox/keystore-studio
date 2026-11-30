import React, { useMemo, useState } from "react";
import clsx from "clsx";
import { ChevronDown, ChevronRight, ListTree } from "lucide-react";
import type { Asn1Tree, DataSource } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS } from "../../lib/files";
import { nodeHex, visibleNodes } from "../../lib/toolbox";
import { Alert, Button, CopyButton, Select, Spinner, useToast } from "../../components/ui";
import { FileOrPaste, ResultPane } from "../../components/FileInput";

/** Rows drawn at once; a large file is read further with "Show more". */
const PAGE = 500;

export const Asn1Tool: React.FC = () => {
  const toast = useToast();
  const [path, setPath] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [tree, setTree] = useState<Asn1Tree | null>(null);
  const [closed, setClosed] = useState<ReadonlySet<number>>(new Set());
  const [selected, setSelected] = useState<number | null>(null);
  const [limit, setLimit] = useState(PAGE);
  const [busy, setBusy] = useState(false);
  const source = (): DataSource => (path ? { path } : { text });
  const reset = () => setTree(null);
  const load = async (block: number, reveal: boolean) => {
    setBusy(true);
    try {
      const next = await api.parseAsn1(source(), block, reveal);
      setTree(next);
      setClosed(new Set());
      setSelected(null);
      setLimit(PAGE);
    } catch (err) {
      setTree(null);
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const visible = useMemo(() => (tree ? visibleNodes(tree.nodes, closed) : []), [tree, closed]);
  const node = tree && selected !== null ? tree.nodes[selected] : null;
  const hasChildren = (i: number) => !!tree && (tree.nodes[i + 1]?.depth ?? 0) > tree.nodes[i].depth;
  const toggle = (i: number) =>
    setClosed((c) => {
      const next = new Set(c);
      if (!next.delete(i)) next.add(i);
      return next;
    });
  return (
    <div className="space-y-4">
      <div className="max-w-3xl space-y-3">
        <FileOrPaste
          label="DER, PEM, base64 or hex"
          path={path}
          setPath={(p) => {
            setPath(p);
            reset();
          }}
          text={text}
          setText={(t) => {
            setText(t);
            reset();
          }}
          placeholder="-----BEGIN CERTIFICATE-----, or 30 82 01 0a …"
          filters={[FILTERS.certificates, FILTERS.keys, FILTERS.cms]}
          rows={4}
          testId="asn1-input"
        />
        <Button variant="primary" icon={ListTree} onClick={() => load(0, false)} disabled={busy || (!path && !text.trim())} data-testid="asn1-run">
          {busy && <Spinner />} Show structure
        </Button>
      </div>
      {!tree ? (
        <div className="grid">
          <ResultPane empty="Every tag with its offset and lengths, object identifiers by name, and the structures nested inside OCTET STRING and BIT STRING values." />
        </div>
      ) : (
        <div className="space-y-3" data-testid="asn1-result">
          <div className="flex flex-wrap items-center gap-3 text-[12.5px] text-muted">
            <span data-testid="asn1-summary">
              {tree.format} · {tree.total_bytes} bytes · {tree.nodes.length} values
            </span>
            {tree.blocks.length > 1 && (
              <div className="w-64">
                <Select aria-label="PEM block" value={tree.block} onChange={(e) => load(Number(e.target.value), false)} data-testid="asn1-block">
                  {tree.blocks.map((b, i) => (
                    <option key={i} value={i}>
                      Block {i + 1}: {b}
                    </option>
                  ))}
                </Select>
              </div>
            )}
            <span className="flex-1" />
            <Button size="sm" onClick={() => setClosed(new Set())} data-testid="asn1-expand">
              Expand all
            </Button>
            <Button size="sm" onClick={() => setClosed(new Set(tree.nodes.map((n, i) => (n.depth >= 1 && hasChildren(i) ? i : -1)).filter((i) => i >= 0)))} data-testid="asn1-collapse">
              Collapse
            </Button>
            {tree.hex && <CopyButton value={tree.hex} label="Copy all bytes as hex" />}
          </div>
          {tree.contains_private_key && (
            <Alert
              tone="warning"
              title="This is private key material"
              testId="asn1-private"
              action={
                tree.hex ? (
                  <Button size="sm" onClick={() => load(tree.block, false)} data-testid="asn1-hide">
                    Hide values
                  </Button>
                ) : (
                  <Button size="sm" onClick={() => load(tree.block, true)} data-testid="asn1-reveal">
                    Show values
                  </Button>
                )
              }
            >
              {tree.hex ? "The key's values are on screen and can be copied." : "Its values are hidden, and copying bytes is off."}
            </Alert>
          )}
          {tree.warnings.map((w) => (
            <Alert key={w} tone="warning" testId="asn1-warning">
              {w}
            </Alert>
          ))}
          {node && selected !== null && (
            <div className="sticky top-0 z-10 rounded-control border border-line bg-surface-2 px-3 py-2 text-[12.5px] flex flex-wrap items-center gap-x-4 gap-y-1" data-testid="asn1-selected">
              <span className="font-semibold text-ink">{node.name}</span>
              <span className="text-muted">
                offset {node.offset}, header {node.header_len}, length {node.indefinite ? "indefinite, " : ""}
                {node.length}
              </span>
              {tree.hex && (
                <>
                  <span className="flex items-center gap-1">
                    Copy value hex <CopyButton value={nodeHex(tree.hex, node, false)} label="Copy value as hex" />
                  </span>
                  <span className="flex items-center gap-1">
                    Copy with header <CopyButton value={nodeHex(tree.hex, node, true)} label="Copy tag, length and value as hex" />
                  </span>
                </>
              )}
            </div>
          )}
          <ul className="rounded-control border border-line bg-surface font-mono text-[11.5px] select-text overflow-x-auto py-1" aria-label="ASN.1 structure" data-testid="asn1-tree">
            {visible.slice(0, limit).map((i) => {
              const n = tree.nodes[i];
              const parent = hasChildren(i);
              return (
                <li key={i} className={clsx("flex items-start gap-2 px-2 py-0.5 whitespace-nowrap", selected === i ? "bg-brand-tint" : "hover:bg-surface-2")} data-testid="asn1-node">
                  <span className="w-14 shrink-0 text-right text-faint tabular-nums">{n.offset}</span>
                  <span className="w-20 shrink-0 text-faint tabular-nums">
                    {n.header_len}+{n.indefinite ? "inf" : n.length}
                  </span>
                  <span className="flex items-center gap-1" style={{ paddingLeft: Math.min(n.depth, 24) * 14 }}>
                    {parent ? (
                      <button type="button" className="cursor-pointer text-muted" onClick={() => toggle(i)} aria-expanded={!closed.has(i)} aria-label={`${closed.has(i) ? "Expand" : "Collapse"} ${n.name} at offset ${n.offset}`}>
                        {closed.has(i) ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    ) : (
                      <span className="w-3.5" />
                    )}
                    <button type="button" className="cursor-pointer font-semibold text-ink" onClick={() => setSelected(i)}>
                      {n.name}
                    </button>
                    {n.encapsulates && <span className="text-faint">(contains)</span>}
                    {n.hidden && <span className="text-warning">hidden</span>}
                    {n.value != null && <span className="text-muted">{n.value}</span>}
                    {n.note && <span className="text-brand">{n.note}</span>}
                  </span>
                </li>
              );
            })}
          </ul>
          {visible.length > limit && (
            <Button size="sm" onClick={() => setLimit((l) => l + PAGE)} data-testid="asn1-more">
              Show more ({visible.length - limit} rows left)
            </Button>
          )}
        </div>
      )}
    </div>
  );
};
