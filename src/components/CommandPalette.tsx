import React, { useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import { Briefcase, EyeOff, FileBadge, FilePlus2, FileSignature, FolderArchive, FolderOpen, Globe, KeyRound, LifeBuoy, Lock, Moon, Redo2, Save, Search, Sun, TerminalSquare, Undo2, X } from "lucide-react";
import { useStore } from "../state/store";
import { CONVERTER_ICONS, NAV_GROUPS, PAGE_TITLES } from "./Sidebar";
import { CONVERTERS } from "../lib/convert";
import { TOOLBOX_TOOLS } from "../lib/toolbox";
import type { ExamineMode } from "../lib/inspect";
import type { SigningToolId } from "../lib/signing";
import { useTerminal } from "./Terminal";
import { cnOf, CERTIFICATE_ROLE_LABEL, certificateRole } from "../lib/keystore";
import { resolveTheme } from "../lib/theme";
import { showSettingsSection, type SectionId } from "../views/SettingsView";
import { shortcutLabel } from "../lib/platform";

const EXAMINE_COMMANDS: [ExamineMode, string, string][] = [
  ["tls", "TLS server", "SNI, STARTTLS, client certificate, private roots"],
  ["endpoints", "Endpoint expiry check", "A saved list of servers, checked on request"],
  ["scan", "TLS configuration scan", "Protocol versions and cipher suites one server accepts"],
  ["ct", "Certificate Transparency search", "Certificates logged for a domain (asks crt.sh)"],
  ["connection", "Connection test", "Can this port be reached?"],
];

const SIGNING_COMMANDS: [SigningToolId, string, string][] = [
  ["encrypt", "Encrypt or decrypt (CMS)", "S/MIME and openssl cms: encrypt to certificates, decrypt with a key"],
  ["reissue", "Re-issue or cross-sign a certificate", "The same name, key and extensions under another CA"],
];

interface Command {
  id: string;
  label: string;
  hint?: string;
  group: string;
  icon: React.ElementType;
  run: () => void;
  disabled?: boolean;
}

export const CommandPalette: React.FC<{ open: boolean; onClose: () => void }> = ({ open, onClose }) => {
  const store = useStore();
  const { toggle } = useTerminal();
  const [q, setQ] = useState("");
  const [index, setIndex] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (open) {
      setQ("");
      setIndex(0);
      window.setTimeout(() => input.current?.focus(), 20);
    }
  }, [open]);

  const commands: Command[] = useMemo(() => {
    const ks = store.activeKeystore;
    const list: Command[] = [
      { id: "open", label: "Open keystore or file…", group: "Actions", icon: FolderOpen, run: () => store.openFiles(), hint: "Ctrl+O" },
      { id: "new", label: "New keystore…", group: "Actions", icon: FilePlus2, run: () => store.setNewKeystoreOpen(true), hint: "Ctrl+N" },
      { id: "build-p12", label: "Create PKCS#12 from certificate and key…", group: "Actions", icon: FolderArchive, run: () => store.setBuildPkcs12Open(true) },
      { id: "save", label: ks ? `Save ${ks.name}` : "Save", group: "Actions", icon: Save, run: () => ks && store.save(ks.id), disabled: !ks || ks.sealed, hint: "Ctrl+S" },
      { id: "saveas", label: ks ? `Save ${ks.name} as…` : "Save as…", group: "Actions", icon: Save, run: () => ks && store.save(ks.id, { saveAs: true }), disabled: !ks || ks.sealed, hint: "Ctrl+Shift+S" },
      { id: "close", label: ks ? `Close ${ks.name}` : "Close keystore", group: "Actions", icon: X, run: () => ks && store.closeKeystore(ks.id), disabled: !ks },
      { id: "undo", label: "Undo", group: "Actions", icon: Undo2, run: store.undo, disabled: !store.canUndo, hint: "Ctrl+Z" },
      { id: "redo", label: "Redo", group: "Actions", icon: Redo2, run: store.redo, disabled: !store.canRedo, hint: "Ctrl+Shift+Z" },
      { id: "terminal", label: "Toggle terminal", group: "Actions", icon: TerminalSquare, run: toggle, hint: "Ctrl+`" },
      resolveTheme(store.settings.theme) === "dark"
        ? { id: "theme", label: "Switch to light mode", group: "Actions", icon: Sun, run: () => store.updateSettings({ theme: "light" }) }
        : { id: "theme", label: "Switch to dark mode", group: "Actions", icon: Moon, run: () => store.updateSettings({ theme: "dark" }) },
      store.vault.unlocked
        ? { id: "lock", label: "Lock vault", group: "Actions", icon: Lock, run: () => store.lockVault() }
        : { id: "unlock", label: store.vault.exists ? "Unlock vault…" : "Set up vault…", group: "Actions", icon: Lock, run: () => store.requestVaultUnlock() },
      ...NAV_GROUPS.flatMap((g) => g.items).concat([{ id: "settings", label: "Settings", icon: KeyRound, shortcut: "8" }]).map((item) => ({
        id: `nav-${item.id}`,
        label: `Go to ${PAGE_TITLES[item.id]}`,
        group: "Pages",
        icon: item.icon,
        run: () => store.setTab(item.id),
        hint: item.shortcut ? `Ctrl+${item.shortcut}` : undefined,
      })),
      ...EXAMINE_COMMANDS.map(([mode, label, hint]) => ({
        id: `examine-${mode}`,
        label: `Examine: ${label}`,
        hint,
        group: "Examine",
        icon: Globe,
        run: () => store.openExamine(mode),
      })),
      ...SIGNING_COMMANDS.map(([tool, label, hint]) => ({
        id: `signing-${tool}`,
        label: `CA & Signing: ${label}`,
        hint,
        group: "CA & Signing",
        icon: FileSignature,
        run: () => store.openSigning(tool),
      })),
      ...TOOLBOX_TOOLS.map((t) => ({
        id: `toolbox-${t.id}`,
        label: `Toolbox: ${t.title}`,
        hint: t.short,
        group: "Toolbox",
        icon: Briefcase,
        run: () => store.openToolbox(t.id),
      })),
      ...([
        ["help", "Help", LifeBuoy],
        ["about", "Privacy policy", EyeOff],
      ] as [SectionId, string, React.ElementType][]).map(([section, label, icon]) => ({
        id: `settings-${section}-${label}`,
        label,
        group: "Pages",
        icon,
        run: () => {
          showSettingsSection(section);
          store.setTab("settings");
        },
      })),
      ...CONVERTERS.map((c) => ({
        id: `convert-${c.id}`,
        label: `Convert: ${c.title}`,
        hint: c.short,
        group: "Convert",
        icon: CONVERTER_ICONS[c.id],
        run: () => store.openConverter(c.id),
      })),
      ...store.keystores.map((k) => ({
        id: `ks-${k.id}`,
        label: k.name,
        hint: k.sealed ? "locked" : `${k.entries.length} entries`,
        group: "Keystores",
        icon: FolderArchive,
        run: () => {
          store.selectKeystore(k.id);
          store.setTab("keystores");
        },
      })),
      ...store.keystores.flatMap((k) =>
        k.entries.map((e) => ({
          id: `entry-${e.id}`,
          label: e.alias,
          hint: `${e.entry_type === "SecretKey" ? e.algorithm : cnOf(e.subject)} · ${k.name}`,
          group: "Entries",
          icon: KeyRound,
          run: () => {
            store.selectKeystore(k.id);
            store.setTab("keystores");
          },
        }))
      ),
      ...store.certificates.map((c) => ({
        id: `cert-${c.id}`,
        label: c.entry.alias,
        hint: `${CERTIFICATE_ROLE_LABEL[certificateRole(c.entry.certificate_chain[0])]} · ${c.source}`,
        group: "Certificates",
        icon: FileBadge,
        run: () => store.setTab("certificates"),
      })),
      ...store.recentFiles.map((f) => ({ id: `recent-${f.path}`, label: f.name, hint: f.path, group: "Recent files", icon: FolderOpen, run: () => store.openFiles([f.path]) })),
    ];
    return list;
  }, [store, toggle]);

  const filtered = useMemo(() => {
    const s = q.trim().toLowerCase();
    const base = commands.filter((c) => !c.disabled);
    if (!s) return base.filter((c) => c.group !== "Entries").slice(0, 60);
    return base.filter((c) => c.label.toLowerCase().includes(s) || (c.hint ?? "").toLowerCase().includes(s)).slice(0, 60);
  }, [commands, q]);

  useEffect(() => setIndex(0), [q]);
  // Keep the highlighted command in view while moving through a long list with the arrow keys.
  const list = useRef<HTMLUListElement>(null);
  useEffect(() => {
    if (open) list.current?.querySelector<HTMLElement>(`#palette-opt-${index}`)?.scrollIntoView({ block: "nearest" });
  }, [index, open]);
  if (!open) return null;
  const run = (c?: Command) => {
    if (!c) return;
    onClose();
    c.run();
  };
  let lastGroup = "";
  return (
    <div className="fixed inset-0 z-[65] bg-scrim/30 flex items-start justify-center pt-[12vh] p-4" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label="Command palette" className="w-full max-w-xl bg-surface rounded-panel border border-line shadow-pop overflow-hidden" data-testid="command-palette">
        <div className="flex items-center gap-2.5 px-4 h-12 border-b border-line">
          <Search className="w-4 h-4 text-subtle" aria-hidden />
          <input
            ref={input}
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-list"
            aria-autocomplete="list"
            aria-activedescendant={filtered[index] ? `palette-opt-${index}` : undefined}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setIndex((i) => Math.min(filtered.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setIndex((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                run(filtered[index]);
              } else if (e.key === "Escape") {
                // Close only the palette, not a dialog it was opened over.
                e.stopPropagation();
                onClose();
              }
            }}
            placeholder="Search pages, actions, keystores and entries…"
            className="flex-1 bg-transparent outline-none text-[14px] text-ink placeholder:text-subtle"
            aria-label="Search commands"
            data-testid="palette-input"
          />
        </div>
        <ul ref={list} id="palette-list" className="max-h-[52vh] overflow-y-auto p-1.5" role="listbox" aria-label="Commands">
          {filtered.length === 0 && (
            <li role="presentation" className="px-3 py-6 text-center text-[13px] text-faint">
              No matches
            </li>
          )}
          {filtered.map((c, i) => {
            const header = c.group !== lastGroup ? c.group : null;
            lastGroup = c.group;
            return (
              <React.Fragment key={c.id}>
                {header && (
                  <li role="presentation" className="px-3 pt-2 pb-1 text-[11px] font-semibold uppercase tracking-[0.05em] text-faint">
                    {header}
                  </li>
                )}
                {/* The option itself is clickable; focus stays in the input (aria-activedescendant). */}
                <li
                  id={`palette-opt-${i}`}
                  role="option"
                  aria-selected={i === index}
                  onMouseEnter={() => setIndex(i)}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => run(c)}
                  className={clsx("w-full px-3 py-2 rounded-control flex items-center gap-3 text-left cursor-pointer", i === index ? "bg-brand-tint" : "hover:bg-surface-2")}
                >
                  <c.icon className="w-4 h-4 text-muted shrink-0" aria-hidden />
                  <span className="flex-1 min-w-0 text-[13px] text-ink truncate">{c.label}</span>
                  {c.hint && <span className="text-[11.5px] text-faint truncate max-w-[45%]">{shortcutLabel(c.hint)}</span>}
                </li>
              </React.Fragment>
            );
          })}
        </ul>
      </div>
    </div>
  );
};
