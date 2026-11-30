import React, { useState } from "react";
import { Download, FileBadge, LayoutTemplate, Save, Trash2, Upload } from "lucide-react";
import type { DataSource, IssuanceTemplate, TemplateFromCertificate } from "../types/crypto";
import { api, errorMessage, isDesktop } from "../lib/api";
import { FILTERS, pickFile, pickSavePath } from "../lib/files";
import { parseTemplatesFile, templatesFile } from "../lib/templates";
import { uid, useStore } from "../state/store";
import { Button, IconButton, Modal, Select, TextInput, useConfirm, useToast } from "./ui";

const JSON_FILTER = { name: "Templates (JSON)", extensions: ["json"] };

const describe = (t: IssuanceTemplate) =>
  [t.is_ca ? "CA" : "End entity", `${t.validity_days} days`, t.key.replace(":0", "").replace(":", " "), t.extended_key_usage.join(", ")].filter(Boolean).join(" · ");

/** Saves a template read off a certificate, and says what could not be taken over as a setting. */
function useSaveFromCertificate() {
  const { saveTemplates } = useStore();
  const toast = useToast();
  return async (source: DataSource) => {
    try {
      const read: TemplateFromCertificate = await api.templateFromCertificate(source);
      const name = read.template.name.trim() || "Certificate template";
      saveTemplates([{ ...read.template, name }]);
      toast.success(`Saved the template “${name}”.`);
      if (read.notes.length) toast.info(read.notes.join(" "));
    } catch (err) {
      toast.error(errorMessage(err));
    }
  };
}

export const TemplateFromCertificateButton: React.FC<{ pem: string }> = ({ pem }) => {
  const save = useSaveFromCertificate();
  if (!isDesktop()) return null;
  return (
    <Button icon={LayoutTemplate} onClick={() => void save({ text: pem })} data-testid="cert-template">
      Save as issuance template
    </Button>
  );
};

const ManageTemplates: React.FC<{ onClose: () => void }> = ({ onClose }) => {
  const { templates, saveTemplates, deleteTemplate } = useStore();
  const toast = useToast();
  const confirm = useConfirm();
  const fromCertificate = useSaveFromCertificate();
  const importFile = async () => {
    try {
      const path = await pickFile("Import issuance templates", [JSON_FILTER]);
      if (!path) return;
      const read = parseTemplatesFile(await api.readTextFile(path), uid);
      if (read.some((r) => templates.some((t) => t.name.toLowerCase() === r.name.toLowerCase()))) {
        const ok = await confirm({ title: "Replace templates?", message: "Some templates in the file have the names of saved ones, which will be replaced.", confirmLabel: "Replace" });
        if (ok !== true) return;
      }
      saveTemplates(read);
      toast.success(`Imported ${read.length} template${read.length === 1 ? "" : "s"}.`);
    } catch (err) {
      toast.error(errorMessage(err));
    }
  };
  const exportFile = async () => {
    try {
      const path = await pickSavePath("Export issuance templates", "issuance-templates.json", [JSON_FILTER]);
      if (!path) return;
      await api.writeTextFile(path, templatesFile(templates));
      toast.success(`Exported ${templates.length} template${templates.length === 1 ? "" : "s"} to ${path}`);
    } catch (err) {
      toast.error(errorMessage(err));
    }
  };
  return (
    <Modal open onClose={onClose} icon={LayoutTemplate} size="lg" title="Issuance templates" description="Settings for issuing certificates, without names or keys. Kept on this computer." testId="templates-dialog" footer={<Button onClick={onClose}>Close</Button>}>
      <div className="space-y-3">
        <div className="flex flex-wrap gap-2">
          <Button size="sm" icon={Upload} onClick={() => void importFile()} data-testid="templates-import">
            Import…
          </Button>
          <Button size="sm" icon={Download} onClick={() => void exportFile()} disabled={!templates.length} data-testid="templates-export">
            Export all…
          </Button>
          <Button
            size="sm"
            icon={FileBadge}
            data-testid="templates-from-certificate"
            onClick={async () => {
              const path = await pickFile("Choose a certificate to copy settings from", [FILTERS.certificates]).catch(() => null);
              if (path) await fromCertificate({ path });
            }}
          >
            From a certificate…
          </Button>
        </div>
        {templates.length === 0 ? (
          <p className="text-[13px] text-faint">No templates yet. Fill in an issuance form and choose Save as template, or copy the settings of a certificate.</p>
        ) : (
          <ul className="rounded-card border border-line divide-y divide-line" data-testid="templates-list">
            {templates.map((t) => (
              <li key={t.id} className="flex items-center gap-3 px-3.5 py-2.5">
                <div className="min-w-0 flex-1">
                  <p className="text-[13px] font-semibold text-ink truncate">{t.name}</p>
                  <p className="text-[12px] text-faint truncate">{describe(t)}</p>
                </div>
                <IconButton
                  icon={Trash2}
                  tone="danger"
                  label={`Delete template ${t.name}`}
                  data-testid={`template-delete-${t.name}`}
                  onClick={async () => {
                    if ((await confirm({ title: `Delete “${t.name}”?`, message: "The template is removed. Certificates issued with it are not affected.", confirmLabel: "Delete", danger: true })) === true) deleteTemplate(t.id);
                  }}
                />
              </li>
            ))}
          </ul>
        )}
      </div>
    </Modal>
  );
};

/** The template controls of an issuance form: apply one, save the form as one, manage them. */
export const TemplateBar: React.FC<{ capture: () => Omit<IssuanceTemplate, "id" | "name">; apply: (t: IssuanceTemplate) => void }> = ({ capture, apply }) => {
  const { templates, saveTemplates } = useStore();
  const toast = useToast();
  const confirm = useConfirm();
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");
  const [applied, setApplied] = useState("");
  const [managing, setManaging] = useState(false);
  const save = async () => {
    const wanted = name.trim();
    if (!wanted) return;
    if (templates.some((t) => t.name.toLowerCase() === wanted.toLowerCase()) && (await confirm({ title: `Replace “${wanted}”?`, message: "A template with this name exists.", confirmLabel: "Replace" })) !== true) return;
    saveTemplates([{ ...capture(), name: wanted }]);
    toast.success(`Saved the template “${wanted}”.`);
    setNaming(false);
    setName("");
  };
  return (
    <div className="rounded-card border border-line bg-surface-2 p-3 space-y-2" data-testid="template-bar">
      <div className="flex flex-wrap items-end gap-2">
        <div className="flex-1 min-w-[12rem]">
          <Select
            label="Template"
            value={templates.some((t) => t.id === applied) ? applied : ""}
            onChange={(e) => {
              const t = templates.find((x) => x.id === e.target.value);
              setApplied(e.target.value);
              if (t) apply(t);
            }}
            disabled={!templates.length}
            data-testid="template-select"
          >
            <option value="">{templates.length ? "Fill the form from a template…" : "No templates saved yet"}</option>
            {templates.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </Select>
        </div>
        {/* One group, so a narrow column moves both buttons below the list together. */}
        <div className="flex shrink-0 gap-2">
          <Button icon={Save} onClick={() => setNaming((v) => !v)} data-testid="template-save">
            Save as template
          </Button>
          <Button variant="ghost" onClick={() => setManaging(true)} data-testid="template-manage">
            Manage…
          </Button>
        </div>
      </div>
      {naming && (
        <div className="flex gap-2">
          <div className="flex-1">
            <TextInput
              aria-label="Template name"
              placeholder="Template name"
              value={name}
              autoFocus
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => {
                // Inside the key pair form, Enter must not also submit it.
                if (e.key === "Enter") {
                  e.preventDefault();
                  void save();
                }
              }}
              data-testid="template-name"
            />
          </div>
          <Button variant="primary" onClick={() => void save()} disabled={!name.trim()} data-testid="template-name-ok">
            Save
          </Button>
        </div>
      )}
      {managing && <ManageTemplates onClose={() => setManaging(false)} />}
    </div>
  );
};
