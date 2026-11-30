import React from "react";
import { Plus, Trash2 } from "lucide-react";
import { issueFormCount, type IssueForm } from "../lib/issuance";
import { Badge, Button, Checkbox, IconButton, TextArea, TextInput } from "./ui";

/** The optional certificate extensions, folded away until wanted. Shared by both issuance forms. */
export const IssueExtensionsFields: React.FC<{ value: IssueForm; onChange: (v: IssueForm) => void; isCa: boolean }> = ({ value, onChange, isCa }) => {
  const set = (patch: Partial<IssueForm>) => onChange({ ...value, ...patch });
  const setCustom = (index: number, patch: Partial<IssueForm["custom"][number]>) => set({ custom: value.custom.map((c, i) => (i === index ? { ...c, ...patch } : c)) });
  const count = issueFormCount(value, isCa);
  return (
    <details className="rounded-card border border-line" data-testid="ext-section">
      <summary className="cursor-pointer px-3.5 py-2.5 text-[13px] font-medium text-ink flex items-center gap-2" data-testid="ext-toggle">
        More extensions {count > 0 && <Badge tone="brand">{count}</Badge>}
      </summary>
      <div className="px-3.5 pb-3.5 space-y-3">
        <TextArea
          label="Other alternative names, one per line"
          mono
          rows={2}
          value={value.otherNames}
          onChange={(e) => set({ otherNames: e.target.value })}
          placeholder={"upn:user@example.com\ndirName:CN=Device 7, O=Example, C=US\notherName:1.2.3.4;UTF8:value"}
          data-testid="ext-names"
        />
        {isCa && (
          <>
            <TextArea
              label="Name constraints: permitted, one per line"
              mono
              rows={2}
              value={value.permitted}
              onChange={(e) => set({ permitted: e.target.value })}
              placeholder={"DNS:corp.example\nIP:10.0.0.0/8\nemail:corp.example"}
              data-testid="ext-permitted"
            />
            <TextArea
              label="Name constraints: excluded, one per line"
              mono
              rows={2}
              value={value.excluded}
              onChange={(e) => set({ excluded: e.target.value })}
              placeholder="DNS:secret.corp.example"
              hint="Types: DNS, IP (with prefix), email, URI and dirName. Written as a critical extension."
              data-testid="ext-excluded"
            />
          </>
        )}
        <TextArea
          label="Certificate policies, one per line"
          mono
          rows={2}
          value={value.policies}
          onChange={(e) => set({ policies: e.target.value })}
          placeholder="1.3.6.1.4.1.99999.1 https://pki.example/cps"
          hint="A policy OID (or anyPolicy), optionally followed by a CPS URL."
          data-testid="ext-policies"
        />
        {!isCa && (
          <Checkbox
            checked={value.mustStaple}
            onChange={(mustStaple) => set({ mustStaple })}
            label="Require OCSP stapling (must-staple)"
            hint="Clients that honour it reject the certificate unless the server staples a fresh OCSP response."
            testId="ext-must-staple"
          />
        )}
        <div className="space-y-2">
          <span className="label !mb-0 block">Custom extensions</span>
          {value.custom.map((c, i) => (
            <div key={i} className="rounded-control border border-line p-2.5 space-y-2">
              <div className="flex items-center gap-2">
                <div className="flex-1">
                  <TextInput aria-label={`Custom extension ${i + 1} OID`} value={c.oid} onChange={(e) => setCustom(i, { oid: e.target.value })} placeholder="OID, e.g. 1.3.6.1.4.1.99999.2" className="font-mono !text-[12px]" data-testid={`ext-custom-oid-${i}`} />
                </div>
                <IconButton icon={Trash2} tone="danger" label={`Remove custom extension ${i + 1}`} onClick={() => set({ custom: value.custom.filter((_, n) => n !== i) })} data-testid={`ext-custom-remove-${i}`} />
              </div>
              <TextInput aria-label={`Custom extension ${i + 1} value`} value={c.der_hex} onChange={(e) => setCustom(i, { der_hex: e.target.value })} placeholder="DER value as hex, e.g. 0c 02 68 69" className="font-mono !text-[12px]" data-testid={`ext-custom-der-${i}`} />
              <Checkbox checked={c.critical} onChange={(critical) => setCustom(i, { critical })} label="Critical" testId={`ext-custom-critical-${i}`} />
            </div>
          ))}
          <Button size="sm" icon={Plus} onClick={() => set({ custom: [...value.custom, { oid: "", critical: false, der_hex: "" }] })} data-testid="ext-custom-add">
            Add custom extension
          </Button>
        </div>
      </div>
    </details>
  );
};
