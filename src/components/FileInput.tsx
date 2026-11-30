import React from "react";
import { FileCheck2, FolderOpen } from "lucide-react";
import { FILTERS, pickFile } from "../lib/files";
import { Button, TextArea } from "./ui";

export const FileOrPaste: React.FC<{ label: string; path: string | null; setPath: (p: string | null) => void; text: string; setText: (t: string) => void; placeholder: string; filters: typeof FILTERS[keyof typeof FILTERS][]; rows?: number; testId?: string }> = ({
  label,
  path,
  setPath,
  text,
  setText,
  placeholder,
  filters,
  rows = 7,
  testId,
}) => (
  <div>
    <div className="flex items-center justify-between mb-1.5">
      <span className="label !mb-0">{label}</span>
      <Button
        size="sm"
        icon={FolderOpen}
        data-testid={testId ? `${testId}-file` : undefined}
        onClick={async () => {
          const p = await pickFile(`Select ${label.toLowerCase()}`, filters).catch(() => null);
          if (p) {
            setPath(p);
            setText("");
          }
        }}
      >
        Choose file…
      </Button>
    </div>
    {path ? (
      <div className="flex items-center gap-2 rounded-control border border-line bg-surface-2 px-3 h-9 text-[13px]">
        <span className="font-mono truncate flex-1" title={path}>
          {path}
        </span>
        <button className="text-brand font-medium cursor-pointer" onClick={() => setPath(null)} data-testid={testId ? `${testId}-clear` : undefined}>
          Clear
        </button>
      </div>
    ) : (
      <TextArea mono rows={rows} aria-label={label} placeholder={placeholder} value={text} onChange={(e) => setText(e.target.value)} data-testid={testId} />
    )}
  </div>
);

/**
 * The right-hand result column. The hint shows until there is a result. It sits at the top: the
 * column stretches to the height of the form beside it, and a vertically centred hint ended up
 * below the fold. `children` like `{result && …}` can be `false`, which is not "nothing" to `??`.
 */
export const ResultPane: React.FC<{ children?: React.ReactNode; empty: string }> = ({ children, empty }) => {
  const hasContent = React.Children.toArray(children).length > 0;
  return (
    <div className="lg:col-span-7 bg-surface-2 rounded-card p-5 border border-line min-h-[320px] select-text">
      {hasContent ? (
        children
      ) : (
        <div className="pt-14 pb-8 px-6 flex flex-col items-center text-center" data-testid="result-empty">
          <span className="w-10 h-10 rounded-card border border-line bg-surface shadow-card flex items-center justify-center text-muted mb-3" aria-hidden>
            <FileCheck2 className="w-5 h-5" />
          </span>
          <p className="text-[13px] text-faint max-w-sm">{empty}</p>
        </div>
      )}
    </div>
  );
};
