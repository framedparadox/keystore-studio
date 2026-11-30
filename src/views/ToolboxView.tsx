import React from "react";
import { AppWindow, Braces, Briefcase, ChevronLeft, ClipboardCheck, FileArchive, FileDigit, Globe, Landmark, Link2, ListTree, Package } from "lucide-react";
import { useStore } from "../state/store";
import { TOOLBOX_GROUPS, TOOLBOX_TOOLS, type ToolboxId } from "../lib/toolbox";
import { Card, Page, PageHeader, SectionLabel } from "../components/ui";
import { MatchTool } from "./toolbox/MatchTool";
import { Asn1Tool } from "./toolbox/Asn1Tool";
import { ContainerTool } from "./toolbox/ContainerTool";
import { LintTool } from "./toolbox/LintTool";
import { JarVerifyTool } from "./toolbox/JarVerifyTool";
import { JwtDebuggerTool } from "./toolbox/JwtDebuggerTool";
import { FilesTool } from "./toolbox/FilesTool";
import { DnsTool } from "./toolbox/DnsTool";
import { AppVerifyTool } from "./toolbox/AppVerifyTool";
import { StoresTool } from "./toolbox/StoresTool";

const TOOLS: Record<ToolboxId, { Panel: React.FC; icon: React.ElementType }> = {
  jwt: { Panel: JwtDebuggerTool, icon: Braces },
  match: { Panel: MatchTool, icon: Link2 },
  asn1: { Panel: Asn1Tool, icon: ListTree },
  container: { Panel: ContainerTool, icon: Package },
  lint: { Panel: LintTool, icon: ClipboardCheck },
  jar: { Panel: JarVerifyTool, icon: FileArchive },
  apps: { Panel: AppVerifyTool, icon: AppWindow },
  files: { Panel: FilesTool, icon: FileDigit },
  stores: { Panel: StoresTool, icon: Landmark },
  dns: { Panel: DnsTool, icon: Globe },
};

const Dashboard: React.FC = () => {
  const { openToolbox } = useStore();
  return (
    <Page data-testid="toolbox-page">
      <PageHeader icon={Briefcase} title="Toolbox" description="Inspect and check keys, certificates, tokens and files. Everything here works offline and changes nothing you open." />
      <div className="space-y-6" data-testid="toolbox-dashboard">
        {TOOLBOX_GROUPS.map((group) => (
          <section key={group} aria-label={group}>
            <SectionLabel>{group}</SectionLabel>
            <ul className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {TOOLBOX_TOOLS.filter((t) => t.group === group).map((t) => {
                const Icon = TOOLS[t.id].icon;
                return (
                  <li key={t.id} className="flex">
                    <button
                      type="button"
                      onClick={() => openToolbox(t.id)}
                      data-testid={`toolbox-tile-${t.id}`}
                      className="w-full flex items-start gap-3 text-left bg-surface border border-line rounded-card shadow-card p-5 cursor-pointer transition hover:border-line-strong hover:shadow-pop"
                    >
                      <span className="w-9 h-9 rounded-card bg-brand-tint text-brand flex items-center justify-center shrink-0">
                        <Icon className="w-[18px] h-[18px]" aria-hidden />
                      </span>
                      <span className="min-w-0">
                        <span className="block text-[14px] font-semibold text-ink">{t.title}</span>
                        <span className="block text-[13px] text-faint mt-0.5">{t.short}</span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </section>
        ))}
      </div>
    </Page>
  );
};

export const ToolboxView: React.FC = () => {
  const { toolboxTool, openToolbox } = useStore();
  const info = TOOLBOX_TOOLS.find((t) => t.id === toolboxTool);
  if (!info) return <Dashboard />;
  const { Panel, icon } = TOOLS[info.id];
  return (
    <Page data-testid="toolbox-page">
      <PageHeader
        eyebrow={
          <button type="button" onClick={() => openToolbox(null)} className="inline-flex items-center gap-1 text-brand font-medium hover:underline cursor-pointer" data-testid="toolbox-back">
            <ChevronLeft className="w-3.5 h-3.5" /> All tools
          </button>
        }
        icon={icon}
        title={info.title}
        description={info.short}
      />
      <Card className="p-6" data-testid={`toolbox-tool-${info.id}`}>
        {/* Keyed so switching tools starts from a clean form. */}
        <Panel key={info.id} />
      </Card>
    </Page>
  );
};
