import { useState } from "react";
import { Compass, Search, Wrench } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type { TaxonomyEnginePayload } from "@/lib/api";
import { formatSlug } from "@/lib/utils";

interface TaxonomyEngineViewProps {
  engine: TaxonomyEnginePayload | null;
  onSearch: (q: string) => void;
  onPivotToDomain: (domain: string) => void;
}

export function TaxonomyEngineView({ engine, onSearch, onPivotToDomain }: TaxonomyEngineViewProps) {
  const [query, setQuery] = useState("");

  if (!engine) return null;
  const sm = engine.scope_metrics;

  const submitSearch = (val: string) => {
    setQuery(val);
    onSearch(val);
  };

  return (
    <div className="mt-5 space-y-5">
      {/* Consolidated Scope Strip (cyber-new.md Part I: 9 / 20 / 117 / 18 / 24 / 35) */}
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-6">
        <Card>
          <p className="text-xs text-zinc-400">Source Infographics</p>
          <p className="mt-1 text-2xl font-bold text-zinc-100">{sm.source_infographics_consolidated}</p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">L1 Cyber Modules</p>
          <p className="mt-1 text-2xl font-bold text-emerald-400">{sm.application_modules_l1}</p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">L2 Submodules</p>
          <p className="mt-1 text-2xl font-bold text-sky-400">{sm.submodules_l2}</p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">L3 Capabilities</p>
          <p className="mt-1 text-2xl font-bold text-emerald-400">{sm.common_intelligence_capabilities_l3}</p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">L4 Issue Patterns</p>
          <p className="mt-1 text-2xl font-bold text-amber-400">{sm.operational_problem_solution_patterns_l4}</p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">L5 Tool Registry</p>
          <p className="mt-1 text-2xl font-bold text-zinc-100">{sm.tool_registry_entries_l5}</p>
        </Card>
      </section>

      {/* Instant Taxonomy Search Bar */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <Compass className="h-4 w-4 text-emerald-400" />
            Central Cybersecurity Taxonomy Engine (`cyber-new.md` L1–L5)
          </div>
          <div className="flex w-full max-w-md items-center gap-2">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-zinc-400" />
              <input
                type="search"
                aria-label="Search modules, submodules, threats, or security tools"
                placeholder="Search 117 submodules, 24 issue patterns, or 35 tools…"
                value={query}
                onChange={(e) => submitSearch(e.target.value)}
                className="w-full rounded-md border border-zinc-700 bg-zinc-950 py-1.5 pr-3 pl-8 text-xs text-zinc-100"
              />
            </div>
            {query && (
              <Button variant="ghost" size="sm" onClick={() => submitSearch("")}>
                Clear
              </Button>
            )}
          </div>
        </div>
      </Card>

      {/* 20 L1 Modules x 117 L2 Submodules with Live Tenant Cross-Links */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {engine.modules.map((mod) => (
          <Card key={mod.domain} className="flex flex-col justify-between">
            <div>
              <div className="flex items-start justify-between gap-2">
                <h3 className="text-sm font-semibold text-zinc-100">{mod.label}</h3>
                {mod.open_findings_count > 0 ? (
                  <Badge variant="critical">{mod.open_findings_count} open</Badge>
                ) : (
                  <Badge variant="outline">0 open</Badge>
                )}
              </div>
              <ul className="mt-2.5 space-y-1 text-xs text-zinc-300">
                {mod.submodules.map((sub) => (
                  <li key={sub} className="truncate">
                    • {sub}
                  </li>
                ))}
              </ul>
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-zinc-800 pt-2.5 text-[11px] text-zinc-400">
              <span>
                Playbooks: {mod.playbooks_count} · Controls: {mod.controls_count}
              </span>
              <Button variant="secondary" size="sm" onClick={() => onPivotToDomain(mod.domain)}>
                Pivot Queue
              </Button>
            </div>
          </Card>
        ))}
      </section>

      {/* 24 Operational Problem -> Detection -> Owner -> Solution Matrix */}
      <Card>
        <h2 className="border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
          L4 Operational Problem → Detection → Owner → Solution Matrix ({engine.operational_patterns_l4.length})
        </h2>
        <div tabIndex={0} aria-label="Scrollable taxonomy mapping table" className="mt-2 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 text-zinc-400">
              <tr>
                <th className="py-2 pr-3">Domain</th>
                <th className="py-2 pr-3">Problem</th>
                <th className="py-2 pr-3">Detection Source</th>
                <th className="py-2 pr-3">Responsible Owner</th>
                <th className="py-2">Safest Solution</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {engine.operational_patterns_l4.map((pat) => (
                <tr key={`${pat.category}-${pat.problem}`}>
                  <td className="py-2 pr-3">
                    <Badge variant="outline">{formatSlug(pat.category)}</Badge>
                  </td>
                  <td className="py-2 pr-3 font-medium text-zinc-100">{pat.problem}</td>
                  <td className="py-2 pr-3 text-zinc-300">{pat.detection}</td>
                  <td className="py-2 pr-3 text-emerald-300">{pat.owner}</td>
                  <td className="py-2 text-zinc-200">{pat.solution}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* L5 Master Security Tools & L3 Common Capabilities */}
      <Card>
        <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
          <Wrench className="h-4 w-4 text-sky-400" />
          L5 Security Tool Registry ({engine.tools_l5.length}) & L3 Common Intelligence Capabilities ({engine.capabilities_l3.length})
        </h2>
        <div className="mt-3 flex flex-wrap gap-1.5">
          {engine.tools_l5.map((t) => (
            <Badge key={t} variant="outline" className="font-mono text-sky-300">
              {t}
            </Badge>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-1.5 border-t border-zinc-800 pt-3">
          {engine.capabilities_l3.map((cap) => (
            <Badge key={cap} variant="default">
              {cap}
            </Badge>
          ))}
        </div>
      </Card>
    </div>
  );
}
