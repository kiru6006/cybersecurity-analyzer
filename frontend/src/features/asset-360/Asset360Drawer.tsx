import { ArrowUpRight, GitBranch, Globe, Server, ShieldCheck, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { Asset360Record } from "@/lib/api";
import { useModalFocus } from "@/lib/useModalFocus";
import { formatSlug } from "@/lib/utils";

interface Asset360DrawerProps {
  asset: Asset360Record | null;
  onClose: () => void;
  onSelectFinding: (findingId: string) => void;
}

export function Asset360Drawer({ asset, onClose, onSelectFinding }: Asset360DrawerProps) {
  const dialogRef = useModalFocus<HTMLElement>(Boolean(asset), onClose);

  if (!asset) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="asset-360-title"
    >
      <aside
        ref={dialogRef}
        tabIndex={-1}
        className="flex h-full w-full max-w-3xl flex-col overflow-y-auto overscroll-contain border-l border-zinc-800 bg-zinc-950 p-4 sm:p-6"
      >
        <div className="flex items-start justify-between gap-4 border-b border-zinc-800 pb-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-zinc-400">{asset.id}</span>
              <Badge variant={asset.max_risk_score >= 90 ? "critical" : asset.max_risk_score >= 75 ? "high" : "default"}>
                Max Risk {asset.max_risk_score}/100
              </Badge>
              <Badge variant={asset.internet_exposed ? "critical" : "outline"}>
                {asset.internet_exposed ? "Internet Exposed" : "Internal"}
              </Badge>
              <Badge variant="outline">{formatSlug(asset.criticality_tier)}</Badge>
            </div>
            <h2 id="asset-360-title" className="mt-2 flex items-center gap-2 text-lg font-semibold text-zinc-100">
              <Server className="h-4 w-4 text-emerald-400" />
              {asset.name}
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Service: <strong className="text-zinc-200">{asset.business_service}</strong> · BU: {asset.business_unit_name}
            </p>
          </div>
          <Button variant="ghost" size="sm" onClick={onClose} aria-label="Close Asset 360 drawer">
            <X className="h-4 w-4" />
          </Button>
        </div>

        {/* Deterministic Ownership Resolution */}
        <section className="mt-5 grid gap-3 sm:grid-cols-2">
          <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3 text-xs">
            <h3 className="font-semibold uppercase tracking-wider text-zinc-400">
              Graph-Resolved Ownership
            </h3>
            <div className="mt-2 space-y-1.5">
              <div className="flex justify-between">
                <span className="text-zinc-400">Responsible Team:</span>
                {asset.owner_team_name ? (
                  <span className="font-semibold text-emerald-300">{asset.owner_team_name}</span>
                ) : (
                  <Badge variant="critical">UNOWNED</Badge>
                )}
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-zinc-400">Provenance:</span>
                <span className="font-mono text-zinc-300">{asset.owner_resolution_source}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-zinc-400">Data Class:</span>
                <span className="font-mono text-zinc-200">{asset.data_classification}</span>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3 text-xs">
            <h3 className="flex items-center gap-1.5 font-semibold uppercase tracking-wider text-zinc-400">
              <Globe className="h-3.5 w-3.5 text-sky-400" /> Blast Radius Services ({asset.subgraph.blast_radius_services.length})
            </h3>
            <ul className="mt-2 space-y-1 text-zinc-200">
              {asset.subgraph.blast_radius_services.length > 0 ? (
                asset.subgraph.blast_radius_services.map((svc) => (
                  <li key={svc} className="font-medium">
                    • {svc}
                  </li>
                ))
              ) : (
                <li className="text-zinc-400">Contained to local service scope</li>
              )}
            </ul>
          </div>
        </section>

        {/* Subgraph Owner & Dependency Paths */}
        <section className="mt-5 rounded-lg border border-zinc-800 bg-zinc-900/50 p-3 text-xs">
          <h3 className="flex items-center gap-1.5 font-semibold uppercase tracking-wider text-zinc-400">
            <GitBranch className="h-3.5 w-3.5 text-emerald-400" /> Multi-Hop Graph Traversal ({asset.subgraph.nodes.length} nodes · {asset.subgraph.edges.length} edges)
          </h3>
          <div className="mt-2 space-y-1 font-mono text-zinc-300">
            {asset.subgraph.owner_paths.length > 0 ? (
              asset.subgraph.owner_paths.map((p) => <div key={p}>{p}</div>)
            ) : (
              <div className="text-rose-300">No OWNED_BY edge found — escalated to Unowned Queue (4h SLA)</div>
            )}
          </div>
        </section>

        {/* Linked Findings (1-click traversal into Finding 360°) */}
        <section className="mt-5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Linked Security Findings ({asset.findings.length})
          </h3>
          <div className="mt-2 space-y-2">
            {asset.findings.map((f) => (
              <button
                type="button"
                key={f.id}
                onClick={() => onSelectFinding(f.id)}
                className="flex min-h-11 w-full cursor-pointer items-center justify-between gap-3 rounded-lg border border-zinc-800 bg-zinc-900 p-3 text-left text-xs transition-colors hover:border-emerald-700/70 hover:bg-zinc-800/70 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <Badge variant={f.business_impact}>{f.risk_score}</Badge>
                    <span className="font-medium text-zinc-100">{f.title}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-zinc-400">
                    {f.id} · {formatSlug(f.primary_domain)} · {formatSlug(f.issue_type)} · Stage: {formatSlug(f.lifecycle_stage)}
                  </div>
                </div>
                <ArrowUpRight className="h-4 w-4 shrink-0 text-emerald-400" />
              </button>
            ))}
          </div>
        </section>

        {/* Mapped Regulatory & Security Controls */}
        {asset.compliance_controls.length > 0 && (
          <section className="mt-5">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Affected Compliance Controls
            </h3>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {asset.compliance_controls.map((ctrl) => (
                <Badge key={ctrl} variant="outline" className="font-mono">
                  {ctrl}
                </Badge>
              ))}
            </div>
          </section>
        )}
      </aside>
    </div>
  );
}
