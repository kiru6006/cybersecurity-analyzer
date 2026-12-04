import { useMemo, useState } from "react";
import { Flame, Network } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import type { GraphNodeRecord, GraphOverviewPayload } from "@/lib/api";

interface KnowledgeGraphViewProps {
  overview: GraphOverviewPayload | null;
  onOpenFinding: (findingId: string) => void;
  onOpenAsset: (assetId: string) => void;
}

const COLUMNS = ["finding", "asset", "service", "team"] as const;
const COLUMN_X: Record<string, number> = {
  finding: 130,
  asset: 410,
  service: 690,
  team: 960,
};
const COLUMN_TITLES: Record<string, string> = {
  finding: "Active Findings",
  asset: "Affected Assets",
  service: "Business Services",
  team: "Responsible Teams",
};

const NODE_FILL: Record<string, string> = {
  finding: "#4c0519",
  asset: "#1e293b",
  service: "#0c4a6e",
  team: "#064e3b",
};
const NODE_STROKE: Record<string, string> = {
  finding: "#f43f5e",
  asset: "#94a3b8",
  service: "#38bdf8",
  team: "#10b981",
};

export function KnowledgeGraphView({ overview, onOpenFinding, onOpenAsset }: KnowledgeGraphViewProps) {
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);

  // shortcut: deterministic layered SVG layout for <=500 visible nodes; upgrade to WebGL/Cytoscape canvas at >500 simultaneous nodes
  const positioned = useMemo(() => {
    if (!overview) return { coords: new Map<string, { x: number; y: number; node: GraphNodeRecord }>(), height: 420 };
    const grouped: Record<string, GraphNodeRecord[]> = { finding: [], asset: [], service: [], team: [] };
    for (const n of overview.nodes) {
      const bucket = grouped[n.node_type] ?? grouped.asset;
      bucket.push(n);
    }
    const maxRows = Math.max(1, ...Object.values(grouped).map((arr) => arr.length));
    const height = Math.max(400, maxRows * 78 + 70);
    const coords = new Map<string, { x: number; y: number; node: GraphNodeRecord }>();

    for (const col of COLUMNS) {
      const list = grouped[col];
      list.forEach((node, idx) => {
        coords.set(node.id, {
          x: COLUMN_X[col],
          y: 72 + idx * 74,
          node,
        });
      });
    }
    return { coords, height };
  }, [overview]);

  if (!overview) return null;

  const handleNodeActivate = (node: GraphNodeRecord) => {
    if (node.node_type === "finding" && node.ref_id) {
      onOpenFinding(node.ref_id);
    } else if (node.node_type === "asset" && node.ref_id) {
      onOpenAsset(node.ref_id);
    }
  };

  return (
    <div className="mt-5 space-y-5">
      {/* Executive Weak-Link Choke-Point Cards (cyber-brd Layer 4) */}
      <section aria-label="Weak-link choke-point analysis">
        <h2 className="mb-2.5 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
          <Flame className="h-4 w-4 text-amber-400" />
          Weak-Link Choke-Point Intelligence (Highest Path Collapse ROI)
        </h2>
        <div className="grid gap-3 sm:grid-cols-3">
          {overview.weak_links.slice(0, 3).map((wl) => (
            <Card
              key={wl.asset_id}
              onClick={() => onOpenAsset(wl.asset_id)}
              className="cursor-pointer transition-colors hover:border-emerald-700/70 hover:bg-zinc-900"
            >
              <div className="flex items-center justify-between gap-2">
                <Badge variant={wl.max_risk_score >= 90 ? "critical" : "high"}>
                  Risk {wl.max_risk_score}
                </Badge>
                <Badge variant="verified">Collapses {wl.collapsed_attack_paths} path(s)</Badge>
              </div>
              <p className="mt-2 text-sm font-semibold text-zinc-100">{wl.asset_name}</p>
              <p className="mt-1 text-xs text-zinc-400">
                Impacts: <span className="text-zinc-200">{wl.impacted_services.join(", ")}</span>
              </p>
            </Card>
          ))}
        </div>
      </section>

      {/* Interactive Layered SVG Ownership-Evidence Graph */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Network className="h-4 w-4 text-emerald-400" />
              Cyber Ownership–Evidence Knowledge Graph ({overview.nodes.length} nodes · {overview.edges.length} edges)
            </h2>
            <p className="text-xs text-zinc-400">
              Click any Finding or Asset node to open its 360° operational drawer; hover any node to highlight connected blast-radius edges.
            </p>
          </div>
        </div>

        <div tabIndex={0} aria-label="Scrollable ownership graph" className="mt-3 overflow-x-auto">
          <svg
            viewBox={`0 0 1100 ${positioned.height}`}
            className="w-full min-w-[900px] select-none rounded-md bg-zinc-950/80"
            role="img"
            aria-label="Enterprise Ownership and Blast Radius Knowledge Graph"
          >
            {COLUMNS.map((col) => (
              <text
                key={col}
                x={COLUMN_X[col]}
                y={28}
                textAnchor="middle"
                className="fill-zinc-400 text-[11px] font-semibold uppercase tracking-wider"
              >
                {COLUMN_TITLES[col]}
              </text>
            ))}

            {/* Directed Provenance Edges */}
            {overview.edges.map((edge) => {
              const src = positioned.coords.get(edge.source_id);
              const dst = positioned.coords.get(edge.target_id);
              if (!src || !dst) return null;
              const active =
                hoveredNodeId === null || hoveredNodeId === edge.source_id || hoveredNodeId === edge.target_id;
              const midX = (src.x + dst.x) / 2;
              const midY = (src.y + dst.y) / 2;
              return (
                <g key={edge.id} opacity={active ? 0.92 : 0.16}>
                  <path
                    d={`M ${src.x + 95} ${src.y} C ${midX} ${src.y}, ${midX} ${dst.y}, ${dst.x - 95} ${dst.y}`}
                    fill="none"
                    stroke={edge.edge_type === "OWNED_BY" ? "#10b981" : "#64748b"}
                    strokeWidth={active && hoveredNodeId ? 2.2 : 1.4}
                  />
                  {hoveredNodeId && active && (
                    <text x={midX} y={midY - 5} textAnchor="middle" className="fill-emerald-300 font-mono text-[9px]">
                      {edge.edge_type} ({edge.provenance_source})
                    </text>
                  )}
                </g>
              );
            })}

            {/* Interactive Graph Nodes */}
            {Array.from(positioned.coords.values()).map(({ x, y, node }) => {
              const clickable = node.node_type === "finding" || node.node_type === "asset";
              return (
                <g
                  key={node.id}
                  transform={`translate(${x - 95}, ${y - 22})`}
                  onMouseEnter={() => setHoveredNodeId(node.id)}
                  onMouseLeave={() => setHoveredNodeId(null)}
                  onClick={() => handleNodeActivate(node)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      handleNodeActivate(node);
                    }
                  }}
                  role={clickable ? "button" : undefined}
                  tabIndex={clickable ? 0 : undefined}
                  className={clickable ? "cursor-pointer" : "cursor-default"}
                >
                  <rect
                    width={190}
                    height={44}
                    rx={8}
                    fill={NODE_FILL[node.node_type] ?? "#1e293b"}
                    stroke={NODE_STROKE[node.node_type] ?? "#64748b"}
                    strokeWidth={hoveredNodeId === node.id ? 2.2 : 1.2}
                  />
                  <text x={10} y={18} className="fill-zinc-100 text-[11px] font-semibold">
                    {node.label.length > 26 ? `${node.label.slice(0, 25)}…` : node.label}
                  </text>
                  <text x={10} y={33} className="fill-zinc-400 font-mono text-[9px]">
                    {node.node_type.toUpperCase()} · {node.criticality}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </Card>
    </div>
  );
}
