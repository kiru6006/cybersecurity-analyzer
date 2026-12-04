import { AlertOctagon, EyeOff, Play, Radar } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type { ScanCentrePayload } from "@/lib/api";
import { formatSlug } from "@/lib/utils";

interface ScanCentreViewProps {
  centre: ScanCentrePayload | null;
  canIngest: boolean;
  ingestStatus: string | null;
  onSimulateIngest: (kind: "trivy_blindspot" | "wazuh_alert" | "prowler_dlq") => void;
  onOpenAsset: (assetId: string) => void;
}

export function ScanCentreView({
  centre,
  canIngest,
  ingestStatus,
  onSimulateIngest,
  onOpenAsset,
}: ScanCentreViewProps) {
  if (!centre) return null;

  return (
    <div className="mt-5 space-y-5">
      {/* Scan Coverage & Blind-Spot Strip */}
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Card>
          <p className="text-xs text-zinc-400">Scan Coverage</p>
          <p className="mt-1 text-2xl font-bold text-emerald-400">{centre.scan_coverage_pct}%</p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">Assessed Assets</p>
          <p className="mt-1 text-2xl font-bold text-zinc-100">
            {centre.scanned_assets_count} / {centre.total_eligible_assets}
          </p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">Unscanned Blind Spots</p>
          <p
            className={`mt-1 text-2xl font-bold ${
              centre.unscanned_blind_spots_count > 0 ? "text-rose-400" : "text-emerald-400"
            }`}
          >
            {centre.unscanned_blind_spots_count}
          </p>
        </Card>
        <Card>
          <p className="text-xs text-zinc-400">DLQ Sync Errors</p>
          <p className="mt-1 text-2xl font-bold text-amber-400">{centre.dlq_errors.length}</p>
        </Card>
      </section>

      {ingestStatus && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-md border border-emerald-700/70 bg-emerald-950/40 px-3.5 py-2 text-xs text-emerald-200"
        >
          {ingestStatus}
        </div>
      )}

      {/* Live OCSF Ingestion & Deduplication Simulator */}
      {canIngest && (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                <Play className="h-4 w-4 text-emerald-400" />
                Live OCSF Normaliser & Deduplication Pipeline (DOC-09)
              </h2>
              <p className="text-xs text-zinc-400">
                Test real-time scanner ingestion, SHA-256 fingerprint deduplication, and DLQ schema isolation.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="primary" size="sm" onClick={() => onSimulateIngest("trivy_blindspot")}>
                Ingest Trivy SCA on Blind-Spot Asset
              </Button>
              <Button variant="secondary" size="sm" onClick={() => onSimulateIngest("wazuh_alert")}>
                Ingest Wazuh XDR Alert
              </Button>
              <Button variant="danger" size="sm" onClick={() => onSimulateIngest("prowler_dlq")}>
                Simulate Malformed Payload → DLQ
              </Button>
            </div>
          </div>
        </Card>
      )}

      {/* Registered Scanner Connectors */}
      <Card>
        <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
          <Radar className="h-4 w-4 text-emerald-400" />
          Registered Scanner & Telemetry Connectors ({centre.connectors.length})
        </h2>
        <div tabIndex={0} aria-label="Scrollable connector status table" className="mt-2 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 text-zinc-400">
              <tr>
                <th className="py-2.5 pr-3">Connector</th>
                <th className="py-2.5 pr-3">Mode</th>
                <th className="py-2.5 pr-3">Scan Category</th>
                <th className="py-2.5 pr-3">OCSF Class</th>
                <th className="py-2.5 pr-3">Status</th>
                <th className="py-2.5 pr-3">Ingested</th>
                <th className="py-2.5 pr-3">Deduped</th>
                <th className="py-2.5">DLQ Errors</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {centre.connectors.map((c) => (
                <tr key={c.id}>
                  <td className="py-3 pr-3 font-medium text-zinc-100">{c.display_name}</td>
                  <td className="py-3 pr-3 font-mono text-zinc-300">{c.mode}</td>
                  <td className="py-3 pr-3">
                    <Badge variant="outline">{formatSlug(c.scan_category)}</Badge>
                  </td>
                  <td className="py-3 pr-3 font-mono text-sky-300">{c.ocsf_class_uid}</td>
                  <td className="py-3 pr-3">
                    <Badge variant={c.status === "HEALTHY" ? "verified" : "high"}>{c.status}</Badge>
                  </td>
                  <td className="py-3 pr-3 font-mono text-zinc-200">{c.ingested_total}</td>
                  <td className="py-3 pr-3 font-mono text-emerald-300">{c.deduped_total}</td>
                  <td className="py-3 font-mono text-amber-300">{c.error_total}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Explicit Unscanned Blind-Spot Assets (4.md §6) */}
      {centre.blind_spot_assets.length > 0 && (
        <Card className="border-rose-800/60 bg-rose-950/15">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-rose-200">
            <EyeOff className="h-4 w-4 text-rose-400" />
            Explicit Unscanned Blind Spots ({centre.blind_spot_assets.length})
          </h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            Eligible production assets lacking recent scanner telemetry. Click an asset to inspect ownership or ingest a
            Trivy scan above.
          </p>
          <div className="mt-3 grid gap-2 sm:grid-cols-2">
            {centre.blind_spot_assets.map((bs) => (
              <button
                type="button"
                key={bs.asset_id}
                onClick={() => onOpenAsset(bs.asset_id)}
                className="flex min-h-11 cursor-pointer items-center justify-between rounded-md border border-rose-800/50 bg-zinc-900/80 p-3 text-left text-xs hover:border-emerald-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400"
              >
                <div>
                  <div className="font-semibold text-zinc-100">{bs.name}</div>
                  <div className="font-mono text-[11px] text-zinc-400">
                    {bs.asset_id} · {bs.business_service}
                  </div>
                </div>
                <Badge variant="critical">UNSCANNED</Badge>
              </button>
            ))}
          </div>
        </Card>
      )}

      {/* Dead-Letter Queue (DLQ) */}
      {centre.dlq_errors.length > 0 && (
        <Card>
          <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-amber-200">
            <AlertOctagon className="h-4 w-4 text-amber-400" />
            Connector Dead-Letter Queue ({centre.dlq_errors.length})
          </h2>
          <div className="mt-2 space-y-2 text-xs">
            {centre.dlq_errors.map((err) => (
              <div key={err.id} className="rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono">
                <div className="flex flex-wrap justify-between gap-2 text-amber-300">
                  <span>
                    [{err.connector_key.toUpperCase()}] {err.error_reason}
                  </span>
                  <span className="text-zinc-400">sha256:{err.payload_sha256.slice(0, 14)}…</span>
                </div>
                <div className="mt-1 truncate text-zinc-400">{err.raw_excerpt}</div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
