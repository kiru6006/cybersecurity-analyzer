import { ClockAlert, FileKey2, Scale, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type { CustodyManifestPayload, GovernanceOverviewPayload } from "@/lib/api";

interface GovernanceViewProps {
  governance: GovernanceOverviewPayload | null;
  custodyPack: CustodyManifestPayload | null;
  grcMessage: string | null;
  onDecideException: (exceptionId: string, decision: "APPROVED" | "REJECTED") => void;
  onRunExpirySweep: () => void;
  onNotifyRegulator: (clockId: string) => void;
  onExportPack: (framework: string) => void;
  onOpenFinding: (findingId: string) => void;
}

export function GovernanceView({
  governance,
  custodyPack,
  grcMessage,
  onDecideException,
  onRunExpirySweep,
  onNotifyRegulator,
  onExportPack,
  onOpenFinding,
}: GovernanceViewProps) {
  if (!governance) return null;

  return (
    <div className="mt-5 space-y-5">
      {/* Framework Compliance Posture Cards */}
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {governance.frameworks.map((fw) => (
          <Card key={fw.framework}>
            <p className="truncate text-xs text-zinc-400">{fw.framework}</p>
            <p
              className={`mt-1 text-2xl font-bold ${
                fw.posture_pct >= 80 ? "text-emerald-400" : "text-amber-400"
              }`}
            >
              {fw.posture_pct}%
            </p>
            <p className="mt-1 font-mono text-[11px] text-zinc-400">
              {fw.compliant_controls}/{fw.total_controls} controls passing
            </p>
          </Card>
        ))}
      </section>

      {grcMessage && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-md border border-emerald-700/70 bg-emerald-950/40 px-3.5 py-2 text-xs text-emerald-200"
        >
          {grcMessage}
        </div>
      )}

      {/* Regulatory Breach Clocks (CERT-In 6h / DPDP 72h) */}
      <Card className="border-rose-900/60 bg-rose-950/15">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-rose-200">
              <ClockAlert className="h-4 w-4 text-rose-400" />
              Regulatory Breach Notification Clocks & DPDP Subject Impact ({governance.breach_clocks.length})
            </h2>
            <p className="text-xs text-zinc-400">
              Tracks statutory CERT-In 6-hour and DPDP personal-data breach countdowns.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" size="sm" onClick={() => onExportPack("ALL")}>
              <FileKey2 className="h-3.5 w-3.5" /> Export Signed Chain-of-Custody Pack
            </Button>
            <Button variant="secondary" size="sm" onClick={() => onExportPack("DPDP")}>
              Export DPDP Pack Only
            </Button>
          </div>
        </div>

        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          {governance.breach_clocks.map((bc) => (
            <div key={bc.id} className="rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-zinc-100">{bc.obligation_code}</span>
                <Badge variant={bc.status === "NOTIFIED" ? "verified" : "critical"}>
                  {bc.status === "NOTIFIED" ? "NOTIFIED" : `${bc.hours_remaining}h left of ${bc.window_hours}h`}
                </Badge>
              </div>
              <p className="mt-1 text-zinc-300">{bc.authority_name}</p>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-zinc-400">
                <button
                  type="button"
                  onClick={() => onOpenFinding(bc.finding_id)}
                  className="font-mono text-emerald-300 hover:underline cursor-pointer"
                >
                  Finding: {bc.finding_id}
                </button>
                {bc.dsr_impacted_subjects > 0 && (
                  <span>Impacted Data Principals: {bc.dsr_impacted_subjects.toLocaleString()}</span>
                )}
              </div>
              {bc.status !== "NOTIFIED" && (
                <Button
                  variant="secondary"
                  size="sm"
                  className="mt-2.5 w-full"
                  onClick={() => onNotifyRegulator(bc.id)}
                >
                  Sign Off Statutory Regulator Filing (CISO / DPO)
                </Button>
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* Signed Chain-of-Custody Evidence Manifest Preview (2.md G-06 / DOC-13) */}
      {custodyPack && (
        <Card className="border-emerald-800/70 bg-emerald-950/15">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-emerald-200">
              <FileKey2 className="h-4 w-4 text-emerald-400" />
              Signed Legal Chain-of-Custody Evidence Bundle ({custodyPack.manifest_id})
            </h2>
            <Badge variant="verified">
              Audit Ledger Valid ({custodyPack.audit_checked_blocks} blocks · {custodyPack.evidence_count} hashes)
            </Badge>
          </div>
          <div className="mt-2 space-y-1 font-mono text-[11px] text-zinc-300">
            <div>Manifest SHA-256: {custodyPack.manifest_sha256}</div>
            <div>HMAC Signature: {custodyPack.hmac_signature.slice(0, 48)}…</div>
            <div>Audit Chain Head: {custodyPack.audit_head_hash}</div>
          </div>
        </Card>
      )}

      {/* Time-Bound Risk Exceptions & Mandatory Expiry Sweep */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Scale className="h-4 w-4 text-amber-400" />
              Time-Bound Risk Exceptions & Expiry Governance ({governance.exceptions.length})
            </h2>
            <p className="text-xs text-zinc-400">
              Enforces `BR-04` Separation of Duties on approval and automatically reopens findings when exceptions expire.
            </p>
          </div>
          <Button variant="secondary" size="sm" onClick={onRunExpirySweep}>
            Run Exception Expiry Sweep
          </Button>
        </div>

        <div className="mt-3 space-y-2.5 text-xs">
          {governance.exceptions.map((ex) => (
            <div key={ex.id} className="rounded-lg border border-zinc-800 bg-zinc-950 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-zinc-400">{ex.id}</span>
                  <button
                    type="button"
                    onClick={() => onOpenFinding(ex.finding_id)}
                    className="font-mono font-semibold text-emerald-300 hover:underline cursor-pointer"
                  >
                    {ex.finding_id}
                  </button>
                  <span className="text-zinc-400">· Requester: {ex.requester_id}</span>
                </div>
                <Badge
                  variant={
                    ex.status === "APPROVED" ? "verified" : ex.status === "EXPIRED" ? "critical" : "high"
                  }
                >
                  {ex.status}
                </Badge>
              </div>
              <p className="mt-1.5 text-zinc-200">{ex.justification}</p>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400">
                <span>Compensating Controls: {ex.compensating_controls.join(", ")}</span>
                <span className="font-mono">Expires: {ex.expires_iso.slice(0, 10)}</span>
              </div>
              {ex.status === "PENDING" && (
                <div className="mt-2.5 flex gap-2">
                  <Button variant="primary" size="sm" onClick={() => onDecideException(ex.id, "APPROVED")}>
                    Approve Exception (BR-04 SoD)
                  </Button>
                  <Button variant="danger" size="sm" onClick={() => onDecideException(ex.id, "REJECTED")}>
                    Reject
                  </Button>
                </div>
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* Control Drift Matrix */}
      <Card>
        <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
          <ShieldCheck className="h-4 w-4 text-emerald-400" />
          Control Library & Live Drift Mapping ({governance.controls.length})
        </h2>
        <div tabIndex={0} aria-label="Scrollable governance controls table" className="mt-2 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 text-zinc-400">
              <tr>
                <th className="py-2 pr-3">Control</th>
                <th className="py-2 pr-3">Framework</th>
                <th className="py-2 pr-3">Requirement</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Open Findings</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {governance.controls.map((c) => (
                <tr key={c.control_code}>
                  <td className="py-2.5 pr-3 font-mono font-semibold text-zinc-100">{c.control_code}</td>
                  <td className="py-2.5 pr-3 text-zinc-300">{c.framework}</td>
                  <td className="py-2.5 pr-3 text-zinc-200">{c.title}</td>
                  <td className="py-2.5 pr-3">
                    <Badge variant={c.status === "COMPLIANT" ? "verified" : "critical"}>{c.status}</Badge>
                  </td>
                  <td className="py-2.5 font-mono">
                    {c.open_finding_ids.length > 0 ? c.open_finding_ids.join(", ") : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
