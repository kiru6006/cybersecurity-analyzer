import { BellRing, Bot, CheckCircle2, FileCheck2, GitBranch, Lock, ShieldAlert, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { AgentRunRecord, FindingRecord } from "@/lib/api";
import { useModalFocus } from "@/lib/useModalFocus";
import { formatSlug } from "@/lib/utils";

interface Finding360DrawerProps {
  finding: FindingRecord | null;
  aiRuns: AgentRunRecord[];
  actionFeedback: string | null;
  onClose: () => void;
  onInspectAsset: (assetId: string) => void;
  onRunAiInvestigation: (findingId: string) => void;
  onSubmitFeedback: (findingId: string, runId: string | null, verdict: "TRUE_POSITIVE" | "FALSE_POSITIVE") => void;
  onVerify: (findingId: string) => void;
  onCloseFinding: (findingId: string) => void;
  onAcknowledge: (findingId: string) => void;
  onEscalate: (findingId: string) => void;
  onApprove: (approvalId: string, decision: "APPROVED" | "REJECTED") => void;
}

export function Finding360Drawer({
  finding,
  aiRuns,
  actionFeedback,
  onClose,
  onInspectAsset,
  onRunAiInvestigation,
  onSubmitFeedback,
  onVerify,
  onCloseFinding,
  onAcknowledge,
  onEscalate,
  onApprove,
}: Finding360DrawerProps) {
  const dialogRef = useModalFocus<HTMLElement>(Boolean(finding), onClose);

  if (!finding) return null;
  const pendingApproval = finding.approvals?.find((approval) => approval.status === "PENDING");
  const acknowledged = finding.lifecycle_stage !== "new";

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="finding-360-title"
    >
      <aside
        ref={dialogRef}
        tabIndex={-1}
        className="flex h-full w-full max-w-3xl flex-col overflow-y-auto overscroll-contain border-l border-zinc-800 bg-zinc-950 p-4 sm:p-6"
      >
        <div className="flex items-start justify-between gap-4 border-b border-zinc-800 pb-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-zinc-400">{finding.id}</span>
              <Badge variant={finding.business_impact}>
                {finding.business_impact.toUpperCase()} · Risk {finding.risk_score}/100
              </Badge>
              <Badge variant={finding.verified_rescan ? "verified" : "outline"}>
                {finding.verified_rescan ? "Rescan Verified" : "Unverified"}
              </Badge>
              <Badge variant="outline">Stage: {formatSlug(finding.lifecycle_stage)}</Badge>
              <Badge variant={finding.sla_hours_remaining < 0 ? "critical" : "default"}>
                SLA: {finding.sla_hours_remaining}h
              </Badge>
              {finding.occurrence_count && finding.occurrence_count > 1 && (
                <Badge variant="outline">Hits: {finding.occurrence_count}x (Deduped)</Badge>
              )}
            </div>
            <h2 id="finding-360-title" className="mt-2 text-lg font-semibold text-zinc-100">
              {finding.title}
            </h2>
          </div>
          <Button variant="ghost" size="sm" onClick={onClose} aria-label="Close Finding 360 drawer">
            <X className="h-4 w-4" />
          </Button>
        </div>

        {actionFeedback && (
          <div
            role="status"
            aria-live="polite"
            className="mt-4 rounded-md border border-amber-700/70 bg-amber-950/50 px-3 py-2 text-xs text-amber-200"
          >
            {actionFeedback}
          </div>
        )}

        {/* 9 Orthogonal Category Axes */}
        <section className="mt-5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            9-Axis Category Context (DOC-03)
          </h3>
          <div className="mt-2 grid grid-cols-2 gap-2 rounded-lg border border-zinc-800 bg-zinc-900/50 p-3 text-xs sm:grid-cols-3">
            <div>
              <span className="text-zinc-400">1. Primary Domain:</span>{" "}
              <span className="font-medium text-zinc-200">{formatSlug(finding.primary_domain)}</span>
            </div>
            <div>
              <span className="text-zinc-400">2. Surfaces:</span>{" "}
              <span className="font-medium text-zinc-200">{finding.surfaces.map(formatSlug).join(", ")}</span>
            </div>
            <div>
              <span className="text-zinc-400">3. Threat Origin:</span>{" "}
              <span className="font-medium text-zinc-200">{formatSlug(finding.threat_origin)}</span>
            </div>
            <div>
              <span className="text-zinc-400">4. MITRE ATT&CK:</span>{" "}
              <span className="font-mono text-emerald-300">{finding.mitre_techniques.join(", ")}</span>
            </div>
            <div>
              <span className="text-zinc-400">5. Issue Type:</span>{" "}
              <span className="font-medium text-zinc-200">{formatSlug(finding.issue_type)}</span>
            </div>
            <div>
              <span className="text-zinc-400">6. Impact:</span>{" "}
              <span className="font-medium text-zinc-200">{formatSlug(finding.business_impact)}</span>
            </div>
            <div>
              <span className="text-zinc-400">7. Scan Category:</span>{" "}
              <span className="font-medium text-zinc-200">{formatSlug(finding.scan_category)}</span>
            </div>
            <div>
              <span className="text-zinc-400">8. OCSF Class:</span>{" "}
              <span className="font-mono text-zinc-200">{finding.ocsf_class_uid}</span>
            </div>
            <div>
              <span className="text-zinc-400">9. Confidence:</span>{" "}
              <span className="font-mono text-zinc-200">{Math.round(finding.risk_confidence * 100)}%</span>
            </div>
          </div>
        </section>

        {/* Explainable 7-Factor Risk Breakdown & Adversary Attribution (DOC-10) */}
        {finding.risk_explanation && (
          <section className="mt-5 rounded-lg border border-zinc-800 bg-zinc-900/50 p-3.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-semibold uppercase tracking-wider text-zinc-400">
                Why This Risk Score ({finding.risk_explanation.score}/100 · DOC-10)
              </h3>
              {finding.risk_explanation.override_applied && (
                <Badge variant="critical">{finding.risk_explanation.override_reason}</Badge>
              )}
            </div>
            <div className="mt-2.5 grid gap-1.5 sm:grid-cols-2">
              {finding.risk_explanation.factors.map((f) => (
                <div key={f.key} className="flex items-center justify-between rounded border border-zinc-800 px-2.5 py-1">
                  <span className="text-zinc-300">{f.label}</span>
                  <span className="font-mono text-emerald-300">+{f.weighted_points} pts</span>
                </div>
              ))}
            </div>
            {finding.matched_threat_actors && finding.matched_threat_actors.length > 0 && (
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-zinc-800 pt-2">
                <span className="text-zinc-400">Attributed Adversaries:</span>
                {finding.matched_threat_actors.map((act) => (
                  <Badge key={act.actor_name} variant="high">
                    {act.actor_name} ({act.matched_techniques.join(", ")})
                  </Badge>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Ownership-Evidence Graph Path & RACI */}
        <section className="mt-5 grid gap-3 sm:grid-cols-2">
          <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              <GitBranch className="h-3.5 w-3.5 text-emerald-400" /> Ownership Graph Traversal
            </h3>
            <ol className="mt-2 space-y-1 font-mono text-xs text-zinc-300">
              {finding.ownership_graph_path.map((hop) => (
                <li key={hop} className="truncate">
                  {hop}
                </li>
              ))}
            </ol>
            {finding.asset && (
              <div className="mt-2 flex items-center justify-between gap-2 border-t border-zinc-800 pt-2 text-xs text-zinc-400">
                <span>
                  Asset: <strong className="text-zinc-200">{finding.asset.name}</strong> (
                  {finding.asset.data_classification})
                </span>
                <Button variant="secondary" size="sm" onClick={() => onInspectAsset(finding.asset_id)}>
                  Asset 360°
                </Button>
              </div>
            )}
          </div>

          <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              RACI Accountability Matrix
            </h3>
            <dl className="mt-2 space-y-1 text-xs">
              {Object.entries(finding.raci).map(([roleKey, assignee]) => (
                <div key={roleKey} className="flex justify-between gap-2">
                  <dt className="text-zinc-400 capitalize">{roleKey}:</dt>
                  <dd className="text-right font-medium text-zinc-200">{assignee}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        {/* Cited Root Cause & Safest Remediation */}
        <section className="mt-5 space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/50 p-4 text-sm">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Evidence-Grounded Root Cause
            </h3>
            <p className="mt-1 text-zinc-200">{finding.root_cause}</p>
          </div>
          <div className="border-t border-zinc-800 pt-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-400">
              Recommended Safest Action
            </h3>
            <p className="mt-1 text-zinc-200">{finding.recommended_fix}</p>
          </div>
          <div className="flex flex-wrap gap-1.5 border-t border-zinc-800 pt-3">
            {finding.compliance_controls.map((ctrl) => (
              <Badge key={ctrl} variant="outline" className="font-mono">
                {ctrl}
              </Badge>
            ))}
          </div>
        </section>

        {/* Governed Specialist AI Investigation & Analyst Feedback Loop (DOC-08 / BR-05) */}
        <section className="mt-5 rounded-lg border border-sky-900/60 bg-sky-950/15 p-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-1.5 font-semibold uppercase tracking-wider text-sky-300">
              <Bot className="h-3.5 w-3.5 text-sky-400" />
              Governed Specialist AI Copilot (Cited · Read-Only Tools)
            </h3>
            <div className="flex flex-wrap gap-1.5">
              <Button variant="primary" size="sm" onClick={() => onRunAiInvestigation(finding.id)}>
                Run Cited AI Investigation
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => onSubmitFeedback(finding.id, aiRuns[0]?.id ?? null, "TRUE_POSITIVE")}
              >
                Confirm TP
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => onSubmitFeedback(finding.id, aiRuns[0]?.id ?? null, "FALSE_POSITIVE")}
              >
                Mark FP
              </Button>
            </div>
          </div>

          {aiRuns.length > 0 && (
            <div className="mt-3 space-y-2 border-t border-sky-900/50 pt-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-zinc-400">
                  {aiRuns[0].id} · {aiRuns[0].model_id} · Confidence {Math.round(aiRuns[0].confidence * 100)}%
                </span>
                <div className="flex gap-1.5">
                  {aiRuns[0].injection_blocked && <Badge variant="critical">Injection Blocked</Badge>}
                  <Badge variant="verified">Citations Verified ({aiRuns[0].citations.length})</Badge>
                </div>
              </div>
              <p className="text-zinc-200">{aiRuns[0].triage_verdict}</p>
              <p className="text-emerald-300">{aiRuns[0].remediation_draft}</p>
            </div>
          )}
        </section>

        {/* Raw Evidence Provenance Hashes */}
        <section className="mt-5">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-400">
            <FileCheck2 className="h-3.5 w-3.5 text-sky-400" /> Provenance & Cited Evidence
          </h3>
          <div className="mt-2 space-y-2">
            {finding.evidence_citations.map((ev) => (
              <div key={ev.id} className="rounded-md border border-zinc-800 bg-zinc-900 p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-zinc-200">{ev.source}</span>
                  <span className="font-mono text-[11px] text-zinc-400">
                    sha256:{ev.sha256.slice(0, 16)}…
                  </span>
                </div>
                <pre tabIndex={0} aria-label={`Scrollable evidence from ${ev.source}`} className="mt-1.5 overflow-x-auto whitespace-pre-wrap font-mono text-zinc-300">
                  {ev.excerpt}
                </pre>
              </div>
            ))}
          </div>
        </section>

        {/* Governed Human Approval Gate (SoD Enforced) */}
        {finding.approvals && finding.approvals.length > 0 && (
          <section className="mt-5">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              <Lock className="h-3.5 w-3.5 text-amber-400" /> Human-in-the-Loop Approval Gate (BR-04 SoD)
            </h3>
            {finding.approvals.map((apr) => (
              <div key={apr.id} className="mt-2 rounded-lg border border-amber-800/60 bg-amber-950/20 p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-zinc-100">{apr.action_summary}</span>
                  <Badge variant={apr.status === "APPROVED" ? "verified" : "high"}>{apr.status}</Badge>
                </div>
                <p className="mt-1 text-zinc-400">
                  Rollback plan: <span className="text-zinc-300">{apr.rollback_plan}</span>
                </p>
                <p className="mt-1 font-mono text-[11px] text-zinc-400">
                  Requester: {apr.requester_id} (Approver must differ per BR-04)
                </p>
                {apr.status === "PENDING" && (
                  <div className="mt-2.5 flex gap-2">
                    <Button variant="danger" size="sm" onClick={() => onApprove(apr.id, "REJECTED")}>
                      Reject Request
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </section>
        )}

        {/* Independent Verification & Closed-Loop Gate (BR-02) */}
        <footer className="sticky bottom-0 -mx-4 mt-6 border-t border-zinc-700 bg-zinc-950/95 px-4 py-3 backdrop-blur sm:-mx-6 sm:px-6">
          <div className="flex items-center gap-2 text-xs text-zinc-400">
            <ShieldAlert className="h-4 w-4 text-emerald-400" />
            <span>BR-02: Closure locked until independent rescan verification passes.</span>
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:justify-end">
            <Button
              variant="secondary"
              size="sm"
              disabled={acknowledged}
              aria-describedby={acknowledged ? "acknowledged-state" : undefined}
              onClick={() => onAcknowledge(finding.id)}
            >
              <CheckCircle2 className="h-3.5 w-3.5" /> {acknowledged ? "Acknowledged" : "Acknowledge"}
            </Button>
            <Button variant="danger" size="sm" onClick={() => onEscalate(finding.id)}>
              <BellRing className="h-3.5 w-3.5" /> Escalate
            </Button>
            {pendingApproval && (
              <Button variant="primary" size="sm" onClick={() => onApprove(pendingApproval.id, "APPROVED")}>
                Approve
              </Button>
            )}
            <Button variant="secondary" size="sm" onClick={() => onVerify(finding.id)}>
              Verify
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={finding.lifecycle_stage === "closed"}
              onClick={() => onCloseFinding(finding.id)}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              {finding.lifecycle_stage === "closed" ? "Verified Closed" : "Close Finding"}
            </Button>
          </div>
          {acknowledged && (
            <p id="acknowledged-state" className="mt-1.5 text-[11px] text-zinc-400">
              This finding is already acknowledged in the {formatSlug(finding.lifecycle_stage)} stage.
            </p>
          )}
        </footer>
      </aside>
    </div>
  );
}
