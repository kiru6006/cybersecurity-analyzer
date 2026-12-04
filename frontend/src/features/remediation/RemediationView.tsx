import { BellRing, BookOpenCheck, FolderTree, GitPullRequest, UserMinus } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type { MasterTaxonomyPayload, RemediationOverviewPayload } from "@/lib/api";
import { formatSlug } from "@/lib/utils";

interface RemediationViewProps {
  overview: RemediationOverviewPayload | null;
  masterTaxonomy: MasterTaxonomyPayload | null;
  workflowMessage: string | null;
  onRunSlaSweep: () => void;
  onReassignLeaver: () => void;
  onPublishPlaybook: (playbookId: string) => void;
  onSyncTicket: (planId: string, provider: "jira" | "servicenow" | "slack") => void;
  onOpenFinding: (findingId: string) => void;
}

export function RemediationView({
  overview,
  masterTaxonomy,
  workflowMessage,
  onRunSlaSweep,
  onReassignLeaver,
  onPublishPlaybook,
  onSyncTicket,
  onOpenFinding,
}: RemediationViewProps) {
  if (!overview) return null;

  return (
    <div className="mt-5 space-y-5">
      {/* Operational SLA & Leaver Automation Controls */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <BellRing className="h-4 w-4 text-amber-400" />
              Accountability, Progressive SLA Escalation & Leaver Re-Routing (DOC-11)
            </h2>
            <p className="text-xs text-zinc-400">
              Sweep SLA timers (`Unowned 4h → 80% Warning → CISO Breach`) and re-route departed engineer assignments.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" size="sm" onClick={onRunSlaSweep}>
              Run Progressive SLA Sweep
            </Button>
            <Button variant="secondary" size="sm" onClick={onReassignLeaver}>
              <UserMinus className="h-3.5 w-3.5" /> Re-Route Departed Owner
            </Button>
          </div>
        </div>
        {workflowMessage && (
          <div
            role="status"
            aria-live="polite"
            className="mt-3 rounded-md border border-emerald-700/70 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200"
          >
            {workflowMessage}
          </div>
        )}
      </Card>

      {/* Active SLA Escalations */}
      {overview.escalations.length > 0 && (
        <Card className="border-rose-800/60 bg-rose-950/15">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-rose-300">
            Active SLA & Ownership Escalations ({overview.escalations.length})
          </h2>
          <div className="mt-2.5 grid gap-2 sm:grid-cols-3">
            {overview.escalations.map((esc) => (
              <button
                type="button"
                key={esc.id}
                onClick={() => onOpenFinding(esc.finding_id)}
                className="min-h-11 cursor-pointer rounded-md border border-rose-800/50 bg-zinc-950 p-3 text-left text-xs hover:border-emerald-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-zinc-100">{esc.finding_id}</span>
                  <Badge variant={esc.level === "BREACH" ? "critical" : "high"}>{esc.level}</Badge>
                </div>
                <p className="mt-1 text-zinc-300">{esc.reason}</p>
                <p className="mt-1 text-[11px] text-amber-300">Escalated to: {esc.escalated_to}</p>
              </button>
            ))}
          </div>
        </Card>
      )}

      {/* Remediation Plans, Dependency Blockers & ITSM/ChatOps Write-Back */}
      <Card>
        <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
          <GitPullRequest className="h-4 w-4 text-emerald-400" />
          Active Remediation Plans & Bi-Directional ITSM Write-Back ({overview.plans.length})
        </h2>
        <div className="mt-3 space-y-3">
          {overview.plans.map((plan) => (
            <div key={plan.id} className="rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onOpenFinding(plan.finding_id)}
                    className="font-mono font-semibold text-emerald-300 hover:underline cursor-pointer"
                  >
                    {plan.finding_id}
                  </button>
                  <span className="text-zinc-400">· Owner:</span>
                  <span className="font-medium text-zinc-100">{plan.assigned_user_name}</span>
                </div>
                <Badge variant={plan.status === "BLOCKED" ? "critical" : "verified"}>{plan.status}</Badge>
              </div>

              {plan.blocker_reason && (
                <p className="mt-2 rounded border border-rose-800/60 bg-rose-950/30 px-2.5 py-1.5 text-rose-200">
                  Dependency Blocker: {plan.blocker_reason}
                </p>
              )}

              <p className="mt-2 text-zinc-300">
                <span className="text-zinc-400">Recurrence Prevention:</span> {plan.prevention_control}
              </p>

              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800 pt-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-zinc-400">Synced Tickets:</span>
                  {plan.external_tickets.length > 0 ? (
                    plan.external_tickets.map((t) => (
                      <Badge key={t.id} variant="outline" className="font-mono text-sky-300">
                        {t.external_key} ({t.sync_status})
                      </Badge>
                    ))
                  ) : (
                    <span className="text-zinc-400">None</span>
                  )}
                </div>
                <div className="flex gap-1.5">
                  <Button variant="secondary" size="sm" onClick={() => onSyncTicket(plan.id, "jira")}>
                    + Jira
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => onSyncTicket(plan.id, "servicenow")}>
                    + ServiceNow
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => onSyncTicket(plan.id, "slack")}>
                    + Slack War-Room
                  </Button>
                </div>
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* Versioned Playbook Registry (2.md G-08 / DOC-11) */}
      <Card>
        <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
          <BookOpenCheck className="h-4 w-4 text-sky-400" />
          Governed Playbook & Runbook Registry ({overview.playbooks.length})
        </h2>
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
          {overview.playbooks.map((pb) => (
            <div key={pb.id} className="rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-zinc-100">
                  {pb.code} · v{pb.version}
                </span>
                <Badge variant={pb.status === "PUBLISHED" ? "verified" : "high"}>{pb.status}</Badge>
              </div>
              <p className="mt-1.5 font-medium text-zinc-100">{pb.name}</p>
              <p className="mt-1 text-zinc-400">
                Target: {formatSlug(pb.target_domain)} · {formatSlug(pb.target_issue_type)}
              </p>
              <ul className="mt-2 space-y-1 text-zinc-300">
                {pb.steps.map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ul>
              <p className="mt-2 border-t border-zinc-800 pt-2 text-[11px] text-zinc-400">
                Verified Success: <strong className="text-emerald-300">{pb.verified_success_rate}%</strong> (
                {pb.executions_count} runs) · Author: {pb.author_id}
              </p>
              {pb.status !== "PUBLISHED" && (
                <Button
                  variant="primary"
                  size="sm"
                  className="mt-2.5 w-full"
                  onClick={() => onPublishPlaybook(pb.id)}
                >
                  Approve & Publish Playbook (BR-04 SoD)
                </Button>
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* 5-Level L1-L5 Master Cybersecurity Taxonomy (cyber-new.md) */}
      {masterTaxonomy && (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-3">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                <FolderTree className="h-4 w-4 text-emerald-400" />
                5-Level Master Cybersecurity Taxonomy (`cyber-new.md` L1 → L5)
              </h2>
              <p className="text-xs text-zinc-400">
                {masterTaxonomy.scope_metrics.application_modules_l1} L1 Modules ·{" "}
                {masterTaxonomy.scope_metrics.submodules_l2} L2 Submodules ·{" "}
                {masterTaxonomy.scope_metrics.common_intelligence_capabilities_l3} L3 Capabilities ·{" "}
                {masterTaxonomy.scope_metrics.tool_registry_entries_l5} L5 Tools
              </p>
            </div>
          </div>
          <div tabIndex={0} aria-label="Scrollable cybersecurity taxonomy table" className="mt-2 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 text-zinc-400">
                <tr>
                  <th className="py-2 pr-3">L1 Category</th>
                  <th className="py-2 pr-3">L2 Subcategory</th>
                  <th className="py-2 pr-3">L3 Capability / Control</th>
                  <th className="py-2 pr-3">L4 Security Issue</th>
                  <th className="py-2">L5 Tools</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {masterTaxonomy.hierarchy.map((row) => (
                  <tr key={row.l1_domain}>
                    <td className="py-2.5 pr-3 font-medium text-zinc-100">{row.l1_label}</td>
                    <td className="py-2.5 pr-3 text-zinc-300">{row.l2_subcategory}</td>
                    <td className="py-2.5 pr-3 text-emerald-300">{row.l3_capability}</td>
                    <td className="py-2.5 pr-3 text-zinc-200">{row.l4_issue}</td>
                    <td className="py-2.5 font-mono text-[11px] text-sky-300">{row.l5_tools.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
