import { ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type { AuditEventRecord, AuditVerifyResult } from "@/lib/api";

interface AuditLedgerPanelProps {
  events: AuditEventRecord[];
  verification: AuditVerifyResult | null;
  onVerifyChain: () => void;
}

export function AuditLedgerPanel({ events, verification, onVerifyChain }: AuditLedgerPanelProps) {
  return (
    <Card className="mt-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 pb-3">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            Immutable Hash-Chained Audit Ledger (NFR-10 / DOC-14)
          </h2>
          <p className="text-xs text-zinc-400">
            Every login, triage transition, SoD check, and cross-tenant probe is cryptographically chained.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {verification && (
            <Badge variant={verification.valid ? "verified" : "critical"}>
              {verification.valid
                ? `Chain Verified (${verification.checked_count} blocks · head ${verification.head_hash.slice(0, 10)}…)`
                : `TAMPER DETECTED at seq #${verification.broken_at_seq}`}
            </Badge>
          )}
          <Button variant="secondary" size="sm" onClick={onVerifyChain}>
            Verify SHA-256 Chain
          </Button>
        </div>
      </div>

      <div tabIndex={0} aria-label="Scrollable audit ledger table" className="mt-3 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-zinc-800 text-zinc-400">
            <tr>
              <th className="py-2 pr-3">Seq</th>
              <th className="py-2 pr-3">Actor</th>
              <th className="py-2 pr-3">Action</th>
              <th className="py-2 pr-3">Resource</th>
              <th className="py-2 pr-3">Outcome</th>
              <th className="py-2">Entry SHA-256</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70 font-mono">
            {events.slice(0, 12).map((ev) => (
              <tr key={ev.id}>
                <td className="py-2 pr-3 text-zinc-400">#{ev.seq}</td>
                <td className="py-2 pr-3 text-zinc-200">
                  {ev.actor_id} <span className="text-zinc-400">({ev.actor_role})</span>
                </td>
                <td className="py-2 pr-3 text-zinc-200">{ev.action}</td>
                <td className="py-2 pr-3 text-zinc-400">
                  {ev.resource_type}:{ev.resource_id}
                </td>
                <td className="py-2 pr-3">
                  <Badge variant={ev.outcome === "ALLOW" ? "verified" : "critical"}>{ev.outcome}</Badge>
                </td>
                <td className="py-2 text-zinc-400">{ev.entry_hash.slice(0, 20)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
