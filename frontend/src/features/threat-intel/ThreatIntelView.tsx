import { useState } from "react";
import { Calculator, Crosshair, Flame, ShieldAlert, Skull } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type {
  RiskEvaluationPayload,
  RiskSimulationInput,
  ThreatIntelOverviewPayload,
} from "@/lib/api";
import { formatSlug } from "@/lib/utils";

interface ThreatIntelViewProps {
  overview: ThreatIntelOverviewPayload | null;
  onOpenFinding: (findingId: string) => void;
  onSimulateRisk: (input: RiskSimulationInput) => Promise<RiskEvaluationPayload>;
}

const DEFAULT_SIM: RiskSimulationInput = {
  cvss_base: 8.8,
  epss_score: 0.79,
  in_cisa_kev: true,
  internet_exposed: true,
  criticality_tier: "tier_0",
  data_classification: "payment_pii",
  has_compensating_control: false,
  reachable_services_count: 2,
  issue_type: "vulnerability",
  regulatory_residency_trigger: false,
};

export function ThreatIntelView({ overview, onOpenFinding, onSimulateRisk }: ThreatIntelViewProps) {
  const [simInput, setSimInput] = useState<RiskSimulationInput>(DEFAULT_SIM);
  const [simResult, setSimResult] = useState<RiskEvaluationPayload | null>(null);

  if (!overview) return null;

  const runSim = async () => {
    const res = await onSimulateRisk(simInput);
    setSimResult(res);
  };

  return (
    <div className="mt-5 space-y-5">
      {/* Correlated Multi-Stage Kill-Chain Incidents */}
      <section>
        <h2 className="mb-2.5 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
          <Flame className="h-4 w-4 text-rose-400" />
          Correlated Multi-Stage Incidents ({overview.correlated_incidents.length})
        </h2>
        <div className="grid gap-3 sm:grid-cols-2">
          {overview.correlated_incidents.map((inc) => (
            <Card key={inc.id} className="border-rose-900/60 bg-rose-950/15">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs text-zinc-400">{inc.id}</span>
                <div className="flex gap-1.5">
                  <Badge variant={inc.severity}>{inc.severity.toUpperCase()}</Badge>
                  <Badge variant="outline">Actor: {inc.attributed_actor}</Badge>
                </div>
              </div>
              <h3 className="mt-2 text-sm font-semibold text-zinc-100">{inc.title}</h3>
              <p className="mt-1 text-xs text-zinc-300">{inc.blast_radius_summary}</p>
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {inc.mitre_chain.map((step) => (
                  <Badge key={step} variant="outline" className="font-mono text-[11px] text-emerald-300">
                    {step}
                  </Badge>
                ))}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-zinc-800 pt-2.5 text-xs">
                <span className="text-zinc-400">Correlated Findings:</span>
                {inc.finding_ids.map((fid) => (
                  <Button key={fid} variant="secondary" size="sm" onClick={() => onOpenFinding(fid)}>
                    {fid}
                  </Button>
                ))}
              </div>
            </Card>
          ))}
        </div>
      </section>

      {/* Adversary-Exposure Matrix (Threat Groups -> Techniques -> Exposed Tenant Assets) */}
      <Card>
        <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
          <Skull className="h-4 w-4 text-amber-400" />
          Adversary–Exposure Attribution Matrix (cyber-brd Layer 2)
        </h2>
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
          {overview.adversary_exposures.map((actor) => (
            <div key={actor.id} className="rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-zinc-100">{actor.actor_name}</span>
                <Badge variant={actor.exposed_findings_count > 0 ? "critical" : "outline"}>
                  {actor.exposed_findings_count} Exposed
                </Badge>
              </div>
              <p className="mt-1 text-[11px] text-amber-300">{actor.active_campaign}</p>
              <p className="mt-1 text-zinc-400">{actor.description}</p>
              <div className="mt-2 flex flex-wrap gap-1">
                {actor.techniques.map((t) => (
                  <Badge key={t} variant="outline" className="font-mono text-emerald-300">
                    {t}
                  </Badge>
                ))}
              </div>
              {actor.exposed_findings.length > 0 && (
                <div className="mt-2.5 space-y-1 border-t border-zinc-800 pt-2">
                  {actor.exposed_findings.map((ef) => (
                    <button
                      key={ef.id}
                      type="button"
                      onClick={() => onOpenFinding(ef.id)}
                      className="block w-full truncate text-left font-mono text-[11px] text-sky-300 hover:underline cursor-pointer"
                    >
                      → {ef.id} ({ef.risk_score}): {ef.title}
                    </button>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* MITRE ATT&CK Exposure Heatmap + CISA KEV / EPSS Watchlist */}
      <div className="grid gap-4 sm:grid-cols-2">
        <Card>
          <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
            <Crosshair className="h-4 w-4 text-emerald-400" />
            MITRE ATT&CK Active Exposure Heatmap
          </h2>
          <div className="mt-3 space-y-2 text-xs">
            {overview.mitre_heatmap.map((item) => (
              <div
                key={item.technique_id}
                className="flex items-center justify-between rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2"
              >
                <div>
                  <span className="font-mono font-semibold text-emerald-300">{item.technique_id}</span>
                  <span className="ml-2 text-zinc-400">
                    ({item.domains.map(formatSlug).join(", ")})
                  </span>
                </div>
                <Badge variant="high">{item.open_findings_count} open</Badge>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <h2 className="flex items-center gap-2 border-b border-zinc-800 pb-3 text-sm font-semibold text-zinc-100">
            <ShieldAlert className="h-4 w-4 text-rose-400" />
            CISA KEV & EPSS Prioritisation Feed
          </h2>
          <div className="mt-3 space-y-2 text-xs">
            {overview.kev_epss_watchlist.map((cve) => (
              <div key={cve.cve_id} className="rounded-md border border-zinc-800 bg-zinc-950 p-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-zinc-100">{cve.cve_id}</span>
                  <div className="flex gap-1.5">
                    {cve.in_cisa_kev && <Badge variant="critical">CISA KEV</Badge>}
                    <Badge variant="outline">EPSS {(cve.epss_score * 100).toFixed(0)}%</Badge>
                    <Badge variant="outline">CVSS {cve.cvss_base}</Badge>
                  </div>
                </div>
                <p className="mt-1 text-zinc-300">{cve.affected_product}</p>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Interactive 7-Factor Contextual Cyber Risk Calculator (cyber-spec §13 / DOC-10) */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Calculator className="h-4 w-4 text-sky-400" />
              Interactive 7-Factor Contextual Risk Simulator (DOC-10)
            </h2>
            <p className="text-xs text-zinc-400">
              Test weighted CVSS, EPSS/KEV, internet exposure, business tier, data sensitivity, and mandatory floor overrides.
            </p>
          </div>
          <Button variant="primary" size="sm" onClick={() => void runSim()}>
            Calculate Contextual Risk
          </Button>
        </div>

        <div className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          <label className="space-y-1">
            <span className="text-zinc-400">CVSS Base (0–10)</span>
            <input
              type="number"
              step="0.1"
              min="0"
              max="10"
              value={simInput.cvss_base}
              onChange={(e) => setSimInput((s) => ({ ...s, cvss_base: Number(e.target.value) }))}
              className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5"
            />
          </label>
          <label className="space-y-1">
            <span className="text-zinc-400">EPSS Probability (0–1)</span>
            <input
              type="number"
              step="0.01"
              min="0"
              max="1"
              value={simInput.epss_score}
              onChange={(e) => setSimInput((s) => ({ ...s, epss_score: Number(e.target.value) }))}
              className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5"
            />
          </label>
          <label className="space-y-1">
            <span className="text-zinc-400">Business Tier</span>
            <select
              value={simInput.criticality_tier}
              onChange={(e) => setSimInput((s) => ({ ...s, criticality_tier: e.target.value }))}
              className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5"
            >
              <option value="tier_0">Tier 0 (Crown Jewel)</option>
              <option value="tier_1">Tier 1 (Core)</option>
              <option value="tier_2">Tier 2 (Supporting)</option>
              <option value="tier_3">Tier 3 (Dev/Internal)</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-zinc-400">Data Classification</span>
            <select
              value={simInput.data_classification}
              onChange={(e) => setSimInput((s) => ({ ...s, data_classification: e.target.value }))}
              className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5"
            >
              <option value="payment_pii">Payment PII</option>
              <option value="pii">Customer PII</option>
              <option value="confidential">Confidential</option>
              <option value="internal">Internal</option>
            </select>
          </label>
        </div>

        <div className="mt-3 flex flex-wrap gap-4 text-xs text-zinc-300">
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={simInput.in_cisa_kev}
              onChange={(e) => setSimInput((s) => ({ ...s, in_cisa_kev: e.target.checked }))}
            />
            Listed in CISA KEV
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={simInput.internet_exposed}
              onChange={(e) => setSimInput((s) => ({ ...s, internet_exposed: e.target.checked }))}
            />
            Internet Exposed
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={simInput.has_compensating_control}
              onChange={(e) => setSimInput((s) => ({ ...s, has_compensating_control: e.target.checked }))}
            />
            Verified Compensating Control
          </label>
        </div>

        {simResult && (
          <div className="mt-4 rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Badge variant={simResult.band}>
                  Contextual Score: {simResult.score}/100 ({simResult.band.toUpperCase()})
                </Badge>
                <span className="font-mono text-zinc-400">Base Weighted: {simResult.base_score}/100</span>
              </div>
              {simResult.override_applied && (
                <Badge variant="critical">Override: {simResult.override_reason}</Badge>
              )}
            </div>
            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              {simResult.factors.map((f) => (
                <div key={f.key} className="flex items-center justify-between rounded border border-zinc-800/80 px-2.5 py-1.5">
                  <span className="text-zinc-300">
                    {f.label} <span className="text-zinc-500">(w={f.weight})</span>
                  </span>
                  <span className="font-mono text-emerald-300">+{f.weighted_points} pts</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
