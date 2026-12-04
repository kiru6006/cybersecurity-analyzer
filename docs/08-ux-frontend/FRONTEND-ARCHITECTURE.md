# Frontend Architecture

Status: DRAFT · Owner: Sr Frontend Engineer · Locked: ADR-001 (React 19)

## Stack
React 19 · TypeScript (strict) · Vite · Tailwind CSS · shadcn/ui (Radix) · TanStack Router + Query + Table (virtualised) · ECharts · Cytoscape.js (graph) · Zod (API types from OpenAPI via `openapi-typescript`) · Playwright + Vitest + Testing Library.

## Structure
```
frontend/src/
  app/            router, providers, auth (OIDC PKCE), layout, theme
  features/       command-center, finding-360, asset-360, graph, exposures,
                  remediation, threat-intel, governance, scan-centre, admin
  components/     ui/ (shadcn), category-chips, risk-badge, sla-clock,
                  evidence-viewer, citation-list, pivot-bar
  lib/            api client, sse, permissions (role/claim gating), formatters
```

## Patterns
- Server state via TanStack Query; URL = filter state (pivot bar).
- SSE for live finding updates; optimistic updates only for non-critical fields.
- Permission-aware rendering (hide + server enforces).
- Render untrusted evidence as text only (no `dangerouslySetInnerHTML`); strict CSP.
- Performance budget: initial JS < 250 KB gz, table 10k rows virtualised, graph ≤ 2k nodes client-side.

## Accessibility & Security Baseline
- Semantic `<main>`, `<nav>`, `<aside>`, native `<dialog>` / Radix focus-trapped drawers, keyboard shortcuts (`/`, `Esc`), `aria-live="polite"` on triage status changes, contrast ≥ 4.5:1 (WCAG 2.2 AA).
- All scanner/log strings rendered via React text nodes (auto-escaped); zero `dangerouslySetInnerHTML`.
