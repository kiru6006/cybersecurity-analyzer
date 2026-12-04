# ADR-001: React 19 Frontend Stack over Angular

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Principal Architect, Sr Frontend Engineer, Product Owner

## Context
Early source drafts (`cyber-spec.md`, `4.md`) suggested Angular, while `cyber-brd.md` §5 and engineering standards mandate React 19, TypeScript, Tailwind CSS, and shadcn/ui.

## Decision
Standardise frontend on **React 19 + TypeScript (strict) + Vite + Tailwind CSS + shadcn/ui (Radix primitives)**, paired with TanStack Query/Table, Apache ECharts, and Cytoscape.js.

## Options considered
1. **React 19 + TS + Tailwind + shadcn/ui** — aligns with org standard, accessible Radix primitives, dense analyst tables + graph ecosystem.
2. **Angular + Angular Material** — heavier boilerplate, diverges from org stack.

## Consequences
- (+) Composable role workspaces, URL-driven 9-axis category pivot bar, zero-runtime CSS overhead.
- (−) Requires explicit strictness on state/router conventions (`FRONTEND-ARCHITECTURE.md`).

## Revisit trigger
None; foundational UI stack locked.
