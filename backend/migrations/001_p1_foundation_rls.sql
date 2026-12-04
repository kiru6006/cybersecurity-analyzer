-- Phase 1 PostgreSQL Row-Level Security (RLS) Baseline (ADR-005, DOC-06)
-- Enforces hard tenant isolation at database engine layer.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Helper returns current request tenant UUID set via SET LOCAL app.tenant_id
CREATE OR REPLACE FUNCTION current_tenant_id() RETURNS TEXT AS $$
  SELECT NULLIF(current_setting('app.tenant_id', true), '');
$$ LANGUAGE SQL STABLE;

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['business_units', 'teams', 'users', 'assets', 'findings', 'approval_requests', 'audit_events']
  LOOP
    EXECUTE format('ALTER TABLE IF EXISTS %I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('ALTER TABLE IF EXISTS %I FORCE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I;', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());',
      tbl
    );
  END LOOP;
END $$;
