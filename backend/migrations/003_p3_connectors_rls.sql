-- Phase 3 Connectors, Deduplication & DLQ Row-Level Security (DOC-09, ADR-004, ADR-005)

ALTER TABLE IF EXISTS findings ADD COLUMN IF NOT EXISTS fingerprint VARCHAR(64);
ALTER TABLE IF EXISTS findings ADD COLUMN IF NOT EXISTS occurrence_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE IF EXISTS findings ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
CREATE INDEX IF NOT EXISTS ix_findings_tenant_fingerprint ON findings (tenant_id, fingerprint);

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['connector_configs', 'sync_errors', 'asset_scan_records']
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
