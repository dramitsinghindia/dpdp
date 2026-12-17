-- 007_phase3.sql: breach drills, fairness tests, SDF audit cycles, SaaS tenant controls, tenant-table RLS.

-- ------------------------------------------------------------------ breach drills and dismissals
ALTER TABLE breach.incidents
  ADD COLUMN is_drill boolean NOT NULL DEFAULT false,
  ADD COLUMN dismissed_reason text;

-- ------------------------------------------------------------------ algorithm fairness tests (Rule 13(3))
CREATE TABLE governance.fairness_tests (
  test_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  algorithm_id   uuid NOT NULL REFERENCES governance.algorithms,
  dataset_ref    text NOT NULL,
  protected_attribute text NOT NULL,
  sample_size    int NOT NULL,
  metrics        jsonb NOT NULL,           -- per-group rates and the summary metrics
  thresholds     jsonb NOT NULL,
  passed         boolean NOT NULL,
  result_hash    bytea NOT NULL,
  run_by         text NOT NULL,
  run_at         timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER fairness_tests_append_only BEFORE UPDATE OR DELETE ON governance.fairness_tests
  FOR EACH ROW EXECUTE FUNCTION core.forbid_mutation();
SELECT core.enable_tenant_rls('governance.fairness_tests');

-- ------------------------------------------------------------------ annual SDF audit cycles (Section 10, Rule 13)
CREATE TABLE governance.sdf_audit_cycles (
  cycle_id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  period_start   date NOT NULL,
  period_end     date NOT NULL,
  due_on         date NOT NULL,
  status         text NOT NULL DEFAULT 'open' CHECK (status IN ('open','evidence_ready','auditor_review','completed')),
  dpia_id        uuid REFERENCES governance.dpias,
  auditor        text,
  export_sha256  text,
  export_signature text,
  findings       jsonb NOT NULL DEFAULT '[]',
  completed_at   timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, period_start)
);
SELECT core.enable_tenant_rls('governance.sdf_audit_cycles');

-- ------------------------------------------------------------------ SaaS tenant controls
ALTER TABLE core.tenants
  ADD COLUMN status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  ADD COLUMN status_reason text,
  ADD COLUMN plan text NOT NULL DEFAULT 'standard',
  ADD COLUMN rate_limit_per_min int CHECK (rate_limit_per_min IS NULL OR rate_limit_per_min > 0),
  ADD COLUMN max_principals bigint CHECK (max_principals IS NULL OR max_principals > 0);

-- The application role sees only its own tenant row. The table owner (migrations, bootstrap) is not
-- subject to the policy, so ENABLE without FORCE.
ALTER TABLE core.tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON core.tenants USING (tenant_id = core.current_tenant())
  WITH CHECK (tenant_id = core.current_tenant());
REVOKE INSERT ON core.tenants FROM dpdp_app;
REVOKE UPDATE ON core.tenants FROM dpdp_app;
GRANT UPDATE (legal_name, dpo_contact, default_locale) ON core.tenants TO dpdp_app;

-- Suspended tenants can no longer authenticate, open the portal, or receive webhooks from the worker.
DROP FUNCTION core.authenticate(bytea);
CREATE FUNCTION core.authenticate(p_key_hash bytea)
RETURNS TABLE (client_id uuid, tenant_id uuid, name text, scopes text[], rate_limit_per_min int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT c.client_id, c.tenant_id, c.name, c.scopes, t.rate_limit_per_min
    FROM core.api_clients c JOIN core.tenants t USING (tenant_id)
   WHERE c.key_hash = p_key_hash AND c.active AND t.status = 'active'
$$;
REVOKE ALL ON FUNCTION core.authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.authenticate(bytea) TO dpdp_app;

CREATE OR REPLACE FUNCTION core.tenant_by_slug(p_slug text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT tenant_id FROM core.tenants WHERE slug = p_slug AND status = 'active'
$$;

CREATE FUNCTION core.tenant_rate_limit(p_tenant uuid) RETURNS int
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT rate_limit_per_min FROM core.tenants WHERE tenant_id = p_tenant AND status = 'active'
$$;
REVOKE ALL ON FUNCTION core.tenant_rate_limit(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.tenant_rate_limit(uuid) TO dpdp_app;

CREATE FUNCTION core.active_tenant_ids() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT tenant_id FROM core.tenants WHERE status = 'active' ORDER BY created_at
$$;
REVOKE ALL ON FUNCTION core.active_tenant_ids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.active_tenant_ids() TO dpdp_app;

-- Platform operator functions. The API calls them only after checking the operator credential.
CREATE FUNCTION core.op_list_tenants()
RETURNS TABLE (tenant_id uuid, slug text, legal_name text, is_sdf boolean, status text, status_reason text, plan text,
               rate_limit_per_min int, max_principals bigint, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT tenant_id, slug, legal_name, is_sdf, status, status_reason, plan, rate_limit_per_min, max_principals, created_at
    FROM core.tenants ORDER BY created_at
$$;

CREATE FUNCTION core.op_create_tenant(p_slug text, p_legal_name text, p_dpo jsonb, p_is_sdf boolean, p_plan text,
                                      p_key_hash bytea, p_rate int, p_max bigint) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = core, pg_temp AS $$
DECLARE t uuid;
BEGIN
  INSERT INTO core.tenants (slug, legal_name, dpo_contact, is_sdf, plan, rate_limit_per_min, max_principals)
  VALUES (p_slug, p_legal_name, p_dpo, p_is_sdf, p_plan, p_rate, p_max) RETURNING tenant_id INTO t;
  PERFORM set_config('app.tenant_id', t::text, true);
  INSERT INTO core.api_clients (tenant_id, name, key_hash, scopes) VALUES (t, 'bootstrap-admin', p_key_hash, ARRAY['admin']);
  RETURN t;
END $$;

CREATE FUNCTION core.op_update_tenant(p_tenant uuid, p_status text, p_reason text, p_plan text, p_rate int,
                                      p_max bigint, p_is_sdf boolean) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = core, pg_temp AS $$
  UPDATE core.tenants SET status = coalesce(p_status, status),
         status_reason = CASE WHEN p_status IS NULL THEN status_reason ELSE p_reason END,
         plan = coalesce(p_plan, plan), rate_limit_per_min = coalesce(p_rate, rate_limit_per_min),
         max_principals = coalesce(p_max, max_principals), is_sdf = coalesce(p_is_sdf, is_sdf)
   WHERE tenant_id = p_tenant RETURNING true
$$;

DO $$
DECLARE f text;
BEGIN
  FOREACH f IN ARRAY ARRAY['core.op_list_tenants()',
                           'core.op_create_tenant(text,text,jsonb,boolean,text,bytea,int,bigint)',
                           'core.op_update_tenant(uuid,text,text,text,int,bigint,boolean)']
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO dpdp_app', f);
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE ON governance.sdf_audit_cycles TO dpdp_app;
GRANT SELECT, INSERT ON governance.fairness_tests TO dpdp_app;
GRANT SELECT ON governance.sdf_audit_cycles, governance.fairness_tests TO dpdp_auditor;
GRANT SELECT (status, plan) ON core.tenants TO dpdp_auditor;
