-- 004_roles.sql: least-privilege grants for the application role and an auditor role.
-- Roles themselves are created by scripts/migrate.py (they are cluster-wide).

DO $$
DECLARE s text;
BEGIN
  FOREACH s IN ARRAY ARRAY['core','audit','identity','consent','vendor','inventory','lifecycle','rights','breach','governance','notify']
  LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO dpdp_app, dpdp_auditor', s);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA %I TO dpdp_app', s);
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO dpdp_app', s);
    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO dpdp_auditor', s);
  END LOOP;
END $$;

-- Append-only tables: no UPDATE/DELETE privilege at all (the trigger is a second line of defence).
REVOKE UPDATE, DELETE, TRUNCATE ON audit.events, audit.checkpoints, consent.consent_artifacts,
  lifecycle.erasure_journal FROM dpdp_app;

-- Deletion is only allowed where erasure needs it.
GRANT DELETE ON identity.principals, consent.notice_items TO dpdp_app;

-- Tenant secrets are never readable by the auditor.
REVOKE SELECT ON core.tenants, core.api_clients, core.subscribers FROM dpdp_auditor;
GRANT SELECT (tenant_id, slug, legal_name, is_sdf, dpo_contact, default_locale, created_at) ON core.tenants TO dpdp_auditor;

-- Authentication happens before the tenant is known, so it goes through a definer function
-- that exposes only the matching client row.
CREATE FUNCTION core.authenticate(p_key_hash bytea)
RETURNS TABLE (client_id uuid, tenant_id uuid, name text, scopes text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT c.client_id, c.tenant_id, c.name, c.scopes
    FROM core.api_clients c WHERE c.key_hash = p_key_hash AND c.active
$$;
REVOKE ALL ON FUNCTION core.authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.authenticate(bytea) TO dpdp_app;

-- Public portal and webhooks resolve the tenant by slug.
CREATE FUNCTION core.tenant_by_slug(p_slug text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT tenant_id FROM core.tenants WHERE slug = p_slug
$$;
REVOKE ALL ON FUNCTION core.tenant_by_slug(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.tenant_by_slug(text) TO dpdp_app;
