-- 008_definer_lookups.sql: let the security-definer lookup functions work when the schema owner is not a superuser.
--
-- FORCE ROW LEVEL SECURITY applies to the table owner too, and the lookups run before any tenant is known
-- (API key authentication, vendor attestation links, DigiLocker callbacks). A SELECT-only policy that matches only
-- the owning role lets those functions, which run as the owner, find the row. The application and auditor roles are
-- not the owner, so for them nothing changes.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['core.api_clients', 'vendor.attestations', 'identity.verification_sessions'] LOOP
    EXECUTE format(
      'CREATE POLICY owner_lookup ON %s FOR SELECT USING (pg_has_role(current_user, (SELECT relowner FROM pg_class WHERE oid = %L::regclass), ''USAGE'') AND current_user NOT IN (''dpdp_app'', ''dpdp_auditor''))',
      t, t);
  END LOOP;
END $$;
