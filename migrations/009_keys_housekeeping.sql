-- 009_keys_housekeeping.sql: API key lifecycle and housekeeping of short-lived operational rows.

ALTER TABLE core.api_clients
  ADD COLUMN expires_at   timestamptz,
  ADD COLUMN last_used_at timestamptz,
  ADD COLUMN revoked_at   timestamptz,
  ADD COLUMN revoked_by   text,
  ADD COLUMN rotated_from uuid REFERENCES core.api_clients;

DROP FUNCTION core.authenticate(bytea);
CREATE FUNCTION core.authenticate(p_key_hash bytea)
RETURNS TABLE (client_id uuid, tenant_id uuid, name text, scopes text[], rate_limit_per_min int, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp AS $$
  SELECT c.client_id, c.tenant_id, c.name, c.scopes, t.rate_limit_per_min, c.expires_at
    FROM core.api_clients c JOIN core.tenants t USING (tenant_id)
   WHERE c.key_hash = p_key_hash AND c.active AND c.revoked_at IS NULL
     AND (c.expires_at IS NULL OR c.expires_at > now()) AND t.status = 'active'
$$;
REVOKE ALL ON FUNCTION core.authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.authenticate(bytea) TO dpdp_app;

-- Housekeeping: rows that only matter for a short time. The audit log, consent ledger and erasure journal are
-- never touched; notices sent to principals are kept for DPDP_NOTIFY_RETENTION_DAYS (at least a year).
GRANT DELETE ON identity.otp_challenges, identity.verification_sessions, core.deliveries, core.outbox, core.timers,
  notify.messages TO dpdp_app;
CREATE INDEX IF NOT EXISTS deliveries_delivered ON core.deliveries (delivered_at) WHERE status = 'delivered';
