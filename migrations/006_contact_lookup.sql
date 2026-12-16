-- 006: HMAC lookup hashes of contact points so Data Principals can sign in to the portal with
-- the email or mobile they gave, without storing those values in clear.
ALTER TABLE identity.principals ADD COLUMN email_hash bytea;
ALTER TABLE identity.principals ADD COLUMN mobile_hash bytea;
CREATE INDEX ON identity.principals (tenant_id, email_hash) WHERE email_hash IS NOT NULL;
CREATE INDEX ON identity.principals (tenant_id, mobile_hash) WHERE mobile_hash IS NOT NULL;

-- Pending guardian verifications started through an external verifier (DigiLocker / token issuer).
CREATE TABLE identity.verification_sessions (
  state         text PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  guardian_token text NOT NULL,
  child_token   text NOT NULL,
  relationship  text NOT NULL,
  method        text NOT NULL,
  expires_at    timestamptz NOT NULL,
  completed_at  timestamptz
);
SELECT core.enable_tenant_rls('identity.verification_sessions');
GRANT SELECT, INSERT, UPDATE ON identity.verification_sessions TO dpdp_app;

CREATE FUNCTION identity.verification_session_tenant(p_state text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = identity, pg_temp AS $$
  SELECT tenant_id FROM identity.verification_sessions WHERE state = p_state AND expires_at > now() AND completed_at IS NULL
$$;
REVOKE ALL ON FUNCTION identity.verification_session_tenant(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.verification_session_tenant(text) TO dpdp_app;
