-- 005: envelope keys, WORM exports, principal OTP sessions, notification delivery state,
-- processor attestation links, staff identities from SSO.

-- Per-tenant data encryption keys, wrapped by the KEK in Vault/HSM (or the env master key in dev).
CREATE TABLE core.tenant_keys (
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  version      int  NOT NULL,
  wrapped_dek  bytea NOT NULL,
  kek_ref      text NOT NULL,                -- 'env:v1' | 'vault:transit/dpdp-kek:v3' | 'pkcs11:label'
  active       boolean NOT NULL DEFAULT true,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, version)
);
-- Keys are looked up before tenant context exists in some paths (e.g. worker), so no RLS here;
-- the table only holds wrapped material and is not readable by the auditor role.

CREATE TABLE audit.worm_exports (
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  to_seq       bigint NOT NULL,
  bucket       text NOT NULL,
  object_key   text NOT NULL,
  version_id   text,
  retain_until timestamptz NOT NULL,
  exported_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, to_seq)
);
SELECT core.enable_tenant_rls('audit.worm_exports');

-- Data Principal OTP login for the self-service portal.
CREATE TABLE identity.otp_challenges (
  challenge_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  principal_token text NOT NULL,
  channel        text NOT NULL CHECK (channel IN ('email','sms')),
  code_hash      bytea NOT NULL,
  attempts       int NOT NULL DEFAULT 0,
  expires_at     timestamptz NOT NULL,
  consumed_at    timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON identity.otp_challenges (tenant_id, principal_token, created_at);
SELECT core.enable_tenant_rls('identity.otp_challenges');

-- Notification delivery state.
ALTER TABLE notify.messages ADD COLUMN attempts int NOT NULL DEFAULT 0;
ALTER TABLE notify.messages ADD COLUMN next_attempt_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE notify.messages ADD COLUMN provider_ref text;
ALTER TABLE notify.messages DROP CONSTRAINT messages_status_check;
ALTER TABLE notify.messages ADD CONSTRAINT messages_status_check CHECK (status IN ('queued','sent','failed','dead','skipped'));

-- One-time links for processors to complete attestations without an account.
ALTER TABLE vendor.attestations ADD COLUMN access_token_hash bytea;
ALTER TABLE vendor.attestations ADD COLUMN token_expires_at timestamptz;
CREATE UNIQUE INDEX ON vendor.attestations (access_token_hash) WHERE access_token_hash IS NOT NULL;

CREATE FUNCTION vendor.attestation_by_token(p_hash bytea)
RETURNS TABLE (attestation_id uuid, tenant_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = vendor, pg_temp AS $$
  SELECT a.attestation_id, a.tenant_id FROM vendor.attestations a
   WHERE a.access_token_hash = p_hash AND a.token_expires_at > now() AND a.status IN ('requested','overdue')
$$;
REVOKE ALL ON FUNCTION vendor.attestation_by_token(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vendor.attestation_by_token(bytea) TO dpdp_app;

-- Staff identities seen through SSO (for audit attribution and role mapping).
CREATE TABLE core.staff (
  tenant_id   uuid NOT NULL REFERENCES core.tenants,
  subject     text NOT NULL,                 -- OIDC 'sub'
  email       text,
  roles       text[] NOT NULL DEFAULT '{}',
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, subject)
);
SELECT core.enable_tenant_rls('core.staff');

GRANT SELECT, INSERT, UPDATE ON core.tenant_keys, audit.worm_exports, identity.otp_challenges, core.staff TO dpdp_app;
GRANT SELECT ON audit.worm_exports, core.staff TO dpdp_auditor;
GRANT USAGE ON SCHEMA vendor TO dpdp_app;
