-- 011_security.sql: CERT-In Directions 2022 and protected systems (IT Act s.70, Protected System Rules 2018).

ALTER TABLE breach.incidents
  ADD COLUMN cyber_category text,
  ADD COLUMN protected_system_codes text[] NOT NULL DEFAULT '{}';

CREATE SCHEMA IF NOT EXISTS security;
GRANT USAGE ON SCHEMA security TO dpdp_app, dpdp_auditor;

-- Named people the rules require: CERT-In point of contact, ISSC members, CISO.
CREATE TABLE security.contacts (
  contact_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  role         text NOT NULL,
  name         text NOT NULL,
  designation  text,
  email        text,
  phone        text,
  appointed_at timestamptz NOT NULL DEFAULT now(),
  ended_at     timestamptz,
  created_by   text NOT NULL
);
CREATE UNIQUE INDEX contacts_current ON security.contacts (tenant_id, role) WHERE ended_at IS NULL;

-- Systems declared protected by Government notification under section 70(1).
CREATE TABLE security.protected_systems (
  system_id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES core.tenants,
  code            text NOT NULL,
  name            text NOT NULL,
  notification_ref text NOT NULL,              -- gazette notification declaring it protected
  declared_on     date,
  sector          text,
  description     text,
  active          boolean NOT NULL DEFAULT true,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, code)
);

-- Rule 3(3)(d): documented authorised personnel, reviewed at least once a year.
CREATE TABLE security.authorised_personnel (
  grant_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  system_id     uuid NOT NULL REFERENCES security.protected_systems,
  person        text NOT NULL,
  role          text NOT NULL,
  access_level  text NOT NULL,
  granted_by    text NOT NULL,
  granted_at    timestamptz NOT NULL DEFAULT now(),
  last_reviewed_at timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz,
  revoked_by    text
);

-- Evidence of every recurring control (ISSC meetings, audits, V/T/R analyses, NTP checks...). Append-only.
CREATE TABLE security.activities (
  activity_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  regime       text NOT NULL,
  activity     text NOT NULL,
  system_id    uuid REFERENCES security.protected_systems,
  performed_at timestamptz NOT NULL,
  summary      text NOT NULL,
  outcome      text NOT NULL DEFAULT 'ok' CHECK (outcome IN ('ok','issues_found','failed')),
  evidence_ref text,
  evidence_sha256 text,
  details      jsonb NOT NULL DEFAULT '{}',
  recorded_by  text NOT NULL,
  recorded_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON security.activities (tenant_id, activity, performed_at DESC);

SELECT core.enable_tenant_rls('security.contacts');
SELECT core.enable_tenant_rls('security.protected_systems');
SELECT core.enable_tenant_rls('security.authorised_personnel');
SELECT core.enable_tenant_rls('security.activities');

GRANT SELECT, INSERT, UPDATE ON security.contacts, security.protected_systems, security.authorised_personnel TO dpdp_app;
GRANT SELECT, INSERT ON security.activities TO dpdp_app;
GRANT SELECT ON ALL TABLES IN SCHEMA security TO dpdp_auditor;
CREATE TRIGGER activities_append_only BEFORE UPDATE OR DELETE ON security.activities
  FOR EACH ROW EXECUTE FUNCTION core.forbid_mutation();
