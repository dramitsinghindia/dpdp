-- 001_core.sql: tenancy, API clients, RLS helpers, immutability helpers, audit chain.
-- Run as the schema owner (dpdp_owner). The application connects as dpdp_app,
-- which owns nothing, so FORCE ROW LEVEL SECURITY always applies to it.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS core;

CREATE TABLE core.tenants (
  tenant_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug           text NOT NULL UNIQUE,
  legal_name     text NOT NULL,
  is_sdf         boolean NOT NULL DEFAULT false,
  dpo_contact    jsonb NOT NULL,              -- Rule 9: name, email, phone, address
  default_locale text NOT NULL DEFAULT 'en-IN',
  -- secret used to derive lookup hashes of principal identifiers (stored encrypted in prod via KMS)
  hmac_key       bytea NOT NULL DEFAULT gen_random_bytes(32),
  created_at     timestamptz NOT NULL DEFAULT now()
);

-- Machine and operator credentials. key_hash = sha256(api key); scopes like 'consent:write'.
CREATE TABLE core.api_clients (
  client_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES core.tenants,
  name        text NOT NULL,
  key_hash    bytea NOT NULL UNIQUE,
  scopes      text[] NOT NULL,
  active      boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION core.current_tenant() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE FUNCTION core.forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'table %.% is append-only', TG_TABLE_SCHEMA, TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END $$;

-- Helper used by later migrations: enable + force RLS with a tenant policy.
CREATE FUNCTION core.enable_tenant_rls(tbl regclass) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
  EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (tenant_id = core.current_tenant()) '
                 'WITH CHECK (tenant_id = core.current_tenant())', tbl);
END $$;

-- ---------------------------------------------------------------------------
-- Audit log: hash-chained, append-only, gapless sequence per tenant.
-- ---------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS audit;

CREATE TABLE audit.chain_heads (
  tenant_id  uuid PRIMARY KEY REFERENCES core.tenants,
  last_seq   bigint NOT NULL DEFAULT 0,
  last_hash  bytea  NOT NULL DEFAULT '\x0000000000000000000000000000000000000000000000000000000000000000'
);

CREATE TABLE audit.events (
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  seq          bigint NOT NULL,
  occurred_at  timestamptz NOT NULL,
  recorded_at  timestamptz NOT NULL DEFAULT now(),
  actor_type   text NOT NULL CHECK (actor_type IN ('user','service','principal','processor','system','consent_manager')),
  actor_id     text NOT NULL,
  action       text NOT NULL,
  resource     text NOT NULL,
  outcome      text NOT NULL CHECK (outcome IN ('success','denied','error')),
  purpose_code text,
  trace_id     text,
  details      jsonb NOT NULL DEFAULT '{}',
  prev_hash    bytea NOT NULL,
  row_hash     bytea NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX ON audit.events (tenant_id, action, recorded_at);
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit.events
  FOR EACH ROW EXECUTE FUNCTION core.forbid_mutation();

-- Signed checkpoints over ranges of the chain (copied to WORM storage by the worker).
CREATE TABLE audit.checkpoints (
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  from_seq     bigint NOT NULL,
  to_seq       bigint NOT NULL,
  merkle_root  bytea NOT NULL,
  signature    bytea NOT NULL,
  key_id       text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, to_seq)
);
CREATE TRIGGER checkpoints_append_only BEFORE UPDATE OR DELETE ON audit.checkpoints
  FOR EACH ROW EXECUTE FUNCTION core.forbid_mutation();

SELECT core.enable_tenant_rls('audit.chain_heads');
SELECT core.enable_tenant_rls('audit.events');
SELECT core.enable_tenant_rls('audit.checkpoints');

-- ---------------------------------------------------------------------------
-- Generic outbox (all modules) and webhook subscriptions / deliveries.
-- ---------------------------------------------------------------------------
CREATE TABLE core.outbox (
  event_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  topic         text NOT NULL,                 -- 'consent.v1','erasure.v1','breach.v1'
  aggregate_key text NOT NULL,
  event_type    text NOT NULL,
  payload       jsonb NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  published_at  timestamptz
);
CREATE INDEX outbox_unpublished ON core.outbox (created_at) WHERE published_at IS NULL;

-- A consumer = an internal app or an external processor / consent manager endpoint.
CREATE TABLE core.subscribers (
  subscriber_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  code          text NOT NULL,                 -- 'crm','mailer-co'
  kind          text NOT NULL CHECK (kind IN ('internal_app','processor','consent_manager')),
  webhook_url   text,
  signing_secret bytea NOT NULL DEFAULT gen_random_bytes(32),
  topics        text[] NOT NULL,
  halt_ack_sla  interval NOT NULL DEFAULT interval '15 minutes',
  active        boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, code)
);

CREATE TABLE core.deliveries (
  delivery_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  event_id      uuid NOT NULL REFERENCES core.outbox,
  subscriber_id uuid NOT NULL REFERENCES core.subscribers,
  status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','failed','dead')),
  attempts      int NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error    text,
  delivered_at  timestamptz,
  UNIQUE (event_id, subscriber_id)
);

SELECT core.enable_tenant_rls('core.api_clients');
SELECT core.enable_tenant_rls('core.outbox');
SELECT core.enable_tenant_rls('core.subscribers');
SELECT core.enable_tenant_rls('core.deliveries');

-- Durable timers (SLA clocks, 48-hour erasure waits, breach reminders).
-- Temporal can replace this in larger deployments; the contract is the same.
CREATE TABLE core.timers (
  timer_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES core.tenants,
  kind        text NOT NULL,                   -- 'erasure.execute','dsar.sla','breach.reminder'
  ref_id      uuid NOT NULL,
  fire_at     timestamptz NOT NULL,
  payload     jsonb NOT NULL DEFAULT '{}',
  status      text NOT NULL DEFAULT 'scheduled' CHECK (status IN ('scheduled','fired','cancelled')),
  fired_at    timestamptz
);
CREATE INDEX timers_due ON core.timers (fire_at) WHERE status = 'scheduled';
SELECT core.enable_tenant_rls('core.timers');
