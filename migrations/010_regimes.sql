-- 010_regimes.sql: per-law rule packs (GDPR, UK GDPR, CCPA/CPRA alongside DPDP).
-- With regimes = {dpdp} (the default) nothing behaves differently from before.

ALTER TABLE core.tenants ADD COLUMN regimes text[] NOT NULL DEFAULT '{dpdp}'
  CHECK (cardinality(regimes) BETWEEN 1 AND 10);
GRANT UPDATE (regimes) ON core.tenants TO dpdp_app;
GRANT SELECT (regimes) ON core.tenants TO dpdp_auditor;

-- Legal bases beyond consent (GDPR Art. 6) and CCPA's notice-at-collection model.
ALTER TABLE consent.purposes DROP CONSTRAINT purposes_lawful_basis_check;
ALTER TABLE consent.purposes ADD CONSTRAINT purposes_lawful_basis_check CHECK (lawful_basis IN
  ('consent','legitimate_use','contract','legal_obligation','vital_interests','public_task','legitimate_interests','notice'));
ALTER TABLE consent.purposes
  ADD COLUMN basis_note text,
  ADD COLUMN opt_out_category text CHECK (opt_out_category IN ('sale','share','sensitive'));

-- Rights requests carry the law they were made under, and the clock rules that law allows.
ALTER TABLE rights.requests DROP CONSTRAINT requests_type_check;
ALTER TABLE rights.requests ADD CONSTRAINT requests_type_check CHECK (type IN
  ('access','correction','completion','updating','erasure','nomination','grievance',
   'restriction','portability','objection','opt_out','limit_sensitive'));
ALTER TABLE rights.requests DROP CONSTRAINT requests_status_check;
ALTER TABLE rights.requests ADD CONSTRAINT requests_status_check CHECK (status IN
  ('received','in_progress','awaiting_processor','on_hold_legal','awaiting_requester','fulfilled','partially_fulfilled',
   'rejected','closed'));
ALTER TABLE rights.requests
  ADD COLUMN regime          text NOT NULL DEFAULT 'dpdp',
  ADD COLUMN ack_due_at      timestamptz,
  ADD COLUMN extended_at     timestamptz,
  ADD COLUMN extension_reason text,
  ADD COLUMN paused_at       timestamptz,
  ADD COLUMN paused_status   text;

-- Opt-outs: CCPA "do not sell or share" (including Global Privacy Control), "limit sensitive", GDPR objections.
CREATE TABLE consent.opt_outs (
  opt_out_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES core.tenants,
  principal_token text NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('sale_share','sensitive','objection')),
  purpose_code    text,                       -- objection to one purpose; NULL = every purpose of that kind
  regime          text NOT NULL,
  source          text NOT NULL CHECK (source IN ('gpc','portal','api','request')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  comply_by       timestamptz,
  revoked_at      timestamptz,
  revoked_source  text
);
CREATE UNIQUE INDEX opt_outs_active ON consent.opt_outs (tenant_id, principal_token, kind, coalesce(purpose_code, ''))
  WHERE revoked_at IS NULL;
SELECT core.enable_tenant_rls('consent.opt_outs');
GRANT SELECT, INSERT, UPDATE ON consent.opt_outs TO dpdp_app;
GRANT SELECT ON consent.opt_outs TO dpdp_auditor;

-- Breach notification duties per law (regulators, individuals, attorneys general).
CREATE TABLE breach.obligations (
  obligation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  incident_id   uuid NOT NULL REFERENCES breach.incidents,
  regime        text NOT NULL,
  recipient     text NOT NULL,
  label         text NOT NULL,
  ref           text,
  condition     text,
  due_at        timestamptz,
  due_rule      text,
  status        text NOT NULL DEFAULT 'open' CHECK (status IN ('open','done','not_required')),
  done_at       timestamptz,
  done_by       text,
  note          text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (incident_id, regime, recipient)
);
SELECT core.enable_tenant_rls('breach.obligations');
GRANT SELECT, INSERT, UPDATE ON breach.obligations TO dpdp_app;
GRANT SELECT ON breach.obligations TO dpdp_auditor;
