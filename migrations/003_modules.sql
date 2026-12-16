-- 003_modules.sql: vendor, inventory, lifecycle (retention/erasure), rights, breach, governance, notify.

-- ------------------------------------------------------------------ vendor
CREATE SCHEMA IF NOT EXISTS vendor;

CREATE TABLE vendor.processors (
  processor_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  code           text NOT NULL,
  legal_name     text NOT NULL,
  processing_locations text[] NOT NULL DEFAULT '{IN}',
  certifications text[] NOT NULL DEFAULT '{}',
  subscriber_id  uuid REFERENCES core.subscribers,   -- webhook endpoint for consent/erasure events
  erasure_sla    interval NOT NULL DEFAULT interval '7 days',
  breach_notice_sla interval NOT NULL DEFAULT interval '24 hours',
  risk_score     int NOT NULL DEFAULT 50 CHECK (risk_score BETWEEN 0 AND 100),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('onboarding','active','suspended','offboarded')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, code)
);

CREATE TABLE vendor.dpas (
  dpa_id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  processor_id   uuid NOT NULL REFERENCES vendor.processors,
  version        text NOT NULL,
  effective_from date NOT NULL,
  expires_on     date,
  clauses        jsonb NOT NULL,   -- {security_measures:true, breach_notice_hours:24, erasure_on_instruction:true, audit_rights:true, subprocessor_approval:true, cross_border_restricted:true}
  document_ref   text,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE vendor.attestations (
  attestation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  processor_id   uuid NOT NULL REFERENCES vendor.processors,
  campaign       text NOT NULL,                     -- 'annual-2027','post-incident-BR-...'
  due_on         date NOT NULL,
  status         text NOT NULL DEFAULT 'requested' CHECK (status IN ('requested','submitted','accepted','rejected','overdue')),
  answers        jsonb,
  submitted_at   timestamptz,
  reviewed_by    text
);

SELECT core.enable_tenant_rls('vendor.processors');
SELECT core.enable_tenant_rls('vendor.dpas');
SELECT core.enable_tenant_rls('vendor.attestations');

-- ------------------------------------------------------------------ inventory
CREATE SCHEMA IF NOT EXISTS inventory;

CREATE TABLE inventory.systems (
  system_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  code         text NOT NULL,
  kind         text NOT NULL,
  owner_team   text NOT NULL,
  hosting      text NOT NULL CHECK (hosting IN ('on_prem','cloud_in','cloud_outside_in')),
  processor_id uuid REFERENCES vendor.processors,
  subscriber_id uuid REFERENCES core.subscribers,   -- receives erasure commands
  UNIQUE (tenant_id, code)
);

CREATE TABLE inventory.data_assets (
  asset_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES core.tenants,
  system_id    uuid NOT NULL REFERENCES inventory.systems,
  locator      text NOT NULL,
  data_category text NOT NULL,
  pii_types    text[] NOT NULL DEFAULT '{}',
  is_minor_data boolean NOT NULL DEFAULT false,
  encryption_at_rest boolean,
  masking      text NOT NULL DEFAULT 'none',
  discovered_by text NOT NULL CHECK (discovered_by IN ('scanner','manual')),
  confidence   numeric(4,3),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, system_id, locator)
);

CREATE TABLE inventory.asset_purposes (
  tenant_id  uuid NOT NULL REFERENCES core.tenants,
  asset_id   uuid NOT NULL REFERENCES inventory.data_assets,
  purpose_id uuid NOT NULL REFERENCES consent.purposes,
  PRIMARY KEY (tenant_id, asset_id, purpose_id)
);

CREATE TABLE inventory.lineage_edges (
  edge_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid NOT NULL REFERENCES core.tenants,
  from_asset uuid NOT NULL REFERENCES inventory.data_assets,
  to_asset   uuid REFERENCES inventory.data_assets,
  to_processor_id uuid REFERENCES vendor.processors,
  transfer_mechanism text,
  crosses_border boolean NOT NULL DEFAULT false,
  destination_country char(2),
  CHECK (to_asset IS NOT NULL OR to_processor_id IS NOT NULL)
);

CREATE TABLE inventory.scan_findings (
  finding_id  bigserial PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES core.tenants,
  scan_run_id uuid NOT NULL,
  system_id   uuid NOT NULL REFERENCES inventory.systems,
  locator     text NOT NULL,
  pii_type    text NOT NULL,
  match_count bigint NOT NULL,
  sample_hash bytea,
  confidence  numeric(4,3) NOT NULL,
  triage      text NOT NULL DEFAULT 'new' CHECK (triage IN ('new','confirmed','false_positive','mapped')),
  created_at  timestamptz NOT NULL DEFAULT now()
);

SELECT core.enable_tenant_rls('inventory.systems');
SELECT core.enable_tenant_rls('inventory.data_assets');
SELECT core.enable_tenant_rls('inventory.asset_purposes');
SELECT core.enable_tenant_rls('inventory.lineage_edges');
SELECT core.enable_tenant_rls('inventory.scan_findings');

-- ------------------------------------------------------------------ lifecycle
CREATE SCHEMA IF NOT EXISTS lifecycle;

CREATE TABLE lifecycle.retention_policies (
  policy_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  code           text NOT NULL,
  purpose_id     uuid REFERENCES consent.purposes,
  data_categories text[] NOT NULL,
  basis          text NOT NULL CHECK (basis IN ('inactivity','consent_withdrawn','purpose_complete','statutory')),
  duration       interval NOT NULL,
  pre_erasure_notice interval NOT NULL DEFAULT interval '48 hours',
  action         text NOT NULL CHECK (action IN ('erase','anonymise','pseudonymise')),
  statutory_overrides jsonb NOT NULL DEFAULT '[]',   -- [{law, categories[], retain:'P6Y', action:'restrict'}]
  active         boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, code)
);

CREATE TABLE lifecycle.legal_holds (
  hold_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  reference      text NOT NULL,                     -- 'LH-42 / civil suit 123/2026'
  principal_token text,                             -- null = not principal-scoped
  system_id      uuid REFERENCES inventory.systems,
  data_categories text[],
  reason         text NOT NULL,
  placed_by      text NOT NULL,
  placed_at      timestamptz NOT NULL DEFAULT now(),
  released_at    timestamptz,
  released_by    text
);

CREATE TABLE lifecycle.erasure_cascades (
  cascade_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  principal_token text NOT NULL,
  trigger_type   text NOT NULL CHECK (trigger_type IN ('dsar','consent_withdrawn','retention_policy','manual')),
  trigger_ref    text,
  purpose_codes  text[],                            -- null = all purposes
  mode           text NOT NULL CHECK (mode IN ('erase','anonymise')),
  include_processors boolean NOT NULL DEFAULT true,
  status         text NOT NULL CHECK (status IN ('awaiting_notice','running','completed','partially_completed','cancelled','on_hold')),
  notice_sent_at timestamptz,
  execute_after  timestamptz,
  deadline       timestamptz,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  completed_at   timestamptz
);

CREATE TABLE lifecycle.erasure_tasks (
  task_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  cascade_id     uuid NOT NULL REFERENCES lifecycle.erasure_cascades,
  target_type    text NOT NULL CHECK (target_type IN ('system','processor')),
  system_id      uuid REFERENCES inventory.systems,
  processor_id   uuid REFERENCES vendor.processors,
  asset_ids      uuid[] NOT NULL DEFAULT '{}',
  action         text NOT NULL CHECK (action IN ('erase','anonymise','restrict','none')),
  status         text NOT NULL CHECK (status IN ('queued','sent','done','excepted','failed','refused')),
  exception      jsonb,                             -- {type:'legal_hold'|'statutory_retention', ref, retain_until}
  respond_by     timestamptz,
  receipt        jsonb,
  updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Journal replayed after any backup restore (tokens + locators only, no PII).
CREATE TABLE lifecycle.erasure_journal (
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  cascade_id     uuid NOT NULL,
  principal_token text NOT NULL,
  system_id      uuid,
  asset_ids      uuid[],
  executed_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER erasure_journal_append_only BEFORE UPDATE OR DELETE ON lifecycle.erasure_journal
  FOR EACH ROW EXECUTE FUNCTION core.forbid_mutation();

SELECT core.enable_tenant_rls('lifecycle.retention_policies');
SELECT core.enable_tenant_rls('lifecycle.legal_holds');
SELECT core.enable_tenant_rls('lifecycle.erasure_cascades');
SELECT core.enable_tenant_rls('lifecycle.erasure_tasks');
SELECT core.enable_tenant_rls('lifecycle.erasure_journal');

-- ------------------------------------------------------------------ rights
CREATE SCHEMA IF NOT EXISTS rights;

CREATE TABLE rights.requests (
  request_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES core.tenants,
  reference_no    text NOT NULL,
  principal_token text NOT NULL,
  acting_as       text NOT NULL DEFAULT 'self' CHECK (acting_as IN ('self','guardian','nominee')),
  actor_token     text,
  type            text NOT NULL CHECK (type IN ('access','correction','completion','updating','erasure','nomination','grievance')),
  status          text NOT NULL DEFAULT 'received' CHECK (status IN
                  ('received','in_progress','awaiting_processor','on_hold_legal','fulfilled','partially_fulfilled','rejected','closed')),
  channel         text NOT NULL,
  locale          text NOT NULL DEFAULT 'en-IN',
  details         jsonb NOT NULL DEFAULT '{}',
  received_at     timestamptz NOT NULL DEFAULT now(),
  due_at          timestamptz NOT NULL,
  closed_at       timestamptz,
  outcome         jsonb,
  assigned_to     text,
  escalation_level smallint NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, reference_no)
);
CREATE INDEX ON rights.requests (tenant_id, status, due_at);

CREATE TABLE rights.fulfilment_tasks (
  task_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES core.tenants,
  request_id  uuid NOT NULL REFERENCES rights.requests,
  asset_id    uuid REFERENCES inventory.data_assets,
  action      text NOT NULL,
  status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open','done','excepted','failed')),
  exception_reason text,
  receipt     jsonb,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE rights.sla_events (
  tenant_id  uuid NOT NULL REFERENCES core.tenants,
  request_id uuid NOT NULL REFERENCES rights.requests,
  event      text NOT NULL,
  at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE rights.nominations (
  nomination_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES core.tenants,
  principal_token text NOT NULL,
  nominee_name_ciphertext bytea NOT NULL,
  nominee_contact_ciphertext bytea NOT NULL,
  status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked','invoked')),
  invoked_evidence_ref text,
  created_at      timestamptz NOT NULL DEFAULT now()
);

SELECT core.enable_tenant_rls('rights.requests');
SELECT core.enable_tenant_rls('rights.fulfilment_tasks');
SELECT core.enable_tenant_rls('rights.sla_events');
SELECT core.enable_tenant_rls('rights.nominations');

-- ------------------------------------------------------------------ breach
CREATE SCHEMA IF NOT EXISTS breach;

CREATE TABLE breach.incidents (
  incident_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  reference_no  text NOT NULL,
  title         text NOT NULL,
  detected_at   timestamptz NOT NULL,
  aware_at      timestamptz NOT NULL,
  occurred_from timestamptz,
  occurred_to   timestamptz,
  status        text NOT NULL DEFAULT 'triage' CHECK (status IN ('triage','contained','intimated','report_filed','closed')),
  severity      text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  nature        text NOT NULL CHECK (nature IN ('unauthorised_access','unauthorised_disclosure','loss','alteration','destruction','unavailability')),
  data_categories text[] NOT NULL,
  affected_principals_est bigint,
  involves_children boolean NOT NULL DEFAULT false,
  data_encrypted boolean,
  processor_id  uuid REFERENCES vendor.processors,
  locations     text[] NOT NULL DEFAULT '{}',
  root_cause    text,
  mitigation    text,
  report_due_at timestamptz NOT NULL,                  -- aware_at + 72h
  report_due_effective_at timestamptz NOT NULL,        -- moved only by a granted extension
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, reference_no)
);

CREATE TABLE breach.affected_principals (
  tenant_id       uuid NOT NULL REFERENCES core.tenants,
  incident_id     uuid NOT NULL REFERENCES breach.incidents,
  principal_token text NOT NULL,
  data_categories text[] NOT NULL,
  notified_at     timestamptz,
  PRIMARY KEY (tenant_id, incident_id, principal_token)
);

CREATE TABLE breach.intimations (
  intimation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  incident_id   uuid NOT NULL REFERENCES breach.incidents,
  recipient     text NOT NULL CHECK (recipient IN ('board_initial','board_supplement','board_detailed','principals','processor','cert_in','sectoral_regulator')),
  content       jsonb NOT NULL,
  content_hash  bytea NOT NULL,
  status        text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','approved','sent')),
  approved_by   text,
  approved_at   timestamptz,
  sent_at       timestamptz,
  external_ref  text,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE breach.extensions (
  extension_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  incident_id   uuid NOT NULL REFERENCES breach.incidents,
  requested_at  timestamptz NOT NULL DEFAULT now(),
  reason        text NOT NULL,
  requested_until timestamptz NOT NULL,
  board_decision text NOT NULL DEFAULT 'pending' CHECK (board_decision IN ('pending','granted','denied')),
  decided_at    timestamptz,
  granted_until timestamptz
);

CREATE TABLE breach.timeline (
  tenant_id   uuid NOT NULL REFERENCES core.tenants,
  incident_id uuid NOT NULL REFERENCES breach.incidents,
  at          timestamptz NOT NULL DEFAULT now(),
  actor       text NOT NULL,
  entry       text NOT NULL,
  evidence_ref text
);

SELECT core.enable_tenant_rls('breach.incidents');
SELECT core.enable_tenant_rls('breach.affected_principals');
SELECT core.enable_tenant_rls('breach.intimations');
SELECT core.enable_tenant_rls('breach.extensions');
SELECT core.enable_tenant_rls('breach.timeline');

-- ------------------------------------------------------------------ governance
CREATE SCHEMA IF NOT EXISTS governance;

CREATE TABLE governance.dpias (
  dpia_id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  title         text NOT NULL,
  template      text NOT NULL CHECK (template IN ('new_purpose','new_technology','large_scale','children','sdf_annual')),
  purpose_ids   uuid[] NOT NULL DEFAULT '{}',
  status        text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','in_review','approved','rejected','needs_review')),
  answers       jsonb NOT NULL DEFAULT '{}',
  risks         jsonb NOT NULL DEFAULT '[]',     -- [{risk, likelihood 1-5, impact 1-5, mitigation, owner}]
  approved_by   text,
  approved_at   timestamptz,
  next_review_on date,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE governance.algorithms (
  algorithm_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  name          text NOT NULL,
  purpose_ids   uuid[] NOT NULL DEFAULT '{}',
  inputs        text[] NOT NULL,
  owner         text NOT NULL,
  last_assessed_at timestamptz,
  assessment    jsonb,                           -- {fairness:{...}, accuracy:{...}, risk_to_rights:'low'}
  UNIQUE (tenant_id, name)
);

SELECT core.enable_tenant_rls('governance.dpias');
SELECT core.enable_tenant_rls('governance.algorithms');

-- ------------------------------------------------------------------ notify
CREATE SCHEMA IF NOT EXISTS notify;

CREATE TABLE notify.messages (
  message_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  principal_token text,
  template      text NOT NULL,                  -- 'pre_erasure_48h','breach_principal','dsar_ack'
  locale        text NOT NULL,
  channel       text NOT NULL,                  -- 'email','sms','in_app','outbox_file'
  rendered      jsonb NOT NULL,
  status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sent','failed')),
  ref_type      text,
  ref_id        uuid,
  created_at    timestamptz NOT NULL DEFAULT now(),
  sent_at       timestamptz,
  error         text
);
SELECT core.enable_tenant_rls('notify.messages');
