-- 002_identity_consent.sql: principals (tokenisation vault), purposes, notices, consent ledger.

CREATE SCHEMA IF NOT EXISTS identity;

-- One row per Data Principal. The ledger and every other table only ever see principal_token.
-- Deleting this row (crypto-shredding) makes the ledger unlinkable while keeping proof of consent.
CREATE TABLE identity.principals (
  tenant_id        uuid NOT NULL REFERENCES core.tenants,
  principal_token  text NOT NULL,              -- random 'pt_...' token
  ref_hash         bytea NOT NULL,             -- HMAC(tenant.hmac_key, principal_ref) for lookup
  ref_ciphertext   bytea NOT NULL,             -- AES-256-GCM(principal_ref) with tenant DEK
  contact_ciphertext bytea,                    -- AES-256-GCM(json {email, mobile}) for notices
  preferred_locale text NOT NULL DEFAULT 'en-IN',
  date_of_birth    date,
  is_minor         boolean NOT NULL DEFAULT false,
  disability_guardianship boolean NOT NULL DEFAULT false,
  guardian_state   text NOT NULL DEFAULT 'not_required'
                   CHECK (guardian_state IN ('not_required','pending','verified','rejected')),
  last_activity_at timestamptz NOT NULL DEFAULT now(),
  erased_at        timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, principal_token),
  UNIQUE (tenant_id, ref_hash)
);

CREATE TABLE identity.guardian_verifications (
  verification_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL REFERENCES core.tenants,
  child_token      text NOT NULL,
  guardian_token   text NOT NULL,
  relationship     text NOT NULL CHECK (relationship IN ('parent','lawful_guardian')),
  method           text NOT NULL CHECK (method IN ('existing_verified_adult','digilocker_token','virtual_token','court_order','manual_review')),
  evidence_ref     text NOT NULL,              -- reference only; documents are never stored here
  status           text NOT NULL CHECK (status IN ('verified','rejected')),
  verified_by      text NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now()
);

SELECT core.enable_tenant_rls('identity.principals');
SELECT core.enable_tenant_rls('identity.guardian_verifications');

-- ---------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS consent;

CREATE TABLE consent.purposes (
  purpose_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES core.tenants,
  code            text NOT NULL,
  title           text NOT NULL,
  lawful_basis    text NOT NULL CHECK (lawful_basis IN ('consent','legitimate_use')),
  legitimate_use_clause text,
  data_categories text[] NOT NULL,
  tags            text[] NOT NULL DEFAULT '{}',   -- 'profiling','targeted_ads','tracking','behavioural_monitoring'
  child_exemption text,                           -- Fourth Schedule clause, if any
  is_essential    boolean NOT NULL DEFAULT false,
  active          boolean NOT NULL DEFAULT true,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, code),
  CHECK (lawful_basis <> 'legitimate_use' OR legitimate_use_clause IS NOT NULL)
);

CREATE TABLE consent.notice_versions (
  notice_version_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  notice_code   text NOT NULL,
  version       int  NOT NULL,
  status        text NOT NULL CHECK (status IN ('draft','published','retired')),
  required_locales text[] NOT NULL,
  locale_waiver jsonb,                          -- DPO waiver for missing locales
  content_hash  bytea,
  published_at  timestamptz,
  published_by  text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, notice_code, version)
);

CREATE TABLE consent.notice_items (
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  notice_version_id uuid NOT NULL REFERENCES consent.notice_versions,
  purpose_id    uuid NOT NULL REFERENCES consent.purposes,
  locale        text NOT NULL,
  body          jsonb NOT NULL,
  item_hash     bytea NOT NULL,
  translator_attestation jsonb,
  PRIMARY KEY (notice_version_id, purpose_id, locale)
);

-- Published notice items may not change.
CREATE FUNCTION consent.freeze_published_items() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE st text;
BEGIN
  SELECT status INTO st FROM consent.notice_versions
   WHERE notice_version_id = COALESCE(OLD.notice_version_id, NEW.notice_version_id);
  IF st <> 'draft' THEN
    RAISE EXCEPTION 'notice version is % and cannot be modified', st USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN COALESCE(NEW, OLD);
END $$;
CREATE TRIGGER notice_items_frozen BEFORE INSERT OR UPDATE OR DELETE ON consent.notice_items
  FOR EACH ROW EXECUTE FUNCTION consent.freeze_published_items();

CREATE TYPE consent.artifact_status AS ENUM ('granted','denied','withdrawn','expired');
CREATE TYPE consent.artifact_source AS ENUM ('direct','consent_manager','guardian','import','system');

CREATE TABLE consent.consent_artifacts (
  artifact_id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES core.tenants,
  principal_token   text NOT NULL,
  purpose_id        uuid NOT NULL REFERENCES consent.purposes,
  consent_seq       bigint NOT NULL,
  status            consent.artifact_status NOT NULL,
  notice_version_id uuid REFERENCES consent.notice_versions,
  notice_item_hash  bytea,
  locale            text NOT NULL,
  source            consent.artifact_source NOT NULL,
  consent_manager_code text,
  cm_artifact_ref   text,
  guardian_token    text,
  guardian_verification_id uuid,
  captured_via      text NOT NULL,
  evidence          jsonb NOT NULL DEFAULT '{}',
  receipt_id        text,
  occurred_at       timestamptz NOT NULL,
  recorded_at       timestamptz NOT NULL DEFAULT now(),
  prev_hash         bytea,
  row_hash          bytea NOT NULL,
  UNIQUE (tenant_id, principal_token, purpose_id, consent_seq)
);
CREATE INDEX ON consent.consent_artifacts (tenant_id, receipt_id);
CREATE TRIGGER artifacts_append_only BEFORE UPDATE OR DELETE ON consent.consent_artifacts
  FOR EACH ROW EXECUTE FUNCTION core.forbid_mutation();

CREATE TABLE consent.consent_state (
  tenant_id       uuid NOT NULL REFERENCES core.tenants,
  principal_token text NOT NULL,
  purpose_id      uuid NOT NULL REFERENCES consent.purposes,
  status          consent.artifact_status NOT NULL,
  consent_seq     bigint NOT NULL,
  artifact_id     uuid NOT NULL,
  last_hash       bytea NOT NULL,
  updated_at      timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, principal_token, purpose_id)
);

CREATE TABLE consent.halt_acknowledgments (
  tenant_id     uuid NOT NULL REFERENCES core.tenants,
  artifact_id   uuid NOT NULL REFERENCES consent.consent_artifacts,
  subscriber_id uuid NOT NULL REFERENCES core.subscribers,
  due_at        timestamptz NOT NULL,
  acked_at      timestamptz,
  ack_detail    jsonb,
  PRIMARY KEY (tenant_id, artifact_id, subscriber_id)
);

-- Inbound Consent Manager events (idempotency + sequencing).
CREATE TABLE consent.cm_events (
  tenant_id      uuid NOT NULL REFERENCES core.tenants,
  subscriber_id  uuid NOT NULL REFERENCES core.subscribers,
  event_id       text NOT NULL,
  cm_sequence    bigint NOT NULL,
  received_at    timestamptz NOT NULL DEFAULT now(),
  result         text NOT NULL,
  payload        jsonb NOT NULL,
  PRIMARY KEY (tenant_id, subscriber_id, event_id)
);

SELECT core.enable_tenant_rls('consent.purposes');
SELECT core.enable_tenant_rls('consent.notice_versions');
SELECT core.enable_tenant_rls('consent.notice_items');
SELECT core.enable_tenant_rls('consent.consent_artifacts');
SELECT core.enable_tenant_rls('consent.consent_state');
SELECT core.enable_tenant_rls('consent.halt_acknowledgments');
SELECT core.enable_tenant_rls('consent.cm_events');
