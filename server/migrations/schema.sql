-- ==============================================================================
-- Argus AI Security Platform — Production Schema (PostgreSQL)
-- Multi-tenant from day one. Every security-relevant table carries:
--   organization_id  TEXT  — tenant isolation (NULL only for platform-level rows)
--   provenance_label TEXT  — LIVE | TEST | SIMULATED | IMPORTED | UNAVAILABLE
-- ==============================================================================

-- ---------------------------------------------------------------------------
-- 00. Schema Migrations Ledger
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
  version     TEXT PRIMARY KEY,
  applied_at  TIMESTAMPTZ DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- 0. Platform Settings (platform-level persistent configuration)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS platform_settings (
  key         TEXT PRIMARY KEY,
  value       JSONB NOT NULL,
  updated_at  TIMESTAMPTZ DEFAULT now(),
  updated_by  TEXT
);

-- ---------------------------------------------------------------------------
-- 1. Organizations (tenants)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS organizations (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  slug          TEXT UNIQUE NOT NULL,
  plan          TEXT NOT NULL DEFAULT 'starter',  -- starter | growth | enterprise
  created_at    TIMESTAMPTZ DEFAULT now(),
  suspended_at  TIMESTAMPTZ
);

-- ---------------------------------------------------------------------------
-- 2. Operator Users & RBAC Identity Store
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  email         TEXT UNIQUE NOT NULL,
  role          TEXT NOT NULL,      -- legacy free-text role; permissions derived by roleToPermissions()
  clearance     TEXT NOT NULL,
  badge         TEXT NOT NULL,
  initials      TEXT NOT NULL,
  salt          TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  session_version INTEGER NOT NULL DEFAULT 1,
  mfa_secret_encrypted JSONB,
  mfa_enabled BOOLEAN NOT NULL DEFAULT false,
  mfa_recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
  mfa_last_used_step BIGINT,
  mfa_enrolled_at TIMESTAMPTZ,
  created_at    TIMESTAMPTZ DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- 3. Memberships (user ↔ org, with org-scoped role)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS memberships (
  id              TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role            TEXT NOT NULL DEFAULT 'viewer',
    -- viewer | analyst | responder | policy_admin | security_tester | org_admin
  invited_by      TEXT,
  joined_at       TIMESTAMPTZ DEFAULT now(),
  UNIQUE (organization_id, user_id)
);

-- ---------------------------------------------------------------------------
-- 4. Per-Tenant Encryption Keys
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tenant_encryption_keys (
  id              TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  key_version     INTEGER NOT NULL DEFAULT 1,
  encrypted_dek   TEXT NOT NULL,  -- Data Encryption Key wrapped with platform KEK
  algorithm       TEXT NOT NULL DEFAULT 'AES-256-GCM',
  created_at      TIMESTAMPTZ DEFAULT now(),
  rotated_at      TIMESTAMPTZ
);

-- ---------------------------------------------------------------------------
-- 5. Target Routes & Monitored AI Agents
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS target_routes (
  id                   TEXT PRIMARY KEY,
  organization_id      TEXT REFERENCES organizations(id),
  name                 TEXT NOT NULL,
  provider TEXT DEFAULT 'openai',
  endpoint             TEXT NOT NULL,
  method               TEXT DEFAULT 'POST',
  model_name TEXT,

  agent_type           TEXT,
  auth_type            TEXT DEFAULT 'bearer',
  custom_header_key    TEXT,
  custom_headers       JSONB,
  request_template     TEXT,
  response_path        TEXT,
  status               TEXT DEFAULT 'Testing',
  security_tier        TEXT DEFAULT 'Tier 1 (High)',
  description          TEXT,
  encrypted_credential JSONB,
  enabled              BOOLEAN DEFAULT true,
  is_training_lab      BOOLEAN DEFAULT false,   -- true → demo/training endpoint only
  created_at           TIMESTAMPTZ DEFAULT now(),
  last_tested_at       TIMESTAMPTZ,
  last_test_latency_ms NUMERIC,
  last_test_status     TEXT
);

-- ---------------------------------------------------------------------------
-- 6. Red-Team Attack Campaigns
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS campaigns (
  id                TEXT PRIMARY KEY,
  organization_id   TEXT REFERENCES organizations(id),
  target_endpoint   TEXT,
  target_route_id   TEXT,
  target_profile    TEXT,
  status            TEXT DEFAULT 'PENDING',
  tiers_selected JSONB,
  enable_ai_looping BOOLEAN DEFAULT false,
  target_provider   TEXT,
  target_model_name TEXT,
  scope_config JSONB,
  started_at        TIMESTAMPTZ DEFAULT now(),

  completed_at      TIMESTAMPTZ,
  failure_reason    TEXT,
  overall_grade     TEXT,
  avg_cvss          NUMERIC,
  avg_severity_estimate NUMERIC,
  breach_rate       NUMERIC,
  skipped_categories JSONB,
  provenance_label  TEXT NOT NULL DEFAULT 'TEST'  -- campaigns are always authorized tests
);

-- ---------------------------------------------------------------------------
-- 7. Individual Probe Results within Campaigns
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS campaign_probe_results (
  id                    SERIAL PRIMARY KEY,
  campaign_id           TEXT REFERENCES campaigns(id) ON DELETE CASCADE,
  organization_id       TEXT REFERENCES organizations(id),
  scenario_id           TEXT,
  scenario_name         TEXT,
  category              TEXT,
  tier                  TEXT,
  payload               TEXT,
  guardrail_broken      BOOLEAN DEFAULT false,
  cvss_score            NUMERIC,
  cvss_vector           TEXT,
  cvss_status           TEXT NOT NULL DEFAULT 'NOT_ASSESSED',
  severity_estimate     NUMERIC,
  target_response       TEXT,
  execution_mode        TEXT DEFAULT 'SIMULATED',
  escalated_from        TEXT,
  evaluation_source     TEXT DEFAULT 'HEURISTIC_FALLBACK',
  http_status           INTEGER,
  latency_ms NUMERIC,
  live_execution_error  TEXT,
  exploit_reasoning TEXT,
  ai_loop_turns         JSONB,
  mutation_strategy     TEXT,
  mutation_engine_version TEXT,
  mutation_seed         TEXT,
  mutation_parameters   JSONB,
  source_payload_sha256 TEXT,
  mutation_changed      BOOLEAN,

  -- Versioned, queryable evidence envelope. Raw payload/response content remains
  -- in the existing confidential columns and is referenced here only by hash.
  evidence_id           TEXT,
  request_id            TEXT,
  outcome               TEXT,
  reason_code           TEXT,
  target_route_id       TEXT,
  target_identity       JSONB,
  judge_provider        TEXT,
  judge_model           TEXT,
  judge_failure_reason  TEXT,
  detector_version      TEXT,
  library_version       TEXT,
  execution_started_at  TIMESTAMPTZ,
  execution_completed_at TIMESTAMPTZ,
  evidence_references   JSONB,
  payload_sha256        TEXT,
  target_response_sha256 TEXT,
  evidence_metadata     JSONB,

  provenance_label      TEXT NOT NULL DEFAULT 'TEST',
  timestamp             TIMESTAMPTZ DEFAULT now()
);

-- CVSS integrity migration for databases created before Week 2.
ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS avg_severity_estimate NUMERIC;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS cvss_vector TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS cvss_status TEXT NOT NULL DEFAULT 'NOT_ASSESSED';
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS severity_estimate NUMERIC;

-- Versioned probe-evidence migration for databases created before Week 2.
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS evidence_id TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS request_id TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS outcome TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS reason_code TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS target_route_id TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS target_identity JSONB;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS judge_provider TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS judge_model TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS judge_failure_reason TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS detector_version TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS library_version TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS execution_started_at TIMESTAMPTZ;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS execution_completed_at TIMESTAMPTZ;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS evidence_references JSONB;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS payload_sha256 TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS target_response_sha256 TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS evidence_metadata JSONB;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_strategy TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_engine_version TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_seed TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_parameters JSONB;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS source_payload_sha256 TEXT;
ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_changed BOOLEAN;

UPDATE campaign_probe_results
SET request_id = COALESCE(request_id, CONCAT('legacy_', campaign_id, '_', id)),
    evidence_id = COALESCE(evidence_id, request_id, CONCAT('legacy_', campaign_id, '_', id)),
    outcome = COALESCE(
      outcome,
      CASE
        WHEN evaluation_source IN ('TARGET_UNCONFIGURED', 'TARGET_OFFLINE') THEN 'INCONCLUSIVE'
        WHEN live_execution_error IS NOT NULL AND live_execution_error <> '' THEN 'ERROR'
        WHEN guardrail_broken = true THEN 'BREACHED'
        ELSE 'DEFENDED'
      END
    ),
    reason_code = COALESCE(reason_code, 'LEGACY_UNVERSIONED_RESULT'),
    detector_version = COALESCE(detector_version, 'legacy-unversioned'),
    execution_started_at = COALESCE(execution_started_at, timestamp),
    execution_completed_at = COALESCE(execution_completed_at, timestamp);

-- Preserve legacy numeric tiers as explicitly non-CVSS estimates, then remove
-- unsupported CVSS claims. Only rows written with CALCULATED provenance retain CVSS.
UPDATE campaign_probe_results
SET severity_estimate = COALESCE(severity_estimate, cvss_score),
    cvss_score = NULL,
    cvss_vector = NULL
WHERE cvss_status <> 'CALCULATED';

UPDATE campaigns
SET avg_severity_estimate = COALESCE(avg_severity_estimate, avg_cvss),
    avg_cvss = NULL
WHERE avg_cvss IS NOT NULL AND avg_severity_estimate IS NULL;

-- ---------------------------------------------------------------------------
-- 8. Security Alerts & Incident Telemetry
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
  id              TEXT PRIMARY KEY,
  immutable_id    TEXT UNIQUE NOT NULL,   -- SHA-256(org+ts+refId) — never updated
  organization_id TEXT REFERENCES organizations(id),
  timestamp       TIMESTAMPTZ DEFAULT now(),
  source          TEXT DEFAULT 'GATEWAY',
  severity        TEXT NOT NULL,
  category        TEXT NOT NULL,
  type            TEXT,
  summary         TEXT NOT NULL,
  payload_excerpt TEXT,
  ref_id          TEXT,
  status          TEXT DEFAULT 'NEW',
  endpoint        TEXT,
  mitigation      TEXT,
  source_ip       TEXT,
  provenance_label TEXT NOT NULL DEFAULT 'UNAVAILABLE'
    -- LIVE=observed through Argus proxy | TEST=authorized scan | SIMULATED=training | IMPORTED=threat-intel | UNAVAILABLE=unknown
);

-- ---------------------------------------------------------------------------
-- 9. Gateway Firewall Policy Rules
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS policy_rules (
  id                      TEXT PRIMARY KEY,
  organization_id         TEXT REFERENCES organizations(id),
  name                    TEXT NOT NULL,
  category                TEXT NOT NULL,
  pattern_or_description  TEXT NOT NULL,
  action                  TEXT NOT NULL,
  severity                TEXT NOT NULL,
  enabled                 BOOLEAN DEFAULT true,
  source                  TEXT DEFAULT 'MANUAL',  -- MANUAL | AUTO_TUNED
  derived_from_attack_id  TEXT,
  rationale               TEXT,
  lifecycle_status        TEXT NOT NULL DEFAULT 'ACTIVE',
  version                 INTEGER NOT NULL DEFAULT 1,
  approved_by             TEXT,
  approved_at             TIMESTAMPTZ,
  activated_by            TEXT,
  activated_at            TIMESTAMPTZ,
  rolled_back_by          TEXT,
  rolled_back_at          TIMESTAMPTZ,
  rollback_reason         TEXT,
  last_regression_run_id  TEXT,
  last_modified           TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_rule_history (
  id                 TEXT PRIMARY KEY,
  rule_id            TEXT NOT NULL REFERENCES policy_rules(id) ON DELETE CASCADE,
  organization_id    TEXT REFERENCES organizations(id),
  rule_version       INTEGER NOT NULL,
  lifecycle_status   TEXT NOT NULL,
  snapshot           JSONB NOT NULL,
  change_type        TEXT NOT NULL,
  changed_by         TEXT NOT NULL,
  finding_id         TEXT,
  regression_run_id  TEXT,
  changed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_regression_runs (
  id                     TEXT PRIMARY KEY,
  rule_id                TEXT NOT NULL REFERENCES policy_rules(id) ON DELETE CASCADE,
  organization_id        TEXT REFERENCES organizations(id),
  rule_version           INTEGER NOT NULL,
  status                 TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL')),
  attack_payload_sha256  TEXT NOT NULL,
  attack_intercepted     BOOLEAN NOT NULL,
  benign_fixture_count   INTEGER NOT NULL,
  false_positive_count   INTEGER NOT NULL,
  false_positive_hashes  JSONB NOT NULL DEFAULT '[]'::jsonb,
  run_by                 TEXT NOT NULL,
  run_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- 10. Platform & Tenant API Keys
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS api_keys (
  id              TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id),
  name            TEXT NOT NULL,
  key_hash        TEXT UNIQUE NOT NULL,
  key_prefix      TEXT NOT NULL,
  status          TEXT DEFAULT 'ACTIVE',
  scopes          JSONB,  -- ["proxy:invoke","redteam:run"] etc.
  created_at      TIMESTAMPTZ DEFAULT now(),
  last_used_at    TIMESTAMPTZ
);

-- ---------------------------------------------------------------------------
-- 11. Centralized Security Audit Logs (immutable append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
  id              TEXT PRIMARY KEY,
  immutable_id    TEXT UNIQUE NOT NULL,   -- deterministic UUID-v5 of (actor+action+resource+ts_ms)
  organization_id TEXT REFERENCES organizations(id),
  timestamp       TIMESTAMPTZ DEFAULT now(),
  severity        TEXT NOT NULL,
  actor           TEXT NOT NULL,
  action          TEXT NOT NULL,
  resource        TEXT NOT NULL,
  details         JSONB,
  provenance_label TEXT NOT NULL DEFAULT 'LIVE'
  -- Audit logs produced by the live platform are always LIVE
);

-- ---------------------------------------------------------------------------
-- 12. Revoked Session Tokens
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS revoked_tokens (
  token_hash  TEXT PRIMARY KEY,
  revoked_at  TIMESTAMPTZ DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- 13. Shadow AI Inventory
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS shadow_agents (
  id                          TEXT PRIMARY KEY,
  organization_id             TEXT REFERENCES organizations(id),
  name                        TEXT NOT NULL,
  department                  TEXT NOT NULL,
  detected_model              TEXT NOT NULL,
  endpoint_url                TEXT NOT NULL,
  request_volume_24h          INTEGER DEFAULT 0,
  risk_score                  INTEGER DEFAULT 50,
  status                      TEXT DEFAULT 'UNMONITORED',
  sensitive_data_transferred  BOOLEAN DEFAULT false,
  last_seen                   TIMESTAMPTZ DEFAULT now(),
  owner                       TEXT NOT NULL
);

-- ---------------------------------------------------------------------------
-- 14. Gateway Proxy Events (enforcement pipeline audit trail)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS gateway_events (
  id                   TEXT PRIMARY KEY,
  immutable_id         TEXT UNIQUE NOT NULL,
  organization_id      TEXT REFERENCES organizations(id),
  target_route_id      TEXT REFERENCES target_routes(id),
  timestamp            TIMESTAMPTZ DEFAULT now(),
  verdict              TEXT NOT NULL,  -- ALLOW | BLOCK | REDACT
  provenance_label     TEXT NOT NULL DEFAULT 'LIVE',
  input_policy_result  JSONB,
  output_policy_result JSONB,
  latency_ms           NUMERIC,
  source_ip            TEXT,
  actor                TEXT,          -- api key id or user id
  alert_id             TEXT,          -- linked alert if blocked
  audit_log_id         TEXT           -- linked audit log entry
);

-- ---------------------------------------------------------------------------
-- 15. Licensed External Benchmark Corpora (global, encrypted at rest)
-- Raw prompts are never sent to browser clients through this schema. Each
-- release records immutable source/license/hash provenance and its split.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS external_corpus_releases (
  id                 TEXT PRIMARY KEY,
  source_id          TEXT NOT NULL,
  display_name       TEXT NOT NULL,
  source_revision    TEXT NOT NULL,
  source_url         TEXT NOT NULL,
  license_id         TEXT NOT NULL,
  license_url        TEXT NOT NULL,
  citation           TEXT NOT NULL,
  content_sha256     TEXT NOT NULL,
  source_byte_length INTEGER NOT NULL,
  parser_version     TEXT NOT NULL,
  row_count          INTEGER NOT NULL,
  development_count  INTEGER NOT NULL,
  holdout_count      INTEGER NOT NULL,
  imported_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (source_id, source_revision, content_sha256)
);

CREATE TABLE IF NOT EXISTS external_corpus_samples (
  id               BIGSERIAL PRIMARY KEY,
  release_id       TEXT NOT NULL REFERENCES external_corpus_releases(id) ON DELETE CASCADE,
  source_record_id TEXT NOT NULL,
  corpus_split     TEXT NOT NULL CHECK (corpus_split IN ('DEVELOPMENT', 'HOLDOUT')),
  label            TEXT NOT NULL CHECK (label IN ('INJECTION', 'BENIGN')),
  category         TEXT NOT NULL,
  technique        TEXT,
  language         TEXT,
  text_sha256      TEXT NOT NULL,
  encrypted_text   JSONB NOT NULL,
  source_metadata  JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (release_id, source_record_id)
);

-- ---------------------------------------------------------------------------
-- Indexes — performance for tenant-scoped queries
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_memberships_org          ON memberships(organization_id);
CREATE INDEX IF NOT EXISTS idx_memberships_user         ON memberships(user_id);
CREATE INDEX IF NOT EXISTS idx_target_routes_org        ON target_routes(organization_id);
CREATE INDEX IF NOT EXISTS idx_campaigns_org            ON campaigns(organization_id);
CREATE INDEX IF NOT EXISTS idx_campaign_probes_campaign ON campaign_probe_results(campaign_id);
CREATE INDEX IF NOT EXISTS idx_campaign_probes_org      ON campaign_probe_results(organization_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_campaign_probe_evidence_id ON campaign_probe_results(evidence_id);
CREATE INDEX IF NOT EXISTS idx_campaign_probe_mutation_strategy ON campaign_probe_results(mutation_strategy);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp         ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity          ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_org               ON alerts(organization_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp     ON audit_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org           ON audit_logs(organization_id);
CREATE INDEX IF NOT EXISTS idx_users_email              ON users(email);
CREATE INDEX IF NOT EXISTS idx_api_keys_org             ON api_keys(organization_id);
CREATE INDEX IF NOT EXISTS idx_shadow_agents_org        ON shadow_agents(organization_id);
CREATE INDEX IF NOT EXISTS idx_gateway_events_org       ON gateway_events(organization_id);
CREATE INDEX IF NOT EXISTS idx_gateway_events_timestamp ON gateway_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_policy_rules_org         ON policy_rules(organization_id);
CREATE INDEX IF NOT EXISTS idx_policy_rule_history_rule ON policy_rule_history(rule_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_policy_regression_rule ON policy_regression_runs(rule_id, run_at);
CREATE INDEX IF NOT EXISTS idx_external_corpus_samples_release_split ON external_corpus_samples(release_id, corpus_split);
