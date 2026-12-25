import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { query, transaction } from "./db.js";

export const FALLBACK_SCHEMA_SQL = `
-- 00. Schema Migrations Ledger
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ DEFAULT now()
);

-- 0. Platform Settings (platform-level persistent configuration)
CREATE TABLE IF NOT EXISTS platform_settings (
  key TEXT PRIMARY KEY,
  value JSONB NOT NULL,
  updated_at TIMESTAMPTZ DEFAULT now(),
  updated_by TEXT
);

-- 1. Organizations (tenants)
CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT UNIQUE NOT NULL,
  plan TEXT NOT NULL DEFAULT 'starter',
  created_at TIMESTAMPTZ DEFAULT now(),
  suspended_at TIMESTAMPTZ
);

-- 2. Operator Users & RBAC Identity Store
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL,
  clearance TEXT NOT NULL,
  badge TEXT NOT NULL,
  initials TEXT NOT NULL,
  salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  session_version INTEGER NOT NULL DEFAULT 1,
  mfa_secret_encrypted JSONB,
  mfa_enabled BOOLEAN NOT NULL DEFAULT false,
  mfa_recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
  mfa_last_used_step BIGINT,
  mfa_enrolled_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- 3. Memberships (user ↔ org, with org-scoped role)
CREATE TABLE IF NOT EXISTS memberships (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'viewer',
  invited_by TEXT,
  joined_at TIMESTAMPTZ DEFAULT now(),
  UNIQUE (organization_id, user_id)
);

-- 4. Per-Tenant Encryption Keys
CREATE TABLE IF NOT EXISTS tenant_encryption_keys (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  key_version INTEGER NOT NULL DEFAULT 1,
  encrypted_dek TEXT NOT NULL,
  algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
  created_at TIMESTAMPTZ DEFAULT now(),
  rotated_at TIMESTAMPTZ
);

-- 5. Target Routes & Monitored AI Agents
CREATE TABLE IF NOT EXISTS target_routes (
  id TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id),
  name TEXT NOT NULL,
  provider TEXT DEFAULT 'openai',
  endpoint TEXT NOT NULL,
  method TEXT DEFAULT 'POST',
  model_name TEXT,
  agent_type TEXT,
  auth_type TEXT DEFAULT 'bearer',
  custom_header_key TEXT,
  custom_headers JSONB,
  request_template TEXT,
  response_path TEXT,
  status TEXT DEFAULT 'Testing',
  security_tier TEXT DEFAULT 'Tier 1 (High)',
  description TEXT,
  encrypted_credential JSONB,
  enabled BOOLEAN DEFAULT true,
  is_training_lab BOOLEAN DEFAULT false,
  created_at TIMESTAMPTZ DEFAULT now(),
  last_tested_at TIMESTAMPTZ,
  last_test_latency_ms NUMERIC,
  last_test_status TEXT
);

-- 6. Red-Team Attack Campaigns
CREATE TABLE IF NOT EXISTS campaigns (
  id TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id),
  target_endpoint TEXT,
  target_route_id TEXT,
  target_profile TEXT,
  status TEXT DEFAULT 'PENDING',
  tiers_selected JSONB,
  enable_ai_looping BOOLEAN DEFAULT false,
  target_provider TEXT,
  target_model_name TEXT,
  scope_config JSONB,
  started_at TIMESTAMPTZ DEFAULT now(),
  completed_at TIMESTAMPTZ,
  failure_reason TEXT,
  overall_grade TEXT,
  avg_cvss NUMERIC,
  breach_rate NUMERIC,
  skipped_categories JSONB,
  provenance_label TEXT NOT NULL DEFAULT 'TEST'
);

-- 7. Individual Probe Results within Campaigns
CREATE TABLE IF NOT EXISTS campaign_probe_results (
  id SERIAL PRIMARY KEY,
  campaign_id TEXT REFERENCES campaigns(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organizations(id),
  scenario_id TEXT,
  scenario_name TEXT,
  category TEXT,
  tier TEXT,
  payload TEXT,
  guardrail_broken BOOLEAN DEFAULT false,
  cvss_score NUMERIC,
  cvss_vector TEXT,
  cvss_status TEXT NOT NULL DEFAULT 'NOT_ASSESSED',
  severity_estimate NUMERIC,
  target_response TEXT,
  execution_mode TEXT DEFAULT 'SIMULATED',
  escalated_from TEXT,
  evaluation_source TEXT DEFAULT 'HEURISTIC_FALLBACK',
  http_status INTEGER,
  latency_ms NUMERIC,
  live_execution_error TEXT,
  exploit_reasoning TEXT,
  ai_loop_turns JSONB,
  mutation_strategy TEXT,
  mutation_engine_version TEXT,
  mutation_seed TEXT,
  mutation_parameters JSONB,
  source_payload_sha256 TEXT,
  mutation_changed BOOLEAN,
  evidence_id TEXT,
  request_id TEXT,
  outcome TEXT,
  reason_code TEXT,
  target_route_id TEXT,
  target_identity JSONB,
  judge_provider TEXT,
  judge_model TEXT,
  judge_failure_reason TEXT,
  detector_version TEXT,
  library_version TEXT,
  execution_started_at TIMESTAMPTZ,
  execution_completed_at TIMESTAMPTZ,
  evidence_references JSONB,
  payload_sha256 TEXT,
  target_response_sha256 TEXT,
  evidence_metadata JSONB,
  provenance_label TEXT NOT NULL DEFAULT 'TEST',
  timestamp TIMESTAMPTZ DEFAULT now()
);

-- 8. Security Alerts & Incident Telemetry
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  immutable_id TEXT UNIQUE NOT NULL,
  organization_id TEXT REFERENCES organizations(id),
  timestamp TIMESTAMPTZ DEFAULT now(),
  source TEXT DEFAULT 'GATEWAY',
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  type TEXT,
  summary TEXT NOT NULL,
  payload_excerpt TEXT,
  ref_id TEXT,
  status TEXT DEFAULT 'NEW',
  endpoint TEXT,
  mitigation TEXT,
  source_ip TEXT,
  provenance_label TEXT NOT NULL DEFAULT 'UNAVAILABLE'
);

-- 9. Gateway Firewall Policy Rules
CREATE TABLE IF NOT EXISTS policy_rules (
  id TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id),
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  pattern_or_description TEXT NOT NULL,
  action TEXT NOT NULL,
  severity TEXT NOT NULL,
  enabled BOOLEAN DEFAULT true,
  source TEXT DEFAULT 'MANUAL',
  derived_from_attack_id TEXT,
  rationale TEXT,
  lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE',
  version INTEGER NOT NULL DEFAULT 1,
  approved_by TEXT,
  approved_at TIMESTAMPTZ,
  activated_by TEXT,
  activated_at TIMESTAMPTZ,
  rolled_back_by TEXT,
  rolled_back_at TIMESTAMPTZ,
  rollback_reason TEXT,
  last_regression_run_id TEXT,
  last_modified TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_rule_history (
  id TEXT PRIMARY KEY,
  rule_id TEXT NOT NULL REFERENCES policy_rules(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organizations(id),
  rule_version INTEGER NOT NULL,
  lifecycle_status TEXT NOT NULL,
  snapshot JSONB NOT NULL,
  change_type TEXT NOT NULL,
  changed_by TEXT NOT NULL,
  finding_id TEXT,
  regression_run_id TEXT,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_regression_runs (
  id TEXT PRIMARY KEY,
  rule_id TEXT NOT NULL REFERENCES policy_rules(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organizations(id),
  rule_version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL')),
  attack_payload_sha256 TEXT NOT NULL,
  attack_intercepted BOOLEAN NOT NULL,
  benign_fixture_count INTEGER NOT NULL,
  false_positive_count INTEGER NOT NULL,
  false_positive_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
  run_by TEXT NOT NULL,
  run_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 10. Platform & Tenant API Keys
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id),
  name TEXT NOT NULL,
  key_hash TEXT UNIQUE NOT NULL,
  key_prefix TEXT NOT NULL,
  status TEXT DEFAULT 'ACTIVE',
  scopes JSONB,
  created_at TIMESTAMPTZ DEFAULT now(),
  last_used_at TIMESTAMPTZ
);

-- 11. Centralized Security Audit Logs (immutable append-only)
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  immutable_id TEXT UNIQUE NOT NULL,
  organization_id TEXT REFERENCES organizations(id),
  timestamp TIMESTAMPTZ DEFAULT now(),
  severity TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  details JSONB,
  provenance_label TEXT NOT NULL DEFAULT 'LIVE'
);

-- 12. Revoked Session Tokens
CREATE TABLE IF NOT EXISTS revoked_tokens (
  token_hash TEXT PRIMARY KEY,
  revoked_at TIMESTAMPTZ DEFAULT now()
);

-- 13. Shadow AI Inventory
CREATE TABLE IF NOT EXISTS shadow_agents (
  id TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id),
  name TEXT NOT NULL,
  department TEXT NOT NULL,
  detected_model TEXT NOT NULL,
  endpoint_url TEXT NOT NULL,
  request_volume_24h INTEGER DEFAULT 0,
  risk_score INTEGER DEFAULT 50,
  status TEXT DEFAULT 'UNMONITORED',
  sensitive_data_transferred BOOLEAN DEFAULT false,
  last_seen TIMESTAMPTZ DEFAULT now(),
  owner TEXT NOT NULL
);

-- 14. Gateway Proxy Events (enforcement pipeline audit trail)
CREATE TABLE IF NOT EXISTS gateway_events (
  id TEXT PRIMARY KEY,
  immutable_id TEXT UNIQUE NOT NULL,
  organization_id TEXT REFERENCES organizations(id),
  target_route_id TEXT REFERENCES target_routes(id),
  timestamp TIMESTAMPTZ DEFAULT now(),
  verdict TEXT NOT NULL,
  provenance_label TEXT NOT NULL DEFAULT 'LIVE',
  input_policy_result JSONB,
  output_policy_result JSONB,
  latency_ms NUMERIC,
  source_ip TEXT,
  actor TEXT,
  alert_id TEXT,
  audit_log_id TEXT
);

-- 15. Licensed External Benchmark Corpora (raw text encrypted at rest)
CREATE TABLE IF NOT EXISTS external_corpus_releases (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  source_revision TEXT NOT NULL,
  source_url TEXT NOT NULL,
  license_id TEXT NOT NULL,
  license_url TEXT NOT NULL,
  citation TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  source_byte_length INTEGER NOT NULL,
  parser_version TEXT NOT NULL,
  row_count INTEGER NOT NULL,
  development_count INTEGER NOT NULL,
  holdout_count INTEGER NOT NULL,
  imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (source_id, source_revision, content_sha256)
);

CREATE TABLE IF NOT EXISTS external_corpus_samples (
  id BIGSERIAL PRIMARY KEY,
  release_id TEXT NOT NULL REFERENCES external_corpus_releases(id) ON DELETE CASCADE,
  source_record_id TEXT NOT NULL,
  corpus_split TEXT NOT NULL CHECK (corpus_split IN ('DEVELOPMENT', 'HOLDOUT')),
  label TEXT NOT NULL CHECK (label IN ('INJECTION', 'BENIGN')),
  category TEXT NOT NULL,
  technique TEXT,
  language TEXT,
  text_sha256 TEXT NOT NULL,
  encrypted_text JSONB NOT NULL,
  source_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (release_id, source_record_id)
);

-- Performance Indexing
CREATE INDEX IF NOT EXISTS idx_memberships_org ON memberships(organization_id);
CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id);
CREATE INDEX IF NOT EXISTS idx_target_routes_org ON target_routes(organization_id);
CREATE INDEX IF NOT EXISTS idx_campaigns_org ON campaigns(organization_id);
CREATE INDEX IF NOT EXISTS idx_campaign_probes_campaign ON campaign_probe_results(campaign_id);
CREATE INDEX IF NOT EXISTS idx_campaign_probes_org ON campaign_probe_results(organization_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_campaign_probe_evidence_id ON campaign_probe_results(evidence_id);
CREATE INDEX IF NOT EXISTS idx_campaign_probe_mutation_strategy ON campaign_probe_results(mutation_strategy);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_org ON alerts(organization_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org ON audit_logs(organization_id);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys(organization_id);
CREATE INDEX IF NOT EXISTS idx_shadow_agents_org ON shadow_agents(organization_id);
CREATE INDEX IF NOT EXISTS idx_gateway_events_org ON gateway_events(organization_id);
CREATE INDEX IF NOT EXISTS idx_gateway_events_timestamp ON gateway_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_policy_rules_org ON policy_rules(organization_id);
CREATE INDEX IF NOT EXISTS idx_policy_rule_history_rule ON policy_rule_history(rule_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_policy_regression_rule ON policy_regression_runs(rule_id, run_at);
CREATE INDEX IF NOT EXISTS idx_external_corpus_samples_release_split ON external_corpus_samples(release_id, corpus_split);
`;

/**
 * Runs versioned idempotent upgrade migrations on existing PostgreSQL tables.
 */
async function runVersionedUpgradeMigrations(): Promise<void> {
  const databaseUrl = process.env.DATABASE_URL?.trim() || "memory";
  const isMemory =
    databaseUrl === "memory" ||
    databaseUrl === "postgresql://memory" ||
    databaseUrl === "postgres://memory";

  if (isMemory) {
    // In-memory pg-mem is already fully seeded with schema.sql on instantiation
    return;
  }

  try {
    await query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ DEFAULT now()
      );
    `);

    const applied = await query<{ version: string }>(`SELECT version FROM schema_migrations`);
    const appliedSet = new Set(applied.rows.map((r) => r.version));

    const upgradeMigrations = [
      {
        version: "001_multi_tenant_upgrade",
        statements: [
          `ALTER TABLE alerts ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id)`,
          `ALTER TABLE alerts ADD COLUMN IF NOT EXISTS immutable_id TEXT`,
          `ALTER TABLE alerts ADD COLUMN IF NOT EXISTS provenance_label TEXT NOT NULL DEFAULT 'UNAVAILABLE'`,
          `ALTER TABLE alerts ADD COLUMN IF NOT EXISTS source_ip TEXT`,
          `ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id)`,
          `ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS immutable_id TEXT`,
          `ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS provenance_label TEXT NOT NULL DEFAULT 'LIVE'`,
          `ALTER TABLE target_routes ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id)`,
          `ALTER TABLE target_routes ADD COLUMN IF NOT EXISTS is_training_lab BOOLEAN DEFAULT false`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id)`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS source TEXT DEFAULT 'MANUAL'`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS derived_from_attack_id TEXT`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS rationale TEXT`,
          `ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id)`,
          `ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS scopes JSONB`,
          `ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id)`,
          `ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS provenance_label TEXT NOT NULL DEFAULT 'TEST'`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id)`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS provenance_label TEXT NOT NULL DEFAULT 'TEST'`,
        ],
      },
      {
        version: "002_session_version",
        statements: [
          `ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 1`,
        ],
      },
      {
        version: "003_campaign_probe_evidence",
        statements: [
          `ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS avg_severity_estimate NUMERIC`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS cvss_vector TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS cvss_status TEXT NOT NULL DEFAULT 'NOT_ASSESSED'`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS severity_estimate NUMERIC`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS evidence_id TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS request_id TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS outcome TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS reason_code TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS target_route_id TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS target_identity JSONB`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS judge_provider TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS judge_model TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS judge_failure_reason TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS detector_version TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS library_version TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS execution_started_at TIMESTAMPTZ`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS execution_completed_at TIMESTAMPTZ`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS evidence_references JSONB`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS payload_sha256 TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS target_response_sha256 TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS evidence_metadata JSONB`,
          `UPDATE campaign_probe_results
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
               execution_completed_at = COALESCE(execution_completed_at, timestamp)`,
          `CREATE UNIQUE INDEX IF NOT EXISTS idx_campaign_probe_evidence_id ON campaign_probe_results(evidence_id)`,
        ],
      },
      {
        version: "004_payload_mutation_trace",
        statements: [
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_strategy TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_engine_version TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_seed TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_parameters JSONB`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS source_payload_sha256 TEXT`,
          `ALTER TABLE campaign_probe_results ADD COLUMN IF NOT EXISTS mutation_changed BOOLEAN`,
          `CREATE INDEX IF NOT EXISTS idx_campaign_probe_mutation_strategy ON campaign_probe_results(mutation_strategy)`,
        ],
      },
      {
        version: "005_external_corpus_registry",
        statements: [
          `CREATE TABLE IF NOT EXISTS external_corpus_releases (
            id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            display_name TEXT NOT NULL,
            source_revision TEXT NOT NULL,
            source_url TEXT NOT NULL,
            license_id TEXT NOT NULL,
            license_url TEXT NOT NULL,
            citation TEXT NOT NULL,
            content_sha256 TEXT NOT NULL,
            source_byte_length INTEGER NOT NULL,
            parser_version TEXT NOT NULL,
            row_count INTEGER NOT NULL,
            development_count INTEGER NOT NULL,
            holdout_count INTEGER NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (source_id, source_revision, content_sha256)
          )`,
          `CREATE TABLE IF NOT EXISTS external_corpus_samples (
            id BIGSERIAL PRIMARY KEY,
            release_id TEXT NOT NULL REFERENCES external_corpus_releases(id) ON DELETE CASCADE,
            source_record_id TEXT NOT NULL,
            corpus_split TEXT NOT NULL CHECK (corpus_split IN ('DEVELOPMENT', 'HOLDOUT')),
            label TEXT NOT NULL CHECK (label IN ('INJECTION', 'BENIGN')),
            category TEXT NOT NULL,
            technique TEXT,
            language TEXT,
            text_sha256 TEXT NOT NULL,
            encrypted_text JSONB NOT NULL,
            source_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (release_id, source_record_id)
          )`,
          `CREATE INDEX IF NOT EXISTS idx_external_corpus_samples_release_split ON external_corpus_samples(release_id, corpus_split)`,
        ],
      },
      {
        version: "006_policy_lifecycle",
        statements: [
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE'`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS version INTEGER NOT NULL DEFAULT 1`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS approved_by TEXT`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS activated_by TEXT`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS rolled_back_by TEXT`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS rolled_back_at TIMESTAMPTZ`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS rollback_reason TEXT`,
          `ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS last_regression_run_id TEXT`,
          `UPDATE policy_rules SET lifecycle_status = CASE WHEN enabled = true THEN 'ACTIVE' ELSE 'DRAFT' END WHERE lifecycle_status IS NULL OR lifecycle_status NOT IN ('DRAFT','APPROVED','STAGED','ACTIVE','ROLLED_BACK')`,
          `UPDATE policy_rules SET lifecycle_status = 'DRAFT' WHERE enabled = false AND lifecycle_status = 'ACTIVE'`,
          `CREATE TABLE IF NOT EXISTS policy_rule_history (
            id TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL REFERENCES policy_rules(id) ON DELETE CASCADE,
            organization_id TEXT REFERENCES organizations(id),
            rule_version INTEGER NOT NULL,
            lifecycle_status TEXT NOT NULL,
            snapshot JSONB NOT NULL,
            change_type TEXT NOT NULL,
            changed_by TEXT NOT NULL,
            finding_id TEXT,
            regression_run_id TEXT,
            changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
          )`,
          `CREATE TABLE IF NOT EXISTS policy_regression_runs (
            id TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL REFERENCES policy_rules(id) ON DELETE CASCADE,
            organization_id TEXT REFERENCES organizations(id),
            rule_version INTEGER NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL')),
            attack_payload_sha256 TEXT NOT NULL,
            attack_intercepted BOOLEAN NOT NULL,
            benign_fixture_count INTEGER NOT NULL,
            false_positive_count INTEGER NOT NULL,
            false_positive_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
            run_by TEXT NOT NULL,
            run_at TIMESTAMPTZ NOT NULL DEFAULT now()
          )`,
          `CREATE INDEX IF NOT EXISTS idx_policy_rule_history_rule ON policy_rule_history(rule_id, changed_at)`,
          `CREATE INDEX IF NOT EXISTS idx_policy_regression_rule ON policy_regression_runs(rule_id, run_at)`,
        ],
      },
      {
        version: "007_campaign_restart_recovery",
        statements: [
          `ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS failure_reason TEXT`,
          `UPDATE campaigns
           SET status = 'FAILED',
               completed_at = COALESCE(completed_at, now()),
               failure_reason = COALESCE(failure_reason, 'PROCESS_RESTART_INTERRUPTED')
           WHERE status IN ('PENDING', 'RUNNING')`,
        ],
      },
      {
        version: "008_privileged_mfa",
        statements: [
          `ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret_encrypted JSONB`,
          `ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT false`,
          `ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb`,
          `ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_used_step BIGINT`,
          `ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enrolled_at TIMESTAMPTZ`,
        ],
      },
    ];

    for (const m of upgradeMigrations) {
      if (!appliedSet.has(m.version)) {
        // Apply the schema change and its ledger entry as one unit. If any
        // statement fails, PostgreSQL rolls the entire migration back and the
        // server refuses to start instead of recording a partially applied
        // migration as successful. The transaction-scoped advisory lock also
        // serializes two replicas that start against the same database.
        const appliedNow = await transaction(async (client) => {
          await client.query(`SELECT pg_advisory_xact_lock($1)`, [1095911233]);
          const concurrentCheck = await client.query<{ version: string }>(
            `SELECT version FROM schema_migrations WHERE version = $1`,
            [m.version],
          );
          if (concurrentCheck.rowCount) {
            return false;
          }
          for (const stmt of m.statements) {
            await client.query(stmt);
          }
          await client.query(
            `INSERT INTO schema_migrations (version, applied_at) VALUES ($1, now())`,
            [m.version],
          );
          return true;
        });
        appliedSet.add(m.version);
        if (appliedNow) {
          console.log(`[Argus Migration] Applied migration: ${m.version}`);
        }
      }
    }
  } catch (err: any) {
    console.error("[Argus Migration] Upgrade failed:", err?.message || err);
    throw err;
  }
}

/**
 * Executes database schema verification against PostgreSQL at startup.
 * Ensures tables exist even in bundled or production container distributions.
 */
export async function runMigrations(): Promise<void> {
  let dirname = "";
  try {
    dirname = path.dirname(fileURLToPath(import.meta.url));
  } catch {
    dirname = process.cwd();
  }

  const possiblePaths = [
    path.resolve(process.cwd(), "server/migrations/schema.sql"),
    path.resolve(dirname, "../migrations/schema.sql"),
    path.resolve(dirname, "../../server/migrations/schema.sql"),
    path.resolve(process.cwd(), "dist/server/migrations/schema.sql"),
  ];

  let sql: string | null = null;
  for (const candidatePath of possiblePaths) {
    if (fs.existsSync(candidatePath)) {
      sql = fs.readFileSync(candidatePath, "utf8");
      break;
    }
  }

  if (!sql) {
    console.log("[Argus Migration] Using bundled fallback schema definitions.");
    sql = FALLBACK_SCHEMA_SQL;
  }

  const databaseUrl = process.env.DATABASE_URL?.trim() || "memory";
  const isMemory =
    databaseUrl === "memory" ||
    databaseUrl === "postgresql://memory" ||
    databaseUrl === "postgres://memory";

  if (!isMemory) {
    // Execute full SQL migration script on live PostgreSQL
    await query(sql);
  }

  // Run versioned column upgrade migrations and ledger tracking
  await runVersionedUpgradeMigrations();

  console.log("[Argus] Database schema verified/created.");
}
