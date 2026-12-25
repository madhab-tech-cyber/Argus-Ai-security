import { Router, type NextFunction, type Request, type Response } from "express";
import { GEMINI_JUDGE_MODEL, getGeminiClient, getGeminiRuntimeMetrics, isGeminiQuotaExhausted, isModelQuotaExhausted } from "../lib/geminiClient.js";
import { query } from "../lib/db.js";
import { argusApiKeyAuth, requirePermission, Permission, authorizedDataScope, isPlatformAdmin } from "../lib/auth.js";
import { getRuntimeState } from "../lib/runtimeState.js";
import { getOperationalTelemetrySnapshot } from "../lib/operationalTelemetry.js";
import { getRedisCoordinationStatus } from "../lib/redisBackend.js";
import { PRICING_TIERS } from "../lib/pricingTiers.js";

export const healthRouter = Router();

healthRouter.get("/pricing", (_req, res) => {
  return res.json({
    currencyModes: ["USD", "INR"],
    tiers: PRICING_TIERS,
  });
});

const PRODUCTION_MODELS = [GEMINI_JUDGE_MODEL];

function requirePlatformOperationsAccess(req: Request, res: Response, next: NextFunction) {
  const user = (req as any).user;
  if (!user) {
    return res.status(401).json({ error: "Authentication is required." });
  }
  const dedicatedMonitor = !!user
    && !user.organizationId
    && Array.isArray(user.apiKeyScopes)
    && user.apiKeyScopes.includes("operations:read");
  if (!isPlatformAdmin(user) && !dedicatedMonitor) {
    return res.status(403).json({ error: "Platform operations access is required." });
  }
  next();
}

// Public liveness intentionally contains no tenant or platform usage data.
healthRouter.get("/", (_req, res) => {
  res.json({ status: "online", timestamp: new Date().toISOString() });
});

// Public readiness exposes only process/database availability for orchestrators.
// Tenant metrics and provider details remain on the authenticated /metrics route.
healthRouter.get("/ready", async (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const runtimeState = getRuntimeState();
  if (runtimeState !== "READY") {
    return res.status(503).json({ status: "not_ready", state: runtimeState });
  }

  try {
    await query("SELECT 1 AS ready");
    return res.json({ status: "ready" });
  } catch {
    return res.status(503).json({ status: "not_ready", state: "DATABASE_UNAVAILABLE" });
  }
});

function boundedNumber(name: string, fallback: number, minimum: number, maximum: number): number {
  const parsed = Number(process.env[name]);
  return Number.isFinite(parsed) && parsed >= minimum && parsed <= maximum ? parsed : fallback;
}

// Platform-only operational monitoring. Every source is explicit: request and
// provider counters are process-local, database health is observed live, and
// backup/cost states remain unavailable until measured evidence exists.
healthRouter.get(
  "/operations",
  argusApiKeyAuth,
  requirePlatformOperationsAccess,
  async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const generatedAt = new Date().toISOString();
    const requests = getOperationalTelemetrySnapshot();
    const judge = getGeminiRuntimeMetrics();
    const conditions: Array<{
      code: string;
      severity: "WARNING" | "CRITICAL";
      summary: string;
    }> = [];

    const databaseStartedAt = performance.now();
    let database: {
      status: "OPERATIONAL" | "UNAVAILABLE";
      latencyMs: number | null;
      source: "LIVE_PROBE";
    };
    try {
      await query("SELECT 1 AS operational_probe");
      database = {
        status: "OPERATIONAL",
        latencyMs: Number((performance.now() - databaseStartedAt).toFixed(1)),
        source: "LIVE_PROBE",
      };
    } catch {
      database = { status: "UNAVAILABLE", latencyMs: null, source: "LIVE_PROBE" };
      conditions.push({
        code: "DATABASE_UNAVAILABLE",
        severity: "CRITICAL",
        summary: "The live PostgreSQL probe failed.",
      });
    }

    let policyChanges: {
      source: "DURABLE_DB" | "UNAVAILABLE";
      last24Hours: number | null;
      lastChangedAt: string | null;
    } = { source: "UNAVAILABLE", last24Hours: null, lastChangedAt: null };
    const judgeEvidence: {
      source: "DURABLE_DB" | "UNAVAILABLE";
      windowHours: 24;
      total: number | null;
      geminiJudge: number | null;
      fallbackOrOther: number | null;
      geminiSharePct: number | null;
    } = {
      source: "UNAVAILABLE",
      windowHours: 24,
      total: null,
      geminiJudge: null,
      fallbackOrOther: null,
      geminiSharePct: null,
    };
    try {
      const policyResult = await query<{ total: string; last_changed_at: Date | null }>(`
          SELECT COUNT(*)::text AS total, MAX(timestamp) AS last_changed_at
          FROM audit_logs
          WHERE timestamp >= now() - interval '24 hours'
            AND action IN (
              'APPROVE_POLICY_RULE', 'STAGE_POLICY_RULE', 'POLICY_REGRESSION_FAILED',
              'ACTIVATE_POLICY_RULE', 'ROLLBACK_POLICY_RULE', 'CREATE_AUTO_TUNED_POLICY_DRAFT',
              'CREATE_POLICY_DRAFT', 'REVISE_POLICY_DRAFT', 'Deleted Policy Rule'
            )
        `);
      const policyRow = policyResult.rows[0];
      policyChanges = {
        source: "DURABLE_DB",
        last24Hours: Number(policyRow?.total || 0),
        lastChangedAt: policyRow?.last_changed_at
          ? new Date(policyRow.last_changed_at).toISOString()
          : null,
      };
    } catch {
      // Keep the durable policy aggregate explicitly unavailable.
    }

    let backup: {
      status: "PASS" | "FAIL" | "STALE" | "TEST_ONLY" | "UNCONFIGURED";
      completedAt: string | null;
      ageHours: number | null;
      restoreVerified: boolean | null;
      provenance: "LIVE" | "TEST" | "NONE";
      source: "DURABLE_DB" | "NONE";
    } = {
      status: "UNCONFIGURED",
      completedAt: null,
      ageHours: null,
      restoreVerified: null,
      provenance: "NONE",
      source: "NONE",
    };

    try {
      const backupResult = await query<{ value: any; updated_at: Date }>(
        `SELECT value, updated_at FROM platform_settings WHERE key = $1`,
        ["operations.backup.latest"],
      );
      const row = backupResult.rows[0];
      if (row) {
        const value = typeof row.value === "string" ? JSON.parse(row.value) : row.value || {};
        const completedAt = typeof value.completedAt === "string"
          ? value.completedAt
          : new Date(row.updated_at).toISOString();
        const completedMs = Date.parse(completedAt);
        const nowMs = Date.now();
        const ageHours = Number.isFinite(completedMs) && completedMs <= nowMs + 300_000
          ? Number((Math.max(0, nowMs - completedMs) / 3_600_000).toFixed(2))
          : null;
        const provenance = value.provenance === "LIVE" ? "LIVE" : "TEST";
        const staleAfterHours = boundedNumber("BACKUP_STALE_AFTER_HOURS", 26, 1, 720);
        const recordedStatus = value.status === "PASS" ? "PASS" : "FAIL";
        backup = {
          status: provenance !== "LIVE"
            ? "TEST_ONLY"
            : recordedStatus === "FAIL"
              ? "FAIL"
              : ageHours === null || ageHours > staleAfterHours
                ? "STALE"
                : "PASS",
          completedAt,
          ageHours,
          restoreVerified: typeof value.restoreVerified === "boolean" ? value.restoreVerified : null,
          provenance,
          source: "DURABLE_DB",
        };
      }
    } catch {
      // The live database condition already reports an outage. A malformed or
      // absent backup record remains unavailable rather than becoming success.
    }

    if (backup.status === "UNCONFIGURED" || backup.status === "TEST_ONLY") {
      conditions.push({
        code: "PRODUCTION_BACKUP_EVIDENCE_MISSING",
        severity: "WARNING",
        summary: "No current LIVE production backup evidence is available.",
      });
    } else if (backup.status === "FAIL" || backup.status === "STALE") {
      conditions.push({
        code: backup.status === "FAIL" ? "BACKUP_FAILED" : "BACKUP_STALE",
        severity: "CRITICAL",
        summary: backup.status === "FAIL"
          ? "The latest production backup reported failure."
          : "The latest production backup evidence is stale.",
      });
    }

    const minimumRequests = boundedNumber("MONITOR_ERROR_RATE_MIN_REQUESTS", 20, 1, 10_000);
    const errorRateThreshold = boundedNumber("MONITOR_ERROR_RATE_THRESHOLD_PCT", 5, 0.1, 100);
    if (
      requests.recent.requests >= minimumRequests
      && requests.recent.errorRatePct !== null
      && requests.recent.errorRatePct >= errorRateThreshold
    ) {
      conditions.push({
        code: "API_ERROR_RATE_HIGH",
        severity: "CRITICAL",
        summary: `Five-minute server/aborted request rate is at least ${errorRateThreshold}%.`,
      });
    }

    if (judge?.circuit && judge.circuit !== "CLOSED") {
      conditions.push({
        code: "JUDGE_CIRCUIT_NOT_CLOSED",
        severity: "CRITICAL",
        summary: "The Gemini judge circuit is open or probing recovery.",
      });
    } else if (judge && judge.maxQueued > 0 && judge.queued / judge.maxQueued >= 0.8) {
      conditions.push({
        code: "JUDGE_QUEUE_PRESSURE",
        severity: "WARNING",
        summary: "The Gemini judge queue is at least 80% full.",
      });
    }

    const tokenUsage = judge?.tokenUsage || null;
    const loginEvents = requests.routeGroups["/api/auth/login"] || {
      requests: 0,
      errors: 0,
      clientErrors: 0,
      serverErrors: 0,
      aborted: 0,
    };
    const authentication = {
      source: "PROCESS_LOCAL" as const,
      loginRequests: loginEvents.requests,
      rejectedOrInvalid: loginEvents.clientErrors,
      serverErrors: loginEvents.serverErrors,
      aborted: loginEvents.aborted,
    };
    const spending = {
      status: tokenUsage?.measuredRequests ? "USAGE_MEASURED_COST_UNAVAILABLE" : "UNAVAILABLE",
      source: tokenUsage?.measuredRequests ? "PROCESS_LOCAL_PROVIDER_RESPONSES" : "NONE",
      tokenUsage,
      estimatedCostUsd: null,
      unavailableReason: "MODEL_PRICE_SCHEDULE_NOT_CONFIGURED",
    };

    const status = conditions.some((condition) => condition.severity === "CRITICAL")
      ? "CRITICAL"
      : conditions.length
        ? "ATTENTION_REQUIRED"
        : "OPERATIONAL";

    return res.json({
      status,
      generatedAt,
      scope: "PLATFORM",
      evidenceSources: {
        requests: "PROCESS_LOCAL",
        judge: judge ? "PROCESS_LOCAL" : "UNAVAILABLE",
        judgeEvidence: judgeEvidence.source,
        database: "LIVE_PROBE",
        backup: backup.source,
        authentication: "PROCESS_LOCAL",
        policyChanges: policyChanges.source,
        spending: spending.source,
      },
      requests,
      judge: judge || {
        status: "UNCONFIGURED",
        model: GEMINI_JUDGE_MODEL,
        oldestQueueAgeMs: 0,
      },
      database,
      backup,
      authentication,
      policyChanges,
      judgeEvidence,
      spending,
      conditions,
    });
  },
);

// Tenant-scoped operational metrics require an authenticated viewer.
healthRouter.get("/metrics", argusApiKeyAuth, requirePermission(Permission.VIEWER), async (req, res) => {
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const geminiClient = getGeminiClient();
  const hasGemini = !!geminiClient;

  const whereClause = scope ? " WHERE organization_id = $1" : "";
  const queryParams = scope ? [scope] : [];

  const toNumber = (value: unknown): number => {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : 0;
  };

  let gatewayRequests: number | null = null;
  let gatewayBlocked: number | null = null;
  let gatewayRedacted: number | null = null;
  let avgGatewayLatencyMs: number | null = null;
  let totalAlerts: number | null = null;
  let aggregateSource: "DURABLE_DB" | "UNAVAILABLE" = "UNAVAILABLE";
  let unavailableReason: string | undefined;

  // Buyer-facing aggregates are durable or unavailable. We deliberately do not
  // substitute process-memory counters because that would make dashboard and
  // report totals disagree after a restart or across server replicas.
  try {
    const [gatewayRows, alertRows] = await Promise.all([
      query<{ total: string; blocked: string; redacted: string; avg_latency: string | null }>(`
        SELECT COUNT(*) AS total,
          COALESCE(SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END), 0) AS blocked,
          COALESCE(SUM(CASE WHEN verdict = 'REDACT' THEN 1 ELSE 0 END), 0) AS redacted,
          AVG(latency_ms) AS avg_latency
        FROM gateway_events${whereClause}
      `, queryParams),
      query<{ total: string }>(`SELECT COUNT(*) AS total FROM alerts${whereClause}`, queryParams),
    ]);

    const gateway = gatewayRows.rows[0];
    gatewayRequests = toNumber(gateway?.total);
    gatewayBlocked = toNumber(gateway?.blocked);
    gatewayRedacted = toNumber(gateway?.redacted);
    avgGatewayLatencyMs = gateway?.avg_latency === null || gateway?.avg_latency === undefined
      ? null
      : Number(toNumber(gateway.avg_latency).toFixed(1));
    totalAlerts = toNumber(alertRows.rows[0]?.total);
    aggregateSource = "DURABLE_DB";
  } catch (err: any) {
    unavailableReason = "DURABLE_EVIDENCE_QUERY_FAILED";
    console.warn("[Argus Health] Durable aggregate query unavailable:", err?.message || err);
  }

  // ── Per-engine status breakdown ──────────────────────────────────────────
  const isMemoryDb = !process.env.DATABASE_URL || process.env.DATABASE_URL === "memory";

  // Provider transport readiness is based on observed responses, not key presence.
  const judgeRuntime = getGeminiRuntimeMetrics();
  const judgeStatus = !hasGemini ? "OFFLINE_FALLBACK"
    : isGeminiQuotaExhausted() ? "QUOTA_EXHAUSTED"
      : judgeRuntime?.circuit !== "CLOSED" ? "CIRCUIT_OPEN"
        : judgeRuntime?.lastFailureAt && (!judgeRuntime.lastSuccessAt || judgeRuntime.lastFailureAt > judgeRuntime.lastSuccessAt) ? "DEGRADED"
          : judgeRuntime?.completed ? "OPERATIONAL" : "CONFIGURED_UNVERIFIED";
  const llmJudge = {
    status: judgeStatus,
    mode: hasGemini ? "GEMINI_JUDGE" : "HEURISTIC_FALLBACK",
    readinessSource: "OBSERVED_PROVIDER_TRANSPORT",
    ...(scope === null ? { runtime: judgeRuntime, runtimeScope: "PROCESS_LOCAL" } : {}),
    models: PRODUCTION_MODELS.map((m) => ({
      model: m,
      status: !hasGemini
        ? "UNAVAILABLE"
        : isModelQuotaExhausted(m)
        ? "QUOTA_COOLDOWN"
        : judgeStatus,
    })),
  };

  // DLP Engine: always operational (pattern-based, no external dependency)
  const dlpEngine = {
    status: "OPERATIONAL",
    mode: "PATTERN_REGEX",
  };

  // Enforcement Gateway: reports if gateway module is loaded
  const enforcementGateway = {
    status: "OPERATIONAL",
    totalRequests: gatewayRequests ?? 0,
    avgLatencyMs: avgGatewayLatencyMs,
  };

  // Database: memory vs PostgreSQL
  const database = {
    status: "OPERATIONAL",
    mode: isMemoryDb ? "IN_MEMORY" : "POSTGRESQL",
    note: isMemoryDb
      ? "pg-mem: ephemeral, dev-only. Set DATABASE_URL for persistence."
      : undefined,
  };

  const generatedAt = new Date().toISOString();
  const evidence = {
    status: aggregateSource === "DURABLE_DB" ? "AVAILABLE" : "UNAVAILABLE",
    aggregateSource,
    generatedAt,
    scope: {
      mode: scope ? "TENANT" : "PLATFORM",
      organizationId: scope || null,
    },
    gateway: {
      requests: gatewayRequests,
      blocked: gatewayBlocked,
      redacted: gatewayRedacted,
      avgLatencyMs: avgGatewayLatencyMs,
    },
    alerts: { total: totalAlerts },
    ...(unavailableReason ? { unavailableReason } : {}),
  };

  const redisCoordination = await getRedisCoordinationStatus();

  res.json({
    status: "online",
    gatewayVersion: "v1.4.2-enterprise",
    engine: "Argus Hybrid (Regex Engine v2.1 + LLM-Judge)",
    hasServerSideLLM: hasGemini,
    uptimeSeconds: Math.floor(process.uptime()),
    timestamp: generatedAt,
    evidence,
    // Granular engine breakdown for diagnostics
    engines: {
      llmJudge,
      dlpEngine,
      enforcementGateway,
      database,
      redisCoordination,
    },
    metrics: {
      aggregateSource,
      totalAlerts: totalAlerts ?? 0,
      threatsBlocked: gatewayBlocked ?? 0,
      totalRequests: gatewayRequests ?? 0,
      gatewayRequests: gatewayRequests ?? 0,
      gatewayBlocked: gatewayBlocked ?? 0,
      gatewayRedacted: gatewayRedacted ?? 0,
      avgGatewayLatencyMs,
      // Legacy numeric field retained for API compatibility. Consumers that need
      // to distinguish no observations from a 0 ms measurement must use
      // avgGatewayLatencyMs, which is null until a durable latency exists.
      avgLatencyMs: avgGatewayLatencyMs ?? 0,
    },
  });
});
