import { broadcastAlert } from "./alertsStream.js";
import { query } from "./db.js";
import crypto from "crypto";

export interface SecurityAlert {
  id: string;
  immutableId: string;
  organizationId: string | null;
  timestamp: string;
  source: "GATEWAY" | "REDTEAM" | "CAMPAIGN" | string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  category: string;
  type?: string;
  summary: string;
  payloadExcerpt: string;
  refId: string;
  status: "NEW" | "INVESTIGATING" | "TRIAGED" | "RESOLVED";
  endpoint?: string;
  mitigation?: string;
  sourceIp?: string;
  provenanceLabel: 'LIVE' | 'TEST' | 'SIMULATED' | 'IMPORTED' | 'UNAVAILABLE';
}

/**
 * Safely constructs a truncated and sanitized payload excerpt.
 * Strict constraint: Limits length to 100 characters to prevent sensitive raw prompt leakage
 * while preserving enough context for SOC triage and signature inspection.
 */
export function createSafePayloadExcerpt(raw?: string): string {
  if (!raw || typeof raw !== "string") {
    return "[No payload provided]";
  }
  const singleLine = raw.replace(/[\r\n\t]+/g, " ").trim();
  if (!singleLine) {
    return "[Empty payload]";
  }
  const MAX_EXCERPT_LENGTH = 100;
  if (singleLine.length > MAX_EXCERPT_LENGTH) {
    return `${singleLine.substring(0, MAX_EXCERPT_LENGTH)}... [truncated]`;
  }
  return singleLine;
}

// Live alerts database starts strictly empty. Only real recordAlert() calls populate this store.
let alertsDatabase: SecurityAlert[] = [];

interface AlertInput {
  organizationId?: string;
  provenanceLabel?: 'LIVE' | 'TEST' | 'SIMULATED' | 'IMPORTED' | 'UNAVAILABLE';
  source?: "GATEWAY" | "REDTEAM" | "CAMPAIGN" | string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  category?: string;
  type?: string;
  summary?: string;
  rawPayload?: string;
  payloadExcerpt?: string;
  refId?: string;
  status?: "NEW" | "INVESTIGATING" | "TRIAGED" | "RESOLVED";
  endpoint?: string;
  mitigation?: string;
  analystNotes?: string;
  sourceIp?: string;
}

export async function recordAlert(params: AlertInput): Promise<SecurityAlert> {
  const alert = await insertAlert(params);
  publishPersistedAlert(alert);
  return alert;
}

export async function insertAlert(
  params: AlertInput,
  execute: (statement: string, values: unknown[]) => Promise<unknown> = query,
): Promise<SecurityAlert> {
  if (!params || typeof params !== "object") {
    throw new Error("Invalid alert parameters: payload object is required.");
  }

  // Validate severity against accepted platform levels
  const validSeverities: SecurityAlert["severity"][] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const rawSev = String(params.severity || "").toUpperCase();
  const severity = validSeverities.includes(rawSev as any)
    ? (rawSev as SecurityAlert["severity"])
    : "MEDIUM";

  const categoryName = params.category || params.type || "Threat Anomaly Detected";
  const safeExcerpt = params.payloadExcerpt
    ? createSafePayloadExcerpt(params.payloadExcerpt)
    : createSafePayloadExcerpt(params.rawPayload);

  const timestamp = new Date().toISOString();
  const refId = params.refId || `ref_${Date.now().toString(36)}`;
  const organizationId = params.organizationId || null;
  const provenanceLabel = params.provenanceLabel || 'UNAVAILABLE';

  const immutableId = crypto
    .createHash('sha256')
    .update(`${organizationId}|${timestamp}|${refId}`)
    .digest('hex');

  const newAlert: SecurityAlert = {
    id: `ALT-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
    immutableId,
    organizationId,
    timestamp,
    source: params.source || "GATEWAY",
    severity,
    category: categoryName,
    type: categoryName,
    summary: params.summary ? params.summary.slice(0, 240) : params.analystNotes || `Security rule triggered by Argus detection engine (${categoryName}).`,
    payloadExcerpt: safeExcerpt,
    refId,
    status: params.status || "NEW",
    endpoint: params.endpoint || "/api/gateway/inspect",
    mitigation: params.mitigation || "Policy enforcement action recorded.",
    sourceIp: params.sourceIp || undefined,
    provenanceLabel,
  };

  // Persist alert to PostgreSQL (await to ensure durability before returning success)
  await execute(
    `INSERT INTO alerts (id, immutable_id, organization_id, timestamp, source, severity, category, type, summary, payload_excerpt, ref_id, status, endpoint, mitigation, source_ip, provenance_label)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
     ON CONFLICT (id) DO NOTHING`,
    [
      newAlert.id,
      newAlert.immutableId,
      newAlert.organizationId,
      newAlert.timestamp,
      newAlert.source,
      newAlert.severity,
      newAlert.category,
      newAlert.type || newAlert.category,
      newAlert.summary,
      newAlert.payloadExcerpt,
      newAlert.refId,
      newAlert.status,
      newAlert.endpoint,
      newAlert.mitigation,
      newAlert.sourceIp,
      newAlert.provenanceLabel
    ]
  );

  return newAlert;
}

// Keep presentation state and the live stream in sync with committed alerts.
export function publishPersistedAlert(alert: SecurityAlert): void {
  alertsDatabase.unshift(alert);

  // Keep in-memory store bounded
  if (alertsDatabase.length > 5000) {
    alertsDatabase = alertsDatabase.slice(0, 5000);
  }

  try {
    broadcastAlert(alert);
  } catch (broadcastErr) {
    console.error("[alertsStore] Error broadcasting alert via SSE:", broadcastErr);
  }
}

/**
 * Returns alerts sorted newest-first.
 * When organizationId is provided, only alerts belonging to that tenant are returned.
 * A null scope is reserved for an explicitly authorized platform administrator.
 * This prevents cross-tenant data leaks.
 */
export function getAlerts(organizationId?: string | null): SecurityAlert[] {
  const all = [...alertsDatabase].sort(
    (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  if (!organizationId) {
    return all;
  }
  return all.filter((a) => a.organizationId === organizationId);
}

/**
 * Updates alert status.
 * When organizationId is provided, the update is refused if the alert belongs
 * to a different organization (returns null — caller should respond with 403/404).
 */
export async function updateAlertStatus(
  id: string,
  status: "NEW" | "INVESTIGATING" | "TRIAGED" | "RESOLVED",
  organizationId?: string | null
): Promise<SecurityAlert | null> {
  const alert = alertsDatabase.find((a) => a.id === id);
  if (!alert) return null;
  // Tenant isolation: reject if caller does not own this alert
  if (organizationId && alert.organizationId !== organizationId) {
    return null;
  }
  alert.status = status;
  await query(`UPDATE alerts SET status = $1 WHERE id = $2`, [status, id]);
  return alert;
}

/**
 * Deletes a single alert by ID. Returns true if removed, false if not found.
 * When organizationId is provided, deletion is refused for cross-tenant alerts.
 */
export async function deleteAlert(id: string, organizationId?: string | null): Promise<boolean> {
  const index = alertsDatabase.findIndex((a) => a.id === id);
  if (index === -1) return false;
  const alert = alertsDatabase[index];
  // Tenant isolation: reject if caller does not own this alert
  if (organizationId && alert.organizationId !== organizationId) {
    return false;
  }
  alertsDatabase.splice(index, 1);
  await query(`DELETE FROM alerts WHERE id = $1`, [id]);
  return true;
}

/**
 * Completely clears alerts.
 * When organizationId is provided, only that tenant's alerts are cleared.
 * Platform-level (organizationId === null) alerts are only cleared by root admins (no org provided).
 */
export async function clearAlerts(organizationId?: string | null): Promise<void> {
  if (organizationId) {
    alertsDatabase = alertsDatabase.filter((a) => a.organizationId !== organizationId);
    await query(`DELETE FROM alerts WHERE organization_id = $1`, [organizationId]);
  } else {
    alertsDatabase = [];
    await query(`DELETE FROM alerts`);
  }
}

/**
 * Resets the alerts database to an empty array.
 */
export async function resetAlerts(): Promise<SecurityAlert[]> {
  await clearAlerts();
  return [];
}

/**
 * Hydrates alerts store from PostgreSQL at server boot.
 */
export async function hydrateAlertsFromDb(): Promise<void> {
  try {
    const res = await query<any>(`SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 5000`);
    if (res && res.rows && res.rows.length > 0) {
      alertsDatabase = res.rows.map((row) => ({
        id: row.id,
        immutableId: row.immutable_id,
        organizationId: row.organization_id,
        timestamp: new Date(row.timestamp).toISOString(),
        source: row.source,
        severity: row.severity,
        category: row.category,
        type: row.type || row.category,
        summary: row.summary,
        payloadExcerpt: row.payload_excerpt || "[No payload provided]",
        refId: row.ref_id,
        status: row.status,
        endpoint: row.endpoint,
        mitigation: row.mitigation,
        sourceIp: row.source_ip,
        provenanceLabel: row.provenance_label,
      }));
      console.log(`[Argus alertsStore] Hydrated ${alertsDatabase.length} alerts from PostgreSQL.`);
    }
  } catch (err: any) {
    console.warn("[Argus alertsStore] Could not hydrate alerts from DB:", err?.message || err);
  }
}
