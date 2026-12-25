import { Router, Request, Response } from "express";
import crypto from "crypto";
import { query } from "../lib/db.js";
import { argusApiKeyAuth, requirePermission, Permission, authorizedDataScope } from "../lib/auth.js";

export interface AuditLogEntry {
  id: string;
  immutableId: string;
  organizationId: string | null;
  timestamp: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "INFO";
  user: string;
  action: string;
  resource: string;
  details?: any;
  provenanceLabel: 'LIVE' | 'TEST' | 'SIMULATED' | 'IMPORTED' | 'UNAVAILABLE';
}

/**
 * Records a security audit event to PostgreSQL.
 */
export async function recordAuditLog(params: {
  organizationId?: string;
  provenanceLabel?: 'LIVE' | 'TEST' | 'SIMULATED' | 'IMPORTED' | 'UNAVAILABLE';
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "INFO";
  user?: string;
  actor?: string;
  action: string;
  resource: string;
  details?: any;
}): Promise<AuditLogEntry> {
  const uniqueSuffix = crypto.randomBytes(3).toString("hex");
  const timestamp_ms = Date.now().toString();
  const actor = params.user || params.actor || "system";
  const immutableId = crypto.createHash('sha256').update(`${actor}|${params.action}|${params.resource}|${timestamp_ms}`).digest('hex');

  const newEntry: AuditLogEntry = {
    id: `AL-${Date.now().toString(36)}-${uniqueSuffix}`,
    immutableId,
    organizationId: params.organizationId || null,
    timestamp: new Date().toISOString().replace("T", " ").slice(0, 16),
    severity: params.severity || "INFO",
    user: actor,
    action: params.action,
    resource: params.resource,
    details: params.details,
    provenanceLabel: params.provenanceLabel || 'LIVE',
  };

  await query(
    `INSERT INTO audit_logs (id, immutable_id, organization_id, timestamp, severity, actor, action, resource, details, provenance_label)
     VALUES ($1, $2, $3, now(), $4, $5, $6, $7, $8, $9)
     ON CONFLICT (id) DO NOTHING;`,
    [
      newEntry.id,
      newEntry.immutableId,
      newEntry.organizationId,
      newEntry.severity,
      newEntry.user,
      newEntry.action,
      newEntry.resource,
      newEntry.details ? JSON.stringify(newEntry.details) : null,
      newEntry.provenanceLabel,
    ]
  );

  return newEntry;
}

async function getAuditLogs(organizationId: string | null): Promise<AuditLogEntry[]> {
  const { rows } = await query(
    `SELECT id, immutable_id, organization_id, timestamp, severity, actor, action, resource, details, provenance_label
     FROM audit_logs
     ${organizationId ? "WHERE organization_id = $1" : ""}
     ORDER BY timestamp DESC, id DESC
     LIMIT 500`,
    organizationId ? [organizationId] : undefined,
  );
  return rows.map((row) => ({
    id: row.id,
    immutableId: row.immutable_id,
    organizationId: row.organization_id,
    timestamp: new Date(row.timestamp).toISOString().replace("T", " ").slice(0, 16),
    severity: row.severity,
    user: row.actor,
    action: row.action,
    resource: row.resource,
    details: row.details,
    provenanceLabel: row.provenance_label,
  }));
}

export const auditLogsRouter = Router();

// GET /api/audit-logs - List audit logs
auditLogsRouter.get("/", argusApiKeyAuth, requirePermission(Permission.VIEWER), async (req, res, next) => {
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  try {
    res.json(await getAuditLogs(scope));
  } catch (error) {
    next(error);
  }
});

// POST /api/audit-logs - Record an audit log event
auditLogsRouter.post("/", argusApiKeyAuth, requirePermission(Permission.ANALYST), async (req: Request, res: Response) => {
  const { severity = "INFO", action, resource, details } = req.body;
  if (!action || typeof action !== "string" || !action.trim() || !resource || typeof resource !== "string" || !resource.trim()) {
    return res.status(400).json({ error: "Missing or invalid required fields: action and resource" });
  }
  const VALID_AUDIT_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "INFO"]);
  const normalizedSeverity = String(severity).trim().toUpperCase();
  if (!VALID_AUDIT_SEVERITIES.has(normalizedSeverity)) {
    return res.status(400).json({ error: "Invalid severity. Must be CRITICAL, HIGH, MEDIUM, or INFO." });
  }

  const sessionUser = (req as any).user;
  const scope = authorizedDataScope(sessionUser);
  if (scope === undefined) {
    return res.status(403).json({ error: "An organization or platform administrator is required." });
  }
  const user = sessionUser?.email || sessionUser?.name || "operator";
  try {
    const entry = await recordAuditLog({
      organizationId: scope ?? undefined,
      severity: normalizedSeverity as AuditLogEntry["severity"],
      user,
      action: action.trim().slice(0, 200),
      resource: resource.trim().slice(0, 300),
      details,
    });
    res.status(201).json(entry);
  } catch (err: any) {
    res.status(500).json({ error: "Failed to record audit log" });
  }
});
