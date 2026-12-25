import { Router } from "express";
import {
  getAlerts,
  recordAlert,
  updateAlertStatus,
  deleteAlert,
  clearAlerts,
} from "../lib/alertsStore.js";
import { subscribeClient } from "../lib/alertsStream.js";
import { recordAuditLog } from "./auditLogs.js";
import { requirePermission, Permission, authorizedDataScope } from "../lib/auth.js";

export const alertsRouter = Router();

// GET /api/alerts/stream - Real-time Server-Sent Events (SSE) stream for live alerts
alertsRouter.get("/stream", requirePermission(Permission.VIEWER), (req, res) => {
  if (authorizedDataScope((req as any).user) === undefined) {
    return res.status(403).json({ error: "An organization or platform administrator is required." });
  }
  subscribeClient(req, res, (req as any).user);
});

// GET /api/alerts - Fetch all security alerts, newest first (tenant-scoped)
alertsRouter.get("/", requirePermission(Permission.VIEWER), (req, res) => {
  const orgId = authorizedDataScope((req as any).user);
  if (orgId === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  res.json(getAlerts(orgId));
});

// POST /api/alerts - Record a manual or test alert
alertsRouter.post("/", requirePermission(Permission.ANALYST), async (req, res) => {
  const user = (req as any).user;
  if (authorizedDataScope(user) === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const {
    source = "GATEWAY",
    severity = "HIGH",
    category,
    summary,
    refId,
    endpoint,
    mitigation,
    rawPayload,
    payloadExcerpt,
  } = req.body;
  if (!summary || typeof summary !== "string" || !summary.trim()) {
    return res.status(400).json({ error: "Missing required field: summary" });
  }
  const VALID_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  const VALID_SOURCES = new Set(["GATEWAY", "REDTEAM", "CAMPAIGN", "POLICY_ENGINE", "THREAT_INTEL", "SYSTEM"]);
  if (!VALID_SEVERITIES.has(String(severity))) {
    return res.status(400).json({ error: "Invalid severity. Must be CRITICAL, HIGH, MEDIUM, or LOW." });
  }
  if (!VALID_SOURCES.has(String(source))) {
    return res.status(400).json({ error: "Invalid source." });
  }

  const alert = await recordAlert({
    organizationId: user?.organizationId ?? undefined,
    source,
    severity,
    category: category || "Manual Anomaly",
    summary,
    refId: refId || `man_${Date.now().toString(36)}`,
    endpoint,
    mitigation,
    rawPayload,
    payloadExcerpt,
    provenanceLabel: source === "REDTEAM" ? "TEST" : "LIVE",
  });

  res.status(201).json(alert);
});

// PATCH /api/alerts/:id - Update alert status (tenant-scoped ownership check)
alertsRouter.patch("/:id", requirePermission(Permission.RESPONDER), async (req, res) => {
  const { status } = req.body;
  if (!status || !["NEW", "INVESTIGATING", "TRIAGED", "RESOLVED"].includes(status)) {
    return res.status(400).json({ error: "Invalid status value" });
  }

  const user = (req as any).user;
  if (authorizedDataScope(user) === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const orgId: string | null = user?.organizationId ?? null;

  const updated = await updateAlertStatus(req.params.id, status, orgId);
  if (!updated) {
    return res.status(404).json({ error: "Alert not found or access denied" });
  }

  recordAuditLog({
    actor: user?.email || "analyst",
    action: `Update Alert Status to ${status}`,
    resource: `Alert ${req.params.id}`,
    severity: "INFO",
    organizationId: orgId ?? undefined,
    details: { alertId: req.params.id, status },
  }).catch((err) => console.error("[alerts] Audit log failed:", err?.message));

  res.json(updated);
});

// DELETE /api/alerts/:id - Dismiss / delete a single alert (tenant-scoped)
alertsRouter.delete("/:id", requirePermission(Permission.RESPONDER), async (req, res) => {
  const { id } = req.params;
  const user = (req as any).user;
  if (authorizedDataScope(user) === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const orgId: string | null = user?.organizationId ?? null;

  const deleted = await deleteAlert(id, orgId);
  if (!deleted) {
    return res.status(404).json({ error: "Alert not found or access denied" });
  }

  recordAuditLog({
    actor: user?.email || "analyst",
    action: "Dismiss Alert",
    resource: `Alert ${id}`,
    severity: "INFO",
    organizationId: orgId ?? undefined,
    details: { alertId: id },
  }).catch((err) => console.error("[alerts] Audit log failed:", err?.message));

  res.json({ success: true, message: `Alert ${id} dismissed`, id });
});

// DELETE /api/alerts - Clear alerts (scoped to caller's org; platform root clears all)
alertsRouter.delete("/", requirePermission(Permission.ORG_ADMIN), async (req, res) => {
  const user = (req as any).user;
  if (authorizedDataScope(user) === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const orgId: string | null = user?.organizationId ?? null;

  await clearAlerts(orgId);

  recordAuditLog({
    actor: user?.email || "analyst",
    action: "Clear All Alerts",
    resource: "Alerts Store",
    severity: "HIGH",
    organizationId: orgId ?? undefined,
    details: { dismissedCount: "ALL", scope: orgId || "platform" },
  }).catch((err) => console.error("[alerts] Audit log failed:", err?.message));

  res.json({ message: "Alerts dismissed", count: 0 });
});

// POST /api/alerts/reset - Reset baseline alerts
alertsRouter.post("/reset", requirePermission(Permission.ORG_ADMIN), async (req, res) => {
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  // The legacy global reset cannot be exposed to tenant administrators.
  await clearAlerts(scope);
  const alerts = getAlerts(scope);

  const user = (req as any).user;
  recordAuditLog({
    actor: user?.email || "analyst",
    action: "Reset Baseline Alerts",
    resource: "Alerts Store",
    severity: "MEDIUM",
    organizationId: scope ?? undefined,
    details: { remainingCount: alerts.length, scope: scope || "platform" },
  }).catch((err) => console.error("[alerts] Failed to record audit log:", err?.message));

  res.json(alerts);
});
