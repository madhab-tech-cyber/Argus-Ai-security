import { Router, Request, Response } from "express";
import { query } from "../lib/db.js";
import { requirePermission, Permission, authorizedDataScope } from "../lib/auth.js";
import { recordAuditLog } from "./auditLogs.js";

export interface ShadowAgentItem {
  id: string;
  /** Organization that owns/reported this shadow agent */
  organizationId?: string | null;
  name: string;
  department: string;
  detectedModel: string;
  endpointUrl: string;
  requestVolume24h: number;
  riskScore: number;
  status: "UNMONITORED" | "GATEWAY_PROTECTED" | "BLOCKED" | "PENDING_AUDIT";
  sensitiveDataTransferred: boolean;
  lastSeen: string;
  owner: string;
}

export const SHADOW_AGENTS_SEED: ShadowAgentItem[] = [];

let shadowAgentsStore: ShadowAgentItem[] = [];

/**
 * Hydrates Shadow AI items from PostgreSQL on boot.
 */
export async function hydrateShadowAiFromDb(): Promise<void> {
  try {
    const res = await query(
      `SELECT id, organization_id, name, department, detected_model, endpoint_url, request_volume_24h, risk_score, status, sensitive_data_transferred, last_seen, owner
       FROM shadow_agents
       ORDER BY risk_score DESC;`
    );

    if (res.rows && res.rows.length > 0) {
      shadowAgentsStore = res.rows.map((row: any) => ({
        id: row.id,
        organizationId: row.organization_id || null,
        name: row.name,
        department: row.department,
        detectedModel: row.detected_model,
        endpointUrl: row.endpoint_url,
        requestVolume24h: Number(row.request_volume_24h) || 0,
        riskScore: Number(row.risk_score) || 0,
        status: row.status,
        sensitiveDataTransferred: !!row.sensitive_data_transferred,
        lastSeen: row.last_seen ? new Date(row.last_seen).toISOString() : "Active now",
        owner: row.owner,
      }));
      console.log(`[Argus ShadowAI] Hydrated ${shadowAgentsStore.length} shadow agents from PostgreSQL.`);
    } else {
      console.log("[Argus ShadowAI] No shadow agents in DB. Starting with clean zero-trust inventory.");
      shadowAgentsStore = [];
    }
  } catch (err: any) {
    console.warn(`[Argus ShadowAI] DB hydration skipped/failed: ${err?.message || err}. Using in-memory inventory.`);
  }
}

const VALID_SHADOW_STATUSES = new Set([
  "UNMONITORED",
  "GATEWAY_PROTECTED",
  "BLOCKED",
  "PENDING_AUDIT",
  "MONITORED",
]);

function isValidShadowEndpointUrl(urlStr: string): boolean {
  const trimmed = urlStr.trim();
  if (!trimmed || trimmed.length > 500) return false;
  if (trimmed.startsWith("//")) return false;
  if (trimmed.startsWith("/")) return true;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export const shadowAiRouter = Router();

// GET /api/shadow-ai - List shadow AI instances (tenant-scoped)
shadowAiRouter.get("/", requirePermission(Permission.VIEWER), (_req: Request, res: Response) => {
  const orgId = authorizedDataScope((_req as any).user);
  if (orgId === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const result = orgId
    ? shadowAgentsStore.filter((a) => a.organizationId === orgId)
    : shadowAgentsStore;
  res.json(result);
});

// POST /api/shadow-ai - Register a new shadow AI instance (ANALYST+)
shadowAiRouter.post("/", requirePermission(Permission.ANALYST), async (req: Request, res: Response) => {
  const user = (req as any).user;
  const orgId = authorizedDataScope(user);
  if (orgId === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });

  const { name, department, detectedModel, endpointUrl, owner, riskScore } = req.body;
  if (!name || typeof name !== "string" || !name.trim() || !endpointUrl || typeof endpointUrl !== "string" || !endpointUrl.trim()) {
    return res.status(400).json({ error: "Missing required fields: name and endpointUrl" });
  }
  if (!isValidShadowEndpointUrl(endpointUrl)) {
    return res.status(400).json({ error: "Invalid endpointUrl: must be a valid HTTP/HTTPS URL or relative path." });
  }
  if (riskScore !== undefined && (typeof riskScore !== "number" || !Number.isFinite(riskScore) || riskScore < 0 || riskScore > 100)) {
    return res.status(400).json({ error: "Invalid riskScore: must be a number between 0 and 100." });
  }

  const newAgent: ShadowAgentItem = {
    id: `sh_agent_${Date.now().toString(36)}`,
    organizationId: orgId,
    name: String(name).trim(),
    department: department || "Unassigned",
    detectedModel: detectedModel || "Unknown AI Model",
    endpointUrl: String(endpointUrl).trim(),
    requestVolume24h: 1,
    riskScore: typeof riskScore === "number" ? riskScore : 60,
    status: "UNMONITORED",
    sensitiveDataTransferred: false,
    lastSeen: "Just now",
    owner: owner || "unknown@corp.internal",
  };

  shadowAgentsStore.unshift(newAgent);

  query(
    `INSERT INTO shadow_agents (id, organization_id, name, department, detected_model, endpoint_url, request_volume_24h, risk_score, status, sensitive_data_transferred, last_seen, owner)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), $11)
     ON CONFLICT (id) DO NOTHING;`,
    [
      newAgent.id,
      newAgent.organizationId || null,
      newAgent.name,
      newAgent.department,
      newAgent.detectedModel,
      newAgent.endpointUrl,
      newAgent.requestVolume24h,
      newAgent.riskScore,
      newAgent.status,
      newAgent.sensitiveDataTransferred,
      newAgent.owner,
    ]
  ).catch(() => {
    // Fallback if organization_id column not yet present in DB
    query(
      `INSERT INTO shadow_agents (id, name, department, detected_model, endpoint_url, request_volume_24h, risk_score, status, sensitive_data_transferred, last_seen, owner)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), $10)
       ON CONFLICT (id) DO NOTHING;`,
      [
        newAgent.id,
        newAgent.name,
        newAgent.department,
        newAgent.detectedModel,
        newAgent.endpointUrl,
        newAgent.requestVolume24h,
        newAgent.riskScore,
        newAgent.status,
        newAgent.sensitiveDataTransferred,
        newAgent.owner,
      ]
    ).catch((err) => console.error("[Argus ShadowAI] DB insert error:", err));
  });

  recordAuditLog({
    actor: user?.email || "analyst",
    action: "Registered Shadow AI Instance",
    resource: `Shadow Agent: ${newAgent.name} (${newAgent.id})`,
    severity: "MEDIUM",
    organizationId: orgId ?? undefined,
    details: { agentId: newAgent.id, endpointUrl: newAgent.endpointUrl, riskScore: newAgent.riskScore },
  }).catch((err: any) => console.error("[shadowAi] Audit log failed:", err?.message));

  res.status(201).json(newAgent);
});

// PATCH /api/shadow-ai/:id - Update shadow agent status (RESPONDER+, tenant-scoped)
shadowAiRouter.patch("/:id", requirePermission(Permission.RESPONDER), async (req: Request, res: Response) => {
  const { id } = req.params;
  const user = (req as any).user;
  const orgId = authorizedDataScope(user);
  if (orgId === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });

  const agent = shadowAgentsStore.find((a) => a.id === id);
  if (!agent) {
    return res.status(404).json({ error: "Shadow agent not found" });
  }

  // Tenant isolation: reject cross-org updates
  if (orgId && agent.organizationId !== orgId) {
    return res.status(403).json({ error: "Access denied: agent belongs to a different organization" });
  }

  if (req.body.status !== undefined) {
    if (typeof req.body.status !== "string" || !VALID_SHADOW_STATUSES.has(req.body.status)) {
      return res.status(400).json({ error: "Invalid shadow agent status value." });
    }
    agent.status = req.body.status as ShadowAgentItem["status"];
  }
  if (req.body.riskScore !== undefined) {
    if (typeof req.body.riskScore !== "number" || !Number.isFinite(req.body.riskScore) || req.body.riskScore < 0 || req.body.riskScore > 100) {
      return res.status(400).json({ error: "Invalid riskScore: must be a number between 0 and 100." });
    }
    agent.riskScore = req.body.riskScore;
  }
  agent.lastSeen = "Active now";

  if (orgId) {
    query(
      `UPDATE shadow_agents
       SET status = $1, risk_score = $2, last_seen = now()
       WHERE id = $3 AND organization_id = $4;`,
      [agent.status, agent.riskScore, agent.id, orgId]
    ).catch((err) => console.error("[Argus ShadowAI] DB update error:", err));
  } else {
    query(
      `UPDATE shadow_agents
       SET status = $1, risk_score = $2, last_seen = now()
       WHERE id = $3;`,
      [agent.status, agent.riskScore, agent.id]
    ).catch((err) => console.error("[Argus ShadowAI] DB update error:", err));
  }

  recordAuditLog({
    actor: user?.email || "responder",
    action: "Updated Shadow AI Instance",
    resource: `Shadow Agent: ${agent.name} (${agent.id})`,
    severity: "MEDIUM",
    organizationId: orgId ?? undefined,
    details: { agentId: agent.id, status: agent.status, riskScore: agent.riskScore },
  }).catch((err: any) => console.error("[shadowAi] Audit log failed:", err?.message));

  res.json(agent);
});

// DELETE /api/shadow-ai/:id - Remove shadow agent entry (ORG_ADMIN, tenant-scoped)
shadowAiRouter.delete("/:id", requirePermission(Permission.ORG_ADMIN), async (req: Request, res: Response) => {
  const { id } = req.params;
  const user = (req as any).user;
  const orgId = authorizedDataScope(user);
  if (orgId === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });

  const idx = shadowAgentsStore.findIndex((a) => a.id === id);
  if (idx === -1) {
    return res.status(404).json({ error: "Shadow agent not found" });
  }

  const agent = shadowAgentsStore[idx];
  // Tenant isolation check
  if (orgId && agent.organizationId !== orgId) {
    return res.status(403).json({ error: "Access denied: agent belongs to a different organization" });
  }

  const [deletedAgent] = shadowAgentsStore.splice(idx, 1);
  if (orgId) {
    query(`DELETE FROM shadow_agents WHERE id = $1 AND organization_id = $2;`, [id, orgId])
      .catch((err) => console.error("[Argus ShadowAI] DB delete error:", err));
  } else {
    query(`DELETE FROM shadow_agents WHERE id = $1;`, [id])
      .catch((err) => console.error("[Argus ShadowAI] DB delete error:", err));
  }

  recordAuditLog({
    actor: user?.email || "administrator",
    action: "Deleted Shadow AI Instance",
    resource: `Shadow Agent: ${deletedAgent.name} (${id})`,
    severity: "HIGH",
    organizationId: orgId ?? undefined,
    details: { agentId: id, name: deletedAgent.name },
  }).catch((err: any) => console.error("[shadowAi] Audit log failed:", err?.message));

  res.json({ success: true, message: `Shadow agent ${id} deleted` });
});
