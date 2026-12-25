import { Router, Request, Response } from "express";
import crypto from "crypto";
import { query } from "../lib/db.js";
import {
  authorizedDataScope,
  requirePermission,
  Permission,
  invalidateUserSessionsById,
  invalidateOrganizationSessions,
  isOrganizationSuspended,
} from "../lib/auth.js";
import { recordAuditLog } from "./auditLogs.js";

export const organizationsRouter = Router();

// ---------------------------------------------------------------------------
// GET /api/organizations — list orgs the authenticated user belongs to
// ---------------------------------------------------------------------------
organizationsRouter.get("/", requirePermission(Permission.VIEWER), async (req: Request, res: Response) => {
  const user = (req as any).user;
  const scope = authorizedDataScope(user);
  if (scope === undefined) {
    return res.status(403).json({ error: "An organization or platform administrator is required." });
  }
  try {
    const result = scope === null
      ? await query<any>(
          `SELECT o.id, o.name, o.slug, o.plan, o.created_at, o.suspended_at,
                  'platform_admin' AS member_role
           FROM organizations o
           ORDER BY o.created_at DESC`
        )
      : await query<any>(
          `SELECT o.id, o.name, o.slug, o.plan, o.created_at, o.suspended_at,
                  m.role AS member_role
           FROM organizations o
           JOIN memberships m ON m.organization_id = o.id
           WHERE m.user_id = $1
           ORDER BY o.created_at DESC`,
          [user.id]
        );
    res.json(result.rows);
  } catch (err: any) {
    console.error("[organizations] Failed to list orgs:", err?.message);
    res.status(500).json({ error: "Failed to retrieve organizations." });
  }
});

// ---------------------------------------------------------------------------
// POST /api/organizations — provision a new organization (platform admin only)
// ---------------------------------------------------------------------------
organizationsRouter.post("/", requirePermission(Permission.ORG_ADMIN), async (req: Request, res: Response) => {
  const user = (req as any).user;
  if (authorizedDataScope(user) !== null) {
    return res.status(403).json({ error: "Forbidden: Only a platform administrator can create organizations." });
  }

  const { name, plan = "starter" } = req.body;
  if (!name || typeof name !== "string" || !name.trim()) {
    return res.status(400).json({ error: "Missing required field: name" });
  }
  const normalizedPlan = typeof plan === "string" ? plan.trim().toLowerCase() : "starter";
  if (!["starter", "growth", "enterprise"].includes(normalizedPlan)) {
    return res.status(400).json({ error: "Invalid plan. Must be starter, growth, or enterprise." });
  }

  const id = `org_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
  const slug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .substring(0, 48);
  if (!slug) {
    return res.status(400).json({ error: "Organization name must contain at least one alphanumeric character." });
  }

  try {
    await query(
      `INSERT INTO organizations (id, name, slug, plan, created_at)
       VALUES ($1, $2, $3, $4, now())`,
      [id, name.trim(), slug, normalizedPlan]
    );

    await recordAuditLog({
      actor: user.email,
      action: "CREATE_ORGANIZATION",
      resource: `organizations/${id}`,
      severity: "INFO",
      organizationId: id,
      details: { name: name.trim(), slug, plan: normalizedPlan },
    });

    res.status(201).json({ id, name: name.trim(), slug, plan: normalizedPlan, createdAt: new Date().toISOString() });
  } catch (err: any) {
    console.error("[organizations] Failed to create org:", err?.message);
    res.status(500).json({ error: "Failed to create organization." });
  }
});

// ---------------------------------------------------------------------------
// GET /api/organizations/:orgId/members — list org members
// ---------------------------------------------------------------------------
organizationsRouter.get("/:orgId/members", requirePermission(Permission.VIEWER), async (req: Request, res: Response) => {
  const { orgId } = req.params;
  const user = (req as any).user;
  const isPlatform = authorizedDataScope(user) === null;

  try {
    if (!isPlatform) {
      const memberCheck = await query<any>(
        `SELECT role FROM memberships WHERE organization_id = $1 AND user_id = $2`,
        [orgId, user.id]
      );
      if (memberCheck.rows.length === 0) {
        return res.status(403).json({ error: "Forbidden: You are not a member of this organization." });
      }
    }

    const result = await query<any>(
      `SELECT u.id, u.name, u.email, u.initials, u.badge, m.role, m.joined_at
       FROM memberships m
       JOIN users u ON u.id = m.user_id
       WHERE m.organization_id = $1
       ORDER BY m.joined_at ASC`,
      [orgId]
    );
    res.json(result.rows);
  } catch (err: any) {
    console.error("[organizations] Failed to list members:", err?.message);
    res.status(500).json({ error: "Failed to retrieve members." });
  }
});

// ---------------------------------------------------------------------------
// POST /api/organizations/:orgId/members — invite/add a member
// ---------------------------------------------------------------------------
organizationsRouter.post("/:orgId/members", requirePermission(Permission.ORG_ADMIN), async (req: Request, res: Response) => {
  const { orgId } = req.params;
  const { userId, role = "viewer" } = req.body;
  const user = (req as any).user;
  const isPlatform = authorizedDataScope(user) === null;

  const VALID_ROLES = ["viewer", "analyst", "responder", "policy_admin", "security_tester", "org_admin"];
  if (!userId || typeof userId !== "string" || !userId.trim()) {
    return res.status(400).json({ error: "Missing required field: userId" });
  }
  if (!VALID_ROLES.includes(role)) {
    return res.status(400).json({ error: `Invalid role. Must be one of: ${VALID_ROLES.join(", ")}` });
  }

  try {
    if (!isPlatform) {
      const adminCheck = await query<any>(
        `SELECT role FROM memberships WHERE organization_id = $1 AND user_id = $2 AND role = 'org_admin'`,
        [orgId, user.id]
      );
      if (adminCheck.rows.length === 0) {
        return res.status(403).json({ error: "Forbidden: Only org admins can manage members." });
      }
    }

    const targetOrg = await query<{ id: string }>(`SELECT id FROM organizations WHERE id = $1`, [orgId]);
    if (targetOrg.rows.length === 0) {
      return res.status(404).json({ error: "Organization not found." });
    }
    if (await isOrganizationSuspended(orgId)) {
      return res.status(403).json({ error: "Cannot modify membership of a suspended organization." });
    }

    const targetUser = await query<{ id: string }>(`SELECT id FROM users WHERE id = $1`, [userId.trim()]);
    if (targetUser.rows.length === 0) {
      return res.status(404).json({ error: "Target user not found." });
    }

    const membershipId = `mem_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
    await query(
      `INSERT INTO memberships (id, organization_id, user_id, role, invited_by, joined_at)
       VALUES ($1, $2, $3, $4, $5, now())
       ON CONFLICT (organization_id, user_id) DO UPDATE SET role = $4`,
      [membershipId, orgId, userId.trim(), role, user.id]
    );
    await invalidateUserSessionsById(userId.trim());

    await recordAuditLog({
      actor: user.email,
      action: "ADD_ORGANIZATION_MEMBER",
      resource: `organizations/${orgId}/members/${userId.trim()}`,
      severity: "INFO",
      organizationId: orgId,
      details: { userId: userId.trim(), role },
    });

    res.status(201).json({ organizationId: orgId, userId: userId.trim(), role });
  } catch (err: any) {
    console.error("[organizations] Failed to add member:", err?.message);
    res.status(500).json({ error: "Failed to add member." });
  }
});

// ---------------------------------------------------------------------------
// DELETE /api/organizations/:orgId/members/:userId — remove a member
// ---------------------------------------------------------------------------
organizationsRouter.delete("/:orgId/members/:userId", requirePermission(Permission.ORG_ADMIN), async (req: Request, res: Response) => {
  const { orgId, userId } = req.params;
  const user = (req as any).user;
  const isPlatform = authorizedDataScope(user) === null;

  try {
    if (!isPlatform) {
      const adminCheck = await query<any>(
        `SELECT role FROM memberships WHERE organization_id = $1 AND user_id = $2 AND role = 'org_admin'`,
        [orgId, user.id]
      );
      if (adminCheck.rows.length === 0) {
        return res.status(403).json({ error: "Forbidden: Only org admins can remove members." });
      }
    }

    // Prevent removing the last org_admin
    const adminCount = await query<any>(
      `SELECT COUNT(*) AS cnt FROM memberships WHERE organization_id = $1 AND role = 'org_admin'`,
      [orgId]
    );
    if (parseInt(adminCount.rows[0]?.cnt ?? "0", 10) <= 1 && userId === user.id) {
      return res.status(400).json({ error: "Cannot remove the last org admin. Transfer ownership first." });
    }

    const deleted = await query(`DELETE FROM memberships WHERE organization_id = $1 AND user_id = $2 RETURNING id`, [orgId, userId]);
    if (deleted.rows.length === 0) {
      return res.status(404).json({ error: "Organization membership not found." });
    }
    await invalidateUserSessionsById(userId);

    await recordAuditLog({
      actor: user.email,
      action: "REMOVE_ORGANIZATION_MEMBER",
      resource: `organizations/${orgId}/members/${userId}`,
      severity: "HIGH",
      organizationId: orgId,
      details: { removedUserId: userId },
    });

    res.json({ success: true });
  } catch (err: any) {
    console.error("[organizations] Failed to remove member:", err?.message);
    res.status(500).json({ error: "Failed to remove member." });
  }
});

// ---------------------------------------------------------------------------
// PATCH /api/organizations/:orgId/suspension — suspend or reactivate tenant (platform admin only)
// ---------------------------------------------------------------------------
organizationsRouter.patch("/:orgId/suspension", requirePermission(Permission.ORG_ADMIN), async (req: Request, res: Response) => {
  const { orgId } = req.params;
  const user = (req as any).user;
  if (authorizedDataScope(user) !== null) {
    return res.status(403).json({ error: "Forbidden: Only a platform administrator can suspend or reactivate organizations." });
  }
  const { suspended } = req.body || {};
  if (typeof suspended !== "boolean") {
    return res.status(400).json({ error: "Missing or invalid boolean field: suspended" });
  }

  try {
    const updated = await query<{ id: string; suspended_at: Date | string | null }>(
      suspended
        ? `UPDATE organizations SET suspended_at = now() WHERE id = $1 RETURNING id, suspended_at`
        : `UPDATE organizations SET suspended_at = NULL WHERE id = $1 RETURNING id, suspended_at`,
      [orgId]
    );
    if (updated.rows.length === 0) {
      return res.status(404).json({ error: "Organization not found." });
    }
    if (suspended) {
      await invalidateOrganizationSessions(orgId);
    }

    await recordAuditLog({
      actor: user.email,
      action: suspended ? "SUSPEND_ORGANIZATION" : "REACTIVATE_ORGANIZATION",
      resource: `organizations/${orgId}`,
      severity: suspended ? "CRITICAL" : "HIGH",
      organizationId: orgId,
      details: { suspended },
    });

    res.json({
      id: orgId,
      suspended,
      suspendedAt: updated.rows[0].suspended_at ? new Date(updated.rows[0].suspended_at as any).toISOString() : null,
    });
  } catch (err: any) {
    console.error("[organizations] Failed to update suspension state:", err?.message);
    res.status(500).json({ error: "Failed to update organization suspension status." });
  }
});
