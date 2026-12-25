import { Router, Request, Response } from "express";
import crypto from "node:crypto";
import {
  authenticateUser,
  authenticateUserAsync,
  registerUser,
  registerUserAsync,
  getUserByEmail,
  isAdministrator,
  promoteUser,
  promoteUserAsync,
  signSessionToken,
  signPayloadAccessGrant,
  verifySessionToken,
  revokeToken,
  isUserStoreInitialized,
  argusApiKeyAuth,
  SessionUser,
  listApiKeys,
  createApiKey,
  revokeApiKey,
  deleteApiKey,
  requireAdmin,
  authorizedDataScope,
  isPlatformAdmin,
  changePasswordAsync,
  isSessionVersionCurrent,
  beginPrivilegedMfaEnrollment,
  confirmPrivilegedMfaEnrollment,
  getMfaStatus,
  isPrivilegedMfaRequired,
  verifyUserMfaCode,
  isOrganizationSuspended,
  parseSessionCookie,
  setSessionCookie,
  clearSessionCookie,
} from "../lib/auth.js";
import { authLoginRateLimiter, authIpFloodLimiter, guestAuthRateLimiter } from "../lib/rateLimit.js";
import { recordAuditLog } from "./auditLogs.js";
import {
  beginOidcAuthorization,
  exchangeAndVerifyOidcCallback,
  getOidcProvidersStatus,
  type OidcProviderId,
} from "../lib/oidcSso.js";

export const authRouter = Router();

/**
 * GET /api/auth/setup-status
 * Checks if the system has been initialized with an operator/admin account.
 */
authRouter.get("/setup-status", (_req: Request, res: Response) => {
  return res.json({
    isInitialized: isUserStoreInitialized(),
  });
});

/**
 * POST /api/auth/unlock
 * Test-only compatibility endpoint. It is unavailable unless an explicit test
 * process enables it, so local development cannot mint an administrator token.
 */
authRouter.post("/unlock", (_req: Request, res: Response) => {
  if (process.env.NODE_ENV !== "test" || process.env.ALLOW_DEV_UNLOCK !== "true") {
    return res.status(404).json({
      error: "Not Found",
    });
  }

  const operator: SessionUser = {
    id: "usr_operator_unlocked",
    name: "Root Security Architect",
    email: (process.env.ADMIN_EMAIL || "admin@argus.local").toLowerCase().trim(),
    initials: "CS",
    role: "Lead Security Architect & Developer Company Admin",
    clearance: "Tier-0 Developer Root",
    badge: "ARGUS-ROOT-001",
  };
  const token = signSessionToken(operator);

  return res.json({
    token,
    user: operator,
    expiresIn: 86400,
    tokenType: "Bearer",
  });
});

/** Creates a deliberately low-privilege, short-lived visitor session. */
authRouter.post("/guest", guestAuthRateLimiter, (req: Request, res: Response) => {
  const guest: SessionUser = {
    id: `guest_${Date.now().toString(36)}`,
    name: "Guest Visitor",
    email: "guest@argus.local",
    initials: "GV",
    role: "Guest Visitor",
    clearance: "Public",
    badge: "ARGUS-GUEST",
    organizationRole: "guest",
  };
  const token = signSessionToken(guest, 3600);
  setSessionCookie(res, req, token, 3600);
  return res.json({ token, user: guest, expiresIn: 3600, tokenType: "Bearer" });
});

/**
 * POST /api/auth/login
 * Validates credentials against server-side store and issues a cryptographically signed JWT session token.
 */
authRouter.post("/login", authIpFloodLimiter, authLoginRateLimiter, async (req: Request, res: Response) => {
  const { email, password, passphrase, mfaCode } = req.body || {};
  const pass = password || passphrase || "";

  if (!email || typeof email !== "string" || !pass) {
    return res.status(400).json({
      error: "Missing required fields: 'email' and 'password'.",
    });
  }

  const user = await authenticateUserAsync(email.trim(), pass);
  if (!user) {
    return res.status(401).json({
      error: "Invalid email or password",
    });
  }

  const mfaStatus = getMfaStatus(user);
  let authenticatedUser: SessionUser = { ...user, mfaVerified: false, authenticationMethod: "password" };
  if (mfaStatus.enabled) {
    if (typeof mfaCode !== "string" || !mfaCode.trim()) {
      return res.status(401).json({ code: "MFA_REQUIRED", error: "An authenticator or recovery code is required." });
    }
    const mfaResult = await verifyUserMfaCode(user, mfaCode);
    if (!mfaResult.valid || !mfaResult.method) {
      return res.status(401).json({ code: "MFA_INVALID", error: "Authentication failed." });
    }
    authenticatedUser = { ...user, mfaVerified: true, authenticationMethod: mfaResult.method };
  } else if (isAdministrator(user) && isPrivilegedMfaRequired()) {
    return res.status(403).json({
      code: "MFA_ENROLLMENT_REQUIRED",
      error: "Privileged access requires multi-factor enrollment before a session can be issued.",
    });
  }

  const token = signSessionToken(authenticatedUser);
  setSessionCookie(res, req, token, 86400);
  const payloadAccessGrant = isAdministrator(authenticatedUser) && authenticatedUser.mfaVerified
    ? signPayloadAccessGrant(authenticatedUser)
    : undefined;

  return res.json({
    token,
    user: authenticatedUser,
    payloadAccessGrant,
    payloadAccessExpiresIn: payloadAccessGrant ? 300 : undefined,
    expiresIn: 86400,
    tokenType: "Bearer",
  });
});

/** Begins a password-authenticated TOTP enrollment without issuing a privileged session. */
authRouter.post("/mfa/setup", authIpFloodLimiter, authLoginRateLimiter, async (req: Request, res: Response) => {
  const email = req.body?.email;
  const password = req.body?.password;
  if (typeof email !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Email and password are required." });
  }
  const user = await authenticateUserAsync(email, password);
  if (!user || !isAdministrator(user)) return res.status(401).json({ error: "Authentication failed." });
  try {
    const enrollment = beginPrivilegedMfaEnrollment(user);
    res.setHeader("Cache-Control", "private, no-store");
    return res.json(enrollment);
  } catch (error: any) {
    return res.status(409).json({ error: error?.message || "MFA enrollment could not be started." });
  }
});

/** Confirms TOTP enrollment, invalidates older sessions, and returns recovery codes exactly once. */
authRouter.post("/mfa/confirm", authIpFloodLimiter, authLoginRateLimiter, async (req: Request, res: Response) => {
  const email = req.body?.email;
  const password = req.body?.password;
  const code = req.body?.code;
  if (typeof email !== "string" || typeof password !== "string" || typeof code !== "string") {
    return res.status(400).json({ error: "Email, password, and authenticator code are required." });
  }
  const user = await authenticateUserAsync(email, password);
  if (!user || !isAdministrator(user)) return res.status(401).json({ error: "Authentication failed." });
  const completed = await confirmPrivilegedMfaEnrollment(user, code);
  if (!completed) return res.status(401).json({ error: "MFA enrollment confirmation failed." });
  const token = signSessionToken(completed.user);
  setSessionCookie(res, req, token, 86400);
  const payloadAccessGrant = isAdministrator(completed.user)
    ? signPayloadAccessGrant(completed.user)
    : undefined;
  await recordAuditLog({
    actor: completed.user.email,
    action: "ENABLE_PRIVILEGED_MFA",
    resource: `Operator: ${completed.user.id}`,
    severity: "HIGH",
    organizationId: completed.user.organizationId,
    details: { sessionVersion: completed.user.sessionVersion, recoveryCodeCount: completed.recoveryCodes.length },
  });
  res.setHeader("Cache-Control", "private, no-store");
  return res.json({
    success: true,
    token,
    user: completed.user,
    payloadAccessGrant,
    payloadAccessExpiresIn: payloadAccessGrant ? 300 : undefined,
    recoveryCodes: completed.recoveryCodes,
    expiresIn: 86400,
    tokenType: "Bearer",
  });
});

authRouter.get("/mfa/status", argusApiKeyAuth, (req: Request, res: Response) => {
  const user = (req as any).user as SessionUser | undefined;
  if (!user || !isAdministrator(user)) return res.status(403).json({ error: "Administrator authorization is required." });
  res.setHeader("Cache-Control", "private, no-store");
  return res.json(getMfaStatus(user));
});

/** Re-checks the current administrator's password before confidential disclosure. */
authRouter.post("/reauthenticate", authIpFloodLimiter, authLoginRateLimiter, argusApiKeyAuth, async (req: Request, res: Response) => {
  const currentUser = (req as any).user as SessionUser | undefined;
  const password = req.body?.password;
  const mfaCode = req.body?.mfaCode;
  if (!currentUser || !isAdministrator(currentUser)) {
    return res.status(403).json({ error: "Administrator authorization is required." });
  }
  if (!password || typeof password !== "string") {
    return res.status(400).json({ error: "Password is required for recent authentication." });
  }
  const authenticated = await authenticateUserAsync(currentUser.email, password);
  if (!authenticated || authenticated.id !== currentUser.id || !isAdministrator(authenticated)) {
    return res.status(401).json({ error: "Recent authentication failed." });
  }
  const mfaStatus = getMfaStatus(authenticated);
  let verifiedUser: SessionUser = { ...authenticated, mfaVerified: false, authenticationMethod: "password" };
  if (mfaStatus.enabled || isPrivilegedMfaRequired()) {
    if (!mfaStatus.enabled) {
      return res.status(403).json({ code: "MFA_ENROLLMENT_REQUIRED", error: "Privileged MFA enrollment is required." });
    }
    if (typeof mfaCode !== "string" || !mfaCode.trim()) {
      return res.status(401).json({ code: "MFA_REQUIRED", error: "An authenticator or recovery code is required." });
    }
    const mfaResult = await verifyUserMfaCode(authenticated, mfaCode);
    if (!mfaResult.valid || !mfaResult.method) {
      return res.status(401).json({ code: "MFA_INVALID", error: "Recent authentication failed." });
    }
    verifiedUser = { ...authenticated, mfaVerified: true, authenticationMethod: mfaResult.method };
  }
  const expiresIn = 300;
  const payloadAccessGrant = signPayloadAccessGrant(verifiedUser, expiresIn);
  await recordAuditLog({
    actor: verifiedUser.email,
    action: "REAUTHENTICATE_CONFIDENTIAL_ACCESS",
    resource: "Payload Library",
    severity: "INFO",
    organizationId: verifiedUser.organizationId,
    details: { expiresInSeconds: expiresIn, mfaVerified: verifiedUser.mfaVerified === true },
  });
  res.setHeader("Cache-Control", "private, no-store");
  return res.json({ payloadAccessGrant, expiresIn });
});

/** Changes the current operator password and invalidates every older session. */
authRouter.post("/change-password", authIpFloodLimiter, authLoginRateLimiter, argusApiKeyAuth, async (req: Request, res: Response) => {
  const currentUser = (req as any).user as SessionUser | undefined;
  const currentPassword = req.body?.currentPassword;
  const newPassword = req.body?.newPassword;
  const mfaCode = req.body?.mfaCode;
  if (!currentUser || typeof currentPassword !== "string" || typeof newPassword !== "string") {
    return res.status(400).json({ error: "Current password and new password are required." });
  }
  const mfaStatus = getMfaStatus(currentUser);
  if (mfaStatus.enabled) {
    if (typeof mfaCode !== "string" || !mfaCode.trim()) {
      return res.status(401).json({ code: "MFA_REQUIRED", error: "An authenticator or recovery code is required to change your password." });
    }
    const mfaResult = await verifyUserMfaCode(currentUser, mfaCode);
    if (!mfaResult.valid) {
      return res.status(401).json({ code: "MFA_INVALID", error: "Multi-factor verification failed." });
    }
  }
  try {
    const updatedUser = await changePasswordAsync(currentUser.id, currentUser.email, currentPassword, newPassword);
    if (!updatedUser) return res.status(401).json({ error: "Current password is incorrect." });
    const outgoingAuth = req.headers["authorization"];
    const outgoingToken =
      outgoingAuth && outgoingAuth.startsWith("Bearer ")
        ? outgoingAuth.substring(7).trim()
        : req.headers["x-session-token"]
          ? String(req.headers["x-session-token"]).trim()
          : parseSessionCookie(req);
    if (outgoingToken) {
      revokeToken(outgoingToken);
    }
    const sessionUserWithMfa: SessionUser = mfaStatus.enabled
      ? { ...updatedUser, mfaVerified: true, authenticationMethod: "password_totp" }
      : updatedUser;
    const token = signSessionToken(sessionUserWithMfa);
    setSessionCookie(res, req, token, 86400);
    await recordAuditLog({
      actor: updatedUser.email,
      action: "CHANGE_ACCOUNT_PASSWORD",
      resource: `Operator: ${updatedUser.id}`,
      severity: "HIGH",
      organizationId: updatedUser.organizationId,
      details: { sessionsInvalidatedBeforeVersion: updatedUser.sessionVersion },
    });
    res.setHeader("Cache-Control", "private, no-store");
    return res.json({ success: true, token, user: sessionUserWithMfa, expiresIn: 86400, tokenType: "Bearer" });
  } catch (error: any) {
    return res.status(400).json({ error: error?.message || "Password change failed." });
  }
});

/**
 * POST /api/auth/register
 * Admin-controlled endpoint to provision a new security operator account.
 * Requires an authenticated administrator session or master ARGUS_API_KEY,
 * EXCEPT when the system is uninitialized (first-time root administrator setup).
 */
authRouter.post("/register", argusApiKeyAuth, async (req: Request, res: Response) => {
  const requestingUser = (req as any).user as SessionUser | undefined;
  const isInitialSetup = !isUserStoreInitialized();

  // 1. If not initial setup, enforce administrator authentication and authorization
  if (!isInitialSetup) {
    if (!requestingUser) {
      return res.status(401).json({
        error: "Unauthorized: Administrator authentication required to provision accounts.",
      });
    }

    if (!isPlatformAdmin(requestingUser)) {
      return res.status(403).json({
        error: "Forbidden: Only platform administrators can provision operator accounts.",
      });
    }
  }

  // 2. Extract and validate input
  const { email, password, passphrase, fullName, name, role, clearance } = req.body || {};
  const pass = (password || passphrase || "").toString();
  const userName = (fullName || name || "").toString().trim();

  if (!email || typeof email !== "string" || !email.trim()) {
    return res.status(400).json({
      error: "Missing required field: 'email'.",
    });
  }

  const normalizedEmail = email.toLowerCase().trim();
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(normalizedEmail) || normalizedEmail.length > 254) {
    return res.status(400).json({
      error: "Invalid email format.",
    });
  }

  if (!userName || userName.length < 2 || userName.length > 100) {
    return res.status(400).json({
      error: "Missing or invalid required field: 'fullName' (must be between 2 and 100 characters).",
    });
  }

  if (!pass || pass.length < 8) {
    return res.status(400).json({
      error: "Password must be at least 8 characters long with sufficient entropy.",
    });
  }

  if (pass.length > 128) {
    return res.status(400).json({
      error: "Password must not exceed 128 characters.",
    });
  }

  // 3. Prevent duplicate accounts: return 409 Conflict
  if (getUserByEmail(normalizedEmail)) {
    return res.status(409).json({
      error: "Conflict: An operator account with this email address already exists.",
    });
  }

  // 4. Role and clearance assignment
  let assignedRole = isInitialSetup ? "Lead Security Architect & Developer Company Admin" : "Security Analyst";
  let assignedClearance = isInitialSetup ? "Tier-0 Developer Root" : "Tier-1 TS-SCI";

  if (!isInitialSetup && role && typeof role === "string" && role.trim()) {
    const requestedRole = role.trim();
    const isElevatedRole =
      requestedRole === "Lead Security Architect & Developer Company Admin" ||
      requestedRole.toLowerCase().includes("admin") ||
      requestedRole.toLowerCase().includes("root");

    if (isElevatedRole) {
      // Only Tier-0 Developer Root / Company Admin can provision another administrator
      const isRootAdmin = isPlatformAdmin(requestingUser);

      if (!isRootAdmin) {
        return res.status(403).json({
          error: "Forbidden: Cannot assign administrative roles without Tier-0 Root privileges.",
        });
      }
      assignedRole = "Lead Security Architect & Developer Company Admin";
      assignedClearance = "Tier-0 Developer Root";
    } else {
      const ALLOWED_ROLES = new Set([
        "Security Analyst",
        "Lead SOC Analyst & Incident Commander",
        "Offensive AI Red-Team Specialist",
      ]);
      if (ALLOWED_ROLES.has(requestedRole)) {
        assignedRole = requestedRole;
        const requestedClearance = clearance && typeof clearance === "string" ? clearance.trim() : "Tier-1 TS-SCI";
        const ALLOWED_NON_ADMIN_CLEARANCES = new Set(["Tier-1 TS-SCI", "Tier-2 Secret"]);
        assignedClearance = ALLOWED_NON_ADMIN_CLEARANCES.has(requestedClearance) ? requestedClearance : "Tier-1 TS-SCI";
      } else {
        return res.status(400).json({
          error: `Invalid role specified. Permitted roles: 'Security Analyst', 'Lead SOC Analyst & Incident Commander', 'Offensive AI Red-Team Specialist'.`,
        });
      }
    }
  }

  try {
    const user = await registerUserAsync(
      normalizedEmail,
      pass,
      userName,
      assignedRole,
      assignedClearance
    );

    const token = signSessionToken(user);
    setSessionCookie(res, req, token, 86400);

    // Return minimum required user info; never expose password, salt, passwordHash, secrets
    return res.status(201).json({
      success: true,
      message: `Operator account '${user.email}' provisioned successfully.`,
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        initials: user.initials,
        role: user.role,
        clearance: user.clearance,
        badge: user.badge,
      },
      expiresIn: 86400,
      tokenType: "Bearer",
    });
  } catch (err: any) {
    if (err?.message?.includes("already exists")) {
      return res.status(409).json({
        error: "Conflict: An operator account with this email address already exists.",
      });
    }
    return res.status(400).json({
      error: err?.message || "Failed to initialize operator account.",
    });
  }
});

/**
 * POST /api/auth/promote
 * Admin-only endpoint to promote an existing user's role and clearance.
 * Requires requesting session user to have role "Lead Security Architect & Developer Company Admin".
 */
authRouter.post("/promote", argusApiKeyAuth, async (req: Request, res: Response) => {
  const requestingUser = (req as any).user as SessionUser | undefined;

  if (!requestingUser) {
    return res.status(401).json({
      error: "Unauthorized: Valid admin session token or master API key required.",
    });
  }

  if (!isPlatformAdmin(requestingUser)) {
    return res.status(403).json({
      error: "Forbidden: Only platform administrators can promote users.",
    });
  }

  const { email, targetEmail, role, clearance } = req.body;
  const emailToPromote = (targetEmail || email || "").toString().trim();

  if (!emailToPromote) {
    return res.status(400).json({
      error: "Missing required parameter: 'email' or 'targetEmail' of the operator to promote.",
    });
  }

  const newRole = role ? String(role).trim() : "Lead Security Architect & Developer Company Admin";
  const ALLOWED_PROMOTE_ROLES = new Set([
    "Lead Security Architect & Developer Company Admin",
    "Security Analyst",
    "Lead SOC Analyst & Incident Commander",
    "Offensive AI Red-Team Specialist",
  ]);
  if (!ALLOWED_PROMOTE_ROLES.has(newRole)) {
    return res.status(400).json({
      error: "Invalid role specified for promotion.",
    });
  }
  const isPromotedAdmin = newRole === "Lead Security Architect & Developer Company Admin";
  const requestedClearance = clearance ? String(clearance).trim() : (isPromotedAdmin ? "Tier-0 Developer Root" : "Tier-1 TS-SCI");
  const newClearance = isPromotedAdmin
    ? "Tier-0 Developer Root"
    : (new Set(["Tier-1 TS-SCI", "Tier-2 Secret"]).has(requestedClearance) ? requestedClearance : "Tier-1 TS-SCI");

  const updatedUser = await promoteUserAsync(emailToPromote, newRole, newClearance);
  if (!updatedUser) {
    return res.status(404).json({
      error: `Operator account with email '${emailToPromote}' was not found.`,
    });
  }

  return res.json({
    success: true,
    message: `Operator '${emailToPromote}' successfully promoted to '${newRole}'.`,
    user: updatedUser,
  });
});

/**
 * GET /api/auth/me
 * Retrieves current operator profile from session token.
 */
authRouter.get("/me", async (req: Request, res: Response) => {
  const authHeader = req.headers["authorization"];
  let token: string | undefined;

  if (authHeader && authHeader.startsWith("Bearer ")) {
    token = authHeader.substring(7).trim();
  } else if (req.headers["x-session-token"]) {
    token = String(req.headers["x-session-token"]).trim();
  } else {
    token = parseSessionCookie(req);
  }

  if (!token) {
    return res.status(401).json({ error: "No session token provided." });
  }

  const verified = verifySessionToken(token);
  if (!verified.valid || !verified.payload) {
    return res.status(401).json({
      error: `Invalid or expired session token: ${verified.error || "Unknown"}`,
    });
  }
  if (verified.payload.tokenPurpose === "payload_access") {
    return res.status(401).json({ error: "A payload access grant cannot be used as a session token." });
  }
  if (!(await isSessionVersionCurrent(verified.payload))) {
    return res.status(401).json({ error: "Session invalidated by an account security change." });
  }
  if (verified.payload.organizationId && (await isOrganizationSuspended(verified.payload.organizationId))) {
    return res.status(403).json({ code: "ORGANIZATION_SUSPENDED", error: "Organization access is currently suspended." });
  }
  if (isPrivilegedMfaRequired() && isAdministrator(verified.payload) && verified.payload.mfaVerified !== true) {
    return res.status(403).json({
      code: "PRIVILEGED_MFA_REQUIRED",
      error: "Privileged access requires a multi-factor verified session.",
    });
  }

  const { iat: _, exp: __, iss: ___, tokenPurpose: ____, ...userProfile } = verified.payload;
  return res.json({
    user: userProfile,
  });
});

/**
 * POST /api/auth/logout
 */
authRouter.post("/logout", (req: Request, res: Response) => {
  const authHeader = req.headers["authorization"];
  let token: string | undefined;

  if (authHeader && authHeader.startsWith("Bearer ")) {
    token = authHeader.substring(7).trim();
  } else if (req.headers["x-session-token"]) {
    token = String(req.headers["x-session-token"]).trim();
  } else if (req.body?.token) {
    token = String(req.body.token).trim();
  } else {
    token = parseSessionCookie(req);
  }

  if (token) {
    revokeToken(token);
  }
  clearSessionCookie(res, req);

  return res.json({ success: true, message: "Logged out successfully. Token revoked." });
});

/**
 * GET /api/auth/api-keys - List platform API keys
 */
authRouter.get("/api-keys", argusApiKeyAuth, requireAdmin, (req: Request, res: Response) => {
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const keys = listApiKeys(scope ?? undefined).map((k) => ({
    id: k.id,
    name: k.name,
    token: k.keyPrefix,
    keyPrefix: k.keyPrefix,
    createdAt: k.createdAt,
    lastUsed: k.lastUsedAt,
    status: k.status,
    scopes: k.scopes,
  }));
  return res.json(keys);
});

/**
 * POST /api/auth/api-keys - Generate new API key (Admin only)
 */
authRouter.post("/api-keys", argusApiKeyAuth, requireAdmin, async (req: Request, res: Response) => {
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const { name } = req.body;
  if (!name || typeof name !== "string" || !name.trim()) {
    return res.status(400).json({ error: "Missing required 'name' for API key." });
  }

  const requestedScopes = req.body?.scopes === undefined ? [] : req.body.scopes;
  if (!Array.isArray(requestedScopes) || requestedScopes.some((value) => typeof value !== "string")) {
    return res.status(400).json({ error: "API key scopes must be an array of supported scope strings." });
  }
  const scopes = [...new Set(requestedScopes.map((value: string) => value.trim()).filter(Boolean))];
  const supportedScopes = new Set(["operations:read"]);
  if (scopes.some((value) => !supportedScopes.has(value))) {
    return res.status(400).json({ error: "One or more requested API key scopes are unsupported." });
  }
  if (scope !== null && scopes.includes("operations:read")) {
    return res.status(403).json({ error: "Only a platform administrator can issue an operations monitor key." });
  }

  const { apiKey, rawToken } = await createApiKey(name, {
    organizationId: scope ?? undefined,
    scopes,
  });
  const operator = (req as any).user?.email || "administrator";
  await recordAuditLog({
    user: operator,
    action: "Generated API Key",
    resource: `API Key: ${apiKey.name} (${apiKey.keyPrefix})`,
    severity: "HIGH",
    organizationId: scope ?? undefined,
    details: { keyId: apiKey.id, name: apiKey.name, keyPrefix: apiKey.keyPrefix, scopes: apiKey.scopes },
  });

  return res.status(201).json({
    id: apiKey.id,
    name: apiKey.name,
    token: rawToken, // Expose full token once at creation
    keyPrefix: apiKey.keyPrefix,
    createdAt: apiKey.createdAt,
    lastUsed: null,
    status: apiKey.status,
    scopes: apiKey.scopes,
  });
});

/**
 * PATCH /api/auth/api-keys/:id/revoke - Revoke an API key (Admin only)
 */
authRouter.patch("/api-keys/:id/revoke", argusApiKeyAuth, requireAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  if (!listApiKeys(scope ?? undefined).some((k) => k.id === id)) return res.status(404).json({ error: "API key not found." });
  const revoked = await revokeApiKey(id);
  if (!revoked) {
    return res.status(404).json({ error: "API key not found." });
  }
  const operator = (req as any).user?.email || "administrator";
  await recordAuditLog({
    user: operator,
    action: "Revoked API Key",
    resource: `API Key ID: ${id}`,
    severity: "HIGH",
    organizationId: scope ?? undefined,
    details: { keyId: id },
  });
  return res.json({ success: true, message: `API key ${id} revoked.` });
});

/**
 * DELETE /api/auth/api-keys/:id - Delete an API key (Admin only)
 */
authRouter.delete("/api-keys/:id", argusApiKeyAuth, requireAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  if (!listApiKeys(scope ?? undefined).some((k) => k.id === id)) return res.status(404).json({ error: "API key not found." });
  const deleted = await deleteApiKey(id);
  if (!deleted) {
    return res.status(404).json({ error: "API key not found." });
  }
  const operator = (req as any).user?.email || "administrator";
  await recordAuditLog({
    user: operator,
    action: "Deleted API Key",
    resource: `API Key ID: ${id}`,
    severity: "CRITICAL",
    organizationId: scope ?? undefined,
    details: { keyId: id },
  });
  return res.json({ success: true, message: `API key ${id} deleted.` });
});

/**
 * GET /api/auth/sso/providers
 * Lists supported OIDC SSO providers (Google & Microsoft) and configuration status.
 */
authRouter.get("/sso/providers", (_req: Request, res: Response) => {
  return res.json({ providers: getOidcProvidersStatus() });
});

/**
 * GET /api/auth/sso/:provider/authorize
 * Initiates PKCE + state/nonce OIDC flow for Google or Microsoft.
 */
authRouter.get("/sso/:provider/authorize", authIpFloodLimiter, (req: Request, res: Response) => {
  const provider = String(req.params.provider || "").toLowerCase();
  if (provider !== "google" && provider !== "microsoft") {
    return res.status(400).json({ error: "Unsupported OIDC provider. Use 'google' or 'microsoft'." });
  }
  try {
    const organizationId = typeof req.query.organizationId === "string" ? req.query.organizationId.trim() : null;
    const authData = beginOidcAuthorization(provider as OidcProviderId, { organizationId });
    if (req.query.redirect === "true") {
      return res.redirect(302, authData.authorizationUrl);
    }
    return res.json(authData);
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || "Failed to initialize OIDC authorization." });
  }
});

/**
 * POST /api/auth/sso/:provider/callback
 * Completes OIDC callback, verifies signed ID token & nonce, resolves/provisions user,
 * and issues an Argus session token + cookie.
 */
authRouter.post("/sso/:provider/callback", authLoginRateLimiter, async (req: Request, res: Response) => {
  const provider = String(req.params.provider || "").toLowerCase();
  if (provider !== "google" && provider !== "microsoft") {
    return res.status(400).json({ error: "Unsupported OIDC provider. Use 'google' or 'microsoft'." });
  }
  const { code, state } = req.body || {};
  if (!code || typeof code !== "string" || !state || typeof state !== "string") {
    return res.status(400).json({ error: "Missing OIDC authorization 'code' or 'state'." });
  }

  try {
    const { claims, organizationId } = await exchangeAndVerifyOidcCallback(provider as OidcProviderId, { code, state });
    let user = getUserByEmail(claims.email);
    if (!user) {
      const generatedSecret = `${crypto.randomBytes(24).toString("hex")}A!9z`;
      user = await registerUserAsync(
        claims.email,
        generatedSecret,
        claims.name,
        "Security Analyst",
        organizationId || undefined,
      );
    }
    if (user.organizationId && (await isOrganizationSuspended(user.organizationId))) {
      return res.status(403).json({ error: "Organization access is suspended." });
    }
    const token = signSessionToken(user);
    setSessionCookie(res, req, token, 86400);
    await recordAuditLog({
      actor: claims.email,
      action: "OIDC_SSO_LOGIN_SUCCESS",
      resource: `OIDC Provider: ${provider}`,
      severity: "INFO",
      organizationId: user.organizationId ?? undefined,
      details: { provider, sub: claims.sub, issuer: claims.issuer },
    });
    return res.json({ success: true, token, user, provider, expiresIn: 86400, tokenType: "Bearer" });
  } catch (err: any) {
    await recordAuditLog({
      actor: "oidc-sso",
      action: "OIDC_SSO_LOGIN_DENIED",
      resource: `OIDC Provider: ${provider}`,
      severity: "HIGH",
      details: { provider, reason: err?.message || "OIDC verification failed" },
    }).catch(() => {});
    return res.status(401).json({ error: err?.message || "OIDC SSO authentication failed." });
  }
});
