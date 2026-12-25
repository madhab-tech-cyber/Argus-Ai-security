import { Request, Response, NextFunction } from "express";
import crypto from "crypto";
import pathPosix from "node:path";
import util from "util";
import { query, transaction } from "./db.js";
import {
  decryptCredential,
  encryptCredential,
  type EncryptedCredential,
} from "./crypto.js";
import {
  generateRecoveryCodes,
  generateTotpSecret,
  hashRecoveryCode,
  normalizeRecoveryCode,
  verifyTotpCode,
} from "./mfa.js";

// ===========================================================================
// Permission Model
// ===========================================================================

/**
 * Explicit platform permissions.
 * These replace the old binary isAdmin / isSecurityTester model.
 *
 * Hierarchy (each level includes all below):
 *   ORG_ADMIN ⊃ POLICY_ADMIN ⊃ SECURITY_TESTER ⊃ RESPONDER ⊃ ANALYST ⊃ VIEWER
 */
export enum Permission {
  /** Read sanitized events, alerts, audit logs, policies */
  VIEWER = "viewer",
  /** Triage alerts — add notes, escalate */
  ANALYST = "analyst",
  /** Change alert status (INVESTIGATING → TRIAGED → RESOLVED); acknowledge events */
  RESPONDER = "responder",
  /** Create, update, enable/disable, rollback policy rules */
  POLICY_ADMIN = "policy_admin",
  /** Run scoped red-team probes against registered targets */
  SECURITY_TESTER = "security_tester",
  /** Manage targets, users, API keys, memberships, integrations */
  ORG_ADMIN = "org_admin",
}

/** Guest sessions are for public demonstration screens, never tenant data. */
export function isGuestUser(user: { id?: string; organizationRole?: string } | null | undefined): boolean {
  return !!user && (user.organizationRole === "guest" || !!user.id?.startsWith("guest_"));
}

/** Only an explicitly privileged, tenantless operator may inspect platform-wide records. */
export function isPlatformAdmin(user: SessionUser | null | undefined): boolean {
  return !!user && !isGuestUser(user) && !user.organizationId && hasPermission(user, Permission.ORG_ADMIN);
}

/** An undefined result means the user has no tenant or platform-wide scope. */
export function authorizedDataScope(user: SessionUser | null | undefined): string | null | undefined {
  if (!user || isGuestUser(user)) return undefined;
  if (user.organizationId) return user.organizationId;
  return isPlatformAdmin(user) ? null : undefined;
}

// Ordered from lowest to highest privilege
const PERMISSION_ORDER: Permission[] = [
  Permission.VIEWER,
  Permission.ANALYST,
  Permission.RESPONDER,
  Permission.POLICY_ADMIN,
  Permission.SECURITY_TESTER,
  Permission.ORG_ADMIN,
];

/**
 * Maps legacy free-text role strings to the highest permission level the role implies.
 * All permissions at or below that level are granted.
 */
function roleToMaxPermission(
  role: string,
  clearance: string,
  email?: string,
  organizationRole?: string
): Permission {
  if (organizationRole) {
    const orgR = organizationRole.toLowerCase().trim();
    if (orgR === "org_admin" || orgR === "admin") return Permission.ORG_ADMIN;
    if (orgR === "security_tester") return Permission.SECURITY_TESTER;
    if (orgR === "policy_admin") return Permission.POLICY_ADMIN;
    if (orgR === "responder") return Permission.RESPONDER;
    if (orgR === "analyst") return Permission.ANALYST;
    if (orgR === "viewer") return Permission.VIEWER;
  }

  const r = (role || "").toLowerCase();
  const c = (clearance || "").toLowerCase();
  const e = (email || "").toLowerCase().trim();
  const configuredAdminEmail = (process.env.ADMIN_EMAIL || "admin@argus.local").toLowerCase().trim();

  if (
    (configuredAdminEmail && e === configuredAdminEmail) ||
    r.includes("admin") ||
    r.includes("architect") ||
    r.includes("root") ||
    c.includes("tier-0")
  ) {
    return Permission.ORG_ADMIN;
  }
  if (r.includes("red-team") || r.includes("offensive") || r.includes("security tester")) {
    return Permission.SECURITY_TESTER;
  }
  if (r.includes("policy")) {
    return Permission.POLICY_ADMIN;
  }
  if (r.includes("incident commander") || r.includes("responder")) {
    return Permission.RESPONDER;
  }
  if (r.includes("soc") || r.includes("analyst") || r.includes("lead soc")) {
    return Permission.ANALYST;
  }
  return Permission.VIEWER;
}

/**
 * Returns the set of permissions held by a user.
 * Grants all permissions at or below their maximum level.
 */
export function getUserPermissions(user: {
  id?: string;
  role?: string;
  clearance?: string;
  email?: string;
  organizationRole?: string;
}): Set<Permission> {
  if (isGuestUser(user)) return new Set<Permission>();
  const maxPerm = roleToMaxPermission(user.role || "", user.clearance || "", user.email, user.organizationRole);
  const maxIdx = PERMISSION_ORDER.indexOf(maxPerm);
  const granted = new Set<Permission>();
  for (let i = 0; i <= maxIdx; i++) {
    granted.add(PERMISSION_ORDER[i]);
  }
  return granted;
}

/**
 * Returns true if the user holds the specified permission.
 */
export function hasPermission(
  user: { id?: string; role?: string; clearance?: string; email?: string; organizationRole?: string } | null | undefined,
  permission: Permission
): boolean {
  if (!user) return false;
  return getUserPermissions(user).has(permission);
}

/**
 * Express middleware factory — rejects requests where the authenticated user
 * does not hold the required permission.
 *
 * @example
 * router.patch("/:id", requirePermission(Permission.RESPONDER), handler);
 */
export function requirePermission(permission: Permission) {
  return function permissionMiddleware(req: Request, res: Response, next: NextFunction) {
    let user = (req as any).user;
    if (!user) {
      // If user is not yet attached to request (e.g. router mounted directly in tests without global argusApiKeyAuth),
      // attempt to authenticate using request credentials before rejecting
      const hasAuth =
        req.headers["authorization"] ||
        req.headers["x-session-token"] ||
        req.headers["x-argus-api-key"] ||
        req.headers["x-api-key"];

      if (hasAuth) {
        argusApiKeyAuth(req, res, () => {
          user = (req as any).user;
          if (!user) {
            return res.status(401).json({ error: "Unauthorized: Authentication required." });
          }
          if (!hasPermission(user, permission)) {
            return res.status(403).json({
              error: `Forbidden: This action requires the '${permission}' permission.`,
              requiredPermission: permission,
              userRole: user.role || "unknown",
            });
          }
          next();
        });
        return;
      }
      return res.status(401).json({ error: "Unauthorized: Authentication required." });
    }
    if (!hasPermission(user, permission)) {
      return res.status(403).json({
        error: `Forbidden: This action requires the '${permission}' permission.`,
        requiredPermission: permission,
        userRole: user.role || "unknown",
      });
    }
    next();
  };
}

/** Denies protected API access when neither a tenant nor platform-admin scope exists. */
export function requireAuthorizedDataScope(req: Request, res: Response, next: NextFunction) {
  if (authorizedDataScope((req as any).user) === undefined) {
    return res.status(403).json({ error: "An organization or platform administrator is required." });
  }
  next();
}

// ===========================================================================
// Legacy helpers (kept for backward compatibility with callers not yet updated)
// ===========================================================================

export function isAdministrator(user?: { id?: string; role?: string; clearance?: string; email?: string; organizationRole?: string } | null): boolean {
  if (!user) return false;
  const configuredAdminEmail = (process.env.ADMIN_EMAIL || "admin@argus.local").toLowerCase().trim();
  if (user.email && user.email.toLowerCase().trim() === configuredAdminEmail) {
    return true;
  }
  return hasPermission(user, Permission.ORG_ADMIN);
}


export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  return requirePermission(Permission.ORG_ADMIN)(req, res, next);
}

export function isSecurityTester(user?: { role?: string; clearance?: string; organizationRole?: string } | null): boolean {
  if (!user) return false;
  return hasPermission(user, Permission.SECURITY_TESTER);
}

export function requireSecurityTester(req: Request, res: Response, next: NextFunction) {
  return requirePermission(Permission.SECURITY_TESTER)(req, res, next);
}

// ===========================================================================
// Session User / JWT
// ===========================================================================

export interface SessionUser {
  id: string;
  name: string;
  email: string;
  role: string;
  initials: string;
  clearance?: string;
  badge?: string;
  organizationId?: string;  // tenant context; null for platform-level admins
  organizationRole?: string; // e.g. "org_admin", "member", "security_tester", etc.
  sessionVersion?: number;
  mfaEnabled?: boolean;
  mfaVerified?: boolean;
  authenticationMethod?: "password" | "password_totp" | "password_recovery";
  /** Present only for database-backed API key principals. */
  apiKeyScopes?: string[];
}

export interface JwtHeader {
  alg: string;
  typ: string;
}

export interface JwtPayload extends SessionUser {
  iat: number;
  exp: number;
  iss: string;
  tokenPurpose?: "session" | "payload_access";
}

interface StoredUserRecord extends SessionUser {
  passwordHash: string;
  salt: string;
  sessionVersion: number;
  mfaSecretEncrypted?: EncryptedCredential | null;
  mfaRecoveryCodeHashes: string[];
  mfaLastUsedStep?: number | null;
}

// ===========================================================================
// JWT Secret Management
// ===========================================================================

const WEAK_SECRETS = new Set([
  "secret",
  "jwt_secret",
  "password",
  "123456",
  "12345678",
  "argus-soc-session-secret-key-2026",
  "change_me",
  "replace_with_your_own_secret",
]);

let runtimeEphemeralSecret: string | null = null;

/**
 * Validates JWT signing secret on startup.
 * Fails closed in production; generates ephemeral high-entropy key in development.
 */
export function validateStartupAuthSecrets(): void {
  initializeUserStore();
  const jwtSecret = (process.env.JWT_SECRET || process.env.ARGUS_SESSION_SECRET || "").trim();
  const isProduction = process.env.NODE_ENV === "production";

  if (!jwtSecret) {
    if (isProduction) {
      console.error("FATAL: JWT_SECRET environment variable is not set. Refusing to start in production.");
      process.exit(1);
    }
    if (!runtimeEphemeralSecret) {
      runtimeEphemeralSecret = crypto.randomBytes(32).toString("hex");
    }
    console.warn(
      "[SECURITY NOTICE] JWT_SECRET is not configured. " +
        "Generated an ephemeral 256-bit runtime key (development only). " +
        "All sessions will be invalidated on restart."
    );
  } else {
    runtimeEphemeralSecret = null;

    if (WEAK_SECRETS.has(jwtSecret.toLowerCase())) {
      if (isProduction) {
        console.error("FATAL: JWT_SECRET matches a known weak pattern. Refusing to start in production.");
        process.exit(1);
      }
      console.warn("[SECURITY WARNING] JWT_SECRET matches a known weak pattern. Replace with a cryptographically random secret.");
    } else if (jwtSecret.length < 32) {
      if (isProduction) {
        console.error("FATAL: JWT_SECRET is shorter than 32 characters. Refusing to start in production.");
        process.exit(1);
      }
      console.warn("[SECURITY WARNING] JWT_SECRET is shorter than 32 characters.");
    }
  }
}

function getJwtSigningSecret(): Buffer {
  let secretSource =
    process.env.JWT_SECRET?.trim() ||
    process.env.ARGUS_SESSION_SECRET?.trim() ||
    runtimeEphemeralSecret;

  if (!secretSource) {
    secretSource = crypto.randomBytes(32).toString("hex");
    runtimeEphemeralSecret = secretSource;
  }

  return crypto.createHash("sha256").update(secretSource).digest();
}

function base64UrlEncode(data: string | Buffer): string {
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  return buf.toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function base64UrlDecode(str: string): string {
  let base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4) base64 += "=";
  return Buffer.from(base64, "base64").toString("utf8");
}

const pbkdf2Async = util.promisify(crypto.pbkdf2);

export async function hashPasswordAsync(password: string, salt: string): Promise<string> {
  const derivedKey = await pbkdf2Async(password, salt, 100000, 64, "sha512");
  return derivedKey.toString("hex");
}

export function hashPassword(password: string, salt: string): string {
  return crypto.pbkdf2Sync(password, salt, 100000, 64, "sha512").toString("hex");
}

// ===========================================================================
// In-Memory User Store
// ===========================================================================

const userStore = new Map<string, StoredUserRecord>();
const pendingMfaEnrollments = new Map<string, { secret: string; expiresAt: number }>();

function toSessionUser(user: StoredUserRecord): SessionUser {
  const {
    passwordHash: _passwordHash,
    salt: _salt,
    mfaSecretEncrypted: _mfaSecretEncrypted,
    mfaRecoveryCodeHashes: _mfaRecoveryCodeHashes,
    mfaLastUsedStep: _mfaLastUsedStep,
    ...sessionUser
  } = user;
  return sessionUser;
}

function parseJsonValue<T>(value: unknown, fallback: T): T {
  if (value === null || value === undefined) return fallback;
  if (typeof value !== "string") return value as T;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

export function isPrivilegedMfaRequired(): boolean {
  return process.env.NODE_ENV === "production" || process.env.REQUIRE_PRIVILEGED_MFA === "true";
}

const DUMMY_SALT = "0123456789abcdef0123456789abcdef";
const DUMMY_HASH = hashPassword("dummy_constant_password_value_12345", DUMMY_SALT);

export function isUserStoreInitialized(): boolean {
  return userStore.size > 0;
}

export function initializeUserStore() {
  userStore.clear();

  const adminEmail = process.env.ADMIN_EMAIL?.toLowerCase().trim();
  const adminPassword = process.env.ADMIN_PASSWORD?.trim();

  if (adminEmail && adminPassword) {
    const adminSalt = crypto.randomBytes(16).toString("hex");
    const adminUser: StoredUserRecord = {
      id: "usr_admin_root",
      name: "Root Security Architect",
      initials: "RS",
      email: adminEmail,
      role: "Lead Security Architect & Developer Company Admin",
      clearance: "Tier-0 Developer Root",
      badge: "ARGUS-ROOT-001",
      salt: adminSalt,
      passwordHash: hashPassword(adminPassword, adminSalt),
      sessionVersion: 1,
      mfaEnabled: false,
      mfaRecoveryCodeHashes: [],
      mfaLastUsedStep: null,
    };
    userStore.set(adminEmail, adminUser);
  }
}

// Bootstrap admin on module load
initializeUserStore();

export const SESSION_COOKIE_NAME = "argus_session";

export function parseSessionCookie(req: Request): string | undefined {
  const cookieHeader = req.headers.cookie;
  if (!cookieHeader || typeof cookieHeader !== "string") return undefined;
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key === SESSION_COOKIE_NAME) {
      const val = part.slice(eqIdx + 1).trim();
      try {
        return decodeURIComponent(val);
      } catch {
        return val;
      }
    }
  }
  return undefined;
}

export function setSessionCookie(res: Response, req: Request, token: string, maxAgeSeconds = 86400): void {
  const isSecure = req.secure || process.env.NODE_ENV === "production";
  const attributes = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
    "HttpOnly",
    "SameSite=Strict",
  ];
  if (isSecure) attributes.push("Secure");
  res.append("Set-Cookie", attributes.join("; "));
}

export function clearSessionCookie(res: Response, req: Request): void {
  const isSecure = req.secure || process.env.NODE_ENV === "production";
  const attributes = [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "Max-Age=0",
    "HttpOnly",
    "SameSite=Strict",
  ];
  if (isSecure) attributes.push("Secure");
  res.append("Set-Cookie", attributes.join("; "));
}

export async function isOrganizationSuspended(organizationId?: string | null): Promise<boolean> {
  if (!organizationId || typeof organizationId !== "string" || !organizationId.trim()) return false;
  try {
    const res = await query<{ suspended_at: Date | string | null }>(
      `SELECT suspended_at FROM organizations WHERE id = $1`,
      [organizationId.trim()]
    );
    if (res.rows.length === 0) return false;
    return res.rows[0].suspended_at !== null && res.rows[0].suspended_at !== undefined;
  } catch {
    return false;
  }
}

export async function invalidateUserSessionsById(userId: string): Promise<void> {
  if (!userId || typeof userId !== "string") return;
  try {
    const updated = await query<{ session_version: number }>(
      `UPDATE users SET session_version = session_version + 1 WHERE id = $1 RETURNING session_version`,
      [userId]
    );
    const nextVersion = updated.rows[0]?.session_version !== undefined
      ? Number(updated.rows[0].session_version)
      : undefined;
    for (const [emailKey, rec] of userStore.entries()) {
      if (rec.id === userId) {
        rec.sessionVersion = nextVersion ?? (rec.sessionVersion || 1) + 1;
        userStore.set(emailKey, rec);
      }
    }
  } catch (err: any) {
    console.error("[auth] Failed to increment session version for user:", err?.message || err);
  }
}

export async function invalidateOrganizationSessions(organizationId: string): Promise<void> {
  if (!organizationId || typeof organizationId !== "string") return;
  try {
    const updated = await query<{ id: string; session_version: number }>(
      `UPDATE users
       SET session_version = session_version + 1
       WHERE id IN (SELECT user_id FROM memberships WHERE organization_id = $1)
       RETURNING id, session_version`,
      [organizationId]
    );
    const updatedMap = new Map(updated.rows.map((r) => [r.id, Number(r.session_version)]));
    for (const [emailKey, rec] of userStore.entries()) {
      const nextVer = updatedMap.get(rec.id);
      if (nextVer !== undefined) {
        rec.sessionVersion = nextVer;
        userStore.set(emailKey, rec);
      }
    }
  } catch (err: any) {
    console.error("[auth] Failed to invalidate organization sessions:", err?.message || err);
  }
}

export async function authenticateUserAsync(email: string, pass: string): Promise<SessionUser | null> {
  const normalizedEmail = email.toLowerCase().trim();
  const user = userStore.get(normalizedEmail);

  const saltToUse = user ? user.salt : DUMMY_SALT;
  const expectedHashToUse = user ? user.passwordHash : DUMMY_HASH;

  const incomingHash = await hashPasswordAsync(pass || "", saltToUse);
  const incomingBuf = Buffer.from(incomingHash, "hex");
  const expectedBuf = Buffer.from(expectedHashToUse, "hex");

  const isEqual =
    incomingBuf.length === expectedBuf.length &&
    crypto.timingSafeEqual(incomingBuf, expectedBuf);

  if (!user || !pass || !isEqual) return null;

  const sessionUser = toSessionUser(user);
  const configuredAdminEmail = (process.env.ADMIN_EMAIL || "admin@argus.local").toLowerCase().trim();
  const isBootstrapPlatformRoot =
    sessionUser.id === "usr_admin_root" ||
    (Boolean(configuredAdminEmail) && sessionUser.email.toLowerCase().trim() === configuredAdminEmail);
  if (!isBootstrapPlatformRoot) {
    try {
      const memRes = await query<{ organization_id: string; role: string }>(
        `SELECT organization_id, role FROM memberships WHERE user_id = $1 ORDER BY joined_at ASC LIMIT 1`,
        [sessionUser.id]
      );
      if (memRes.rows.length > 0) {
        if (await isOrganizationSuspended(memRes.rows[0].organization_id)) {
          return null;
        }
        sessionUser.organizationId = memRes.rows[0].organization_id;
        sessionUser.organizationRole = memRes.rows[0].role;
      }
    } catch {
      // Ignore query error if DB tables not yet initialized
    }
  }
  return sessionUser;
}

export function authenticateUser(email: string, pass: string): SessionUser | null {
  const normalizedEmail = email.toLowerCase().trim();
  const user = userStore.get(normalizedEmail);

  const saltToUse = user ? user.salt : DUMMY_SALT;
  const expectedHashToUse = user ? user.passwordHash : DUMMY_HASH;

  const incomingHash = hashPassword(pass || "", saltToUse);
  const incomingBuf = Buffer.from(incomingHash, "hex");
  const expectedBuf = Buffer.from(expectedHashToUse, "hex");

  const isEqual =
    incomingBuf.length === expectedBuf.length &&
    crypto.timingSafeEqual(incomingBuf, expectedBuf);

  if (!user || !pass || !isEqual) return null;

  return toSessionUser(user);
}

export function registerUser(
  email: string,
  pass: string,
  fullName: string,
  role = "Security Analyst",
  clearance = "Tier-1 TS-SCI"
): SessionUser {
  const normalizedEmail = email.toLowerCase().trim();
  if (!normalizedEmail || !pass || !fullName.trim()) {
    throw new Error("Missing required registration parameters: email, password, and fullName.");
  }
  if (pass.length < 8) {
    throw new Error("Password must be at least 8 characters long.");
  }
  if (userStore.has(normalizedEmail)) {
    throw new Error("An operator account with this email address already exists.");
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const passwordHash = hashPassword(pass, salt);

  const initials =
    fullName
      .trim()
      .split(/\s+/)
      .map((n) => n[0])
      .join("")
      .toUpperCase()
      .substring(0, 2) || "SA";

  const isAdmin = hasPermission({ role, clearance }, Permission.ORG_ADMIN);
  const badgePrefix = isAdmin ? "ARGUS-ADM" : "ARGUS-SOC";

  const newUser: StoredUserRecord = {
    id: `usr_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`,
    name: fullName.trim(),
    email: normalizedEmail,
    initials,
    role,
    clearance,
    badge: `${badgePrefix}-${crypto.randomInt(1000, 9999)}`,
    salt,
    passwordHash,
    sessionVersion: 1,
    mfaEnabled: false,
    mfaRecoveryCodeHashes: [],
    mfaLastUsedStep: null,
  };

  userStore.set(normalizedEmail, newUser);

  query(
    `INSERT INTO users (id, name, email, role, clearance, badge, initials, salt, password_hash, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
     ON CONFLICT (email) DO NOTHING`,
    [
      newUser.id, newUser.name, newUser.email, newUser.role,
      newUser.clearance, newUser.badge, newUser.initials,
      newUser.salt, newUser.passwordHash,
    ]
  ).catch((err) => console.error("[auth] Failed to persist user to DB:", err?.message || err));

  return toSessionUser(newUser);
}

export async function registerUserAsync(
  email: string,
  pass: string,
  fullName: string,
  role = "Security Analyst",
  clearance = "Tier-1 TS-SCI"
): Promise<SessionUser> {
  const sessionUser = registerUser(email, pass, fullName, role, clearance);
  const user = userStore.get(email.toLowerCase().trim())!;
  await query(
    `INSERT INTO users (id, name, email, role, clearance, badge, initials, salt, password_hash, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
     ON CONFLICT (email) DO NOTHING`,
    [
      user.id, user.name, user.email, user.role,
      user.clearance, user.badge, user.initials,
      user.salt, user.passwordHash,
    ]
  );
  return sessionUser;
}

export function promoteUser(
  targetEmail: string,
  newRole = "Lead Security Architect & Developer Company Admin",
  newClearance = "Tier-0 Developer Root"
): SessionUser | null {
  const normalizedEmail = targetEmail.toLowerCase().trim();
  const user = userStore.get(normalizedEmail);
  if (!user) return null;

  user.role = newRole;
  user.clearance = newClearance;
  user.sessionVersion = (user.sessionVersion || 1) + 1;
  if (hasPermission({ role: newRole, clearance: newClearance }, Permission.ORG_ADMIN)) {
    user.badge = `ARGUS-ADM-${crypto.randomInt(1000, 9999)}`;
  }
  userStore.set(normalizedEmail, user);

  query(`UPDATE users SET role = $1, clearance = $2, badge = $3, session_version = $4 WHERE LOWER(email) = LOWER($5)`, [
    user.role, user.clearance, user.badge, user.sessionVersion, normalizedEmail,
  ]).catch((err) => console.error("[auth] Failed to update promoted user in DB:", err?.message || err));

  return toSessionUser(user);
}

export async function promoteUserAsync(
  targetEmail: string,
  newRole = "Lead Security Architect & Developer Company Admin",
  newClearance = "Tier-0 Developer Root"
): Promise<SessionUser | null> {
  const sessionUser = promoteUser(targetEmail, newRole, newClearance);
  if (!sessionUser) return null;
  const user = userStore.get(targetEmail.toLowerCase().trim())!;
  await query(`UPDATE users SET role = $1, clearance = $2, badge = $3, session_version = $4 WHERE LOWER(email) = LOWER($5)`, [
    user.role, user.clearance, user.badge, user.sessionVersion, user.email,
  ]);
  return sessionUser;
}

export function getUserByEmail(email: string): SessionUser | null {
  const normalizedEmail = email.toLowerCase().trim();
  const user = userStore.get(normalizedEmail);
  if (!user) return null;
  return toSessionUser(user);
}

/** Changes a persisted password and increments the shared session version. */
export async function changePasswordAsync(
  userId: string,
  email: string,
  currentPassword: string,
  newPassword: string
): Promise<SessionUser | null> {
  if (newPassword.length < 12 || newPassword.length > 128) {
    throw new Error("New password must be between 12 and 128 characters.");
  }
  if (newPassword === currentPassword) {
    throw new Error("New password must differ from the current password.");
  }
  const authenticated = await authenticateUserAsync(email, currentPassword);
  if (!authenticated || authenticated.id !== userId) return null;

  const normalizedEmail = email.toLowerCase().trim();
  const stored = userStore.get(normalizedEmail);
  if (!stored || stored.id !== userId) return null;

  const salt = crypto.randomBytes(16).toString("hex");
  const passwordHash = await hashPasswordAsync(newPassword, salt);
  const nextVersion = (stored.sessionVersion || 1) + 1;
  const updated = await query<{ session_version: number }>(
    `UPDATE users
     SET salt = $1, password_hash = $2, session_version = $3
     WHERE id = $4 AND LOWER(email) = $5
     RETURNING session_version`,
    [salt, passwordHash, nextVersion, userId, normalizedEmail]
  );
  if (updated.rows.length !== 1) return null;

  stored.salt = salt;
  stored.passwordHash = passwordHash;
  stored.sessionVersion = Number(updated.rows[0].session_version);
  userStore.set(normalizedEmail, stored);
  return toSessionUser(stored);
}

export function getMfaStatus(user: Pick<SessionUser, "id" | "email">): {
  enabled: boolean;
  required: boolean;
  recoveryCodesRemaining: number;
} {
  const stored = userStore.get(user.email.toLowerCase().trim());
  if (!stored || stored.id !== user.id) return { enabled: false, required: isPrivilegedMfaRequired(), recoveryCodesRemaining: 0 };
  return {
    enabled: stored.mfaEnabled === true,
    required: isPrivilegedMfaRequired(),
    recoveryCodesRemaining: stored.mfaRecoveryCodeHashes.length,
  };
}

export function beginPrivilegedMfaEnrollment(user: SessionUser): {
  secret: string;
  otpauthUri: string;
  expiresIn: number;
} {
  const stored = userStore.get(user.email.toLowerCase().trim());
  if (!stored || stored.id !== user.id) throw new Error("Operator account is unavailable.");
  if (!isAdministrator(stored)) throw new Error("Administrator authorization is required.");
  if (stored.mfaEnabled) throw new Error("Multi-factor authentication is already enabled.");
  const secret = generateTotpSecret();
  const expiresIn = 600;
  pendingMfaEnrollments.set(stored.id, { secret, expiresAt: Date.now() + expiresIn * 1000 });
  const label = encodeURIComponent(`Argus:${stored.email}`);
  const issuer = encodeURIComponent("Argus AI Security");
  return {
    secret,
    otpauthUri: `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`,
    expiresIn,
  };
}

export async function confirmPrivilegedMfaEnrollment(
  user: SessionUser,
  code: string,
): Promise<{ user: SessionUser; recoveryCodes: string[] } | null> {
  const stored = userStore.get(user.email.toLowerCase().trim());
  const pending = stored ? pendingMfaEnrollments.get(stored.id) : undefined;
  if (!stored || stored.id !== user.id || !pending || pending.expiresAt <= Date.now()) {
    if (stored) pendingMfaEnrollments.delete(stored.id);
    return null;
  }
  const matchedStep = verifyTotpCode(pending.secret, code, { window: 1 });
  if (matchedStep === null) return null;
  const encryptedSecret = encryptCredential(pending.secret);
  const recoveryCodes = generateRecoveryCodes();
  const recoveryCodeHashes = recoveryCodes.map(hashRecoveryCode);
  const nextVersion = (stored.sessionVersion || 1) + 1;
  const updated = await query<{ session_version: number }>(
    `UPDATE users
     SET mfa_secret_encrypted = $1, mfa_enabled = true, mfa_recovery_code_hashes = $2,
         mfa_last_used_step = $3, mfa_enrolled_at = now(), session_version = $4
     WHERE id = $5 AND LOWER(email) = LOWER($6)
     RETURNING session_version`,
    [JSON.stringify(encryptedSecret), JSON.stringify(recoveryCodeHashes), matchedStep, nextVersion, stored.id, stored.email],
  );
  if (updated.rows.length !== 1) return null;
  stored.mfaSecretEncrypted = encryptedSecret;
  stored.mfaEnabled = true;
  stored.mfaRecoveryCodeHashes = recoveryCodeHashes;
  stored.mfaLastUsedStep = matchedStep;
  stored.sessionVersion = Number(updated.rows[0].session_version);
  pendingMfaEnrollments.delete(stored.id);
  return {
    user: { ...toSessionUser(stored), mfaVerified: true, authenticationMethod: "password_totp" },
    recoveryCodes,
  };
}

export async function verifyUserMfaCode(
  user: Pick<SessionUser, "id" | "email">,
  code: string,
): Promise<{ valid: boolean; method?: "password_totp" | "password_recovery" }> {
  const stored = userStore.get(user.email.toLowerCase().trim());
  if (!stored || stored.id !== user.id || !stored.mfaEnabled || !stored.mfaSecretEncrypted || typeof code !== "string") {
    return { valid: false };
  }
  try {
    const secret = decryptCredential(stored.mfaSecretEncrypted);
    const matchedStep = verifyTotpCode(secret, code, { window: 1, lastUsedStep: stored.mfaLastUsedStep });
    if (matchedStep !== null) {
      const updated = await query(
        `UPDATE users SET mfa_last_used_step = $1
         WHERE id = $2 AND (mfa_last_used_step IS NULL OR mfa_last_used_step < $1)`,
        [matchedStep, stored.id],
      );
      if (updated.rowCount !== 1) return { valid: false };
      stored.mfaLastUsedStep = matchedStep;
      return { valid: true, method: "password_totp" };
    }
  } catch {
    return { valid: false };
  }

  const candidateHash = hashRecoveryCode(code);
  let consumed = false;
  let remainingHashes: string[] = [];
  await transaction(async (client) => {
    const selected = await client.query<{ mfa_recovery_code_hashes: string[] }>(
      `SELECT mfa_recovery_code_hashes FROM users WHERE id = $1 FOR UPDATE`,
      [stored.id],
    );
    const persistedHashes = Array.isArray(selected.rows[0]?.mfa_recovery_code_hashes)
      ? selected.rows[0].mfa_recovery_code_hashes
      : [];
    const matchIndex = persistedHashes.findIndex((hash) => {
      const expected = Buffer.from(hash, "hex");
      const provided = Buffer.from(candidateHash, "hex");
      return expected.length === provided.length && crypto.timingSafeEqual(expected, provided);
    });
    if (matchIndex < 0) return;
    remainingHashes = persistedHashes.filter((_, index) => index !== matchIndex);
    await client.query(`UPDATE users SET mfa_recovery_code_hashes = $1 WHERE id = $2`, [JSON.stringify(remainingHashes), stored.id]);
    consumed = true;
  });
  if (!consumed) return { valid: false };
  stored.mfaRecoveryCodeHashes = remainingHashes;
  return { valid: true, method: "password_recovery" };
}

// ===========================================================================
// JWT Token Issuance & Verification
// ===========================================================================

function signToken(user: SessionUser, expiresInSeconds: number, tokenPurpose: "session" | "payload_access"): string {
  const header: JwtHeader = { alg: "HS256", typ: "JWT" };
  const nowInSec = Math.floor(Date.now() / 1000);
  const payload: JwtPayload = {
    ...user,
    iat: nowInSec,
    exp: nowInSec + expiresInSeconds,
    iss: "argus-soc",
    tokenPurpose,
  };

  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const dataToSign = `${encodedHeader}.${encodedPayload}`;

  const signature = crypto
    .createHmac("sha256", getJwtSigningSecret())
    .update(dataToSign)
    .digest();

  return `${dataToSign}.${base64UrlEncode(signature)}`;
}

export function signSessionToken(user: SessionUser, expiresInSeconds = 86400): string {
  return signToken(user, expiresInSeconds, "session");
}

/** A short-lived grant that can only unlock confidential payload disclosures. */
export function signPayloadAccessGrant(user: SessionUser, expiresInSeconds = 300): string {
  return signToken(user, expiresInSeconds, "payload_access");
}

const revokedTokenHashes = new Set<string>();

export function revokeToken(token: string): void {
  if (!token || typeof token !== "string") return;
  const hash = crypto.createHash("sha256").update(token.trim()).digest("hex");
  revokedTokenHashes.add(hash);
  query(
    `INSERT INTO revoked_tokens (token_hash, revoked_at) VALUES ($1, now()) ON CONFLICT DO NOTHING`,
    [hash]
  ).catch((err) => console.error("[auth] Failed to persist revoked token to DB:", err?.message || err));
}

export function isTokenRevoked(token: string): boolean {
  if (!token || typeof token !== "string") return false;
  const hash = crypto.createHash("sha256").update(token.trim()).digest("hex");
  return revokedTokenHashes.has(hash);
}

export function verifySessionToken(token: string): { valid: boolean; payload?: JwtPayload; error?: string } {
  if (!token || typeof token !== "string") {
    return { valid: false, error: "Empty token provided." };
  }
  if (isTokenRevoked(token)) {
    return { valid: false, error: "Session token has been revoked (logged out)." };
  }

  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    return { valid: false, error: "Malformed JWT token format." };
  }

  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  let header: JwtHeader;
  try {
    header = JSON.parse(base64UrlDecode(encodedHeader));
  } catch {
    return { valid: false, error: "Invalid token header JSON." };
  }
  if (!header || header.alg !== "HS256" || header.typ !== "JWT") {
    return { valid: false, error: "Unsupported JWT header algorithm or type." };
  }

  const dataToSign = `${encodedHeader}.${encodedPayload}`;

  const expectedSignature = crypto
    .createHmac("sha256", getJwtSigningSecret())
    .update(dataToSign)
    .digest();
  const expectedEncoded = base64UrlEncode(expectedSignature);

  const providedBuf = Buffer.from(encodedSignature, "utf8");
  const expectedBuf = Buffer.from(expectedEncoded, "utf8");

  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return { valid: false, error: "Invalid cryptographic signature." };
  }

  let payload: JwtPayload;
  try {
    payload = JSON.parse(base64UrlDecode(encodedPayload));
  } catch {
    return { valid: false, error: "Invalid token payload JSON." };
  }

  if (!payload || payload.iss !== "argus-soc") {
    return { valid: false, error: "Invalid session token issuer." };
  }

  const nowInSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return { valid: false, error: "Session token missing valid expiration." };
  }
  if (payload.exp < nowInSec) {
    return { valid: false, error: "Session token expired." };
  }

  return { valid: true, payload };
}

export function verifyPayloadAccessGrant(
  token: string,
  user: SessionUser
): { valid: boolean; payload?: JwtPayload; error?: string } {
  const verified = verifySessionToken(token);
  if (!verified.valid || !verified.payload) return verified;
  if (verified.payload.tokenPurpose !== "payload_access") {
    return { valid: false, error: "A recent confidential-access grant is required." };
  }
  if (
    verified.payload.id !== user.id ||
    verified.payload.email.toLowerCase().trim() !== user.email.toLowerCase().trim()
  ) {
    return { valid: false, error: "The confidential-access grant belongs to a different operator." };
  }
  if (user.sessionVersion !== undefined && verified.payload.sessionVersion !== user.sessionVersion) {
    return { valid: false, error: "The confidential-access grant was invalidated by an account change." };
  }
  return verified;
}

export async function isSessionVersionCurrent(payload: JwtPayload): Promise<boolean> {
  if (payload.sessionVersion === undefined && isGuestUser(payload)) return true;
  try {
    const result = await query<{ session_version: number }>(
      `SELECT session_version FROM users WHERE id = $1 AND LOWER(email) = $2`,
      [payload.id, payload.email.toLowerCase().trim()]
    );
    if (result.rows.length === 0) return payload.sessionVersion === undefined;
    return payload.sessionVersion !== undefined && Number(result.rows[0].session_version) === payload.sessionVersion;
  } catch {
    // Authentication state must fail closed when it cannot be verified.
    return false;
  }
}

// ===========================================================================
// API Keys
// ===========================================================================

export interface StoredApiKey {
  id: string;
  name: string;
  keyHash: string;
  keyPrefix: string;
  status: "ACTIVE" | "REVOKED";
  scopes: string[];
  organizationId: string | null;
  createdAt: string;
  lastUsedAt: string | null;
}

const apiKeysStore = new Map<string, StoredApiKey>();

export async function createApiKey(
  name: string,
  options: { organizationId?: string; scopes?: string[] } = {}
): Promise<{ apiKey: StoredApiKey; rawToken: string }> {
  const id = crypto.randomBytes(6).toString("hex");
  const secretPart = crypto.randomBytes(24).toString("hex");
  const rawToken = `argus_live_${secretPart}`;
  const keyHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const keyPrefix = `${rawToken.substring(0, 15)}...${rawToken.substring(rawToken.length - 4)}`;

  const apiKey: StoredApiKey = {
    id,
    name: (name || "External Client Key").trim(),
    keyHash,
    keyPrefix,
    status: "ACTIVE",
    scopes: options.scopes || [],
    organizationId: options.organizationId || null,
    createdAt: new Date().toISOString(),
    lastUsedAt: null,
  };

  apiKeysStore.set(id, apiKey);

  await query(
    `INSERT INTO api_keys (id, organization_id, name, key_hash, key_prefix, status, scopes, created_at, last_used_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     ON CONFLICT (id) DO NOTHING`,
    [
      apiKey.id, apiKey.organizationId, apiKey.name, apiKey.keyHash,
      apiKey.keyPrefix, apiKey.status, JSON.stringify(apiKey.scopes),
      apiKey.createdAt, apiKey.lastUsedAt,
    ]
  );

  return { apiKey, rawToken };
}

export function listApiKeys(organizationId?: string | null): StoredApiKey[] {
  const all = Array.from(apiKeysStore.values());
  if (organizationId !== undefined) {
    return all.filter((k) => k.organizationId === organizationId);
  }
  return all;
}

export async function revokeApiKey(id: string): Promise<boolean> {
  const key = apiKeysStore.get(id);
  if (!key) return false;
  key.status = "REVOKED";
  await query(`UPDATE api_keys SET status = 'REVOKED' WHERE id = $1`, [id]);
  return true;
}

export async function deleteApiKey(id: string): Promise<boolean> {
  if (!apiKeysStore.has(id)) return false;
  apiKeysStore.delete(id);
  await query(`DELETE FROM api_keys WHERE id = $1`, [id]);
  return true;
}

export function validateDynamicApiKey(rawToken: string): StoredApiKey | null {
  if (!rawToken || typeof rawToken !== "string") return null;
  const incomingHash = crypto.createHash("sha256").update(rawToken.trim()).digest("hex");

  for (const key of apiKeysStore.values()) {
    if (key.status !== "ACTIVE") continue;
    try {
      const keyBuf = Buffer.from(key.keyHash, "hex");
      const incomingBuf = Buffer.from(incomingHash, "hex");
      if (keyBuf.length === incomingBuf.length && crypto.timingSafeEqual(keyBuf, incomingBuf)) {
        key.lastUsedAt = new Date().toISOString();
        query(`UPDATE api_keys SET last_used_at = now() WHERE id = $1`, [key.id]).catch(() => {});
        return key;
      }
    } catch {
      // Comparison safety
    }
  }
  return null;
}

// ===========================================================================
// DB Hydration
// ===========================================================================

export async function hydrateUsersAndTokensFromDb(): Promise<void> {
  try {
    const usersRes = await query<any>(`SELECT * FROM users`);
    if (usersRes?.rows?.length > 0) {
      for (const row of usersRes.rows) {
        userStore.set(row.email.toLowerCase().trim(), {
          id: row.id,
          name: row.name,
          email: row.email,
          initials: row.initials,
          role: row.role,
          clearance: row.clearance,
          badge: row.badge,
          passwordHash: row.password_hash,
          salt: row.salt,
          sessionVersion: Number(row.session_version || 1),
          mfaSecretEncrypted: parseJsonValue<EncryptedCredential | null>(row.mfa_secret_encrypted, null),
          mfaEnabled: row.mfa_enabled === true,
          mfaRecoveryCodeHashes: parseJsonValue<string[]>(row.mfa_recovery_code_hashes, []),
          mfaLastUsedStep: row.mfa_last_used_step === null || row.mfa_last_used_step === undefined
            ? null
            : Number(row.mfa_last_used_step),
        });
      }
      console.log(`[Argus auth] Hydrated ${usersRes.rows.length} users from PostgreSQL.`);
    } else {
      // Seed admin account if no users in DB
      for (const [_, user] of userStore.entries()) {
        await query(
          `INSERT INTO users (id, name, email, role, clearance, badge, initials, salt, password_hash, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
           ON CONFLICT (email) DO NOTHING`,
          [user.id, user.name, user.email, user.role, user.clearance, user.badge, user.initials, user.salt, user.passwordHash]
        );
      }
      console.log("[Argus auth] Seeded administrator account to PostgreSQL.");
    }

    const revokedRes = await query<any>(`SELECT token_hash FROM revoked_tokens`);
    if (revokedRes?.rows) {
      for (const row of revokedRes.rows) revokedTokenHashes.add(row.token_hash);
      console.log(`[Argus auth] Hydrated ${revokedRes.rows.length} revoked tokens from PostgreSQL.`);
    }

    const keysRes = await query<any>(
      `SELECT id, organization_id, name, key_hash, key_prefix, status, scopes, created_at, last_used_at FROM api_keys`
    );
    if (keysRes?.rows) {
      for (const row of keysRes.rows) {
        apiKeysStore.set(row.id, {
          id: row.id,
          organizationId: row.organization_id || null,
          name: row.name,
          keyHash: row.key_hash,
          keyPrefix: row.key_prefix,
          status: row.status || "ACTIVE",
          scopes: row.scopes || [],
          createdAt: row.created_at ? new Date(row.created_at).toISOString() : new Date().toISOString(),
          lastUsedAt: row.last_used_at ? new Date(row.last_used_at).toISOString() : null,
        });
      }
      console.log(`[Argus auth] Hydrated ${keysRes.rows.length} dynamic API keys from PostgreSQL.`);
    }
  } catch (err: any) {
    console.warn("[Argus auth] Could not hydrate users/tokens from DB:", err?.message || err);
  }
}

// ===========================================================================
// Core Authentication Middleware
// ===========================================================================

/**
 * Authentication middleware for all protected /api/* routes.
 *
 * Accepts:
 *  1. Signed session JWT in Authorization: Bearer <token> or x-session-token header
 *  2. Dynamic database-backed API key in Authorization: Bearer <key> or x-argus-api-key / x-api-key header
 *  3. Static service ARGUS_API_KEY in x-argus-api-key / x-api-key header
 *
 * Note: The /auth/unlock route has been REMOVED. There is no dev bypass in this middleware.
 */
export async function argusApiKeyAuth(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers["authorization"];
  let sessionToken: string | undefined;

  const rawUrlPath = (req.originalUrl || "").split(/[?#]/)[0];
  const normalizedOriginalPath = pathPosix.posix.normalize(rawUrlPath || "/").replace(/\/+$/, "") || "/";
  const normalizedReqPath = pathPosix.posix.normalize(req.path || "/").replace(/\/+$/, "") || "/";

  if (authHeader && authHeader.startsWith("Bearer ")) {
    sessionToken = authHeader.substring(7).trim();
  } else if (req.headers["x-session-token"]) {
    sessionToken = String(req.headers["x-session-token"]).trim();
  } else {
    // Token in query string strictly only for the normalized alerts SSE stream path
    const isStreamPath = normalizedReqPath === "/stream" || normalizedOriginalPath === "/api/alerts/stream";
    if (isStreamPath && typeof req.query?.token === "string" && req.query.token.trim()) {
      sessionToken = req.query.token.trim();
    } else {
      const cookieToken = parseSessionCookie(req);
      if (cookieToken) {
        sessionToken = cookieToken;
      }
    }
  }

  if (sessionToken) {
    // Try signed session JWT first
    const verified = verifySessionToken(sessionToken);
    if (verified.valid && verified.payload) {
      if (verified.payload.tokenPurpose === "payload_access") {
        return res.status(401).json({ error: "A payload access grant cannot be used as a session token." });
      }
      if (!(await isSessionVersionCurrent(verified.payload))) {
        return res.status(401).json({ error: "Session invalidated by an account security change." });
      }
      if (verified.payload.organizationId && (await isOrganizationSuspended(verified.payload.organizationId))) {
        return res.status(403).json({
          code: "ORGANIZATION_SUSPENDED",
          error: "Organization access is currently suspended.",
        });
      }
      if (isPrivilegedMfaRequired() && isAdministrator(verified.payload) && verified.payload.mfaVerified !== true) {
        return res.status(403).json({
          code: "PRIVILEGED_MFA_REQUIRED",
          error: "Privileged access requires a multi-factor verified session.",
        });
      }
      (req as any).user = verified.payload;
      if (isGuestUser(verified.payload) && !/^\/api\/auth\/(me|logout)$/.test(normalizedOriginalPath)) {
        return res.status(403).json({ error: "Guest sessions cannot access private APIs." });
      }
      return next();
    }
    // Try dynamic API key (user may send key in Bearer position)
    const dynamicKey = validateDynamicApiKey(sessionToken);
    if (dynamicKey) {
      if (dynamicKey.organizationId && (await isOrganizationSuspended(dynamicKey.organizationId))) {
        return res.status(403).json({
          code: "ORGANIZATION_SUSPENDED",
          error: "Organization access is currently suspended.",
        });
      }
      (req as any).user = buildApiKeyUser(dynamicKey);
      return next();
    }
  }

  // Check for API key in dedicated headers
  const rawProvidedApiKey =
    req.headers["x-argus-api-key"] ||
    req.headers["x-argus-key"] ||
    req.headers["x-api-key"];
  const providedApiKey = Array.isArray(rawProvidedApiKey) ? rawProvidedApiKey[0] : rawProvidedApiKey;

  if (typeof providedApiKey === "string") {
    // Static service key
    const expectedApiKey = process.env.ARGUS_API_KEY;
    if (expectedApiKey) {
      const expectedHash = crypto.createHash("sha256").update(expectedApiKey).digest();
      const providedHash = crypto.createHash("sha256").update(providedApiKey).digest();
      if (crypto.timingSafeEqual(providedHash, expectedHash)) {
        const adminEmail = process.env.ADMIN_EMAIL?.toLowerCase().trim() || "admin@argus.defense";
        (req as any).user = {
          id: "usr_service_apikey",
          name: "System Admin API Key",
          email: adminEmail,
          role: "Lead Security Architect & Developer Company Admin",
          initials: "SA",
          clearance: "Tier-0 Developer Root",
          badge: "ARGUS-SRV-001",
        };
        return next();
      }
    }

    // Dynamic database-backed API key
    const dynamicKey = validateDynamicApiKey(providedApiKey);
    if (dynamicKey) {
      if (dynamicKey.organizationId && (await isOrganizationSuspended(dynamicKey.organizationId))) {
        return res.status(403).json({
          code: "ORGANIZATION_SUSPENDED",
          error: "Organization access is currently suspended.",
        });
      }
      (req as any).user = buildApiKeyUser(dynamicKey);
      return next();
    }
  }

  // Public routes that bypass auth (strictly exact normalized paths, never prefix matches)
  const PUBLIC_EXACT_PATHS = new Set([
    "/api/health",
    "/api/health/ready",
    "/health",
    "/ready",
    "/api/auth/login",
    "/api/auth/setup-status",
    "/api/auth/logout",
    "/api/auth/guest",
    "/login",
    "/setup-status",
    "/logout",
    "/guest",
  ]);
  const isInitialSetupRegister =
    !isUserStoreInitialized() &&
    (normalizedOriginalPath === "/api/auth/register" || normalizedReqPath === "/register");

  if (
    PUBLIC_EXACT_PATHS.has(normalizedOriginalPath) ||
    PUBLIC_EXACT_PATHS.has(normalizedReqPath) ||
    isInitialSetupRegister
  ) {
    return next();
  }

  if (sessionToken) {
    const verified = verifySessionToken(sessionToken);
    return res.status(401).json({
      error: `Unauthorized: ${verified.error || "Invalid session token."}`,
    });
  }

  return res.status(401).json({
    error: "Unauthorized: Missing required session token or valid authorization.",
  });
}

function buildApiKeyUser(key: StoredApiKey): SessionUser {
  return {
    id: `usr_apikey_${key.id}`,
    name: key.name,
    email: `${key.id}@clients.argus.defense`,
    role: "API Client Integration",
    initials: "AK",
    clearance: "Tier-1 Gateway Client",
    badge: `KEY-${key.id.toUpperCase()}`,
    organizationId: key.organizationId || undefined,
    organizationRole: key.scopes?.includes("org_admin") ? "org_admin" : (key.scopes?.includes("write") ? "responder" : "viewer"),
    apiKeyScopes: [...(key.scopes || [])],
  };
}
