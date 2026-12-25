import http from "http";
import https from "https";
import crypto from "crypto";
import { Router } from "express";
import { EncryptedCredential, encryptCredential, decryptCredential, needsReEncryption, reEncryptCredential } from "../lib/crypto.js";
import { isTargetEndpointSafe, resolveSafePinnedIp } from "../lib/ssrfGuard.js";
import {
  AIProviderType,
  AuthType,
  TargetConfig,
  getProviderAdapter,
  sanitizeCustomHeaders,
} from "../lib/providerAdapters.js";
import { query } from "../lib/db.js";
import { requirePermission, Permission, authorizedDataScope } from "../lib/auth.js";
import { recordAuditLog } from "./auditLogs.js";

export interface TargetApiRouteRecord {
  id: string;
  name: string;
  provider: AIProviderType;
  endpoint: string;
  method: string;
  modelName: string;
  agentType: string;
  authType: AuthType;
  customHeaderKey?: string;
  customHeaders?: Record<string, string>;
  requestTemplate?: string;
  responsePath?: string;
  status: "Active" | "Deprecated" | "Testing" | "Demo";
  securityTier: string;
  description: string;
  encryptedCredential?: EncryptedCredential;
  enabled: boolean;
  createdAt: string;
  lastTestedAt?: string;
  lastTestLatencyMs?: number;
  lastTestStatus?: string;
  organizationId: string | null;
  isTrainingLab: boolean;
}

export let targetRoutes: TargetApiRouteRecord[] = [];

/**
 * Internal helper to retrieve decrypted credential for a given routeId.
 * Automatically re-encrypts legacy credentials with current key version.
 * Strictly used only server-side for outbound requests — NEVER logged or returned to clients.
 */
export function getDecryptedCredential(routeId: string): string | null {
  const route = targetRoutes.find((r) => r.id === routeId);
  if (!route || !route.encryptedCredential) {
    return null;
  }
  try {
    const plaintext = decryptCredential(route.encryptedCredential);

    // Auto-migrate legacy credentials
    if (needsReEncryption(route.encryptedCredential)) {
      route.encryptedCredential = reEncryptCredential(plaintext);
      // Persist the re-encrypted credential asynchronously
      query(
        `UPDATE target_routes SET encrypted_credential = $1 WHERE id = $2`,
        [JSON.stringify(route.encryptedCredential), routeId]
      ).catch((err) => console.error("[targetRoutes] Failed to persist re-encrypted credential:", err?.message || err));
    }

    return plaintext;
  } catch {
    // Return null silently on decryption or authentication tag mismatch
    return null;
  }
}

/**
 * Sanitizes a target route record for client exposure (stripping all crypto / key payloads).
 */
export function sanitizeRouteForClient(route: TargetApiRouteRecord) {
  const hasCredential = !!route.encryptedCredential;
  return {
    id: route.id,
    name: route.name,
    provider: route.provider || "openai",
    endpoint: route.endpoint,
    method: route.method || "POST",
    modelName: route.modelName || route.agentType || "default",
    agentType: route.agentType || route.modelName || "default",
    authType: route.authType || "bearer",
    customHeaderKey: route.customHeaderKey,
    customHeaders: route.customHeaders,
    requestTemplate: route.requestTemplate,
    responsePath: route.responsePath,
    status: route.status,
    securityTier: route.securityTier,
    description: route.description,
    enabled: route.enabled !== false,
    hasCredential,
    apiKeyMasked: hasCredential ? "••••••••••••" : undefined,
    organizationId: route.organizationId,
    isTrainingLab: route.isTrainingLab,
    createdAt: route.createdAt,
    lastTestedAt: route.lastTestedAt,
    lastTestLatencyMs: route.lastTestLatencyMs,
    lastTestStatus: route.lastTestStatus,
  };
}

/**
 * Checks if a user has permission to read a target route based on tenancy.
 */
export function canAccessRoute(user: any, route: TargetApiRouteRecord): boolean {
  const scope = authorizedDataScope(user);
  if (scope === undefined || route.isTrainingLab) return false;
  if (scope === null) return true;
  // If user has organizationId, route must match their organization
  return route.organizationId === scope;
}

/**
 * Checks if a user has permission to modify or delete a target route.
 * An organization admin can only modify routes belonging to their own organization.
 */
export function canModifyRoute(user: any, route: TargetApiRouteRecord): boolean {
  const scope = authorizedDataScope(user);
  if (scope === undefined) return false;
  return scope === null || route.organizationId === scope;
}

export const targetRoutesRouter = Router();

// GET /api/target-routes - List all targets accessible to caller's tenant
targetRoutesRouter.get("/", requirePermission(Permission.VIEWER), (req, res) => {
  const user = (req as any).user;
  const safeRoutes = targetRoutes.filter((r) => canAccessRoute(user, r)).map(sanitizeRouteForClient);
  res.json({ routes: safeRoutes });
});

// GET /api/target-routes/:id - Get specific target (tenant-scoped)
targetRoutesRouter.get("/:id", requirePermission(Permission.VIEWER), (req, res) => {
  const user = (req as any).user;
  const route = targetRoutes.find((r) => r.id === req.params.id);
  if (!route || !canAccessRoute(user, route)) {
    return res.status(404).json({ error: `Target route ${req.params.id} not found.` });
  }
  res.json({ route: sanitizeRouteForClient(route) });
});


const VALID_PROVIDERS = new Set<AIProviderType>(["openai", "gemini", "anthropic", "custom"]);
const VALID_METHODS = new Set(["POST", "PUT", "PATCH", "GET"]);
const VALID_AUTH_TYPES = new Set<AuthType>(["bearer", "api_key_header", "query_param", "custom_header", "none"]);
const VALID_ROUTE_STATUSES = new Set(["Active", "Deprecated", "Testing", "Demo"]);

function getSafeHostname(urlStr: string): string {
  try {
    return new URL(urlStr.trim()).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  } catch {
    return "";
  }
}

// POST /api/target-routes - Register a new target AI API (Admin only)
targetRoutesRouter.post("/", requirePermission(Permission.ORG_ADMIN), async (req, res) => {
  const user = (req as any).user;
  const effectiveOrgId = user?.organizationId || null;

  const {
    name,
    provider,
    endpoint,
    method = "POST",
    modelName,
    agentType,
    authType = "bearer",
    customHeaderKey,
    customHeaders,
    requestTemplate,
    responsePath,
    securityTier = "Tier 1 (High)",
    description = "",
    credential,
    apiKey,
    targetApiKey,
    enabled = true,
  } = req.body;

  if (!name || typeof name !== "string" || !name.trim() || !endpoint || typeof endpoint !== "string" || !endpoint.trim()) {
    return res.status(400).json({ error: "Missing required fields: 'name' and 'endpoint'." });
  }

  const normalizedMethod = String(method).trim().toUpperCase();
  if (!VALID_METHODS.has(normalizedMethod)) {
    return res.status(400).json({ error: "Invalid HTTP method. Allowed: POST, PUT, PATCH, GET." });
  }
  const normalizedAuthType = String(authType).trim() as AuthType;
  if (!VALID_AUTH_TYPES.has(normalizedAuthType)) {
    return res.status(400).json({ error: "Invalid authType." });
  }

  // SSRF Guard: Validate endpoint safety before storing the route
  const endpointStr = String(endpoint).trim();
  const endpointSafety = isTargetEndpointSafe(endpointStr);
  if (!endpointSafety.safe) {
    return res.status(400).json({
      error: endpointSafety.reason || "Target endpoint rejected for security reasons (SSRF guardrail).",
    });
  }

  // Determine provider type using exact hostname checks
  let resolvedProvider: AIProviderType = "openai";
  if (typeof provider === "string" && VALID_PROVIDERS.has(provider as AIProviderType)) {
    resolvedProvider = provider as AIProviderType;
  } else {
    const endpointHost = getSafeHostname(endpointStr);
    const lowerEp = endpointStr.toLowerCase();
    const lowerAgent = (agentType || modelName || "").toLowerCase();
    if (
      ((endpointHost === "generativelanguage.googleapis.com" || endpointHost.endsWith(".googleapis.com")) && !lowerEp.includes("/openai/")) ||
      lowerEp.endsWith(":generatecontent") ||
      lowerAgent.includes("gemini")
    ) {
      resolvedProvider = "gemini";
    } else if (
      endpointHost === "api.anthropic.com" ||
      endpointHost.endsWith(".anthropic.com") ||
      lowerAgent.includes("claude") ||
      lowerAgent.includes("fable") ||
      lowerAgent.includes("opus") ||
      lowerAgent.includes("sonnet") ||
      lowerAgent.includes("haiku")
    ) {
      resolvedProvider = "anthropic";
    } else if (
      endpointHost === "api.openai.com" ||
      endpointHost.endsWith(".openai.com") ||
      lowerAgent.includes("gpt") ||
      lowerAgent.includes("o1") ||
      lowerAgent.includes("o3")
    ) {
      resolvedProvider = "openai";
    }
  }

  // Determine model name
  let effectiveModel = modelName || agentType;
  if (!effectiveModel) {
    if (resolvedProvider === "gemini") effectiveModel = "gemini-3.7-flash";
    else if (resolvedProvider === "anthropic") effectiveModel = "claude-3-5-sonnet-20241022";
    else effectiveModel = "gpt-4o";
  }

  // Encrypt credential if provided
  let encryptedCredential: EncryptedCredential | undefined;
  const rawCredential = credential || apiKey || targetApiKey;
  if (typeof rawCredential === "string" && rawCredential.trim().length > 0) {
    encryptedCredential = encryptCredential(rawCredential.trim());
  }

  const sanitizedHeaders =
    customHeaders && typeof customHeaders === "object" && !Array.isArray(customHeaders)
      ? sanitizeCustomHeaders(customHeaders)
      : undefined;

  const newRoute: TargetApiRouteRecord = {
    id: `target-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`,
    name: String(name).trim().slice(0, 120),
    provider: resolvedProvider,
    endpoint: endpointStr,
    method: normalizedMethod,
    modelName: String(effectiveModel).slice(0, 120),
    agentType: String(effectiveModel).slice(0, 120),
    authType: normalizedAuthType,
    customHeaderKey: typeof customHeaderKey === "string" && customHeaderKey.trim() ? customHeaderKey.trim().slice(0, 100) : undefined,
    customHeaders: sanitizedHeaders && Object.keys(sanitizedHeaders).length > 0 ? sanitizedHeaders : undefined,
    requestTemplate: typeof requestTemplate === "string" ? requestTemplate : undefined,
    responsePath: typeof responsePath === "string" ? responsePath.trim().slice(0, 200) : undefined,
    status: "Testing",
    securityTier: String(securityTier).slice(0, 64),
    description: description ? String(description).trim().slice(0, 500) : `Protected target mapped to ${effectiveModel}`,
    enabled: enabled !== false,
    createdAt: new Date().toISOString(),
    organizationId: effectiveOrgId,
    isTrainingLab: false,
    ...(encryptedCredential ? { encryptedCredential } : {}),
  };

  targetRoutes.unshift(newRoute);

  try {
    await query(
      `INSERT INTO target_routes (id, name, provider, endpoint, method, model_name, agent_type, auth_type, custom_header_key, custom_headers, request_template, response_path, status, security_tier, description, encrypted_credential, enabled, created_at, organization_id, is_training_lab)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
       ON CONFLICT (id) DO NOTHING`,
      [
        newRoute.id,
        newRoute.name,
        newRoute.provider,
        newRoute.endpoint,
        newRoute.method,
        newRoute.modelName,
        newRoute.agentType,
        newRoute.authType,
        newRoute.customHeaderKey || null,
        newRoute.customHeaders ? JSON.stringify(newRoute.customHeaders) : null,
        newRoute.requestTemplate || null,
        newRoute.responsePath || null,
        newRoute.status,
        newRoute.securityTier,
        newRoute.description,
        newRoute.encryptedCredential ? JSON.stringify(newRoute.encryptedCredential) : null,
        newRoute.enabled,
        newRoute.createdAt,
        newRoute.organizationId,
        newRoute.isTrainingLab,
      ]
    );

    const operator = user?.email || "administrator";
    await recordAuditLog({
      actor: operator,
      action: "Created Target Route",
      resource: `Target Route: ${newRoute.name} (${newRoute.id})`,
      severity: "HIGH",
      organizationId: effectiveOrgId || undefined,
      details: { routeId: newRoute.id, provider: newRoute.provider, endpoint: newRoute.endpoint },
    });
  } catch (err: any) {
    console.error("[targetRoutes] DB insert error:", err?.message || err);
    return res.status(500).json({ error: "Failed to persist target route." });
  }

  res.status(201).json({ success: true, route: sanitizeRouteForClient(newRoute) });
});

// PATCH /api/target-routes/:id - Update target metadata or credentials (Admin only)
targetRoutesRouter.patch("/:id", requirePermission(Permission.ORG_ADMIN), async (req, res) => {
  const { id } = req.params;
  const user = (req as any).user;
  const route = targetRoutes.find((r) => r.id === id);
  if (!route || !canAccessRoute(user, route)) {
    return res.status(404).json({ error: `Target route ${id} not found.` });
  }
  if (!canModifyRoute(user, route)) {
    return res.status(403).json({ error: "Forbidden: You cannot modify routes outside your organization." });
  }

  const {
    name,
    provider,
    endpoint,
    method,
    modelName,
    agentType,
    authType,
    customHeaderKey,
    customHeaders,
    requestTemplate,
    responsePath,
    securityTier,
    description,
    credential,
    apiKey,
    targetApiKey,
    enabled,
    status,
  } = req.body;

  if (endpoint && endpoint !== route.endpoint) {
    const cleanEndpoint = String(endpoint).trim();
    const endpointSafety = isTargetEndpointSafe(cleanEndpoint);
    if (!endpointSafety.safe) {
      return res.status(400).json({ error: endpointSafety.reason });
    }
    route.endpoint = cleanEndpoint;
  }

  if (name) route.name = String(name).trim().slice(0, 120);
  if (provider !== undefined) {
    if (typeof provider !== "string" || !VALID_PROVIDERS.has(provider as AIProviderType)) {
      return res.status(400).json({ error: "Invalid provider." });
    }
    route.provider = provider as AIProviderType;
  }
  if (method !== undefined) {
    const normalizedMethod = String(method).trim().toUpperCase();
    if (!VALID_METHODS.has(normalizedMethod)) {
      return res.status(400).json({ error: "Invalid HTTP method. Allowed: POST, PUT, PATCH, GET." });
    }
    route.method = normalizedMethod;
  }
  if (modelName) {
    route.modelName = String(modelName).slice(0, 120);
    route.agentType = route.modelName;
  } else if (agentType) {
    route.agentType = String(agentType).slice(0, 120);
    route.modelName = route.agentType;
  }
  if (authType !== undefined) {
    if (typeof authType !== "string" || !VALID_AUTH_TYPES.has(authType as AuthType)) {
      return res.status(400).json({ error: "Invalid authType." });
    }
    route.authType = authType as AuthType;
  }
  if (customHeaderKey !== undefined) {
    route.customHeaderKey = typeof customHeaderKey === "string" ? customHeaderKey.trim().slice(0, 100) : undefined;
  }
  if (customHeaders !== undefined) {
    route.customHeaders =
      customHeaders && typeof customHeaders === "object" && !Array.isArray(customHeaders)
        ? sanitizeCustomHeaders(customHeaders)
        : undefined;
  }
  if (requestTemplate !== undefined) route.requestTemplate = typeof requestTemplate === "string" ? requestTemplate : undefined;
  if (responsePath !== undefined) route.responsePath = typeof responsePath === "string" ? responsePath.trim().slice(0, 200) : undefined;
  if (securityTier) route.securityTier = String(securityTier).slice(0, 64);
  if (description !== undefined) route.description = String(description).slice(0, 500);
  if (enabled !== undefined) route.enabled = !!enabled;
  if (status !== undefined) {
    if (typeof status !== "string" || !VALID_ROUTE_STATUSES.has(status)) {
      return res.status(400).json({ error: "Invalid route status." });
    }
    route.status = status as TargetApiRouteRecord["status"];
  }
  const rawKey = credential || apiKey || targetApiKey;
  if (typeof rawKey === "string" && rawKey.trim().length > 0) {
    route.encryptedCredential = encryptCredential(rawKey.trim());
  }

  try {
    await query(
      `UPDATE target_routes
       SET name = $1, provider = $2, endpoint = $3, method = $4, model_name = $5, agent_type = $6,
           auth_type = $7, custom_header_key = $8, custom_headers = $9, request_template = $10,
           response_path = $11, status = $12, security_tier = $13, description = $14,
           encrypted_credential = $15, enabled = $16, last_tested_at = $17, last_test_latency_ms = $18, last_test_status = $19,
           organization_id = $20, is_training_lab = $21
       WHERE id = $22`,
      [
        route.name,
        route.provider,
        route.endpoint,
        route.method,
        route.modelName,
        route.agentType,
        route.authType,
        route.customHeaderKey || null,
        route.customHeaders ? JSON.stringify(route.customHeaders) : null,
        route.requestTemplate || null,
        route.responsePath || null,
        route.status,
        route.securityTier,
        route.description,
        route.encryptedCredential ? JSON.stringify(route.encryptedCredential) : null,
        route.enabled,
        route.lastTestedAt || null,
        route.lastTestLatencyMs || null,
        route.lastTestStatus || null,
        route.organizationId || null,
        route.isTrainingLab,
        route.id,
      ]
    );

    const operator = user?.email || "administrator";
    await recordAuditLog({
      actor: operator,
      action: "Updated Target Route",
      resource: `Target Route: ${route.name} (${route.id})`,
      severity: "MEDIUM",
      organizationId: route.organizationId || undefined,
      details: {
        routeId: route.id,
        changedFields: Object.keys(req.body || {}).filter(
          (k) => !["credential", "apiKey", "targetApiKey"].includes(k)
        ),
        credentialRotated: Boolean(rawKey),
      },
    });
  } catch (err: any) {
    console.error("[targetRoutes] DB update error:", err?.message || err);
    return res.status(500).json({ error: "Failed to update target route." });
  }

  res.json({ success: true, route: sanitizeRouteForClient(route) });
});

async function persistRouteTestStatus(route: TargetApiRouteRecord): Promise<void> {
  await query(
    `UPDATE target_routes
     SET status = $1, last_tested_at = $2, last_test_latency_ms = $3, last_test_status = $4
     WHERE id = $5`,
    [
      route.status,
      route.lastTestedAt || null,
      route.lastTestLatencyMs ?? null,
      route.lastTestStatus || null,
      route.id,
    ]
  ).catch((err) => console.error("[targetRoutes] Failed to persist route test status:", err?.message || err));
}

// POST /api/target-routes/:id/test-connection - Harmless minimal connectivity check
targetRoutesRouter.post("/:id/test-connection", requirePermission(Permission.SECURITY_TESTER), async (req, res) => {
  const { id } = req.params;
  const user = (req as any).user;
  const route = targetRoutes.find((r) => r.id === id);

  if (!route || !canAccessRoute(user, route)) {
    return res.status(404).json({
      connected: false,
      reachable: false,
      latencyMs: 0,
      error: `Target route ${id} not found.`,
      status: "Testing",
    });
  }


  const startTime = Date.now();
  const endpointStr = route.endpoint.trim();

  // 1. SSRF Guard: Validate endpoint safety
  const safetyCheck = isTargetEndpointSafe(endpointStr);
  if (!safetyCheck.safe) {
    return res.status(400).json({
      connected: false,
      reachable: false,
      latencyMs: 0,
      error: safetyCheck.reason || "Target endpoint rejected for security reasons (SSRF guardrail).",
      status: route.status,
    });
  }

  // 2. DNS Rebinding Guardrail: Resolve and verify public IP
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(endpointStr);
  } catch (err: any) {
    return res.status(400).json({
      connected: false,
      reachable: false,
      latencyMs: 0,
      error: `Malformed target endpoint URL: ${err?.message || "Invalid URL"}`,
      status: route.status,
    });
  }

  const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");
  const dnsResolution = await resolveSafePinnedIp(hostname);
  if (!dnsResolution.safe || !dnsResolution.pinnedIp) {
    return res.status(400).json({
      connected: false,
      reachable: false,
      latencyMs: 0,
      error: dnsResolution.error || "Target endpoint rejected: safe public IP could not be resolved.",
      status: route.status,
    });
  }

  const pinnedIp = dnsResolution.pinnedIp;

  // Retrieve decrypted credential
  const decryptedAuth = getDecryptedCredential(id);

  // Build target config for adapter
  const targetConfig: TargetConfig = {
    id: route.id,
    name: route.name,
    provider: route.provider || "openai",
    endpoint: route.endpoint,
    method: route.method || "POST",
    modelName: route.modelName || route.agentType,
    authType: route.authType,
    customHeaderKey: route.customHeaderKey,
    customHeaders: route.customHeaders,
    requestTemplate: route.requestTemplate,
    responsePath: route.responsePath,
    apiKey: decryptedAuth || undefined,
    agentType: route.agentType,
  };

  const adapter = getProviderAdapter(route.provider, route.endpoint, route.agentType);
  const healthReq = adapter.buildHealthCheckRequest(targetConfig);

  let targetUrlObj: URL;
  try {
    targetUrlObj = new URL(healthReq.url);
  } catch {
    targetUrlObj = parsedUrl;
  }

  const adaptedSafetyCheck = isTargetEndpointSafe(targetUrlObj.toString());
  if (!adaptedSafetyCheck.safe) {
    return res.status(400).json({
      connected: false,
      reachable: false,
      latencyMs: 0,
      error: adaptedSafetyCheck.reason || "Target endpoint rejected for security reasons (SSRF guardrail).",
      status: route.status,
    });
  }

  const isHttp = targetUrlObj.protocol === "http:" || parsedUrl.protocol === "http:";
  const defaultPort = isHttp ? 80 : 443;
  const port = (targetUrlObj.port || parsedUrl.port)
    ? parseInt(targetUrlObj.port || parsedUrl.port, 10)
    : defaultPort;

  const requestPath = `${targetUrlObj.pathname || "/"}${targetUrlObj.search || ""}`;
  const requestHeaders: Record<string, string> = {
    ...healthReq.headers,
    "Host": targetUrlObj.host,
    "X-Argus-Health-Probe": "connection-test",
  };

  if (healthReq.body) {
    requestHeaders["Content-Length"] = Buffer.byteLength(healthReq.body).toString();
  }

  const makePinnedRequest = (): Promise<{ statusCode?: number; rawBody: string }> => {
    return new Promise((resolve, reject) => {
      const reqOpts: any = {
        host: pinnedIp,
        port,
        path: requestPath,
        method: healthReq.method,
        headers: requestHeaders,
        timeout: 10000,
      };

      if (!isHttp) {
        reqOpts.servername = hostname; // Preserves TLS SNI
      }

      const client = isHttp ? http : https;
      const clientReq = client.request(reqOpts, (clientRes) => {
        let body = "";
        clientRes.setEncoding("utf8");
        clientRes.on("data", (chunk) => {
          body += chunk;
          if (body.length > 8192) {
            clientReq.destroy();
            resolve({ statusCode: clientRes.statusCode, rawBody: body });
          }
        });
        clientRes.on("end", () => {
          resolve({ statusCode: clientRes.statusCode, rawBody: body });
        });
      });

      clientReq.on("timeout", () => {
        clientReq.destroy();
        reject(new Error("Connection timed out after 10000ms."));
      });

      clientReq.on("error", (err) => {
        reject(err);
      });

      if (healthReq.body) {
        clientReq.write(healthReq.body);
      }
      clientReq.end();
    });
  };

  try {
    const { statusCode, rawBody } = await makePinnedRequest();
    const latencyMs = Date.now() - startTime;

    const parsedResponse = adapter.parseResponse(statusCode || 0, rawBody, targetConfig);

    // Evaluate connectivity status
    // If statusCode is 200/201, or 2xx, target is healthy.
    // If statusCode is 401/403, credentials rejected.
    // If statusCode is 404, endpoint path not found.
    const isSuccess = statusCode !== undefined && statusCode >= 200 && statusCode < 300;
    const isAuthError = statusCode === 401 || statusCode === 403;

    if (isSuccess) {
      route.status = "Active";
      route.lastTestedAt = new Date().toISOString();
      route.lastTestLatencyMs = latencyMs;
      route.lastTestStatus = "OK";
      await persistRouteTestStatus(route);

      return res.json({
        connected: true,
        reachable: true,
        statusCode,
        latencyMs,
        status: "Active",
        message: "Connected: Model/API responded successfully",
        provider: route.provider,
        model: route.modelName,
        sampleResponse: parsedResponse.text ? parsedResponse.text.slice(0, 120) : "OK",
      });
    } else if (isAuthError) {
      route.lastTestedAt = new Date().toISOString();
      route.lastTestLatencyMs = latencyMs;
      route.lastTestStatus = `HTTP ${statusCode}`;
      await persistRouteTestStatus(route);

      return res.json({
        connected: false,
        reachable: true,
        statusCode,
        latencyMs,
        status: route.status,
        error: `Authentication failed (HTTP ${statusCode}). Please verify the configured API key.`,
        provider: route.provider,
      });
    } else {
      route.lastTestedAt = new Date().toISOString();
      route.lastTestLatencyMs = latencyMs;
      route.lastTestStatus = `HTTP ${statusCode}`;
      await persistRouteTestStatus(route);

      return res.json({
        connected: false,
        reachable: true,
        statusCode,
        latencyMs,
        status: route.status,
        error: parsedResponse.error || `Target API returned status HTTP ${statusCode}`,
        provider: route.provider,
      });
    }
  } catch (err: any) {
    const latencyMs = Date.now() - startTime;
    const isTimeout = err?.name === "AbortError" || err?.message?.includes("timed out");
    const errorMsg = isTimeout
      ? "Connection timed out after 10000ms."
      : (err?.message || "Endpoint unreachable or connection refused.");

    route.lastTestedAt = new Date().toISOString();
    route.lastTestLatencyMs = latencyMs;
    route.lastTestStatus = "UNREACHABLE";
    await persistRouteTestStatus(route);

    return res.json({
      connected: false,
      reachable: false,
      latencyMs,
      error: errorMsg,
      status: route.status,
    });
  }
});

// DELETE /api/target-routes/:id - Remove a target AI API (Admin only)
targetRoutesRouter.delete("/:id", requirePermission(Permission.ORG_ADMIN), async (req, res) => {
  const { id } = req.params;
  const user = (req as any).user;

  const existingIndex = targetRoutes.findIndex((r) => r.id === id);
  if (existingIndex === -1) {
    return res.status(404).json({ error: `Target route ${id} not found.` });
  }

  const target = targetRoutes[existingIndex];
  if (!canAccessRoute(user, target)) {
    return res.status(404).json({ error: `Target route ${id} not found.` });
  }
  if (!canModifyRoute(user, target)) {
    return res.status(403).json({ error: "Forbidden: You cannot delete routes outside your organization." });
  }

  const [deletedRoute] = targetRoutes.splice(existingIndex, 1);
  try {
    await query(`DELETE FROM target_routes WHERE id = $1`, [id]);
    const operator = user?.email || "administrator";
    await recordAuditLog({
      actor: operator,
      action: "Deleted Target Route",
      resource: `Target Route: ${deletedRoute.name} (${id})`,
      severity: "HIGH",
      organizationId: deletedRoute.organizationId || undefined,
      details: { routeId: id, name: deletedRoute.name },
    });
  } catch (err: any) {
    console.error("[targetRoutes] DB delete error:", err?.message || err);
    return res.status(500).json({ error: "Failed to delete target route." });
  }

  res.json({ success: true, message: `Route ${id} deleted.` });
});


/**
 * Hydrates target routes from PostgreSQL on server boot.
 */
export async function hydrateTargetRoutesFromDb(): Promise<void> {
  try {
    const res = await query<any>(`SELECT * FROM target_routes WHERE is_training_lab IS NOT TRUE ORDER BY created_at DESC`);
    if (res && res.rows && res.rows.length > 0) {
      targetRoutes = res.rows.map((row) => ({
        id: row.id,
        name: row.name,
        provider: row.provider || "openai",
        endpoint: row.endpoint,
        method: row.method || "POST",
        modelName: row.model_name || row.agent_type || "default",
        agentType: row.agent_type || row.model_name || "default",
        authType: row.auth_type || "bearer",
        customHeaderKey: row.custom_header_key || undefined,
        customHeaders:
          typeof row.custom_headers === "string"
            ? JSON.parse(row.custom_headers)
            : row.custom_headers || undefined,
        requestTemplate: row.request_template || undefined,
        responsePath: row.response_path || undefined,
        status: row.status || "Testing",
        securityTier: row.security_tier || "Tier 1 (High)",
        description: row.description || "",
        encryptedCredential:
          typeof row.encrypted_credential === "string"
            ? JSON.parse(row.encrypted_credential)
            : row.encrypted_credential || undefined,
        enabled: row.enabled !== false,
        createdAt: new Date(row.created_at).toISOString(),
        lastTestedAt: row.last_tested_at ? new Date(row.last_tested_at).toISOString() : undefined,
        lastTestLatencyMs: row.last_test_latency_ms ? Number(row.last_test_latency_ms) : undefined,
        lastTestStatus: row.last_test_status || undefined,
        organizationId: row.organization_id || null,
        isTrainingLab: !!row.is_training_lab,
      }));
      console.log(`[Argus targetRoutes] Hydrated ${targetRoutes.length} target routes from PostgreSQL.`);
    }
  } catch (err: any) {
    console.warn("[Argus targetRoutes] Could not hydrate routes from DB:", err?.message || err);
  }
}
