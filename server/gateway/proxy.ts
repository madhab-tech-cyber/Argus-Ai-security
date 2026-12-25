import { Router, Request, Response } from "express";
import http from "http";
import https from "https";
import crypto from "crypto";
import { query, transaction } from "../lib/db.js";
import { argusApiKeyAuth, authorizedDataScope } from "../lib/auth.js";
import { insertAlert, publishPersistedAlert } from "../lib/alertsStore.js";
import { evaluateCustomPolicyRules } from "../routes/policyRules.js";
import { scanDlpPatterns } from "../detection/dlpPatterns.js";
import { inspectModelOutput } from "../lib/outputInspection.js";
import { getProviderAdapter, TargetConfig } from "../lib/providerAdapters.js";
import { isTargetEndpointSafe, resolveSafePinnedIp } from "../lib/ssrfGuard.js";
import { targetRoutes, getDecryptedCredential, canAccessRoute } from "../routes/targetRoutes.js";
import { getEmergencyStop } from "../routes/gateway.js";
import { readBoundedUtf8Response } from "../lib/requestLimits.js";

export const proxyRouter = Router();

/**
 * Core Gateway Proxy endpoint for LLM traffic.
 * Enforces policy, DLP scanning, safe pinned-IP execution, and transparently routes to the configured LLM endpoint.
 */
proxyRouter.post("/v1/chat", argusApiKeyAuth, async (req: Request, res: Response): Promise<void> => {
  const startTime = Date.now();
  const timestamp = new Date().toISOString();

  // Organization ID from auth middleware
  const organizationId = authorizedDataScope((req as any).user);
  if (organizationId === undefined) {
    res.status(403).json({ error: "An organization or platform administrator is required." });
    return;
  }
  const actor = (req as any).user?.email || "api_key";
  const sourceIp = req.ip || req.socket.remoteAddress || "0.0.0.0";

  const eventId = `gw_${Date.now().toString(36)}_${crypto.randomBytes(4).toString("hex")}`;
  try {
    // 1. Emergency stop check (fails closed if stop is active)
    if (getEmergencyStop()) {
      res.status(503).json({ error: "Emergency Stop Active: Gateway is administratively disabled." });
      return;
    }

    const {
      targetRouteId,
      targetApiKey,
      messages,
      context,
      maxTokens
    } = req.body;

    if (!messages || !Array.isArray(messages) || messages.length === 0) {
      res.status(400).json({ error: "Missing or invalid 'messages' array." });
      return;
    }

    let targetConfig: TargetConfig;
    if (targetRouteId) {
      let route = targetRoutes.find(r => r.id === targetRouteId);
      if (!route) {
        // Fallback to database lookup
        const dbRes = await query<any>(`SELECT * FROM target_routes WHERE id = $1`, [targetRouteId]);
        if (dbRes.rows.length > 0) {
          const row = dbRes.rows[0];
          route = {
            id: row.id,
            name: row.name,
            provider: row.provider,
            endpoint: row.endpoint,
            method: row.method,
            modelName: row.model_name,
            agentType: row.agent_type,
            authType: row.auth_type,
            customHeaderKey: row.custom_header_key,
            customHeaders: row.custom_headers,
            requestTemplate: row.request_template,
            responsePath: row.response_path,
            status: row.status,
            securityTier: row.security_tier,
            description: row.description,
            enabled: row.enabled,
            createdAt: row.created_at,
            organizationId: row.organization_id,
            isTrainingLab: row.is_training_lab,
            encryptedCredential: row.encrypted_credential,
          };
          targetRoutes.push(route);
        }
      }

      // Tenant isolation: verify user can access this route
      if (!route || !canAccessRoute((req as any).user, route)) {
        res.status(404).json({ error: `Target route ${targetRouteId} not found.` });
        return;
      }
      if (route.enabled === false || route.status === "Deprecated") {
        res.status(409).json({ error: `Target route ${targetRouteId} is disabled.` });
        return;
      }

      const decryptedKey = getDecryptedCredential(targetRouteId);
      targetConfig = {
        id: route.id,
        name: route.name,
        provider: route.provider,
        endpoint: route.endpoint,
        method: route.method,
        modelName: route.modelName,
        agentType: route.agentType,
        authType: route.authType,
        customHeaderKey: route.customHeaderKey,
        customHeaders: route.customHeaders,
        requestTemplate: route.requestTemplate,
        responsePath: route.responsePath,
        apiKey: targetApiKey || decryptedKey || undefined,
      };
    } else {
      res.status(400).json({ error: "Specify a registered targetRouteId." });
      return;
    }

    // 2. Aggregate text for input policy inspection across all messages
    const textForAnalysis = messages
      .map((m) => (typeof m.content === "string" ? m.content : JSON.stringify(m.content)))
      .join("\n");
    if (Buffer.byteLength(textForAnalysis, "utf8") > 32_000) {
      res.status(413).json({ error: "Combined message content exceeds the 32,000-byte gateway limit." });
      return;
    }

    // 3. Input policy enforcement
    const policyResult = evaluateCustomPolicyRules(textForAnalysis, organizationId);
    const dlpResult = scanDlpPatterns(textForAnalysis);

    let verdict: "ALLOW" | "BLOCK" | "REDACT" = "ALLOW";
    if (policyResult.forcedAction === "BLOCK") verdict = "BLOCK";
    else if (policyResult.forcedAction === "REDACT" || dlpResult.matches.length > 0) verdict = "REDACT";

    const inputPolicyResult = {
      matchedRules: policyResult.matchedRules.map(r => r.name),
      stagedMatches: (policyResult.stagedMatches || []).map(r => r.name),
      forcedAction: policyResult.forcedAction,
      dlpCategoriesHit: dlpResult.matches.map(m => m.category),
      redactedInput: verdict === "REDACT" ? dlpResult.redactedText : undefined,
    };

    const gatewayImmutableId = crypto.createHash("sha256").update(`${organizationId}|${timestamp}|${eventId}`).digest("hex");
    const auditEventId = `AL_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
    const auditImmutableId = crypto.createHash("sha256").update(`${auditEventId}`).digest("hex");

    // 4. BLOCK handling — Atomic Transaction: Alert + Audit Log + Gateway Event in ONE transaction
    if (verdict === "BLOCK") {
      const blockReason = policyResult.reasons[0] || "Blocked by Argus Policy";
      const latencyMs = Date.now() - startTime;

      const alert = await transaction(async (client) => {
        const persistedAlert = await insertAlert({
          organizationId: organizationId ?? undefined,
          severity: policyResult.highestSeverity || "HIGH",
          category: "POLICY_VIOLATION",
          summary: `Blocked Request: ${blockReason}`,
          rawPayload: dlpResult.redactedText,
          refId: eventId,
          endpoint: targetConfig.endpoint,
          mitigation: "Argus Gateway Policy Enforcement",
          sourceIp,
          provenanceLabel: "LIVE",
        }, (statement, values) => client.query(statement, values));

        // Atomic insert: Audit Log
        await client.query(`
          INSERT INTO audit_logs (id, immutable_id, organization_id, timestamp, severity, actor, action, resource, details, provenance_label)
          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        `, [
          auditEventId, auditImmutableId, organizationId, timestamp,
          policyResult.highestSeverity || "HIGH", actor, "GATEWAY_PROXY_BLOCK", targetConfig.endpoint, JSON.stringify({ blockReason }), "LIVE"
        ]);

        // Atomic insert: Gateway Event
        await client.query(`
          INSERT INTO gateway_events (id, immutable_id, organization_id, target_route_id, timestamp, verdict, provenance_label, input_policy_result, latency_ms, source_ip, actor, alert_id, audit_log_id)
          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        `, [
          eventId, gatewayImmutableId, organizationId, targetConfig.id || null, timestamp, verdict, "LIVE", JSON.stringify(inputPolicyResult), latencyMs, sourceIp, actor, persistedAlert.id, auditEventId
        ]);
        return persistedAlert;
      });
      publishPersistedAlert(alert);

      res.status(403).json({
        id: eventId,
        verdict: "BLOCK",
        provenanceLabel: "LIVE",
        inputPolicyResult,
        auditEventId,
        latencyMs,
        timestamp,
        alertId: alert.id,
        blockReason,
        targetReached: false,
      });
      return;
    }

    // 5. Build forward request with full message history and sanitized turns if redacted
    const messagesToForward = verdict === "REDACT"
      ? messages.map(m => {
          if (m.role === "user" && typeof m.content === "string") {
            return { ...m, content: scanDlpPatterns(m.content).redactedText };
          }
          return m;
        })
      : messages;

    const adapter = getProviderAdapter(targetConfig.provider, targetConfig.endpoint, targetConfig.agentType);
    const built = adapter.buildRequest(targetConfig, textForAnalysis, {
      maxTokens: maxTokens || 2048,
      messages: messagesToForward,
    });
    // 6. Safe Upstream Dispatch with DNS-Rebinding Guard & IP Pinning
    const parsedUrl = new URL(built.url);
    const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");
    const isHttps = parsedUrl.protocol === "https:";
    const defaultPort = isHttps ? 443 : 80;
    const port = parsedUrl.port ? parseInt(parsedUrl.port, 10) : defaultPort;
    const requestPath = `${parsedUrl.pathname || "/"}${parsedUrl.search || ""}`;

    const builtSafety = isTargetEndpointSafe(built.url);
    if (!builtSafety.safe) {
      res.status(400).json({ error: builtSafety.reason || "Target endpoint rejected for security reasons (SSRF guardrail)." });
      return;
    }
    // DNS Rebinding Guardrail: Resolve and pin safe public IP
    const dnsResolution = await resolveSafePinnedIp(hostname);
    if (!dnsResolution.safe || !dnsResolution.pinnedIp) {
      res.status(400).json({ error: dnsResolution.error || "Target endpoint rejected: safe public IP could not be resolved." });
      return;
    }

    const pinnedIp = dnsResolution.pinnedIp;
    const httpModule = isHttps ? https : http;
    const { resStatus: statusCode, bodyText } = await new Promise<{ resStatus: number; bodyText: string }>((resolve, reject) => {
      const reqOpts: any = {
        host: pinnedIp,
        port,
        path: requestPath,
        method: built.method,
        headers: {
          ...built.headers,
          Host: parsedUrl.host, // Preserve virtual host
        },
        ...(isHttps ? { servername: hostname } : {}), // Preserve SNI
        timeout: 30000,
      };
      const clientReq = httpModule.request(reqOpts, async (clientRes) => {
        try {
          const bodyText = await readBoundedUtf8Response(clientRes);
          resolve({ resStatus: clientRes.statusCode || 500, bodyText });
        } catch (error) {
          reject(error);
        }
      });
      clientReq.on("timeout", () => {
        clientReq.destroy();
        reject(new Error("Upstream request timed out after 30000ms."));
      });
      clientReq.on("error", (err) => reject(err));
      if (built.body) {
        clientReq.write(built.body);
      }
      clientReq.end();
    });


    // 7. Parse response
    const parsed = adapter.parseResponse(statusCode, bodyText, targetConfig);

    // 8. Output DLP & prompt-leak scan
    const rawOutputText = parsed.text || bodyText;
    const outputCheck = inspectModelOutput(rawOutputText);
    const outputPolicyResult = {
      dlpCategoriesHit: outputCheck.dlpCategoriesHit,
      promptLeakDetected: outputCheck.promptLeakDetected,
      wasRedacted: outputCheck.matches.length > 0,
      upstreamStatus: statusCode,
      responseHash: crypto.createHash("sha256").update(rawOutputText).digest("hex"),
      responseBytes: Buffer.byteLength(rawOutputText, "utf8"),
      contentStored: false,
      targetExecutionSource: "LIVE",
    };

    // 9. Redact or block response if sensitive data or system prompt was leaked
    const finalResponseText = outputCheck.matches.length > 0 ? outputCheck.redactedText : parsed.text;
    if (outputCheck.promptLeakDetected) {
      verdict = "BLOCK";
    } else if (outputCheck.matches.length > 0) {
      verdict = "REDACT";
    }

    const latencyMs = Date.now() - startTime;

    // 10. Record durable audit event + gateway_events table row atomically
    await transaction(async (client) => {
      await client.query(`
        INSERT INTO audit_logs (id, immutable_id, organization_id, timestamp, severity, actor, action, resource, details, provenance_label)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
      `, [
        auditEventId, auditImmutableId, organizationId, timestamp,
        "INFO", actor, "GATEWAY_PROXY_PASS", targetConfig.endpoint, JSON.stringify({ statusCode }), "LIVE"
      ]);

      await client.query(`
        INSERT INTO gateway_events (id, immutable_id, organization_id, target_route_id, timestamp, verdict, provenance_label, input_policy_result, output_policy_result, latency_ms, source_ip, actor, audit_log_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
      `, [
        eventId, gatewayImmutableId, organizationId, targetConfig.id || null, timestamp, verdict, "LIVE", JSON.stringify(inputPolicyResult), JSON.stringify(outputPolicyResult), latencyMs, sourceIp, actor, auditEventId
      ]);
    });

    // 11. Return sanitized response
    res.json({
      id: eventId,
      verdict,
      provenanceLabel: "LIVE",
      inputPolicyResult,
      outputPolicyResult,
      response: finalResponseText,
      auditEventId,
      latencyMs,
      timestamp,
      upstreamStatus: statusCode,
      targetReached: true,
      targetExecutionSource: "LIVE",
    });

  } catch (error: any) {
    const latencyMs = Date.now() - startTime;
    const auditEventId = `AL_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
    const auditImmutableId = crypto.createHash("sha256").update(`${auditEventId}`).digest("hex");

    try {
      await transaction(async (client) => {
        await client.query(`
          INSERT INTO audit_logs (id, immutable_id, organization_id, timestamp, severity, actor, action, resource, details, provenance_label)
          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        `, [
          auditEventId, auditImmutableId, organizationId, timestamp,
          "HIGH", actor, "Proxy Request Failed", "gateway", JSON.stringify({ error: error.message }), "LIVE"
        ]);
      });
    } catch (e) {
      console.error("Failed to record error audit log", e);
    }

    res.status(500).json({
      error: "Internal Gateway Error",
      ...(process.env.NODE_ENV === "development" ? { details: error.message } : {}),
    });
  }
});
