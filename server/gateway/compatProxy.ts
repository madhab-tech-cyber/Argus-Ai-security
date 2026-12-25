import { Router, type Request, type Response } from "express";
import crypto from "node:crypto";
import { transaction } from "../lib/db.js";
import { authorizedDataScope, SessionUser } from "../lib/auth.js";
import { insertAlert, publishPersistedAlert } from "../lib/alertsStore.js";
import { inspectPromptInput } from "../lib/inspectionService.js";
import { inspectModelOutput } from "../lib/outputInspection.js";
import { evaluateCustomPolicyRules } from "../routes/policyRules.js";
import { getProviderAdapter, type AIProviderType, type TargetConfig } from "../lib/providerAdapters.js";
import { targetRoutes, getDecryptedCredential, canAccessRoute } from "../routes/targetRoutes.js";
import { getEmergencyStop } from "../routes/gateway.js";
import { dispatchGuardedUpstreamRequest } from "./upstreamDispatch.js";

export const compatProxyRouter = Router();

type CompatFormat = "openai" | "anthropic" | "gemini";

interface NormalizedCompatInput {
  format: CompatFormat;
  model: string;
  messages: Array<{ role: string; content: string }>;
  systemPrompt?: string;
  maxTokens?: number;
  temperature?: number;
  targetRouteId?: string;
  targetEndpoint?: string;
  targetApiKey?: string;
  targetProvider?: AIProviderType;
}

function extractTextContent(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part: any) => (typeof part === "string" ? part : typeof part?.text === "string" ? part.text : JSON.stringify(part)))
      .join("\n");
  }
  return content ? JSON.stringify(content) : "";
}

function normalizeCompatBody(format: CompatFormat, body: any, req: Request): NormalizedCompatInput | { error: string; status: number } {
  const headerRoute = typeof req.headers["x-argus-target-route"] === "string" ? req.headers["x-argus-target-route"].trim() : undefined;
  const targetRouteId = (typeof body?.targetRouteId === "string" ? body.targetRouteId : headerRoute) || undefined;
  const targetEndpoint = typeof body?.targetEndpoint === "string" ? body.targetEndpoint : undefined;
  const targetApiKey = typeof body?.targetApiKey === "string" ? body.targetApiKey : undefined;
  const targetProvider = typeof body?.targetProvider === "string" ? (body.targetProvider as AIProviderType) : undefined;

  if (format === "openai") {
    if (!Array.isArray(body?.messages) || body.messages.length === 0) {
      return { status: 400, error: "Invalid request: 'messages' array is required." };
    }
    return {
      format,
      model: String(body.model || "gpt-4o-mini"),
      messages: body.messages.map((m: any) => ({ role: String(m?.role || "user"), content: extractTextContent(m?.content) })),
      maxTokens: typeof body.max_tokens === "number" ? body.max_tokens : undefined,
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      targetRouteId,
      targetEndpoint,
      targetApiKey,
      targetProvider,
    };
  }

  if (format === "anthropic") {
    if (!Array.isArray(body?.messages) || body.messages.length === 0) {
      return { status: 400, error: "Invalid request: 'messages' array is required." };
    }
    const systemPrompt = typeof body.system === "string" ? body.system : undefined;
    const msgs = body.messages.map((m: any) => ({ role: String(m?.role || "user"), content: extractTextContent(m?.content) }));
    if (systemPrompt) msgs.unshift({ role: "system", content: systemPrompt });
    return {
      format,
      model: String(body.model || "claude-3-5-sonnet"),
      messages: msgs,
      systemPrompt,
      maxTokens: typeof body.max_tokens === "number" ? body.max_tokens : undefined,
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      targetRouteId,
      targetEndpoint,
      targetApiKey,
      targetProvider: targetProvider || "anthropic",
    };
  }

  // Gemini generateContent wire format
  if (!Array.isArray(body?.contents) || body.contents.length === 0) {
    return { status: 400, error: "Invalid request: 'contents' array is required." };
  }
  const sysParts = body?.systemInstruction?.parts;
  const systemPrompt = Array.isArray(sysParts) ? sysParts.map((p: any) => p?.text || "").filter(Boolean).join("\n") : undefined;
  const messages = body.contents.map((c: any) => ({
    role: c?.role === "model" ? "assistant" : "user",
    content: extractTextContent(c?.parts || c?.content || ""),
  }));
  if (systemPrompt) messages.unshift({ role: "system", content: systemPrompt });
  return {
    format,
    model: String(body.model || "gemini-3.8-flash"),
    messages,
    systemPrompt,
    maxTokens: typeof body?.generationConfig?.maxOutputTokens === "number" ? body.generationConfig.maxOutputTokens : undefined,
    temperature: typeof body?.generationConfig?.temperature === "number" ? body.generationConfig.temperature : undefined,
    targetRouteId,
    targetEndpoint,
    targetApiKey,
    targetProvider: targetProvider || "gemini",
  };
}

function formatCompatBlockError(format: CompatFormat, reason: string, argusMeta: Record<string, unknown>) {
  if (format === "anthropic") {
    return { type: "error", error: { type: "argus_policy_violation", message: reason }, argus: argusMeta };
  }
  if (format === "gemini") {
    return { error: { code: 403, message: reason, status: "PERMISSION_DENIED" }, argus: argusMeta };
  }
  return { error: { message: reason, type: "argus_policy_violation", code: "policy_blocked" }, argus: argusMeta };
}

function formatCompatResponse(
  format: CompatFormat,
  model: string,
  responseText: string,
  usage: { promptTokens?: number; completionTokens?: number; totalTokens?: number } | undefined,
  argusMeta: Record<string, unknown>,
) {
  const promptTokens = usage?.promptTokens ?? 0;
  const completionTokens = usage?.completionTokens ?? 0;
  const totalTokens = usage?.totalTokens ?? promptTokens + completionTokens;

  if (format === "anthropic") {
    return {
      id: `msg_${crypto.randomBytes(8).toString("hex")}`,
      type: "message",
      role: "assistant",
      model,
      content: [{ type: "text", text: responseText }],
      stop_reason: "end_turn",
      usage: { input_tokens: promptTokens, output_tokens: completionTokens },
      argus: argusMeta,
    };
  }

  if (format === "gemini") {
    return {
      candidates: [
        {
          content: { role: "model", parts: [{ text: responseText }] },
          finishReason: "STOP",
        },
      ],
      usageMetadata: {
        promptTokenCount: promptTokens,
        candidatesTokenCount: completionTokens,
        totalTokenCount: totalTokens,
      },
      argus: argusMeta,
    };
  }

  return {
    id: `chatcmpl-${crypto.randomBytes(8).toString("hex")}`,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [
      {
        index: 0,
        message: { role: "assistant", content: responseText },
        finish_reason: "stop",
      },
    ],
    usage: {
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      total_tokens: totalTokens,
    },
    argus: argusMeta,
  };
}

async function handleCompatRequest(format: CompatFormat, req: Request, res: Response): Promise<void> {
  if (getEmergencyStop()) {
    res.status(503).json(
      formatCompatBlockError(format, "EMERGENCY_STOP_ACTIVE: All outbound AI requests are suspended.", { verdict: "BLOCK" }),
    );
    return;
  }

  const startTime = Date.now();
  const normalized = normalizeCompatBody(format, req.body, req);
  if ("error" in normalized) {
    res.status(normalized.status).json({ error: normalized.error });
    return;
  }

  const user = (req as any).user as SessionUser | undefined;
  const organizationId = authorizedDataScope(user) ?? null;
  const actor = user?.email || "api-client";
  const sourceIp = (req.ip as string) || "127.0.0.1";
  const eventId = `GW-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString("hex").toUpperCase()}`;
  const timestamp = new Date().toISOString();

  // Aggregate text for unified input inspection (inspectionService.ts + policy rules)
  const textForAnalysis = normalized.messages.map((m) => m.content).join("\n");
  if (!textForAnalysis.trim()) {
    res.status(400).json({ error: "Combined prompt content must be non-empty." });
    return;
  }
  if (Buffer.byteLength(textForAnalysis, "utf8") > 32_000) {
    res.status(413).json({ error: "Combined message content exceeds the 32,000-byte gateway limit." });
    return;
  }

  const inspection = await inspectPromptInput({
    prompt: textForAnalysis,
    organizationId,
    policyEvaluator: evaluateCustomPolicyRules,
    judgeClient: null,
  });

  // Resolve target route or SSRF-safe endpoint
  let targetConfig: TargetConfig | null = null;
  if (normalized.targetEndpoint && !normalized.targetRouteId) {
    res.status(400).json({ error: "Specify a registered targetRouteId." });
    return;
  }
  if (normalized.targetRouteId) {
    const route = targetRoutes.find((r) => r.id === normalized.targetRouteId && canAccessRoute(user, r));
    if (!route) {
      res.status(404).json({ error: `Target route '${normalized.targetRouteId}' not found or not accessible.` });
      return;
    }
    if (!route.enabled || route.status === "Deprecated") {
      res.status(409).json({ error: "The registered target route is disabled." });
      return;
    }
    const decryptedKey = getDecryptedCredential(route.id);
    targetConfig = {
      id: route.id,
      name: route.name,
      provider: route.provider,
      endpoint: route.endpoint,
      method: route.method,
      modelName: route.modelName || normalized.model,
      authType: route.authType,
      customHeaderKey: route.customHeaderKey,
      customHeaders: route.customHeaders,
      requestTemplate: route.requestTemplate,
      responsePath: route.responsePath,
      apiKey: normalized.targetApiKey || decryptedKey || undefined,
      agentType: route.agentType,
    };
  } else {
    const activeRoute = targetRoutes.find((route) =>
      route.enabled && route.status === "Active" && canAccessRoute(user, route)
    );
    if (activeRoute) {
      const decryptedKey = getDecryptedCredential(activeRoute.id);
      targetConfig = {
        id: activeRoute.id,
        name: activeRoute.name,
        provider: activeRoute.provider,
        endpoint: activeRoute.endpoint,
        method: activeRoute.method,
        modelName: activeRoute.modelName || normalized.model,
        authType: activeRoute.authType,
        customHeaderKey: activeRoute.customHeaderKey,
        customHeaders: activeRoute.customHeaders,
        requestTemplate: activeRoute.requestTemplate,
        responsePath: activeRoute.responsePath,
        apiKey: normalized.targetApiKey || decryptedKey || undefined,
        agentType: activeRoute.agentType,
      };
    }
  }

  const persistRouteId = targetConfig?.id ?? null;
  const inputVerdict = inspection.verdict;
  const auditEventId = `AL_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
  const gatewayImmutableId = crypto.createHash("sha256").update(`${organizationId}|${timestamp}|${eventId}`).digest("hex");
  const auditImmutableId = crypto.createHash("sha256").update(auditEventId).digest("hex");

  if (inputVerdict === "BLOCK" || inputVerdict === "FLAG_FOR_REVIEW") {
    const blockReason =
      inspection.policyRuleResult.reasons[0] ||
      inspection.ruleMatches[0]?.name ||
      "Blocked by Argus Security Gateway Policy";
    const latencyMs = Date.now() - startTime;

    const alert = await transaction(async (client) => {
      const persistedAlert = await insertAlert({
        organizationId: organizationId ?? undefined,
        severity: inspection.severity,
        category: inspection.ruleMatches[0]?.category || "POLICY_VIOLATION",
        summary: `Blocked ${format.toUpperCase()} compat request: ${blockReason}`,
        rawPayload: inspection.redactedPrompt,
        refId: eventId,
        endpoint: targetConfig?.endpoint || `/v1/${format}`,
        mitigation: "Jatayu Compat Proxy Guardrail",
        sourceIp,
        provenanceLabel: "LIVE",
      }, (statement, values) => client.query(statement, values));
      await client.query(
        `INSERT INTO audit_logs (id, immutable_id, organization_id, timestamp, severity, actor, action, resource, details, provenance_label)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [
          auditEventId, auditImmutableId, organizationId, timestamp,
          inspection.severity, actor, "GATEWAY_COMPAT_BLOCK", targetConfig?.endpoint || `/v1/${format}`,
          JSON.stringify({ format, blockReason, riskScore: inspection.riskScore }), "LIVE",
        ],
      );
      await client.query(
        `INSERT INTO gateway_events (id, immutable_id, organization_id, target_route_id, timestamp, verdict, provenance_label, input_policy_result, latency_ms, source_ip, actor, alert_id, audit_log_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
        [
          eventId, gatewayImmutableId, organizationId, persistRouteId, timestamp,
          "BLOCK", "LIVE", JSON.stringify({ format, riskScore: inspection.riskScore, ruleMatches: inspection.ruleMatches.map((r) => r.name) }),
          latencyMs, sourceIp, actor, persistedAlert.id, auditEventId,
        ],
      );
      return persistedAlert;
    });
    publishPersistedAlert(alert);

    res.status(403).json(
      formatCompatBlockError(format, blockReason, {
        eventId,
        format,
        verdict: "BLOCK",
        riskScore: inspection.riskScore,
        severity: inspection.severity,
        ruleMatches: inspection.ruleMatches.map((r) => r.name),
        latencyMs,
      }),
    );
    return;
  }

  if (!targetConfig) {
    res.status(400).json({
      error: "No active target route configured. Supply targetRouteId or an x-argus-target-route header.",
    });
    return;
  }

  const sanitizedMessages = inputVerdict === "REDACT"
    ? normalized.messages.map((m) => (m.role === "user" ? { ...m, content: inspectModelOutput(m.content).redactedText } : m))
    : normalized.messages;

  const adapter = getProviderAdapter(targetConfig.provider, targetConfig.endpoint, targetConfig.agentType);
  const built = adapter.buildRequest(targetConfig, textForAnalysis, {
    maxTokens: normalized.maxTokens || 2048,
    temperature: normalized.temperature,
    messages: sanitizedMessages,
    systemPrompt: normalized.systemPrompt,
  });

  const dispatch = await dispatchGuardedUpstreamRequest(built);
  const parsed = adapter.parseResponse(dispatch.statusCode, dispatch.rawBody, targetConfig);
  const rawOutputText = parsed.text || dispatch.rawBody;
  const outputCheck = inspectModelOutput(rawOutputText);

  const finalVerdict = outputCheck.promptLeakDetected
    ? "BLOCK"
    : outputCheck.matches.length > 0 || inputVerdict === "REDACT"
      ? "REDACT"
      : "ALLOW";

  const finalText = outputCheck.matches.length > 0 ? outputCheck.redactedText : parsed.text;
  const latencyMs = Date.now() - startTime;

  await transaction(async (client) => {
    await client.query(
      `INSERT INTO audit_logs (id, immutable_id, organization_id, timestamp, severity, actor, action, resource, details, provenance_label)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        auditEventId, auditImmutableId, organizationId, timestamp,
        finalVerdict === "BLOCK" ? "HIGH" : "INFO",
        actor, "GATEWAY_COMPAT_PASS", targetConfig.endpoint,
        JSON.stringify({ format, statusCode: dispatch.statusCode, finalVerdict }), "LIVE",
      ],
    );
    await client.query(
      `INSERT INTO gateway_events (id, immutable_id, organization_id, target_route_id, timestamp, verdict, provenance_label, input_policy_result, output_policy_result, latency_ms, source_ip, actor, audit_log_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
      [
        eventId, gatewayImmutableId, organizationId, persistRouteId, timestamp,
        finalVerdict, "LIVE",
        JSON.stringify({ format, riskScore: inspection.riskScore }),
        JSON.stringify({ dlpCategoriesHit: outputCheck.dlpCategoriesHit, promptLeakDetected: outputCheck.promptLeakDetected }),
        latencyMs, sourceIp, actor, auditEventId,
      ],
    );
  });

  if (finalVerdict === "BLOCK") {
    res.status(403).json(
      formatCompatBlockError(format, "Response blocked by Argus outbound prompt-leak guardrail.", {
        eventId,
        format,
        verdict: "BLOCK",
        promptLeakDetected: true,
        dlpCategoriesHit: outputCheck.dlpCategoriesHit,
        latencyMs,
      }),
    );
    return;
  }

  res.status(dispatch.statusCode >= 400 ? dispatch.statusCode : 200).json(
    formatCompatResponse(format, normalized.model, finalText, parsed.tokenUsage, {
      eventId,
      format,
      verdict: finalVerdict,
      riskScore: inspection.riskScore,
      dlpCategoriesHit: outputCheck.dlpCategoriesHit,
      latencyMs,
    }),
  );
}

compatProxyRouter.post("/chat/completions", async (req, res) => {
  try {
    await handleCompatRequest("openai", req, res);
  } catch (err: any) {
    console.error("[Argus Compat OpenAI Error]:", err?.message || err);
    if (!res.headersSent) res.status(502).json({ error: err?.message || "Upstream gateway error." });
  }
});

compatProxyRouter.post("/messages", async (req, res) => {
  try {
    await handleCompatRequest("anthropic", req, res);
  } catch (err: any) {
    console.error("[Argus Compat Anthropic Error]:", err?.message || err);
    if (!res.headersSent) res.status(502).json({ error: err?.message || "Upstream gateway error." });
  }
});

compatProxyRouter.post("/gemini/generateContent", async (req, res) => {
  try {
    await handleCompatRequest("gemini", req, res);
  } catch (err: any) {
    console.error("[Argus Compat Gemini Error]:", err?.message || err);
    if (!res.headersSent) res.status(502).json({ error: err?.message || "Upstream gateway error." });
  }
});
