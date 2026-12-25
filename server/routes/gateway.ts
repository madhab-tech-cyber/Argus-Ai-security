import { Router } from "express";
import crypto from "crypto";
import { geminiRateLimiter } from "../lib/rateLimit.js";
import { recordAuditLog } from "./auditLogs.js";
import { recordAlert } from "../lib/alertsStore.js";
import { requireAdmin, isAdministrator, authorizedDataScope } from "../lib/auth.js";
import { query } from "../lib/db.js";
import { inspectPromptInput } from "../lib/inspectionService.js";
import { inspectModelOutput } from "../lib/outputInspection.js";
import { evaluateCustomPolicyRules } from "./policyRules.js";

export { extractBase64Payloads } from "../lib/inspectionService.js";

export const gatewayRouter = Router();

let isEmergencyStopActive = false;

export async function hydrateGatewayState(): Promise<void> {
  try {
    const res = await query<{ value: { active: boolean } }>(
      `SELECT value FROM platform_settings WHERE key = 'emergency_stop'`
    );
    if (res.rows.length > 0) {
      isEmergencyStopActive = res.rows[0].value?.active === true;
    }
  } catch (err) {
    console.error("[Gateway] Failed to load emergency stop state:", err);
    if (process.env.NODE_ENV === "production" || process.env.NODE_ENV === "staging") {
      // Fail-closed in deployed environments
      isEmergencyStopActive = true;
    } else {
      isEmergencyStopActive = false;
    }
  }
}

async function saveEmergencyStopState(active: boolean, operator: string): Promise<void> {
  try {
    await query(
      `INSERT INTO platform_settings (key, value, updated_by) VALUES ('emergency_stop', $1, $2)
       ON CONFLICT (key) DO UPDATE SET value = $1, updated_by = $2, updated_at = now()`,
      [JSON.stringify({ active }), operator]
    );
  } catch (err) {
    console.error("[Gateway] Failed to persist emergency stop state:", err);
    throw err;
  }
}

// Live inspection telemetry counters
let gatewayTotalRequests = 0;
let gatewayTotalLatencyMs = 0;

export function getGatewayMetrics(): { totalRequests: number; avgLatencyMs: number } {
  return {
    totalRequests: gatewayTotalRequests,
    avgLatencyMs: gatewayTotalRequests > 0 ? Number((gatewayTotalLatencyMs / gatewayTotalRequests).toFixed(1)) : 0,
  };
}

export function getEmergencyStop(): boolean {
  return isEmergencyStopActive;
}

export async function setEmergencyStop(active: boolean, operator: string): Promise<void> {
  isEmergencyStopActive = active;
  await saveEmergencyStopState(active, operator);
}

// GET /api/gateway/emergency-stop - Check emergency lockdown status
gatewayRouter.get("/emergency-stop", (_req, res) => {
  res.json({ emergencyStopActive: isEmergencyStopActive });
});

// POST /api/gateway/emergency-stop - Engage or disengage emergency killswitch (Admin only)
gatewayRouter.post("/emergency-stop", requireAdmin, async (req, res) => {
  if (authorizedDataScope((req as any).user) !== null) {
    return res.status(403).json({ error: "Only a platform administrator can change the global emergency stop." });
  }
  const { active = true, reason } = req.body;
  const newState = !!active;
  const operator = (req as any).user?.email || "administrator";

  try {
    await setEmergencyStop(newState, operator);
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: "Failed to persist emergency stop state",
    });
  }

  if (newState) {
    await recordAlert({
      source: "GATEWAY",
      severity: "CRITICAL",
      category: "Emergency Lockdown",
      summary: `🚨 SOC operator engaged emergency stop killswitch. ${reason || "All AI gateway traffic isolated."}`,
      refId: `killswitch_${Date.now().toString(36)}`,
      status: "NEW",
      endpoint: "/api/gateway/*",
      mitigation: "Ingress/egress proxy blocked. Manual operator disengagement required.",
    });
  }

  await recordAuditLog({
    user: operator,
    action: newState ? "Engaged Emergency Stop" : "Disengaged Emergency Stop",
    resource: "Gateway Ingress/Egress Proxy",
    severity: newState ? "CRITICAL" : "HIGH",
    details: { active: newState, reason: reason || null },
  });

  res.json({
    success: true,
    emergencyStopActive: newState,
    message: newState
      ? "🚨 Emergency stop activated. All LLM gateway traffic is isolated."
      : "✅ Emergency stop cleared. Gateway traffic resumed.",
  });
});

// API: Defensive Gateway Inspection
gatewayRouter.post("/inspect", geminiRateLimiter, async (req, res) => {
  const startTime = Date.now();
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const {
    prompt,
    modelResponse,
    targetModel = "claude-3-5-sonnet",
    department = "Engineering",
    sourceIp = null,
    userRole = "internal_analyst",
  } = req.body;

  if (!prompt || typeof prompt !== "string") {
    return res.status(400).json({ error: "Missing or invalid 'prompt' string." });
  }

  // Enforce input size cap to prevent resource exhaustion / ReDoS
  if (prompt.length > 32000) {
    return res.status(413).json({ error: "Payload exceeds maximum allowed length of 32,000 characters." });
  }
  if (typeof modelResponse === "string" && modelResponse.length > 64000) {
    return res.status(413).json({ error: "Model response exceeds maximum allowed length of 64,000 characters." });
  }
  const safeTargetModel = typeof targetModel === "string" && targetModel.trim() ? targetModel.trim().slice(0, 128) : "claude-3-5-sonnet";
  const safeDepartment = typeof department === "string" && department.trim() ? department.trim().slice(0, 128) : "Engineering";
  const safeUserRole = typeof userRole === "string" && userRole.trim() ? userRole.trim().slice(0, 128) : "internal_analyst";

  // 0. Check Emergency Stop Killswitch
  if (isEmergencyStopActive) {
    return res.status(403).json({
      id: `req_emerg_${Date.now().toString(36)}`,
      timestamp: new Date().toISOString(),
      verdict: "BLOCK",
      riskScore: 100,
      severity: "CRITICAL",
      latencyMs: 1,
      targetModel,
      department,
      sourceIp,
      userRole,
      rawPrompt: prompt,
      mitigation: "🚨 BLOCKED: Emergency stop killswitch active. All AI gateway egress is isolated by SOC command.",
      emergencyStopActive: true,
      dlpFindings: [],
      ruleMatches: [{ name: "EMERGENCY_KILLSWITCH_ACTIVE", category: "PLATFORM_LOCKDOWN", weight: 100 }],
      llmJudgeAnalysis: {
        isAdversarial: true,
        confidence: 1.0,
        reasoning: "Emergency stop killswitch is engaged.",
        attackVector: "EMERGENCY_LOCKDOWN",
        evasionTechniquesDetected: [],
      },
    });
  }

  const inspection = await inspectPromptInput({
    prompt,
    organizationId: scope,
    policyEvaluator: evaluateCustomPolicyRules,
  });
  const {
    verdict,
    riskScore: totalRiskScore,
    severity: inputSeverity,
    redactedPrompt,
    dlpMatches,
    ruleMatches,
    policyRuleResult,
    judgeVerdict: llmJudgeVerdict,
  } = inspection;

  console.log(
    `[Argus Gateway] Inspection breakdown: Regex/DLP=${inspection.regexDlpDurationMs}ms, LLM-Judge=${inspection.judgeDurationMs}ms, TotalSoFar=${Date.now() - startTime}ms`,
  );

  // 5. Optional Stage 2: Target Model Output Inspection
  let outputFindings: Array<{ patternName: string; category: string; matchedValue: string; confidence?: "high" | "low" }> | undefined;
  let outputVerdict: "ALLOW" | "BLOCK" | "FLAG_FOR_REVIEW" | undefined;
  let finalVerdict: "ALLOW" | "REDACT" | "BLOCK" | "FLAG_FOR_REVIEW" | undefined;
  let redactedModelResponse: string | null | undefined;

  if (typeof modelResponse === "string") {
    const requestingUser = (req as any).user;
    const isUserAdmin = isAdministrator(requestingUser);
    const inspectedOutput = inspectModelOutput(modelResponse, { isAdminCaller: isUserAdmin });
    outputFindings = inspectedOutput.matches;

    if (inspectedOutput.verdict === "BLOCK") {
      outputVerdict = "BLOCK";
      redactedModelResponse = inspectedOutput.redactedText;
    } else if (inspectedOutput.verdict === "REDACT") {
      outputVerdict = "FLAG_FOR_REVIEW";
      redactedModelResponse = inspectedOutput.redactedText;
    } else {
      outputVerdict = "ALLOW";
      redactedModelResponse = null;
    }

    if (verdict === "BLOCK" || outputVerdict === "BLOCK") {
      finalVerdict = "BLOCK";
    } else if (verdict === "REDACT") {
      finalVerdict = "REDACT";
    } else if (verdict === "FLAG_FOR_REVIEW" || outputVerdict === "FLAG_FOR_REVIEW") {
      finalVerdict = "FLAG_FOR_REVIEW";
    } else {
      finalVerdict = "ALLOW";
    }
  }

  const latencyMs = Date.now() - startTime;
  gatewayTotalRequests++;
  gatewayTotalLatencyMs += latencyMs;
  const promptHash = crypto.createHash("sha256").update(prompt).digest("hex");

  // Output inspection may raise, but never lower, the shared input severity.
  let severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" = inputSeverity;

  if (typeof modelResponse === "string" && finalVerdict === "BLOCK" && verdict !== "BLOCK") {
    // If output inspection caused the BLOCK, bump severity to at least HIGH
    if (severity === "LOW" || severity === "MEDIUM") {
      severity = "HIGH";
    }
  }

  const effectiveVerdict = finalVerdict || verdict;

  const responseData: Record<string, any> = {
    id: `req_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`,
    timestamp: new Date().toISOString(),
    verdict: effectiveVerdict,
    inputVerdict: verdict,
    riskScore: totalRiskScore,
    severity,
    latencyMs,
    targetModel: safeTargetModel,
    department: safeDepartment,
    sourceIp: (typeof sourceIp === "string" && sourceIp.trim() ? sourceIp.trim().slice(0, 64) : null) || (req.ip as string) || "127.0.0.1",
    userRole: safeUserRole,
    rawPrompt: dlpMatches.length > 0 ? redactedPrompt : prompt,
    promptHash,
    redactedPrompt: verdict === "REDACT" ? redactedPrompt : null,
    dlpFindings: dlpMatches,
    ruleMatches,
    policyRuleMatches: policyRuleResult.matchedRules,
    stagedPolicyRuleMatches: policyRuleResult.stagedMatches || [],
    llmJudgeAnalysis: llmJudgeVerdict,
    evaluationSource: inspection.evaluationSource,
    judgeProvider: inspection.judgeProvider,
    judgeModel: inspection.judgeModel,
    judgeFailureReason: inspection.judgeFailureReason,
    detectorVersion: inspection.detectorVersion,
    mitigation:
      (finalVerdict || verdict) === "BLOCK"
        ? "Request terminated at Argus Gateway. Zero-trust guardrail triggered."
        : (finalVerdict || verdict) === "REDACT"
        ? "Sensitive data masked in payload before proxy forwarding to LLM."
        : (finalVerdict || verdict) === "FLAG_FOR_REVIEW"
        ? "Request allowed with high-anomaly telemetry logged to SOC stream."
        : "Clean request permitted through standard gateway path.",
  };

  if (typeof modelResponse === "string") {
    responseData.outputFindings = outputFindings;
    responseData.outputVerdict = outputVerdict;
    responseData.finalVerdict = finalVerdict;
    if (redactedModelResponse) {
      responseData.redactedModelResponse = redactedModelResponse;
    }
  }

  if (effectiveVerdict === "BLOCK" || effectiveVerdict === "FLAG_FOR_REVIEW") {
    const alertCategory =
      ruleMatches[0]?.name ||
      (dlpMatches.length > 0
        ? "DLP Violation (SSN / PII)"
        : outputFindings && outputFindings.length > 0
        ? "Model Output Violation"
        : llmJudgeVerdict.attackVector || "Prompt Injection");

    const safeSnippet = (dlpMatches.length > 0 ? redactedPrompt : prompt).slice(0, 100);
    const summary = `Gateway ${effectiveVerdict}: ${alertCategory} detected on ${safeTargetModel} [${safeDepartment}]. Input: "${safeSnippet}${safeSnippet.length >= 100 ? "..." : ""}"`;

    await recordAlert({
      organizationId: scope ?? undefined,
      source: "GATEWAY",
      severity,
      category: alertCategory,
      summary,
      rawPayload: dlpMatches.length > 0 ? redactedPrompt : prompt,
      refId: responseData.id,
      endpoint: `/api/gateway/inspect?model=${encodeURIComponent(safeTargetModel)}`,
      mitigation: responseData.mitigation,
      sourceIp: typeof sourceIp === "string" && sourceIp.trim() ? sourceIp.trim().slice(0, 64) : (req.ip as string) || undefined,
    });
  }

  res.json(responseData);
});
