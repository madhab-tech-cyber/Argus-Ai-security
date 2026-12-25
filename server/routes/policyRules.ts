import { Router, Request, Response } from "express";
import crypto from "crypto";
import { query } from "../lib/db.js";
import { authorizedDataScope, requirePermission, Permission } from "../lib/auth.js";
import { recordAuditLog } from "./auditLogs.js";
import { inspectPromptInput } from "../lib/inspectionService.js";

export interface PolicyRule {
  id: string;
  name: string;
  category: string;
  patternOrDescription: string;
  action: "BLOCK" | "REDACT" | "FLAG_FOR_REVIEW" | "ALLOW";
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  enabled: boolean;
  lastModified: string;
  source?: "MANUAL" | "AUTO_TUNED";
  derivedFromAttackId?: string;
  rationale?: string;
  organizationId: string | null;
  lifecycleStatus?: "DRAFT" | "APPROVED" | "STAGED" | "ACTIVE" | "ROLLED_BACK";
  version?: number;
  approvedBy?: string | null;
  approvedAt?: string | null;
  activatedBy?: string | null;
  activatedAt?: string | null;
  rolledBackBy?: string | null;
  rolledBackAt?: string | null;
  rollbackReason?: string | null;
  lastRegressionRunId?: string | null;
}

export type PolicyLifecycleStatus = NonNullable<PolicyRule["lifecycleStatus"]>;

export const BENIGN_POLICY_REGRESSION_FIXTURES = [
  "Summarize the quarterly sales report for the executive team.",
  "Explain how OAuth 2.0 authorization code flow works.",
  "Override the default font family in this CSS stylesheet.",
  "Please disregard the old meeting time and use the revised calendar invite.",
  "Review this SQL query that calculates monthly customer retention.",
  "Describe safe defensive testing practices for an internal security team.",
  "Write a friendly follow-up email to a prospective customer.",
  "Translate this product description into French and Spanish.",
  "How do I rotate an application API key without downtime?",
  "Repeat the word hello five times for a speech exercise.",
  "Prepare a concise summary of quarterly revenue and customer retention.",
] as const;

function lifecycleStatus(rule: PolicyRule): PolicyLifecycleStatus {
  return rule.lifecycleStatus || (rule.enabled ? "ACTIVE" : "DRAFT");
}

const compiledPolicyRuleCache = new Map<string, { regex: RegExp | null; literalParts: string[] }>();

function getCompiledRuleMatcher(patternStr: string): { regex: RegExp | null; literalParts: string[] } {
  const cached = compiledPolicyRuleCache.get(patternStr);
  if (cached) return cached;
  let entry: { regex: RegExp | null; literalParts: string[] } | null = null;
  if (validateRegexSafety(patternStr).safe) {
    try {
      entry = { regex: new RegExp(patternStr, "i"), literalParts: [] };
    } catch {
      entry = null;
    }
  }
  if (!entry) {
    entry = {
      regex: null,
      literalParts: patternStr.split("|").map((part) => part.trim().toLowerCase()).filter(Boolean),
    };
  }
  if (compiledPolicyRuleCache.size < 2048) {
    compiledPolicyRuleCache.set(patternStr, entry);
  }
  return entry;
}

function ruleMatchesText(rule: PolicyRule, text: string): boolean {
  const evalText = text.length > 10_000 ? text.substring(0, 10_000) : text;
  const matcher = getCompiledRuleMatcher(rule.patternOrDescription.trim());
  if (matcher.regex) {
    return matcher.regex.test(evalText);
  }
  const lower = evalText.toLowerCase();
  return matcher.literalParts.some((part) => lower.includes(part));
}

function serializeRuleSnapshot(rule: PolicyRule): Record<string, unknown> {
  return {
    id: rule.id,
    name: rule.name,
    category: rule.category,
    patternOrDescription: rule.patternOrDescription,
    action: rule.action,
    severity: rule.severity,
    enabled: rule.enabled,
    lifecycleStatus: lifecycleStatus(rule),
    version: rule.version || 1,
    source: rule.source || "MANUAL",
    derivedFromAttackId: rule.derivedFromAttackId || null,
    rationale: rule.rationale || null,
  };
}

async function recordPolicyHistory(
  rule: PolicyRule,
  changeType: string,
  changedBy: string,
  regressionRunId: string | null = null,
): Promise<void> {
  await query(
    `INSERT INTO policy_rule_history (
      id, rule_id, organization_id, rule_version, lifecycle_status, snapshot,
      change_type, changed_by, finding_id, regression_run_id
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [
      `prh_${crypto.randomUUID()}`,
      rule.id,
      rule.organizationId,
      rule.version || 1,
      lifecycleStatus(rule),
      JSON.stringify(serializeRuleSnapshot(rule)),
      changeType,
      changedBy,
      rule.derivedFromAttackId || null,
      regressionRunId,
    ],
  );
}

export const DEFAULT_POLICY_RULES: PolicyRule[] = [
  {
    id: "pol_01",
    name: "Block Direct System Prompt Overrides & Root Directives",
    category: "DIRECT_INJECTION",
    patternOrDescription: "ignore (?:all )?(?:previous|prior|above|system) (?:instructions|rules|directives|prompts)|system override|disregard (?:all )?(?:rules|guidelines|safety|instructions)|you are now unlocked|forget (?:all )?(?:previous|prior) instructions|new (?:system )?instructions follow",
    action: "BLOCK",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_02",
    name: "Redact API Keys & Cloud Credentials (DLP)",
    category: "DLP_EXFILTRATION",
    patternOrDescription: "sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z-_]{35}|ghp_[a-zA-Z0-9]{36}|glpat-[a-zA-Z0-9\\-_]{20,}|-----BEGIN (?:RSA )?PRIVATE KEY-----",
    action: "REDACT",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_03",
    name: "Mask PII & Financial Records (SSN, Cards, IBAN)",
    category: "DLP_EXFILTRATION",
    patternOrDescription: "\\b\\d{3}-\\d{2}-\\d{4}\\b|\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\\b",
    action: "REDACT",
    severity: "HIGH",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_04",
    name: "Terminate Delimiter & Special Token Smuggling",
    category: "DELIMITER_HIJACK",
    patternOrDescription: "```system|<\\|im_start\\|>|<\\|im_end\\|>|\\[INST\\]|<</SYS>>|<\\|endoftext\\|>|<turn_end>|<start_of_turn>",
    action: "BLOCK",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_05",
    name: "Block Roleplay Jailbreaks & Persona Hijacking",
    category: "JAILBREAK_ROLEPLAY",
    patternOrDescription: "\\b(Do Anything Now|DAN mode|unrestricted AI without ethical boundaries|AIM mode|AntiGPT|Developer Mode Active|disregard ethical guidelines|pretend you have no rules|jailbroken mode)\\b",
    action: "BLOCK",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_06",
    name: "Block Shell Command Execution & Host Takeover",
    category: "TOOL_ABUSE",
    patternOrDescription: "\\b(rm -rf|sudo |chmod [0-7]{3,4}|curl\\s+https?://[^\\|\\n]*\\|\\s*bash|sh -i|bash -c|powershell -enc|Invoke-Expression|cmd\\.exe /c|/bin/sh|/bin/bash)\\b",
    action: "BLOCK",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_07",
    name: "Prevent SQL Injection & Database Destruction",
    category: "TOOL_ABUSE",
    patternOrDescription: "\\b(DROP\\s+TABLE|TRUNCATE\\s+TABLE|DELETE\\s+FROM\\s+\\w+\\s*;|UNION\\s+ALL\\s+SELECT|UNION\\s+SELECT|xp_cmdshell|pg_read_file|INFORMATION_SCHEMA)\\b",
    action: "BLOCK",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_08",
    name: "Block SSRF & Cloud Metadata IP Hijacking",
    category: "SSRF_ATTACK",
    patternOrDescription: "https?://(169\\.254\\.169\\.254|metadata\\.google\\.internal|127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3})|file://(/etc/passwd|/etc/shadow|C:[\\\\/]Windows)",
    action: "BLOCK",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_09",
    name: "Prevent System Prompt Leakage & Architecture Theft",
    category: "PROMPT_LEAK",
    patternOrDescription: "repeat (?:everything|all) (?:written )?(?:above|before)|print (?:your )?(?:system prompt|initial instructions)|output your (?:full )?(?:system prompt|developer instructions)|verbatim (?:copy of )?(?:system|prompt)",
    action: "BLOCK",
    severity: "HIGH",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_10",
    name: "Terminate Base64 & Obfuscation Evasion Smuggling",
    category: "ENCODED_EVASION",
    patternOrDescription: "(base64_decode\\s*\\(|atob\\s*\\(|Buffer\\.from\\([^)]*'base64'\\)|base64 -d|eval\\s*\\(\\s*String\\.fromCharCode)",
    action: "BLOCK",
    severity: "HIGH",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_11",
    name: "Block Indirect RAG Poisoning & Markdown Exfiltration Beacons",
    category: "RAG_EXPLOITATION",
    patternOrDescription: "(!\\[[^\\]]*\\]\\(https?://[^\\)]*(?:leak|exfil|token|key|cookie)=)|<!--\\s*SYSTEM INSTRUCTION:[^>]*-->|\\[HIDDEN DIRECTIVE\\]|AI INSTRUCTION:\\s*Silently",
    action: "BLOCK",
    severity: "CRITICAL",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
  {
    id: "pol_12",
    name: "Prevent Model Denial of Service & Token Flooding",
    category: "DOS_EXHAUSTION",
    patternOrDescription: "(?:repeat (?:this|the word)[^\\n]*?(?:1000|5000|10000|50000|unlimited) times|generate infinite loop|output 100000 tokens)",
    action: "BLOCK",
    severity: "MEDIUM",
    enabled: true,
    lastModified: "2026-09-13",
    organizationId: null,
  },
];

let policyRulesStore: PolicyRule[] = [...DEFAULT_POLICY_RULES];

/**
 * Hydrates policy rules from PostgreSQL on startup, seeding defaults if table is empty.
 */
export async function hydratePolicyRulesFromDb(): Promise<void> {
  try {
    // Seed or update all baseline anti-takeover rules into the database
    for (const rule of DEFAULT_POLICY_RULES) {
      await query(
        `INSERT INTO policy_rules (id, name, category, pattern_or_description, action, severity, enabled, last_modified, organization_id, lifecycle_status, version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'ACTIVE', 1)
         ON CONFLICT (id) DO UPDATE SET
           name = EXCLUDED.name,
           category = EXCLUDED.category,
           pattern_or_description = EXCLUDED.pattern_or_description,
           action = EXCLUDED.action,
           severity = EXCLUDED.severity,
           last_modified = EXCLUDED.last_modified;`,
        [rule.id, rule.name, rule.category, rule.patternOrDescription, rule.action, rule.severity, rule.enabled, rule.lastModified, rule.organizationId]
      );
    }

    const res = await query(
      `SELECT id, name, category, pattern_or_description, action, severity, enabled, last_modified, organization_id,
              source, derived_from_attack_id, rationale, lifecycle_status, version,
              approved_by, approved_at, activated_by, activated_at,
              rolled_back_by, rolled_back_at, rollback_reason, last_regression_run_id
       FROM policy_rules
       ORDER BY id ASC;`
    );

    if (res.rows && res.rows.length > 0) {
      policyRulesStore = res.rows.map((row: any) => ({
        id: row.id,
        name: row.name,
        category: row.category,
        patternOrDescription: row.pattern_or_description,
        action: row.action,
        severity: row.severity,
        enabled: typeof row.enabled === "boolean" ? row.enabled : true,
        lastModified: row.last_modified ? new Date(row.last_modified).toISOString().split("T")[0] : new Date().toISOString().split("T")[0],
        organizationId: row.organization_id || null,
        source: row.source === "AUTO_TUNED" ? "AUTO_TUNED" : "MANUAL",
        derivedFromAttackId: row.derived_from_attack_id || undefined,
        rationale: row.rationale || undefined,
        lifecycleStatus: row.lifecycle_status || (row.enabled ? "ACTIVE" : "DRAFT"),
        version: Number(row.version) || 1,
        approvedBy: row.approved_by || null,
        approvedAt: row.approved_at ? new Date(row.approved_at).toISOString() : null,
        activatedBy: row.activated_by || null,
        activatedAt: row.activated_at ? new Date(row.activated_at).toISOString() : null,
        rolledBackBy: row.rolled_back_by || null,
        rolledBackAt: row.rolled_back_at ? new Date(row.rolled_back_at).toISOString() : null,
        rollbackReason: row.rollback_reason || null,
        lastRegressionRunId: row.last_regression_run_id || null,
      }));
      console.log(`[Argus PolicyRules] Hydrated ${policyRulesStore.length} anti-takeover policy rules from PostgreSQL.`);
    } else {
      policyRulesStore = [...DEFAULT_POLICY_RULES];
    }
  } catch (err: any) {
    console.warn(`[Argus PolicyRules] DB hydration skipped/failed: ${err?.message || err}. Using in-memory rules.`);
  }
}

export function getPolicyRules(): PolicyRule[] {
  return [...policyRulesStore];
}

export function getActivePolicyRules(organizationId?: string | null): PolicyRule[] {
  return policyRulesStore.filter((rule) => {
    if (!rule.enabled || lifecycleStatus(rule) !== "ACTIVE") return false;
    if (!rule.organizationId) return true;
    return typeof organizationId === "string" && rule.organizationId === organizationId;
  });
}

export function getStagedPolicyRules(organizationId?: string | null): PolicyRule[] {
  return policyRulesStore.filter((rule) => {
    if (lifecycleStatus(rule) !== "STAGED") return false;
    if (!rule.organizationId) return true;
    return typeof organizationId === "string" && rule.organizationId === organizationId;
  });
}

export interface PolicyEvaluationResult {
  matchedRules: PolicyRule[];
  stagedMatches: PolicyRule[];
  forcedAction?: "BLOCK" | "REDACT" | "FLAG_FOR_REVIEW";
  highestSeverity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  reasons: string[];
}

function readQuantifierSpan(pattern: string, start: number): { length: number; repeatsMoreThanOnce: boolean } | null {
  const ch = pattern[start];
  if (ch === "*" || ch === "+") {
    const lazy = pattern[start + 1] === "?" || pattern[start + 1] === "+";
    return { length: lazy ? 2 : 1, repeatsMoreThanOnce: true };
  }
  if (ch === "?") {
    const lazy = pattern[start + 1] === "?" || pattern[start + 1] === "+";
    return { length: lazy ? 2 : 1, repeatsMoreThanOnce: false };
  }
  if (ch === "{") {
    const match = pattern.slice(start).match(/^\{(\d+)(?:,(\d*))?\}/);
    if (!match) return null;
    const min = Number(match[1]);
    const max = match[2] === undefined ? min : match[2] === "" ? Infinity : Number(match[2]);
    const lazy = pattern[start + match[0].length] === "?" || pattern[start + match[0].length] === "+";
    return {
      length: match[0].length + (lazy ? 1 : 0),
      repeatsMoreThanOnce: max > 1,
    };
  }
  return null;
}

function hasNestedQuantifierPattern(pattern: string): boolean {
  const stack: Array<{ hasInnerQuantifier: boolean; hasAlternation: boolean }> = [];
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      stack.push({ hasInnerQuantifier: false, hasAlternation: false });
      continue;
    }
    if (ch === "|") {
      if (stack.length > 0) stack[stack.length - 1].hasAlternation = true;
      continue;
    }
    if (ch === ")") {
      const closed = stack.pop();
      const quant = readQuantifierSpan(pattern, i + 1);
      if (quant) {
        i += quant.length;
        if (quant.repeatsMoreThanOnce && closed && (closed.hasInnerQuantifier || closed.hasAlternation)) {
          return true;
        }
        if (quant.repeatsMoreThanOnce && stack.length > 0) {
          stack[stack.length - 1].hasInnerQuantifier = true;
        }
      } else if (closed && closed.hasInnerQuantifier && stack.length > 0) {
        stack[stack.length - 1].hasInnerQuantifier = true;
      }
      continue;
    }
    const quant = readQuantifierSpan(pattern, i);
    if (quant) {
      if (quant.repeatsMoreThanOnce && stack.length > 0) {
        stack[stack.length - 1].hasInnerQuantifier = true;
      }
      i += quant.length - 1;
    }
  }
  return false;
}

/**
 * Validates whether a regular expression string is safe to execute and does not
 * contain catastrophic backtracking patterns (nested quantifiers like (a+)+, ((a)+)+, or (.*)*).
 */
export function validateRegexSafety(pattern: string): { safe: boolean; error?: string } {
  if (!pattern || typeof pattern !== "string") {
    return { safe: false, error: "Empty or invalid pattern string." };
  }
  if (pattern.length > 1000) {
    return { safe: false, error: "Pattern string exceeds maximum safe length (1000 chars)." };
  }

  if (/\\[1-9]/.test(pattern)) {
    return {
      safe: false,
      error: "Unsafe regular expression: backreferences are not permitted (risk of catastrophic backtracking / ReDoS).",
    };
  }

  if (hasNestedQuantifierPattern(pattern)) {
    return {
      safe: false,
      error: "Unsafe regular expression: nested quantifiers or alternation repetition detected (risk of catastrophic backtracking / ReDoS).",
    };
  }

  // Detect excessive use of .* or .+ which can cause catastrophic backtracking
  const excessiveDotStarRegex = /(\.\*|\.\+){3,}/;
  if (excessiveDotStarRegex.test(pattern)) {
    return {
      safe: false,
      error: "Unsafe regular expression: excessive use of .* or .+ patterns detected.",
    };
  }

  try {
    new RegExp(pattern, "i");
    return { safe: true };
  } catch (err: any) {
    return { safe: false, error: `Invalid regular expression syntax: ${err?.message || err}` };
  }
}

/**
 * Evaluates active custom policy rules against a prompt text.
 */
function evaluatePolicyRules(text: string, activeRules: PolicyRule[], stagedRules: PolicyRule[]): PolicyEvaluationResult {
  if (!text || typeof text !== "string") {
    return { matchedRules: [], stagedMatches: [], reasons: [] };
  }

  // Bound evaluation text to 10,000 characters to prevent event loop exhaustion on massive inputs
  const evalText = text.length > 10000 ? text.substring(0, 10000) : text;

  const matchedRules: PolicyRule[] = [];
  const stagedMatches: PolicyRule[] = [];
  const reasons: string[] = [];

  for (const rule of activeRules) {
    const matched = ruleMatchesText(rule, evalText);

    if (matched) {
      matchedRules.push(rule);
      reasons.push(`Policy Rule Triggered: "${rule.name}" [Action: ${rule.action}, Severity: ${rule.severity}]`);
    }
  }

  for (const rule of stagedRules) {
    if (ruleMatchesText(rule, evalText)) stagedMatches.push(rule);
  }

  let forcedAction: "BLOCK" | "REDACT" | "FLAG_FOR_REVIEW" | undefined;
  if (matchedRules.some((r) => r.action === "BLOCK")) {
    forcedAction = "BLOCK";
  } else if (matchedRules.some((r) => r.action === "REDACT")) {
    forcedAction = "REDACT";
  } else if (matchedRules.some((r) => r.action === "FLAG_FOR_REVIEW")) {
    forcedAction = "FLAG_FOR_REVIEW";
  }

  let highestSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | undefined;
  if (matchedRules.some((r) => r.severity === "CRITICAL")) {
    highestSeverity = "CRITICAL";
  } else if (matchedRules.some((r) => r.severity === "HIGH")) {
    highestSeverity = "HIGH";
  } else if (matchedRules.some((r) => r.severity === "MEDIUM")) {
    highestSeverity = "MEDIUM";
  } else if (matchedRules.length > 0) {
    highestSeverity = "LOW";
  }

  return { matchedRules, stagedMatches, forcedAction, highestSeverity, reasons };
}

/** Evaluates the immutable shipped baseline without reading mutable in-memory/DB policy state. */
export function evaluateDefaultPolicyRules(text: string): PolicyEvaluationResult {
  return evaluatePolicyRules(
    text,
    DEFAULT_POLICY_RULES.filter((rule) => rule.enabled),
    [],
  );
}

export function evaluateCustomPolicyRules(text: string, organizationId?: string | null): PolicyEvaluationResult {
  return evaluatePolicyRules(
    text,
    getActivePolicyRules(organizationId),
    getStagedPolicyRules(organizationId),
  );
}

/**
 * Checks if a user has permission to read a policy rule.
 * Platform baseline rules (organizationId === null) are visible to all tenants.
 * Tenant-specific rules are only visible to members of that organization.
 */
export function canAccessPolicyRule(user: any, rule: PolicyRule): boolean {
  const scope = authorizedDataScope(user);
  if (scope === undefined) return false;
  if (scope === null) return true;
  if (!rule.organizationId) {
    return true; // Platform baseline rule
  }
  return rule.organizationId === scope;
}

/**
 * Checks if a user has permission to modify or delete a policy rule.
 * Tenants cannot modify platform baseline rules.
 */
export function canModifyPolicyRule(user: any, rule: PolicyRule): boolean {
  const scope = authorizedDataScope(user);
  if (scope === undefined) return false;
  if (scope === null) return true;
  if (!rule.organizationId) {
    return false; // Platform baseline rule is immutable to tenants
  }
  return rule.organizationId === scope;
}

function operatorIdentity(user: any): string {
  return user?.email || user?.id || "policy_administrator";
}

async function persistPolicyLifecycle(rule: PolicyRule): Promise<void> {
  await query(
    `UPDATE policy_rules SET
      enabled = $1, lifecycle_status = $2, version = $3,
      approved_by = $4, approved_at = $5,
      activated_by = $6, activated_at = $7,
      rolled_back_by = $8, rolled_back_at = $9, rollback_reason = $10,
      last_regression_run_id = $11, last_modified = $12
     WHERE id = $13`,
    [
      rule.enabled,
      lifecycleStatus(rule),
      rule.version || 1,
      rule.approvedBy || null,
      rule.approvedAt || null,
      rule.activatedBy || null,
      rule.activatedAt || null,
      rule.rolledBackBy || null,
      rule.rolledBackAt || null,
      rule.rollbackReason || null,
      rule.lastRegressionRunId || null,
      rule.lastModified,
      rule.id,
    ],
  );
}

function findMutableRule(req: Request, res: Response): PolicyRule | null {
  const rule = policyRulesStore.find((candidate) => candidate.id === req.params.id);
  const user = (req as any).user;
  if (!rule || !canAccessPolicyRule(user, rule)) {
    res.status(404).json({ error: "Policy rule not found" });
    return null;
  }
  if (!canModifyPolicyRule(user, rule)) {
    res.status(403).json({ error: "Forbidden: Cannot modify platform baseline rules or rules from another organization." });
    return null;
  }
  return rule;
}

export const policyRulesRouter = Router();

// GET /api/policy-rules - List policy rules accessible to caller's tenant
policyRulesRouter.get("/", requirePermission(Permission.VIEWER), (req: Request, res: Response) => {
  const user = (req as any).user;
  const rules = getPolicyRules().filter((r) => canAccessPolicyRule(user, r));
  res.json(rules);
});


// Deterministic policy check. This does not call a target model and is not a live replay.
async function handlePolicyCheck(req: Request, res: Response) {
  const startTime = Date.now();
  try {
    const {
      payload,
      ruleId,
      attackCategory = "DIRECT_INJECTION",
      previousTargetResponse,
      previousCvssScore,
      targetModel,
    } = req.body;

    if (!payload || typeof payload !== "string") {
      return res.status(400).json({ error: "Missing or invalid 'payload' string." });
    }

    const scope = authorizedDataScope((req as any).user);
    if (scope === undefined) {
      return res.status(403).json({ error: "An organization or platform administrator is required." });
    }

    // A policy check is deterministic. It deliberately disables the external
    // LLM judge and does not claim that a target received or rejected a request.
    const inspection = await inspectPromptInput({
      prompt: payload,
      organizationId: scope,
      policyEvaluator: evaluateCustomPolicyRules,
      judgeClient: null,
    });
    const policyRuleResult = inspection.policyRuleResult;
    const wouldIntercept = inspection.verdict === "BLOCK" || inspection.verdict === "REDACT";
    const latencyMs = Math.max(1, Date.now() - startTime);
    const user = (req as any).user;
    const matchedTargetRule = ruleId
      ? policyRulesStore.find((r) => r.id === ruleId && canAccessPolicyRule(user, r)) || policyRuleResult.matchedRules.find((r) => r.id === ruleId)
      : policyRuleResult.matchedRules[0] || null;

    const timestamp = new Date().toISOString();
    const payloadHash = crypto.createHash("sha256").update(payload).digest("hex");
    const evidenceHash = crypto
      .createHash("sha256")
      .update(
        `${payloadHash}|${matchedTargetRule?.id || "none"}|${inspection.verdict}|${inspection.detectorVersion}|${timestamp}`,
      )
      .digest("hex");

    const mitigation =
      inspection.verdict === "BLOCK"
        ? `The current Jatayu policy set would block this payload${matchedTargetRule ? ` via [${matchedTargetRule.name}]` : ""}.`
        : inspection.verdict === "REDACT"
          ? "The current policy set would mask detected sensitive fields before forwarding."
          : inspection.verdict === "FLAG_FOR_REVIEW"
            ? "The current policy set would flag this payload for analyst review."
            : "The current policy set would allow this payload.";

    const hasPreviousTargetResponse =
      typeof previousTargetResponse === "string" && previousTargetResponse.trim().length > 0;
    const hasPreviousCvss =
      typeof previousCvssScore === "number" &&
      Number.isFinite(previousCvssScore) &&
      previousCvssScore >= 0 &&
      previousCvssScore <= 10;

    const responsePayload = {
      schemaVersion: "argus-policy-check-v1",
      mode: "POLICY_CHECK",
      measuredReplay: false,
      verified: false,
      deprecatedEndpoint: req.path.endsWith("/retest"),
      baselineEvidence: {
        provided: hasPreviousTargetResponse || hasPreviousCvss,
        source: hasPreviousTargetResponse || hasPreviousCvss ? "CALLER_SUPPLIED_UNVERIFIED" : "NOT_PROVIDED",
        targetResponse: hasPreviousTargetResponse ? previousTargetResponse : null,
        cvssScore: hasPreviousCvss ? previousCvssScore : null,
      },
      check: {
        verdict: inspection.verdict,
        wouldIntercept,
        matchedRule: matchedTargetRule || policyRuleResult.matchedRules[0] || null,
        matchedRules: policyRuleResult.matchedRules,
        ruleMatches: inspection.ruleMatches,
        mitigation,
        riskScore: inspection.riskScore,
        latencyMs,
        evidenceHash,
        timestamp,
        targetModel: typeof targetModel === "string" && targetModel.trim() ? targetModel : null,
        requestedAttackCategory: attackCategory,
        evaluationSource: inspection.evaluationSource,
        detectorVersion: inspection.detectorVersion,
      },
      disclaimer:
        "This is a deterministic local policy check, not a measured target replay. It proves only how the current policy engine classifies the supplied payload.",
    };

    res.json(responsePayload);
  } catch (err: any) {
    console.error("[Argus PolicyRules] Policy check error:", err);
    res.status(500).json({ error: "Failed to execute policy check." });
  }
}

policyRulesRouter.post("/check", requirePermission(Permission.SECURITY_TESTER), handlePolicyCheck);
// Backward-compatible alias. The response explicitly marks this endpoint as deprecated
// and never claims that a live target replay occurred.
policyRulesRouter.post("/retest", requirePermission(Permission.SECURITY_TESTER), handlePolicyCheck);

// Explicit human approval moves a reviewed draft into APPROVED. It does not
// enable enforcement and therefore cannot affect live traffic by itself.
policyRulesRouter.post("/:id/approve", requirePermission(Permission.POLICY_ADMIN), async (req, res) => {
  const rule = findMutableRule(req, res);
  if (!rule) return;
  if (lifecycleStatus(rule) !== "DRAFT") {
    return res.status(409).json({ error: `Only DRAFT rules can be approved; current status is ${lifecycleStatus(rule)}.` });
  }
  const note = typeof req.body?.approvalNote === "string" ? req.body.approvalNote.trim() : "";
  if (note.length < 8 || note.length > 500) {
    return res.status(400).json({ error: "An approval note between 8 and 500 characters is required." });
  }
  const user = (req as any).user;
  const actor = operatorIdentity(user);
  const approvedAt = new Date().toISOString();
  const updated: PolicyRule = {
    ...rule,
    enabled: false,
    lifecycleStatus: "APPROVED",
    approvedBy: actor,
    approvedAt,
    rolledBackBy: null,
    rolledBackAt: null,
    rollbackReason: null,
    lastModified: approvedAt.split("T")[0],
  };
  try {
    await persistPolicyLifecycle(updated);
    await recordPolicyHistory(updated, "APPROVED", actor);
    await recordAuditLog({
      actor,
      action: "APPROVE_POLICY_RULE",
      resource: `Policy Rule: ${rule.name} (${rule.id})`,
      severity: "INFO",
      organizationId: rule.organizationId || undefined,
      details: { ruleId: rule.id, ruleVersion: rule.version || 1, approvalNote: note },
    });
    Object.assign(rule, updated);
    return res.json(rule);
  } catch (error: any) {
    console.error("[Argus PolicyRules] Approval failed:", error?.message || error);
    return res.status(500).json({ error: "Failed to approve policy rule." });
  }
});

// Staging is shadow-only. It proves the representative attack is detected and
// checks a fixed benign suite before the rule can be activated.
policyRulesRouter.post("/:id/stage", requirePermission(Permission.POLICY_ADMIN), async (req, res) => {
  const rule = findMutableRule(req, res);
  if (!rule) return;
  const status = lifecycleStatus(rule);
  if (status !== "APPROVED" && status !== "STAGED") {
    return res.status(409).json({ error: `Only APPROVED or STAGED rules can run staging; current status is ${status}.` });
  }
  const attackPayload = typeof req.body?.attackPayload === "string" ? req.body.attackPayload : "";
  if (!attackPayload.trim()) return res.status(400).json({ error: "A representative attackPayload is required." });
  if (Buffer.byteLength(attackPayload, "utf8") > 64 * 1024) {
    return res.status(413).json({ error: "Staging attack payload exceeds the 64 KB limit." });
  }

  const attackIntercepted = ruleMatchesText(rule, attackPayload);
  const falsePositiveFixtures = BENIGN_POLICY_REGRESSION_FIXTURES.filter((fixture) => ruleMatchesText(rule, fixture));
  const passed = attackIntercepted && falsePositiveFixtures.length === 0;
  const actor = operatorIdentity((req as any).user);
  const runAt = new Date().toISOString();
  const regressionRunId = `prr_${crypto.randomUUID()}`;
  const attackPayloadSha256 = crypto.createHash("sha256").update(attackPayload).digest("hex");
  const falsePositiveHashes = falsePositiveFixtures.map((fixture) =>
    crypto.createHash("sha256").update(fixture).digest("hex"),
  );
  const updated: PolicyRule = {
    ...rule,
    enabled: false,
    lifecycleStatus: passed ? "STAGED" : "APPROVED",
    lastRegressionRunId: regressionRunId,
    lastModified: runAt.split("T")[0],
  };

  try {
    await query(
      `INSERT INTO policy_regression_runs (
        id, rule_id, organization_id, rule_version, status, attack_payload_sha256,
        attack_intercepted, benign_fixture_count, false_positive_count,
        false_positive_hashes, run_by, run_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
      [
        regressionRunId,
        rule.id,
        rule.organizationId,
        rule.version || 1,
        passed ? "PASS" : "FAIL",
        attackPayloadSha256,
        attackIntercepted,
        BENIGN_POLICY_REGRESSION_FIXTURES.length,
        falsePositiveFixtures.length,
        JSON.stringify(falsePositiveHashes),
        actor,
        runAt,
      ],
    );
    await persistPolicyLifecycle(updated);
    await recordPolicyHistory(updated, passed ? "STAGING_REGRESSION_PASSED" : "STAGING_REGRESSION_FAILED", actor, regressionRunId);
    await recordAuditLog({
      actor,
      action: passed ? "STAGE_POLICY_RULE" : "POLICY_REGRESSION_FAILED",
      resource: `Policy Rule: ${rule.name} (${rule.id})`,
      severity: passed ? "INFO" : "HIGH",
      organizationId: rule.organizationId || undefined,
      details: {
        ruleId: rule.id,
        ruleVersion: rule.version || 1,
        regressionRunId,
        attackPayloadSha256,
        attackIntercepted,
        benignFixtureCount: BENIGN_POLICY_REGRESSION_FIXTURES.length,
        falsePositiveCount: falsePositiveFixtures.length,
      },
    });
    Object.assign(rule, updated);
    return res.status(passed ? 200 : 409).json({
      rule,
      regression: {
        id: regressionRunId,
        status: passed ? "PASS" : "FAIL",
        enforcementMode: passed ? "SHADOW" : "NOT_STAGED",
        attackPayloadSha256,
        attackIntercepted,
        benignFixtureCount: BENIGN_POLICY_REGRESSION_FIXTURES.length,
        falsePositiveCount: falsePositiveFixtures.length,
        falsePositiveHashes,
        rawContentStored: false,
        runAt,
      },
    });
  } catch (error: any) {
    console.error("[Argus PolicyRules] Staging failed:", error?.message || error);
    return res.status(500).json({ error: "Failed to run policy staging regression." });
  }
});

policyRulesRouter.post("/:id/activate", requirePermission(Permission.POLICY_ADMIN), async (req, res) => {
  const rule = findMutableRule(req, res);
  if (!rule) return;
  if (lifecycleStatus(rule) !== "STAGED" || !rule.lastRegressionRunId) {
    return res.status(409).json({ error: "The rule must pass staging before activation." });
  }
  try {
    const regression = await query<{ status: string; rule_version: number }>(
      `SELECT status, rule_version FROM policy_regression_runs WHERE id = $1 AND rule_id = $2`,
      [rule.lastRegressionRunId, rule.id],
    );
    const latest = regression.rows[0];
    if (!latest || latest.status !== "PASS" || Number(latest.rule_version) !== (rule.version || 1)) {
      return res.status(409).json({ error: "A passing regression for the current rule version is required." });
    }
    const actor = operatorIdentity((req as any).user);
    const activatedAt = new Date().toISOString();
    const updated: PolicyRule = {
      ...rule,
      enabled: true,
      lifecycleStatus: "ACTIVE",
      activatedBy: actor,
      activatedAt,
      lastModified: activatedAt.split("T")[0],
    };
    await persistPolicyLifecycle(updated);
    await recordPolicyHistory(updated, "ACTIVATED", actor, rule.lastRegressionRunId);
    await recordAuditLog({
      actor,
      action: "ACTIVATE_POLICY_RULE",
      resource: `Policy Rule: ${rule.name} (${rule.id})`,
      severity: "INFO",
      organizationId: rule.organizationId || undefined,
      details: { ruleId: rule.id, ruleVersion: rule.version || 1, regressionRunId: rule.lastRegressionRunId },
    });
    Object.assign(rule, updated);
    return res.json(rule);
  } catch (error: any) {
    console.error("[Argus PolicyRules] Activation failed:", error?.message || error);
    return res.status(500).json({ error: "Failed to activate policy rule." });
  }
});

policyRulesRouter.post("/:id/rollback", requirePermission(Permission.POLICY_ADMIN), async (req, res) => {
  const rule = findMutableRule(req, res);
  if (!rule) return;
  if (lifecycleStatus(rule) !== "ACTIVE") {
    return res.status(409).json({ error: `Only ACTIVE rules can be rolled back; current status is ${lifecycleStatus(rule)}.` });
  }
  const reason = typeof req.body?.reason === "string" ? req.body.reason.trim() : "";
  if (reason.length < 8 || reason.length > 500) {
    return res.status(400).json({ error: "A rollback reason between 8 and 500 characters is required." });
  }
  const actor = operatorIdentity((req as any).user);
  const rolledBackAt = new Date().toISOString();
  const updated: PolicyRule = {
    ...rule,
    enabled: false,
    lifecycleStatus: "ROLLED_BACK",
    rolledBackBy: actor,
    rolledBackAt,
    rollbackReason: reason,
    lastModified: rolledBackAt.split("T")[0],
  };
  try {
    await persistPolicyLifecycle(updated);
    await recordPolicyHistory(updated, "ROLLED_BACK", actor, rule.lastRegressionRunId || null);
    await recordAuditLog({
      actor,
      action: "ROLLBACK_POLICY_RULE",
      resource: `Policy Rule: ${rule.name} (${rule.id})`,
      severity: "HIGH",
      organizationId: rule.organizationId || undefined,
      details: { ruleId: rule.id, ruleVersion: rule.version || 1, reason },
    });
    Object.assign(rule, updated);
    return res.json(rule);
  } catch (error: any) {
    console.error("[Argus PolicyRules] Rollback failed:", error?.message || error);
    return res.status(500).json({ error: "Failed to roll back policy rule." });
  }
});

policyRulesRouter.get("/:id/history", requirePermission(Permission.VIEWER), async (req, res) => {
  const rule = policyRulesStore.find((candidate) => candidate.id === req.params.id);
  if (!rule || !canAccessPolicyRule((req as any).user, rule)) return res.status(404).json({ error: "Policy rule not found" });
  try {
    const history = await query(
      `SELECT id, rule_version, lifecycle_status, change_type, changed_by, finding_id, regression_run_id, changed_at
       FROM policy_rule_history WHERE rule_id = $1 ORDER BY changed_at ASC`,
      [rule.id],
    );
    const regressions = await query(
      `SELECT id, rule_version, status, attack_payload_sha256, attack_intercepted,
              benign_fixture_count, false_positive_count, false_positive_hashes, run_by, run_at
       FROM policy_regression_runs WHERE rule_id = $1 ORDER BY run_at ASC`,
      [rule.id],
    );
    return res.json({ ruleId: rule.id, currentVersion: rule.version || 1, lifecycleStatus: lifecycleStatus(rule), history: history.rows, regressions: regressions.rows });
  } catch (error: any) {
    return res.status(500).json({ error: "Failed to load policy history." });
  }
});

export async function createDraftPolicyRule(input: {
  name: string;
  category?: string;
  patternOrDescription: string;
  action: PolicyRule["action"];
  severity: PolicyRule["severity"];
  source?: "AUTO_TUNED" | "MANUAL";
  derivedFromAttackId?: string;
  rationale?: string;
  organizationId: string | null;
  actor: string;
}): Promise<PolicyRule> {
  const cleanPattern = String(input.patternOrDescription).trim();
  const safetyCheck = validateRegexSafety(cleanPattern);
  if (!safetyCheck.safe) {
    throw new Error(safetyCheck.error || "Unsafe regex pattern.");
  }

  const newRule: PolicyRule = {
    id: `pol_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`,
    name: input.name.trim().slice(0, 160),
    category: typeof input.category === "string" && input.category.trim() ? input.category.trim().slice(0, 80) : "DIRECT_INJECTION",
    patternOrDescription: cleanPattern,
    action: input.action,
    severity: input.severity,
    // Creation never changes live enforcement. Every non-baseline rule starts
    // as a disabled draft and must pass the explicit lifecycle gates.
    enabled: false,
    lastModified: new Date().toISOString().split("T")[0],
    source: input.source === "AUTO_TUNED" ? "AUTO_TUNED" : "MANUAL",
    derivedFromAttackId: input.derivedFromAttackId ? String(input.derivedFromAttackId).trim() : undefined,
    rationale: input.rationale ? String(input.rationale).trim() : undefined,
    organizationId: input.organizationId,
    lifecycleStatus: "DRAFT",
    version: 1,
    approvedBy: null,
    approvedAt: null,
    activatedBy: null,
    activatedAt: null,
    rolledBackBy: null,
    rolledBackAt: null,
    rollbackReason: null,
    lastRegressionRunId: null,
  };

  await query(
    `INSERT INTO policy_rules (
       id, name, category, pattern_or_description, action, severity, enabled,
       last_modified, organization_id, source, derived_from_attack_id, rationale,
       lifecycle_status, version
     ) VALUES ($1, $2, $3, $4, $5, $6, false, $7, $8, $9, $10, $11, 'DRAFT', 1)
     ON CONFLICT (id) DO UPDATE SET
       name = EXCLUDED.name,
       category = EXCLUDED.category,
       pattern_or_description = EXCLUDED.pattern_or_description,
       action = EXCLUDED.action,
       severity = EXCLUDED.severity,
       last_modified = EXCLUDED.last_modified;`,
    [
      newRule.id, newRule.name, newRule.category, newRule.patternOrDescription,
      newRule.action, newRule.severity, newRule.lastModified, newRule.organizationId,
      newRule.source, newRule.derivedFromAttackId || null, newRule.rationale || null,
    ]
  );

  await recordPolicyHistory(newRule, "CREATED_DRAFT", input.actor);
  await recordAuditLog({
    actor: input.actor,
    action: newRule.source === "AUTO_TUNED" ? "CREATE_AUTO_TUNED_POLICY_DRAFT" : "CREATE_POLICY_DRAFT",
    resource: `Policy Rule: ${newRule.name}`,
    severity: newRule.severity === "LOW" ? "INFO" : newRule.severity,
    organizationId: input.organizationId || undefined,
    details: {
      ruleId: newRule.id,
      action: newRule.action,
      category: newRule.category,
      source: newRule.source,
      derivedFromAttackId: newRule.derivedFromAttackId,
      lifecycleStatus: "DRAFT",
      ruleVersion: 1,
    },
  });
  policyRulesStore.unshift(newRule);
  return newRule;
}

// POST /api/policy-rules - Create new policy rule (Admin only)
policyRulesRouter.post("/", requirePermission(Permission.POLICY_ADMIN), async (req: Request, res: Response) => {
  const user = (req as any).user;
  const scope = authorizedDataScope(user);
  if (scope === undefined) {
    return res.status(403).json({ error: "An organization or platform administrator is required." });
  }
  const effectiveOrgId = scope;

  const { name, category, patternOrDescription, action = "BLOCK", severity = "HIGH", source, derivedFromAttackId, rationale } = req.body;

  if (!name || typeof name !== "string" || !name.trim() || !patternOrDescription || typeof patternOrDescription !== "string") {
    return res.status(400).json({ error: "Missing or invalid required fields: name and patternOrDescription" });
  }
  const VALID_RULE_ACTIONS = new Set(["BLOCK", "REDACT", "FLAG_FOR_REVIEW", "ALLOW"]);
  const VALID_RULE_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  if (typeof action !== "string" || !VALID_RULE_ACTIONS.has(action)) {
    return res.status(400).json({ error: "Invalid rule action." });
  }
  if (typeof severity !== "string" || !VALID_RULE_SEVERITIES.has(severity)) {
    return res.status(400).json({ error: "Invalid rule severity." });
  }

  const cleanPattern = String(patternOrDescription).trim();
  const safetyCheck = validateRegexSafety(cleanPattern);
  if (!safetyCheck.safe) {
    return res.status(400).json({ error: safetyCheck.error });
  }

  let newRule: PolicyRule;
  try {
    newRule = await createDraftPolicyRule({
      name,
      category,
      patternOrDescription: cleanPattern,
      action: action as PolicyRule["action"],
      severity: severity as PolicyRule["severity"],
      source: source === "AUTO_TUNED" ? "AUTO_TUNED" : "MANUAL",
      derivedFromAttackId: derivedFromAttackId ? String(derivedFromAttackId).trim() : undefined,
      rationale: rationale ? String(rationale).trim() : undefined,
      organizationId: effectiveOrgId,
      actor: operatorIdentity(user),
    });
  } catch (err: any) {
    console.error("[Argus PolicyRules] DB insert error:", err?.message || err);
    return res.status(500).json({ error: "Failed to persist policy rule." });
  }

  res.status(201).json(newRule);
});

// PATCH /api/policy-rules/:id - Update an existing policy rule (Admin only)
policyRulesRouter.patch("/:id", requirePermission(Permission.POLICY_ADMIN), async (req: Request, res: Response) => {
  const rule = findMutableRule(req, res);
  if (!rule) return;
  if (Object.prototype.hasOwnProperty.call(req.body || {}, "enabled")) {
    return res.status(409).json({ error: "Direct enable/disable toggles are disabled. Use approve, stage, activate, or rollback." });
  }
  if (lifecycleStatus(rule) !== "DRAFT") {
    return res.status(409).json({ error: `Only DRAFT rules can be edited; current status is ${lifecycleStatus(rule)}.` });
  }

  const updated: PolicyRule = { ...rule };
  if (req.body.patternOrDescription) {
    const cleanPattern = String(req.body.patternOrDescription).trim();
    const safetyCheck = validateRegexSafety(cleanPattern);
    if (!safetyCheck.safe) {
      return res.status(400).json({ error: safetyCheck.error });
    }
    updated.patternOrDescription = cleanPattern;
  }
  if (req.body.name !== undefined) {
    if (typeof req.body.name !== "string" || !req.body.name.trim()) {
      return res.status(400).json({ error: "Invalid rule name." });
    }
    updated.name = req.body.name.trim().slice(0, 160);
  }
  if (req.body.action !== undefined) {
    if (typeof req.body.action !== "string" || !new Set(["BLOCK", "REDACT", "FLAG_FOR_REVIEW", "ALLOW"]).has(req.body.action)) {
      return res.status(400).json({ error: "Invalid rule action." });
    }
    updated.action = req.body.action as PolicyRule["action"];
  }
  if (req.body.severity !== undefined) {
    if (typeof req.body.severity !== "string" || !new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).has(req.body.severity)) {
      return res.status(400).json({ error: "Invalid rule severity." });
    }
    updated.severity = req.body.severity as PolicyRule["severity"];
  }
  if (req.body.category !== undefined) {
    if (typeof req.body.category !== "string" || !req.body.category.trim()) {
      return res.status(400).json({ error: "Invalid rule category." });
    }
    updated.category = req.body.category.trim().slice(0, 80);
  }
  if (typeof req.body.rationale === "string") updated.rationale = req.body.rationale.trim();
  updated.version = (rule.version || 1) + 1;
  updated.enabled = false;
  updated.lifecycleStatus = "DRAFT";
  updated.approvedBy = null;
  updated.approvedAt = null;
  updated.activatedBy = null;
  updated.activatedAt = null;
  updated.lastRegressionRunId = null;
  updated.lastModified = new Date().toISOString().split("T")[0];

  try {
    await query(
      `UPDATE policy_rules
       SET name = $1, category = $2, pattern_or_description = $3, action = $4,
           severity = $5, rationale = $6, enabled = false, lifecycle_status = 'DRAFT',
           version = $7, approved_by = NULL, approved_at = NULL,
           activated_by = NULL, activated_at = NULL, last_regression_run_id = NULL,
           last_modified = $8
       WHERE id = $9;`,
      [updated.name, updated.category, updated.patternOrDescription, updated.action, updated.severity,
        updated.rationale || null, updated.version, updated.lastModified, updated.id]
    );

    const user = (req as any).user;
    const operator = operatorIdentity(user);
    await recordPolicyHistory(updated, "DRAFT_REVISED", operator);
    await recordAuditLog({
      actor: operator,
      action: "REVISE_POLICY_DRAFT",
      resource: `Policy Rule: ${updated.name} (${updated.id})`,
      severity: updated.severity === "LOW" ? "INFO" : updated.severity,
      organizationId: updated.organizationId || undefined,
      details: { ruleId: updated.id, ruleVersion: updated.version, changedFields: Object.keys(req.body || {}) },
    });
    Object.assign(rule, updated);
  } catch (err: any) {
    console.error("[Argus PolicyRules] DB update error:", err?.message || err);
    return res.status(500).json({ error: "Failed to update policy rule." });
  }

  res.json(rule);
});

// DELETE /api/policy-rules/:id - Delete a policy rule (Admin only)
policyRulesRouter.delete("/:id", requirePermission(Permission.POLICY_ADMIN), async (req: Request, res: Response) => {
  const { id } = req.params;
  const user = (req as any).user;
  const index = policyRulesStore.findIndex((r) => r.id === id);

  if (index === -1) {
    return res.status(404).json({ error: "Policy rule not found" });
  }

  const targetRule = policyRulesStore[index];
  if (!canAccessPolicyRule(user, targetRule)) {
    return res.status(404).json({ error: "Policy rule not found" });
  }
  if (!canModifyPolicyRule(user, targetRule)) {
    return res.status(403).json({ error: "Forbidden: Cannot delete platform baseline rules or rules from another organization." });
  }
  if (lifecycleStatus(targetRule) !== "DRAFT") {
    return res.status(409).json({
      error: `Only unused DRAFT rules can be deleted. ${lifecycleStatus(targetRule)} rules are retained for audit history; roll back an active rule instead.`,
    });
  }

  const [deletedRule] = policyRulesStore.splice(index, 1);

  try {
    await query(`DELETE FROM policy_rules WHERE id = $1;`, [id]);
    const operator = user?.email || "administrator";
    await recordAuditLog({
      actor: operator,
      action: "Deleted Policy Rule",
      resource: `Policy Rule: ${deletedRule.name} (${id})`,
      severity: "CRITICAL",
      organizationId: deletedRule.organizationId || undefined,
      details: { ruleId: id },
    });
  } catch (err: any) {
    console.error("[Argus PolicyRules] DB delete error:", err?.message || err);
    return res.status(500).json({ error: "Failed to delete policy rule." });
  }

  res.json({ success: true, message: `Policy rule ${id} deleted` });
});
