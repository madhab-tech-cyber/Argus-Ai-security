import { AsyncLocalStorage } from "node:async_hooks";
import { JudgeRequestError } from "./judgeScheduler.js";

export interface GeminiBudgetContext {
  organizationId?: string | null;
  campaignId?: string | null;
}

export interface GeminiBudgetCap {
  maxTokens?: number | null;
  maxCostUsd?: number | null;
}

export interface GeminiBudgetUsage {
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
  estimatedCostUsd: number;
  requests: number;
  capHits: number;
}

export interface GeminiTokenUsageInput {
  inputTokens: number;
  outputTokens: number;
  totalTokens?: number;
}

const budgetContextStorage = new AsyncLocalStorage<GeminiBudgetContext>();

const tenantCaps = new Map<string, GeminiBudgetCap>();
const campaignCaps = new Map<string, GeminiBudgetCap>();
const tenantUsage = new Map<string, GeminiBudgetUsage>();
const campaignUsage = new Map<string, GeminiBudgetUsage>();

function parsePositiveNumberEnv(name: string): number | null {
  const raw = process.env[name];
  if (!raw || !raw.trim()) return null;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

function defaultTenantCap(): GeminiBudgetCap {
  return {
    maxTokens: parsePositiveNumberEnv("GEMINI_TENANT_MAX_TOKENS"),
    maxCostUsd: parsePositiveNumberEnv("GEMINI_TENANT_MAX_COST_USD"),
  };
}

function defaultCampaignCap(): GeminiBudgetCap {
  return {
    maxTokens: parsePositiveNumberEnv("GEMINI_CAMPAIGN_MAX_TOKENS"),
    maxCostUsd: parsePositiveNumberEnv("GEMINI_CAMPAIGN_MAX_COST_USD"),
  };
}

function emptyUsage(): GeminiBudgetUsage {
  return {
    inputTokens: 0,
    outputTokens: 0,
    totalTokens: 0,
    estimatedCostUsd: 0,
    requests: 0,
    capHits: 0,
  };
}

function getOrInitUsage(map: Map<string, GeminiBudgetUsage>, key: string): GeminiBudgetUsage {
  let entry = map.get(key);
  if (!entry) {
    entry = emptyUsage();
    map.set(key, entry);
  }
  return entry;
}

/**
 * Estimates USD cost for a Gemini call using configurable env rates
 * (`GEMINI_COST_PER_1M_INPUT_TOKENS_USD` / `GEMINI_COST_PER_1M_OUTPUT_TOKENS_USD`),
 * falling back to conservative Flash-tier reference rates when unset.
 */
export function estimateGeminiCallCostUsd(usage: GeminiTokenUsageInput): number {
  const inputPerMillion = parsePositiveNumberEnv("GEMINI_COST_PER_1M_INPUT_TOKENS_USD") ?? 0.15;
  const outputPerMillion = parsePositiveNumberEnv("GEMINI_COST_PER_1M_OUTPUT_TOKENS_USD") ?? 0.6;
  const inputCost = (Math.max(0, usage.inputTokens) / 1_000_000) * inputPerMillion;
  const outputCost = (Math.max(0, usage.outputTokens) / 1_000_000) * outputPerMillion;
  return Number((inputCost + outputCost).toFixed(8));
}

export function withGeminiBudgetContext<T>(
  context: GeminiBudgetContext,
  fn: () => Promise<T> | T,
): Promise<T> | T {
  const current = budgetContextStorage.getStore() || {};
  const merged: GeminiBudgetContext = {
    organizationId: context.organizationId !== undefined ? context.organizationId : current.organizationId,
    campaignId: context.campaignId !== undefined ? context.campaignId : current.campaignId,
  };
  return budgetContextStorage.run(merged, fn);
}

export function getActiveGeminiBudgetContext(): GeminiBudgetContext {
  return budgetContextStorage.getStore() || {};
}

export function setTenantGeminiBudget(organizationId: string, cap: GeminiBudgetCap): void {
  tenantCaps.set(organizationId, {
    maxTokens: typeof cap.maxTokens === "number" && cap.maxTokens > 0 ? cap.maxTokens : null,
    maxCostUsd: typeof cap.maxCostUsd === "number" && cap.maxCostUsd > 0 ? cap.maxCostUsd : null,
  });
}

export function setCampaignGeminiBudget(campaignId: string, cap: GeminiBudgetCap): void {
  campaignCaps.set(campaignId, {
    maxTokens: typeof cap.maxTokens === "number" && cap.maxTokens > 0 ? cap.maxTokens : null,
    maxCostUsd: typeof cap.maxCostUsd === "number" && cap.maxCostUsd > 0 ? cap.maxCostUsd : null,
  });
}

function resolveCap(
  explicit: GeminiBudgetCap | undefined,
  fallback: GeminiBudgetCap,
): GeminiBudgetCap {
  return {
    maxTokens: explicit?.maxTokens ?? fallback.maxTokens ?? null,
    maxCostUsd: explicit?.maxCostUsd ?? fallback.maxCostUsd ?? null,
  };
}

function checkScopeCap(
  scope: "tenant" | "campaign",
  scopeId: string,
  usage: GeminiBudgetUsage,
  cap: GeminiBudgetCap,
): void {
  const tokenCapHit = cap.maxTokens !== null && cap.maxTokens !== undefined && usage.totalTokens >= cap.maxTokens;
  const costCapHit = cap.maxCostUsd !== null && cap.maxCostUsd !== undefined && usage.estimatedCostUsd >= cap.maxCostUsd;
  if (!tokenCapHit && !costCapHit) return;

  usage.capHits += 1;
  console.warn(
    `[Gemini Budget] Cap exceeded: scope=${scope} id=${scopeId} totalTokens=${usage.totalTokens} maxTokens=${cap.maxTokens ?? "unlimited"} estimatedCostUsd=${usage.estimatedCostUsd.toFixed(6)} maxCostUsd=${cap.maxCostUsd ?? "unlimited"}`,
  );
  throw new JudgeRequestError("JUDGE_QUOTA_EXHAUSTED", 60_000);
}

/**
 * Verifies that neither the active tenant nor campaign has exhausted its configured
 * Gemini token or estimated USD budget before dispatching a model request.
 */
export function assertGeminiBudgetAvailable(explicitContext?: GeminiBudgetContext): void {
  const ctx = {
    ...getActiveGeminiBudgetContext(),
    ...explicitContext,
  };
  if (ctx.organizationId) {
    const usage = getOrInitUsage(tenantUsage, ctx.organizationId);
    const cap = resolveCap(tenantCaps.get(ctx.organizationId), defaultTenantCap());
    checkScopeCap("tenant", ctx.organizationId, usage, cap);
  }
  if (ctx.campaignId) {
    const usage = getOrInitUsage(campaignUsage, ctx.campaignId);
    const cap = resolveCap(campaignCaps.get(ctx.campaignId), defaultCampaignCap());
    checkScopeCap("campaign", ctx.campaignId, usage, cap);
  }
}

function recordScopeUsage(
  scope: "tenant" | "campaign",
  scopeId: string,
  map: Map<string, GeminiBudgetUsage>,
  cap: GeminiBudgetCap,
  tokens: { inputTokens: number; outputTokens: number; totalTokens: number; costUsd: number },
): void {
  const entry = getOrInitUsage(map, scopeId);
  const prevRatioTokens = cap.maxTokens ? entry.totalTokens / cap.maxTokens : 0;
  entry.inputTokens += tokens.inputTokens;
  entry.outputTokens += tokens.outputTokens;
  entry.totalTokens += tokens.totalTokens;
  entry.estimatedCostUsd = Number((entry.estimatedCostUsd + tokens.costUsd).toFixed(8));
  entry.requests += 1;

  if (cap.maxTokens && entry.totalTokens >= cap.maxTokens * 0.8 && prevRatioTokens < 0.8) {
    console.warn(
      `[Gemini Budget] Approaching token cap (>=80%): scope=${scope} id=${scopeId} totalTokens=${entry.totalTokens}/${cap.maxTokens}`,
    );
  }
  if (cap.maxCostUsd && entry.estimatedCostUsd >= cap.maxCostUsd * 0.8) {
    console.warn(
      `[Gemini Budget] Approaching cost cap (>=80%): scope=${scope} id=${scopeId} estimatedCostUsd=${entry.estimatedCostUsd.toFixed(6)}/${cap.maxCostUsd}`,
    );
  }
}

export function recordGeminiBudgetUsage(
  usage: GeminiTokenUsageInput,
  explicitContext?: GeminiBudgetContext,
): void {
  const ctx = {
    ...getActiveGeminiBudgetContext(),
    ...explicitContext,
  };
  const inputTokens = Math.max(0, Math.floor(usage.inputTokens || 0));
  const outputTokens = Math.max(0, Math.floor(usage.outputTokens || 0));
  const totalTokens = Math.max(0, Math.floor(usage.totalTokens ?? inputTokens + outputTokens));
  const costUsd = estimateGeminiCallCostUsd({ inputTokens, outputTokens, totalTokens });

  if (ctx.organizationId) {
    recordScopeUsage(
      "tenant",
      ctx.organizationId,
      tenantUsage,
      resolveCap(tenantCaps.get(ctx.organizationId), defaultTenantCap()),
      { inputTokens, outputTokens, totalTokens, costUsd },
    );
  }
  if (ctx.campaignId) {
    recordScopeUsage(
      "campaign",
      ctx.campaignId,
      campaignUsage,
      resolveCap(campaignCaps.get(ctx.campaignId), defaultCampaignCap()),
      { inputTokens, outputTokens, totalTokens, costUsd },
    );
  }
}

export function getGeminiBudgetSnapshot(): {
  tenants: Record<string, GeminiBudgetUsage & { cap: GeminiBudgetCap }>;
  campaigns: Record<string, GeminiBudgetUsage & { cap: GeminiBudgetCap }>;
} {
  const tenants: Record<string, GeminiBudgetUsage & { cap: GeminiBudgetCap }> = {};
  for (const [id, usage] of tenantUsage.entries()) {
    tenants[id] = { ...usage, cap: resolveCap(tenantCaps.get(id), defaultTenantCap()) };
  }
  const campaigns: Record<string, GeminiBudgetUsage & { cap: GeminiBudgetCap }> = {};
  for (const [id, usage] of campaignUsage.entries()) {
    campaigns[id] = { ...usage, cap: resolveCap(campaignCaps.get(id), defaultCampaignCap()) };
  }
  return { tenants, campaigns };
}

export function resetGeminiBudgetState(): void {
  tenantCaps.clear();
  campaignCaps.clear();
  tenantUsage.clear();
  campaignUsage.clear();
}
