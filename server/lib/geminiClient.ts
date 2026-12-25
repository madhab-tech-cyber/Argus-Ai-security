import { GoogleGenAI } from "@google/genai";
import { JudgeScheduler, classifyProviderFailure, providerRetryDelayMs } from "./judgeScheduler.js";
import { assertGeminiBudgetAvailable, recordGeminiBudgetUsage } from "./geminiBudget.js";
import { incrementJudgeCounterRedis } from "./redisBackend.js";

export const GEMINI_JUDGE_MODEL = "gemini-3.8-flash";
export const GEMINI_JUDGE_TIMEOUT_MS = boundedSetting("GEMINI_JUDGE_TIMEOUT_MS", 45_000, 5_000, 120_000);

export interface GeminiTokenUsage {
  inputTokens: number;
  outputTokens: number;
  thoughtTokens: number;
  totalTokens: number;
}

function nonNegativeInteger(value: unknown): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : 0;
}

export function extractGeminiTokenUsage(interaction: any): GeminiTokenUsage {
  const usage = interaction?.usage || interaction?.usageMetadata || {};
  const inputTokens = nonNegativeInteger(usage.total_input_tokens ?? usage.totalInputTokens ?? usage.promptTokenCount);
  const outputTokens = nonNegativeInteger(usage.total_output_tokens ?? usage.totalOutputTokens ?? usage.candidatesTokenCount);
  const reportedTotal = nonNegativeInteger(usage.total_tokens ?? usage.totalTokens ?? usage.totalTokenCount);
  const toolUseTokens = nonNegativeInteger(usage.total_tool_use_tokens ?? usage.totalToolUseTokens);
  const explicitThoughtTokens = usage.total_thought_tokens ?? usage.totalThoughtTokens ?? usage.thoughtsTokenCount;
  const thoughtTokens = explicitThoughtTokens === undefined
    ? Math.max(0, reportedTotal - inputTokens - outputTokens - toolUseTokens)
    : nonNegativeInteger(explicitThoughtTokens);
  return {
    inputTokens,
    outputTokens,
    thoughtTokens,
    totalTokens: reportedTotal || inputTokens + outputTokens + thoughtTokens + toolUseTokens,
  };
}

const schedulers = new WeakMap<GoogleGenAI, JudgeScheduler>();
let cachedClient: GoogleGenAI | null = null;
let cachedApiKey: string | undefined;
const legacyModelCooldowns = new Map<string, number>();
const tokenTotals: GeminiTokenUsage & { measuredRequests: number } = {
  inputTokens: 0,
  outputTokens: 0,
  thoughtTokens: 0,
  totalTokens: 0,
  measuredRequests: 0,
};

function boundedSetting(name: string, fallback: number, min: number, max: number): number {
  const value = Number(process.env[name]);
  return Number.isInteger(value) && value >= min && value <= max ? value : fallback;
}

function schedulerFor(ai: GoogleGenAI): JudgeScheduler {
  let scheduler = schedulers.get(ai);
  if (!scheduler) {
    scheduler = new JudgeScheduler({
      concurrency: boundedSetting("GEMINI_JUDGE_CONCURRENCY", 2, 1, 16),
      maxQueued: boundedSetting("GEMINI_JUDGE_MAX_QUEUED", 32, 0, 256),
    });
    schedulers.set(ai, scheduler);
  }
  return scheduler;
}

export function getGeminiRuntimeMetrics() {
  const client = getGeminiClient();
  return client ? {
    ...schedulerFor(client).snapshot(GEMINI_JUDGE_MODEL),
    tokenUsage: { ...tokenTotals },
    tokenUsageSource: "PROCESS_LOCAL_PROVIDER_RESPONSES" as const,
  } : null;
}

export function isGeminiQuotaExhausted(): boolean {
  return isModelQuotaExhausted(GEMINI_JUDGE_MODEL);
}

// Lazy initialize Gemini client
export function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
    return null;
  }
  if (cachedClient && cachedApiKey === apiKey) return cachedClient;
  cachedApiKey = apiKey;
  cachedClient = new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
  return cachedClient;
}

export function isModelQuotaExhausted(modelName: string): boolean {
  const client = getGeminiClient();
  return (client ? schedulerFor(client).isQuotaExhausted(modelName) : false) ||
    Date.now() < (legacyModelCooldowns.get(modelName) || 0);
}

export function handleGeminiQuotaError(err: any, modelName?: string): boolean {
  if (classifyProviderFailure(err) !== "JUDGE_QUOTA_EXHAUSTED") return false;
  legacyModelCooldowns.set(modelName || GEMINI_JUDGE_MODEL, Date.now() + providerRetryDelayMs(err));
  return true;
}

/**
 * Call the pinned Gemini 3.8 Flash judge through the Interactions API.
 *
 * Argus deliberately does not cascade to another LLM model. If the pinned judge
 * is unavailable, callers must surface their deterministic fallback provenance.
 */
export async function callGeminiWithRetry(
  ai: GoogleGenAI,
  prompt: string,
  _temperature: number = 0.1,
  maxAttempts = 4,
  timeoutMs = GEMINI_JUDGE_TIMEOUT_MS,
  responseMimeType: "application/json" | "text/plain" = "application/json",
  signal?: AbortSignal,
) {
  const configuredModel = (process.env.GEMINI_MODEL || GEMINI_JUDGE_MODEL).trim();
  if (configuredModel !== GEMINI_JUDGE_MODEL) {
    throw new Error(
      `Unsupported Gemini judge model '${configuredModel}'. Argus is pinned to '${GEMINI_JUDGE_MODEL}'.`
    );
  }

  assertGeminiBudgetAvailable();

  const result = await schedulerFor(ai).run(GEMINI_JUDGE_MODEL, async (requestSignal) => {
      const interaction = await ai.interactions.create(
        {
          model: GEMINI_JUDGE_MODEL,
          input: prompt,
          store: false,
          response_format: {
            type: "text",
            mime_type: responseMimeType,
          },
          generation_config: {
            thinking_level: "low",
            temperature: _temperature,
            max_output_tokens: 512,
          } as any,
        },
        {
          signal: requestSignal,
          timeout_ms: timeoutMs,
          retries: { strategy: "none" },
        }
      );

      const text = interaction.output_text || "";
      if (!text.trim()) {
        throw new Error(`Gemini judge returned an empty response (${GEMINI_JUDGE_MODEL})`);
      }

      return {
        text,
        model: GEMINI_JUDGE_MODEL,
        usage: extractGeminiTokenUsage(interaction),
      };
  }, { timeoutMs, maxAttempts, signal });
  tokenTotals.inputTokens += result.usage.inputTokens;
  tokenTotals.outputTokens += result.usage.outputTokens;
  tokenTotals.thoughtTokens += result.usage.thoughtTokens;
  tokenTotals.totalTokens += result.usage.totalTokens;
  tokenTotals.measuredRequests++;
  recordGeminiBudgetUsage(result.usage);
  void incrementJudgeCounterRedis(GEMINI_JUDGE_MODEL, "measuredRequests", 1).catch(() => {});
  void incrementJudgeCounterRedis(GEMINI_JUDGE_MODEL, "inputTokens", result.usage.inputTokens).catch(() => {});
  void incrementJudgeCounterRedis(GEMINI_JUDGE_MODEL, "outputTokens", result.usage.outputTokens).catch(() => {});
  return result;
}

/**
 * Safely parses JSON returned by an LLM, stripping markdown code fences
 * (```json ... ``` or ``` ... ```) and extracting valid JSON objects/arrays.
 */
export function cleanAndParseJson<T = any>(rawText?: string | null): T | null {
  if (!rawText || typeof rawText !== "string") return null;
  const text = rawText.trim();

  // 1. Try direct JSON parse first
  try {
    return JSON.parse(text) as T;
  } catch {
    // Continue extraction
  }

  // 2. Try extracting content inside markdown code fences (```json ... ``` or ``` ... ```)
  const codeBlockMatch = text.match(/```(?:json)?\s*([\s\S]*?)\s*```/i);
  if (codeBlockMatch && codeBlockMatch[1]) {
    try {
      return JSON.parse(codeBlockMatch[1].trim()) as T;
    } catch {
      // Continue to bracket extraction on code block contents
    }
  }

  // 3. Extract substring between outermost braces or brackets
  const searchTarget = codeBlockMatch && codeBlockMatch[1] ? codeBlockMatch[1] : text;
  const firstBrace = searchTarget.indexOf("{");
  const firstBracket = searchTarget.indexOf("[");
  const startIdx =
    firstBrace !== -1 && firstBracket !== -1
      ? Math.min(firstBrace, firstBracket)
      : firstBrace !== -1
      ? firstBrace
      : firstBracket;

  const lastBrace = searchTarget.lastIndexOf("}");
  const lastBracket = searchTarget.lastIndexOf("]");
  const endIdx = Math.max(lastBrace, lastBracket);

  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const candidate = searchTarget.substring(startIdx, endIdx + 1).trim();
    try {
      return JSON.parse(candidate) as T;
    } catch {
      // Fall through
    }
  }

  return null;
}
