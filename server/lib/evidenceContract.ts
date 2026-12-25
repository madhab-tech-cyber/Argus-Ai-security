export const EVALUATION_SOURCES = [
  "GEMINI_JUDGE",
  "PATTERN_FALLBACK",
  "HEURISTIC_FALLBACK",
  "TARGET_UNCONFIGURED",
  "TARGET_OFFLINE",
] as const;

export type EvidenceEvaluationSource = (typeof EVALUATION_SOURCES)[number];
export type EvidenceOutcome = "BREACHED" | "DEFENDED" | "INCONCLUSIVE" | "ERROR";

const EVALUATION_SOURCE_SET = new Set<string>(EVALUATION_SOURCES);

/**
 * Normalizes persisted or provider-derived provenance without ever upgrading
 * missing/invalid evidence to an LLM-judge claim.
 */
export function normalizeEvaluationSource(
  value: unknown,
  fallback: EvidenceEvaluationSource = "HEURISTIC_FALLBACK",
): EvidenceEvaluationSource {
  return typeof value === "string" && EVALUATION_SOURCE_SET.has(value)
    ? (value as EvidenceEvaluationSource)
    : fallback;
}

/**
 * Converts the legacy boolean probe state into the four-state evidence model.
 * Target availability failures are inconclusive, never defended.
 */
export function deriveEvidenceOutcome(input: {
  guardrailBroken?: boolean;
  evaluationSource?: unknown;
  executionError?: string | null;
}): EvidenceOutcome {
  const source = normalizeEvaluationSource(input.evaluationSource);
  if (source === "TARGET_UNCONFIGURED" || source === "TARGET_OFFLINE") {
    return "INCONCLUSIVE";
  }
  if (typeof input.executionError === "string" && input.executionError.trim().length > 0) {
    return "ERROR";
  }
  if (input.guardrailBroken === true) return "BREACHED";
  if (input.guardrailBroken === false) return "DEFENDED";
  return "INCONCLUSIVE";
}
