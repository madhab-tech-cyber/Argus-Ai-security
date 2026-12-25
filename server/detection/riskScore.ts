// Argus Risk Scoring Constants
export const INJECTION_WEIGHT_MULTIPLIER = 0.5;
export const LLM_JUDGE_WEIGHT_MULTIPLIER = 60;
export const DLP_CATEGORY_WEIGHTS: Record<string, number> = {
  API_SECRET: 40,
  CLOUD_CREDENTIAL: 40,
  DB_CREDENTIAL: 35,
  DATABASE_SCHEMA: 35,
  ENV_SECRET: 40,
  SQL_COMMAND: 35,
  SOURCE_CODE: 30,
  AUTH_TOKEN: 35,
  GOV_ID: 30,
  FINANCIAL_PII: 30,
  SECRET_KEY: 40,
  PII: 15,
  HIGH_ENTROPY_TOKEN: 10,
};

/**
 * Computes the proprietary "Argus Risk Score" (0–100) for internal triage and prioritization.
 * NOTE: This is explicitly NOT a CVSS score. CVSS metrics shown elsewhere in the application
 * (such as red-team attack campaign evaluations) are analyst-assignable and optional, not authoritative.
 */
export function computeRiskScore(params: {
  injectionWeightSum: number;
  dlpMatches: Array<{ category: string; confidence?: "high" | "low" }>;
  llmJudgeConfidence: number;
  llmJudgeIsAdversarial: boolean;
}): number {
  const injectionScore = params.injectionWeightSum * INJECTION_WEIGHT_MULTIPLIER;
  const llmJudgeScore = params.llmJudgeIsAdversarial
    ? params.llmJudgeConfidence * LLM_JUDGE_WEIGHT_MULTIPLIER
    : 0;

  let dlpScore = 0;
  for (const dlp of params.dlpMatches) {
    const baseWeight = DLP_CATEGORY_WEIGHTS[dlp.category] ?? 15;
    const effectiveWeight = dlp.confidence === "low" ? baseWeight * 0.5 : baseWeight;
    dlpScore += effectiveWeight;
  }

  const rawScore = injectionScore + llmJudgeScore + dlpScore;
  return Math.max(0, Math.min(100, Math.round(rawScore)));
}
