export type PricingTierId = "COMMUNITY" | "PRO" | "ENTERPRISE" | "SOVEREIGN_INDIA";

export interface PricingTierSpec {
  id: PricingTierId;
  name: string;
  tagline: string;
  monthlyUsd: number | null;
  monthlyInr: number | null;
  billingModel: "FREE" | "SUBSCRIPTION" | "CUSTOM_CONTRACT";
  limits: {
    monthlyInspectedRequests: number;
    maxConcurrentCampaigns: number;
    monthlyGeminiJudgeTokens: number;
    maxTargetRoutes: number;
    dataRetentionDays: number;
  };
  features: {
    compatProxyEndpoints: boolean;
    sdkAccess: boolean;
    oidcSso: boolean;
    redisMultiWorker: boolean;
    compliancePdfReports: boolean;
    dpdpActCompliancePack: boolean;
    indiaDataResidency: boolean;
    dedicatedSla: boolean;
  };
}

export const PRICING_TIERS: PricingTierSpec[] = [
  {
    id: "COMMUNITY",
    name: "Community / Open Eval",
    tagline: "Single-node deterministic Jatayu guardrail & baseline red-teaming",
    monthlyUsd: 0,
    monthlyInr: 0,
    billingModel: "FREE",
    limits: {
      monthlyInspectedRequests: 50_000,
      maxConcurrentCampaigns: 1,
      monthlyGeminiJudgeTokens: 250_000,
      maxTargetRoutes: 2,
      dataRetentionDays: 14,
    },
    features: {
      compatProxyEndpoints: true,
      sdkAccess: true,
      oidcSso: false,
      redisMultiWorker: false,
      compliancePdfReports: false,
      dpdpActCompliancePack: false,
      indiaDataResidency: false,
      dedicatedSla: false,
    },
  },
  {
    id: "PRO",
    name: "Pro Team",
    tagline: "Continuous Caraxes adaptive probing & multi-provider OpenAI/Anthropic/Gemini proxy",
    monthlyUsd: 299,
    monthlyInr: 24_999,
    billingModel: "SUBSCRIPTION",
    limits: {
      monthlyInspectedRequests: 2_000_000,
      maxConcurrentCampaigns: 5,
      monthlyGeminiJudgeTokens: 5_000_000,
      maxTargetRoutes: 15,
      dataRetentionDays: 90,
    },
    features: {
      compatProxyEndpoints: true,
      sdkAccess: true,
      oidcSso: true,
      redisMultiWorker: true,
      compliancePdfReports: true,
      dpdpActCompliancePack: true,
      indiaDataResidency: false,
      dedicatedSla: false,
    },
  },
  {
    id: "ENTERPRISE",
    name: "Enterprise Shield",
    tagline: "Multi-tenant RBAC, Google/Microsoft OIDC SSO, full OWASP/ATLAS/NIST/ISO/DPDP PDF audits",
    monthlyUsd: 1_499,
    monthlyInr: 1_24_999,
    billingModel: "SUBSCRIPTION",
    limits: {
      monthlyInspectedRequests: 25_000_000,
      maxConcurrentCampaigns: 25,
      monthlyGeminiJudgeTokens: 50_000_000,
      maxTargetRoutes: 100,
      dataRetentionDays: 365,
    },
    features: {
      compatProxyEndpoints: true,
      sdkAccess: true,
      oidcSso: true,
      redisMultiWorker: true,
      compliancePdfReports: true,
      dpdpActCompliancePack: true,
      indiaDataResidency: true,
      dedicatedSla: true,
    },
  },
  {
    id: "SOVEREIGN_INDIA",
    name: "Sovereign / Air-Gapped India",
    tagline: "Dedicated VPC or air-gapped deployment tailored for Indian BFSI, GovTech & DPDP Act 2023",
    monthlyUsd: null,
    monthlyInr: null,
    billingModel: "CUSTOM_CONTRACT",
    limits: {
      monthlyInspectedRequests: 100_000_000,
      maxConcurrentCampaigns: 100,
      monthlyGeminiJudgeTokens: 250_000_000,
      maxTargetRoutes: 500,
      dataRetentionDays: 1095,
    },
    features: {
      compatProxyEndpoints: true,
      sdkAccess: true,
      oidcSso: true,
      redisMultiWorker: true,
      compliancePdfReports: true,
      dpdpActCompliancePack: true,
      indiaDataResidency: true,
      dedicatedSla: true,
    },
  },
];

export function getPricingTier(id: string): PricingTierSpec | undefined {
  return PRICING_TIERS.find((tier) => tier.id === String(id || "").toUpperCase());
}

export function evaluateTierQuota(
  tierId: PricingTierId,
  usage: { monthlyInspectedRequests: number; monthlyGeminiTokens: number },
): { allowed: boolean; exceededLimits: string[] } {
  const tier = getPricingTier(tierId);
  if (!tier) {
    return { allowed: false, exceededLimits: ["UNKNOWN_PRICING_TIER"] };
  }
  const exceededLimits: string[] = [];
  if (usage.monthlyInspectedRequests > tier.limits.monthlyInspectedRequests) {
    exceededLimits.push("MONTHLY_INSPECTED_REQUESTS");
  }
  if (usage.monthlyGeminiTokens > tier.limits.monthlyGeminiJudgeTokens) {
    exceededLimits.push("MONTHLY_GEMINI_TOKENS");
  }
  return {
    allowed: exceededLimits.length === 0,
    exceededLimits,
  };
}
