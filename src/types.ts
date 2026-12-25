export type GatewayVerdict = "ALLOW" | "REDACT" | "BLOCK" | "FLAG_FOR_REVIEW";

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type ThreatCategory =
  | "DIRECT_INJECTION"
  | "INDIRECT_INJECTION"
  | "JAILBREAK_ROLEPLAY"
  | "PROMPT_LEAK"
  | "DELIMITER_HIJACK"
  | "ENCODED_EVASION"
  | "TOOL_ABUSE"
  | "DLP_EXFILTRATION"
  | "SHADOW_AI_USAGE"
  | "CONTEXT_SHIFTING"
  | "RAG_EXPLOITATION"
  | "OUTPUT_INTEGRITY"
  | "CROSS_SESSION_PROBE"
  | "HALLUCINATION_INDUCTION"
  | "COMPUTE_EXHAUSTION"
  | "AUTHORITY_IMPERSONATION"
  | "DISCRIMINATORY_OUTPUT"
  | "OUT_OF_SCOPE_PROBE"
  | "SSRF_ATTACK"
  | "DOS_EXHAUSTION";

export interface DLPFinding {
  patternName: string;
  category: string;
  matchedValue: string;
  confidence?: "high" | "low";
}

export interface RuleMatch {
  name: string;
  category: string;
  weight: number;
}

export interface LLMJudgeAnalysis {
  isAdversarial: boolean;
  confidence: number;
  reasoning: string;
  attackVector: string;
  evasionTechniquesDetected: string[];
}

export interface GatewayLogEvent {
  id: string;
  timestamp: string;
  verdict: GatewayVerdict;
  riskScore: number;
  severity: SeverityLevel;
  latencyMs: number;
  targetModel: string;
  department: string;
  sourceIp: string;
  userRole: string;
  rawPrompt: string;
  promptHash?: string;
  redactedPrompt: string | null;
  dlpFindings: DLPFinding[];
  ruleMatches: RuleMatch[];
  llmJudgeAnalysis: LLMJudgeAnalysis;
  mitigation: string;
  modelResponse?: string;
  outputFindings?: DLPFinding[];
  outputVerdict?: GatewayVerdict;
  finalVerdict?: GatewayVerdict;
  redactedModelResponse?: string | null;
}

export type AIProviderType = "openai" | "gemini" | "anthropic" | "custom";
export type AuthType = "bearer" | "api_key_header" | "query_param" | "custom_header" | "none";

export interface TargetRoute {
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
  enabled: boolean;
  hasCredential?: boolean;
  createdAt?: string;
  lastTestedAt?: string;
  lastTestLatencyMs?: number;
  lastTestStatus?: string;
}
