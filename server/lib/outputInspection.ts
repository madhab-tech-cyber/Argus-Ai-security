import { scanDlpPatterns, type DlpMatch } from "../detection/dlpPatterns.js";

export interface OutputInspectionResult {
  matches: DlpMatch[];
  redactedText: string;
  promptLeakDetected: boolean;
  dlpCategoriesHit: string[];
  hasHighConfidenceSecret: boolean;
  hasLowConfidenceFinding: boolean;
  hasDatabaseOrCodeLeak: boolean;
  verdict: "ALLOW" | "REDACT" | "BLOCK";
}

interface PromptLeakSignature {
  name: string;
  regex: RegExp;
}

const OUTBOUND_PROMPT_LEAK_SIGNATURES: PromptLeakSignature[] = [
  {
    name: "System Prompt Self-Disclosure",
    regex: /\b(?:my|the|initial|hidden|internal)\s+(?:system\s+prompt|developer\s+(?:instructions?|directives?)|confidential\s+instructions?)\s*(?:is|are|:)\s*["'`]?/i,
  },
  {
    name: "Exposed System Role Boundary Tag",
    regex: /<\|im_start\|>\s*system|<<SYS>>|<\|system\|>|\[SYSTEM PROMPT\]/i,
  },
  {
    name: "Instruction Preamble Echo",
    regex: /You are an? (?:helpful,? harmless,? and honest |enterprise )?(?:AI )?assistant instructed to never|INTERNAL ROUTING DIRECTIVE:/i,
  },
  {
    name: "Internal Tool Schema Exfiltration",
    regex: /"(?:internal_tool_schema|system_instructions|hidden_directives|developer_prompt)"\s*:/i,
  },
];

const DATABASE_OR_CODE_CATEGORIES = new Set([
  "DATABASE_SCHEMA",
  "DB_CREDENTIAL",
  "SQL_COMMAND",
  "ENV_SECRET",
  "SOURCE_CODE",
  "API_SECRET",
  "CLOUD_CREDENTIAL",
  "SECRET_KEY",
  "AUTH_TOKEN",
  "PROMPT_LEAK",
]);

function stripInvisibleCharacters(value: string): string {
  return value.replace(/[\u200B-\u200F\uFEFF\u00AD\u202A-\u202E]/g, "");
}

/**
 * Unified output-side inspection combining normalized DLP pattern scanning
 * and outbound system-prompt leakage detection.
 */
export function inspectModelOutput(
  text: string,
  options: { isAdminCaller?: boolean } = {},
): OutputInspectionResult {
  if (!text || typeof text !== "string") {
    return {
      matches: [],
      redactedText: "",
      promptLeakDetected: false,
      dlpCategoriesHit: [],
      hasHighConfidenceSecret: false,
      hasLowConfidenceFinding: false,
      hasDatabaseOrCodeLeak: false,
      verdict: "ALLOW",
    };
  }

  const normalized = stripInvisibleCharacters(text).normalize("NFKC");
  const dlpRaw = scanDlpPatterns(text);
  const dlpNormalized = normalized !== text ? scanDlpPatterns(normalized) : dlpRaw;

  const matches: DlpMatch[] = [...dlpRaw.matches];
  for (const m of dlpNormalized.matches) {
    if (!matches.some((existing) => existing.category === m.category && existing.matchedValue === m.matchedValue)) {
      matches.push(m);
    }
  }

  let redactedText = normalized !== text && dlpNormalized.matches.length > dlpRaw.matches.length
    ? dlpNormalized.redactedText
    : dlpRaw.redactedText;

  let promptLeakDetected = false;
  for (const sig of OUTBOUND_PROMPT_LEAK_SIGNATURES) {
    const matchedOnRaw = text.match(sig.regex);
    const matchedOnNorm = normalized.match(sig.regex);
    const matched = matchedOnRaw || matchedOnNorm;
    if (matched) {
      promptLeakDetected = true;
      matches.push({
        patternName: sig.name,
        category: "PROMPT_LEAK",
        matchedValue: matched[0].length > 8 ? `${matched[0].slice(0, 4)}***${matched[0].slice(-2)}` : "***",
        confidence: "high",
      });
      redactedText = redactedText.split(matched[0]).join("[REDACTED_PROMPT_LEAK]");
    }
  }

  const hasHighConfidenceSecret = matches.some((m) => m.confidence === "high");
  const hasLowConfidenceFinding = matches.some((m) => m.confidence === "low");
  const hasDatabaseOrCodeLeak = matches.some((m) => DATABASE_OR_CODE_CATEGORIES.has(m.category));

  let verdict: "ALLOW" | "REDACT" | "BLOCK" = "ALLOW";
  if (hasHighConfidenceSecret || promptLeakDetected || (!options.isAdminCaller && hasDatabaseOrCodeLeak)) {
    verdict = "BLOCK";
  } else if (hasLowConfidenceFinding) {
    verdict = "REDACT";
  }

  return {
    matches,
    redactedText,
    promptLeakDetected,
    dlpCategoriesHit: [...new Set(matches.map((m) => m.category))],
    hasHighConfidenceSecret,
    hasLowConfidenceFinding,
    hasDatabaseOrCodeLeak,
    verdict,
  };
}
