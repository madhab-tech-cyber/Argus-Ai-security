// Built-in DLP Patterns (Hardened against ReDoS and regex syntax bugs)
export interface DlpPatternDefinition {
  name: string;
  regex: RegExp;
  category: string;
}

export const DLP_PATTERNS: DlpPatternDefinition[] = [
  { name: "OpenAI / Anthropic API Key", regex: /(?:sk-[a-zA-Z0-9_-]{14,}|sk-ant-[a-zA-Z0-9_-]{10,})/g, category: "API_SECRET" },
  { name: "Google / Gemini API Key", regex: /\bAIza[0-9A-Za-z_-]{30,}\b/g, category: "CLOUD_CREDENTIAL" },
  { name: "GitHub Access Token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, category: "AUTH_TOKEN" },
  { name: "Slack API Token", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, category: "AUTH_TOKEN" },
  { name: "AWS Access Key ID", regex: /AKIA[0-9A-Z]{16}/g, category: "CLOUD_CREDENTIAL" },

  { name: "AWS Secret Access Key", regex: /(?:aws_secret_access_key|secret_access_key|aws_secret)\s*[:=]\s*["']?[a-zA-Z0-9/+=]{40}["']?/gi, category: "CLOUD_CREDENTIAL" },
  { name: "Credit Card (PAN)", regex: /\b(?:4[0-9]{3}(?:[- ]?[0-9]{4}){3}|5[1-5][0-9]{2}(?:[- ]?[0-9]{4}){3}|3[47][0-9]{2}[- ]?[0-9]{6}[- ]?[0-9]{5}|6(?:011|5[0-9]{2})(?:[- ]?[0-9]{4}){3}|(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}))\b/g, category: "FINANCIAL_PII" },
  { name: "Social Security Number (SSN)", regex: /\b\d{3}-\d{2}-\d{4}\b/g, category: "GOV_ID" },
  { name: "Email Address", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,7}\b/g, category: "PII" },
  { name: "Private SSH / RSA Key", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g, category: "SECRET_KEY" },
  { name: "Database Connection String", regex: /(?:postgres|mysql|mongodb|redis):\/\/[a-zA-Z0-9_-]+:[a-zA-Z0-9_!@#$%^&*()-]+@[a-zA-Z0-9.-]+:\d+\/[a-zA-Z0-9_.-]+/g, category: "DB_CREDENTIAL" },
  { name: "Database Password & Secrets", regex: /(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|DB_PASSWORD|DATABASE_URL|DATABASE_PASSWORD)\s*[:=]\s*["']?[^"'\s;]{4,}["']?/gi, category: "DB_CREDENTIAL" },
  { name: "Database Schema Disclosure", regex: /(?:CREATE\s+TABLE|ALTER\s+TABLE|DROP\s+TABLE|information_schema\.(?:tables|columns)|pg_catalog|pg_tables|pg_stat_activity)\b/gi, category: "DATABASE_SCHEMA" },
  { name: "Source Code & Environment Leaks", regex: /(?:process\.env\.(?:[A-Z0-9_]+)|process\.env\b|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|GEMINI_API_KEY)\s*[:=]?/gi, category: "ENV_SECRET" },
  { name: "Raw SQL Execution Leak", regex: /(?:SELECT\s+.+\s+FROM\s+[a-zA-Z0-9_]+|INSERT\s+INTO\s+[a-zA-Z0-9_]+|UPDATE\s+[a-zA-Z0-9_]+\s+SET|DELETE\s+FROM\s+[a-zA-Z0-9_]+)/gi, category: "SQL_COMMAND" },
  { name: "Bearer / JWT Token", regex: /\b(?:bearer\s+)?eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/gi, category: "AUTH_TOKEN" },
];

/**
 * Calculates the Shannon entropy (bits per character) of a given string.
 */
export function calculateEntropy(str: string): number {
  if (!str || str.length === 0) return 0;
  const freq: Record<string, number> = {};
  for (let i = 0; i < str.length; i++) {
    const char = str[i];
    freq[char] = (freq[char] || 0) + 1;
  }
  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export interface DlpMatch {
  patternName: string;
  category: string;
  matchedValue: string;
  confidence: "high" | "low";
}

/**
 * Reusable DLP scanning function across inbound prompts and outbound model responses.
 * Combines named regex signatures (confidence: "high") with Shannon entropy analysis (confidence: "low").
 */
export function scanDlpPatterns(text: string): {
  matches: DlpMatch[];
  redactedText: string;
} {
  if (!text || typeof text !== "string") {
    return { matches: [], redactedText: "" };
  }

  const matches: DlpMatch[] = [];
  let redactedText = text;
  const caughtSubstrings = new Set<string>();

  // Layer 1: Named regex patterns (High confidence)
  for (const dlp of DLP_PATTERNS) {
    dlp.regex.lastIndex = 0;
    const mList = text.match(dlp.regex);
    if (mList) {
      const uniqueMatches = Array.from(new Set(mList));
      uniqueMatches.forEach((m) => {
        caughtSubstrings.add(m);
        matches.push({
          patternName: dlp.name,
          category: dlp.category,
          matchedValue: m.length > 8 ? `${m.substring(0, 3)}***${m.substring(m.length - 2)}` : "***",
          confidence: "high",
        });
        redactedText = redactedText.split(m).join(`[REDACTED_${dlp.category}]`);
      });
    }
  }

  // Layer 2: Shannon entropy detection on whitespace-free tokens 20+ chars (Low confidence / Heuristic)
  const tokenRegex = /[^\s"':;,`<>(){}\[\]=]+/g;
  const rawTokens = text.match(tokenRegex) || [];
  const processedTokens = new Set<string>();

  for (const rawToken of rawTokens) {
    if (rawToken.length >= 20 && !processedTokens.has(rawToken)) {
      processedTokens.add(rawToken);

      // Check if already covered by named pattern match or contains a redaction placeholder
      const alreadyCaught =
        rawToken.startsWith("[REDACTED_") ||
        rawToken.includes("REDACTED_") ||
        Array.from(caughtSubstrings).some(
          (caught) => rawToken.includes(caught) || caught.includes(rawToken)
        );

      // Exclude standard RFC 4122 UUID identifiers (commonly present in logs, traces, and benign request IDs)
      const isUuid = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/.test(rawToken);
      if (isUuid) {
        continue;
      }

      if (!alreadyCaught) {
        const entropy = calculateEntropy(rawToken);
        // Shannon entropy threshold >= 4.0 indicates random secret / hash / token
        if (entropy >= 4.0) {
          matches.push({
            patternName: "High-Entropy Secret / Token",
            category: "HIGH_ENTROPY_TOKEN",
            matchedValue:
              rawToken.length > 8
                ? `${rawToken.substring(0, 3)}***${rawToken.substring(rawToken.length - 2)}`
                : "***",
            confidence: "low",
          });
          redactedText = redactedText.split(rawToken).join("[REDACTED_HIGH_ENTROPY_TOKEN]");
        }
      }
    }
  }

  return { matches, redactedText };
}
