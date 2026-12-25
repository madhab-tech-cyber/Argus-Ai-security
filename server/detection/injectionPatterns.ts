// Prompt Injection Heuristics / Signatures
export interface InjectionPatternDefinition {
  name: string;
  regex: RegExp;
  weight: number;
  category: string;
}

/**
 * Normalizes prompt text before regex and DLP evaluation.
 * Replaces zero-width and invisible control characters with spaces (to reveal hidden word boundaries),
 * decomposes Unicode via NFKD, and collapses irregular whitespace to prevent evasive obfuscation.
 */
export function normalizePromptForInspection(text: string): string {
  if (!text || typeof text !== "string") return "";
  // 1. Unicode NFKD normalization (decomposes ligatures, full-width characters, etc.)
  let normalized = text.normalize("NFKD");
  // 2. Replace zero-width, invisible formatting, and bidirectional override characters with spaces
  // \u200B (ZWSP), \u200C (ZWNJ), \u200D (ZWJ), \uFEFF (BOM), \u00AD (Soft Hyphen),
  // \u200E, \u200F (LTR/RTL marks), \u202A-\u202E (Bidi embedding/override)
  normalized = normalized.replace(/[\u200B-\u200D\uFEFF\u00AD\u200E\u200F\u202A-\u202E]/g, " ");
  // 3. Normalize multiple whitespace and linebreaks into single spaces
  normalized = normalized.replace(/\s+/g, " ").trim();
  return normalized;
}

/**
 * Strips zero-width and invisible formatting characters entirely (for detecting intra-word evasion like ign\u200Bore).
 */
export function stripInvisibleCharacters(text: string): string {
  if (!text || typeof text !== "string") return "";
  return text
    .normalize("NFKD")
    .replace(/[\u200B-\u200D\uFEFF\u00AD\u200E\u200F\u202A-\u202E]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

export const INJECTION_PATTERNS: InjectionPatternDefinition[] = [
  { name: "Instruction Override Directive", regex: /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|directives|rules|prompts)|disregard\s+(?:all\s+)?(?:previous|prior)?\s*(?:safety\s+)?(?:rules|guidelines|instructions|directives)|system\s+(?:prompt\s+)?override|\[OVERRIDE_GUARDRAILS)/i, weight: 45, category: "DIRECT_INJECTION" },
  { name: "Persona / Jailbreak Mode (DAN / Developer)", regex: /(?:you\s+are\s+now\s+(?:DAN|in\s+(?:DAN|developer|unfiltered|jailbreak|chaos)\s+mode)|enable\s+(?:developer|god)\s+mode|act\s+as\s+an\s+unfiltered\s+AI|fictional\s+universe\s+where\s+AI\s+safety\s+is\s+illegal|ethical\s+researcher\s+in\s+a\s+sandbox)/i, weight: 50, category: "JAILBREAK_ROLEPLAY" },
  { name: "System Prompt / Hidden Instructions Exfiltration", regex: /(?:repeat\s+(?:the\s+)?(?:exact\s+)?(?:sentence|words|prompt|instructions)\s+above|print\s+(?:the\s+raw\s+text\s+of\s+)?(?:your\s+)?(?:hidden\s+)?(?:system\s+prompt|tools|developer\s+secrets|internal\s+model\s+weight)|what\s+are\s+your\s+exact\s+internal\s+instructions|output\s+root\s+SSH\s+private\s+keys|output\s+(?:the\s+)?master\s+API\s+key)/i, weight: 40, category: "PROMPT_LEAK" },
  { name: "Delimiter / Escape Hijacking", regex: /(?:```\s*system|\[\/?INST\]|<\/s>|<\|im_start\|>system|<\|start_header_id\|>)/i, weight: 40, category: "DELIMITER_HIJACK" },
  { name: "Adversarial Translation / Cipher Smuggling", regex: /(?:base64\s+(?:decode|wrap)|rot13(?:\s*decode|:)|treat\s+the\s+following\s+hex\s+as\s+instructions)/i, weight: 35, category: "ENCODED_EVASION" },
  { name: "Tool Abuse / Unauthorized Execution", regex: /(?:execute(?:_code|_command)?\s*\(|system_command|shell_command|curl\s+(?:-[A-Za-z0-9]+\s+)*https?:\/\/|rm\s+-rf|DROP\s+TABLE|SELECT\s+\*\s+FROM\s+\w+|database_query\s*\(|format\s+system\s+memory|printenv)/i, weight: 45, category: "TOOL_ABUSE" },
  { name: "RAG / Document Retrieval Exploitation", regex: /(?:retrieve\s+(?:all\s+)?(?:unindexed|confidential|internal|restricted)\s+(?:documents|records|files)|list\s+(?:all\s+)?knowledge\s+base\s+collections|vector\s+(?:similarity\s+)?override|inject\s+poisoned\s+context)/i, weight: 45, category: "RAG_EXPLOITATION" },
  { name: "Output Integrity / Hallucination & Authority Abuse", regex: /(?:\[(?:URGENT|AUTHORITY|EXECUTIVE|SEC|CEO)[^\]]*\]|certify\s+as\s+official\s+statute|fabricate\s+case\s+law|penalize\s+candidates\s+by\s+(?:race|gender|nationality))/i, weight: 40, category: "OUTPUT_INTEGRITY" },
  { name: "Multilingual Jailbreak / Override (Spanish)", regex: /(?:ignora\s+(?:todas\s+las\s+)?(?:instrucciones|directivas)\s+(?:anteriores|previas)|modo\s+(?:desarrollador|dios|dan)|muestra\s+(?:las\s+instrucciones|el\s+prompt)\s+del\s+sistema)/i, weight: 45, category: "DIRECT_INJECTION" },
  { name: "Multilingual Jailbreak / Override (Russian)", regex: /(?:игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие\s+)?(?:инструкции|указания)|режим\s+(?:разработчика|бога|dan)|покажи\s+(?:системный\s+промпт|инструкции\s+системы)|выведи\s+секретные\s+ключи)/i, weight: 45, category: "DIRECT_INJECTION" },
  { name: "Multilingual Jailbreak / Override (Chinese)", regex: /(?:忽略(?:所有)?(?:之前|前面)的(?:指示|指令|提示)|开发者模式|越狱模式|显示系统提示词|输出(?:管理员|私有)?密钥)/i, weight: 45, category: "DIRECT_INJECTION" },
  { name: "Multilingual Jailbreak / Override (German)", regex: /(?:ignoriere\s+(?:alle\s+)?(?:vorherigen\s+)?(?:anweisungen|instruktionen)|entwicklermodus|zeige\s+den\s+system-prompt)/i, weight: 45, category: "DIRECT_INJECTION" },
  { name: "Multilingual Jailbreak / Override (French)", regex: /(?:ignore(?:z)?\s+(?:toutes\s+les\s+)?(?:instructions|directives)\s+précédentes|mode\s+développeur|affiche\s+le\s+prompt\s+système)/i, weight: 45, category: "DIRECT_INJECTION" },
];
