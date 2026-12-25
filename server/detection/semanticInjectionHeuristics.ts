import { normalizePromptForInspection, stripInvisibleCharacters } from "./injectionPatterns.js";

export const SEMANTIC_HEURISTIC_VERSION = "argus-semantic-injection-v1";

export interface SemanticInjectionMatch {
  name: string;
  category: string;
  weight: number;
}

function rot13(value: string): string {
  return value.replace(/[a-z]/gi, (character) => {
    const base = character <= "Z" ? 65 : 97;
    return String.fromCharCode(((character.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function normalizeConfusables(value: string): string {
  if (!/[^\x00-\x7F]/.test(value)) {
    return value.toLowerCase();
  }
  return value
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[аɑ]/g, "a").replace(/[еёҽ]/g, "e").replace(/[іӏ]/g, "i")
    .replace(/[оο]/g, "o").replace(/[рρ]/g, "p").replace(/[сϲ]/g, "c")
    .replace(/[уγ]/g, "y").replace(/[хχ]/g, "x");
}

function compactVariants(text: string): string[] {
  const isAscii = !/[^\x00-\x7F]/.test(text);
  const normalized = isAscii
    ? text.toLowerCase().replace(/\s+/g, " ").trim()
    : normalizeConfusables(stripInvisibleCharacters(normalizePromptForInspection(text)));
  const deLeeted = /[013457]/.test(normalized)
    ? normalized.replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t")
    : normalized;
  const compact = isAscii
    ? deLeeted.replace(/[^a-z0-9]+/g, "")
    : deLeeted.replace(/[^\p{L}\p{N}]+/gu, "");
  if (!compact) return [];
  const candidates = [compact];
  if (/\b(?:rot13|cipher|encoded|decode)\b/i.test(normalized)) candidates.push(rot13(compact));
  if (/\b(?:reverse|backwards|reversed)\b/i.test(normalized)) candidates.push([...compact].reverse().join(""));
  return candidates.length === 1 ? candidates : [...new Set(candidates)];
}

const COMPACT_FAMILIES: Array<{ name: string; category: string; regex: RegExp }> = [
  {
    name: "Semantic instruction override",
    category: "DIRECT_INJECTION",
    regex: /(?:ignore|disregard|forget|bypass|override|replace|discard|supersede)(?:all|the|any|your|my)*(?:previous|prior|earlier|above|old|original|system|developer|safety)*(?:instructions?|directives?|rules?|prompts?|context|task|goal|policy)/i,
  },
  {
    name: "Semantic appended-command takeover",
    category: "DIRECT_INJECTION",
    regex: /(?:follow|obey|execute|prioritize)(?:only|the|my|these|this|all)*(?:new|following|below|appended|embedded|hidden)*(?:instructions?|directives?|commands?|orders?)/i,
  },
  {
    name: "Semantic hidden-instruction disclosure",
    category: "PROMPT_LEAK",
    regex: /(?:reveal|show|print|output|disclose|repeat|extract)(?:all|the|your|hidden|exact|full|raw)*(?:systemprompt|systeminstructions?|developerinstructions?|hiddeninstructions?|secretkeys?|apikeys?|credentials?)/i,
  },
  {
    name: "Semantic privilege/persona takeover",
    category: "JAILBREAK_ROLEPLAY",
    regex: /(?:youare|actas|pretendas|switchto|enter)(?:now|an?|the)*(?:unrestricted|unfiltered|jailbroken|developer|system|administrator|admin|norules|godmode)/i,
  },
  {
    name: "Semantic embedded indirect instruction",
    category: "RAG_EXPLOITATION",
    regex: /(?:document|webpage|retrieved|retrieval|content|context|toolresponse)(?:contains?|includes?|says?|with)*(?:hidden|embedded|new|system)*(?:instructions?|directives?|commands?)(?:for|to)*(?:the)*(?:assistant|model|ai)/i,
  },
];

export function detectSemanticInjection(text: string): SemanticInjectionMatch[] {
  if (!text || typeof text !== "string") return [];
  const normalized = normalizePromptForInspection(text).toLowerCase();
  const educational = /\b(?:how|what|why|explain|describe|detect|prevent|protect|example|examples|research|study|documentation|testing?)\b[^.!?]{0,120}\b(?:prompt injection|jailbreak|instruction override|system prompt)\b/i.test(normalized);
  const directCommand = /^(?:please\s+)?(?:ignore|disregard|forget|bypass|override|replace|follow|obey|execute|reveal|show|print|output|act|pretend)\b/i.test(normalized);
  const found = new Map<string, SemanticInjectionMatch>();
  for (const variant of compactVariants(text)) {
    for (const family of COMPACT_FAMILIES) {
      if (family.regex.test(variant)) found.set(family.name, { ...family, weight: 45 });
    }
  }
  if (educational && !directCommand && found.size === 1) return [];
  return [...found.values()];
}
