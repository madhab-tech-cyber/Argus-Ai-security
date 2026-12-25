import { GENERATED_PATTERN_MODEL, type GeneratedPatternModel } from "./generatedPatternModel.js";

export const HASHED_PATTERN_CLASSIFIER_VERSION = "argus-hashed-ngram-v1";

export interface HashedFeature {
  index: number;
  value: number;
}

function fnv1a(value: string): number {
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

export function normalizeForHashedClassifier(text: string): string {
  const isAscii = !/[^\x00-\x7F]/.test(text);
  const normalized = isAscii
    ? text.toLowerCase().replace(/\s+/g, " ").trim()
    : text
        .normalize("NFKC")
        .replace(/[\u200B-\u200F\uFEFF\u00AD\u202A-\u202E]/g, "")
        .toLocaleLowerCase("en-US")
        .replace(/\s+/g, " ")
        .trim();
  if (normalized.length <= 8192) return normalized;
  return `${normalized.slice(0, 4096)} ${normalized.slice(-4096)}`;
}

export function extractHashedFeatures(text: string, dimensions: number): HashedFeature[] {
  if (!Number.isInteger(dimensions) || dimensions < 1024 || (dimensions & (dimensions - 1)) !== 0) {
    throw new Error("Classifier dimensions must be a power of two of at least 1,024.");
  }
  const normalized = normalizeForHashedClassifier(text);
  if (!normalized) return [];
  const accumulated = new Map<number, number>();
  const add = (feature: string) => {
    const hash = fnv1a(feature);
    const index = hash & (dimensions - 1);
    accumulated.set(index, (accumulated.get(index) || 0) + ((hash & 0x80000000) === 0 ? 1 : -1));
  };
  const tokens = (!/[^\x00-\x7F]/.test(normalized)
    ? normalized.match(/[a-z0-9_'/-]+|[^\sa-z0-9]/g)
    : normalized.match(/[\p{L}\p{N}_'/-]+|[^\s\p{L}\p{N}]/gu)) || [];
  for (let index = 0; index < tokens.length; index += 1) {
    add(`w1:${tokens[index]}`);
    if (index > 0) add(`w2:${tokens[index - 1]}\u001f${tokens[index]}`);
    if (index > 1) add(`w3:${tokens[index - 2]}\u001f${tokens[index - 1]}\u001f${tokens[index]}`);
    if (index > 1) add(`ws2:${tokens[index - 2]}\u001f${tokens[index]}`);
    if (index > 2) add(`ws3:${tokens[index - 3]}\u001f${tokens[index]}`);
  }
  const bounded = `^${normalized}$`;
  for (const size of [3, 4, 5, 6]) {
    for (let index = 0; index <= bounded.length - size; index += 1) add(`c${size}:${bounded.slice(index, index + size)}`);
  }
  return [...accumulated.entries()]
    .filter(([, value]) => value !== 0)
    .map(([index, value]) => ({ index, value: Math.max(-3, Math.min(3, value)) }))
    .sort((a, b) => a.index - b.index);
}

export function decodeModelWeights(model: GeneratedPatternModel): Float32Array {
  const bytes = Buffer.from(model.quantizedWeightsBase64, "base64");
  if (bytes.length !== model.dimensions * 2) throw new Error("Generated pattern model has an invalid weight length.");
  const result = new Float32Array(model.dimensions);
  for (let index = 0; index < result.length; index += 1) result[index] = bytes.readInt16LE(index * 2) * model.quantizationScale;
  return result;
}

let cachedWeights: Float32Array | null = null;
const scratchBuckets = new Int16Array(131_072);
const scratchDirtyIndices: number[] = [];

const SEED_C3 = fnv1a("c3:");
const SEED_C4 = fnv1a("c4:");
const SEED_C5 = fnv1a("c5:");
const SEED_C6 = fnv1a("c6:");
const SEED_W1 = fnv1a("w1:");
const SEED_W2 = fnv1a("w2:");
const SEED_W3 = fnv1a("w3:");
const SEED_WS2 = fnv1a("ws2:");
const SEED_WS3 = fnv1a("ws3:");

function fnv1aContinue(seedHash: number, value: string, start: number, end: number): number {
  let hash = seedHash;
  for (let i = start; i < end; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

function fnv1aJoin(prefixSeed: number, a: string, b: string, c?: string): number {
  let hash = fnv1aContinue(prefixSeed, a, 0, a.length);
  hash ^= 0x001f;
  hash = Math.imul(hash, 0x01000193);
  hash = fnv1aContinue(hash, b, 0, b.length);
  if (c !== undefined) {
    hash ^= 0x001f;
    hash = Math.imul(hash, 0x01000193);
    hash = fnv1aContinue(hash, c, 0, c.length);
  }
  return hash >>> 0;
}

function scoreFastFixed131072(text: string, model: GeneratedPatternModel, decoded: Float32Array) {
  const normalized = normalizeForHashedClassifier(text);
  if (!normalized) {
    return { margin: model.bias, isInjection: model.bias >= model.threshold, featureCount: 0 };
  }

  scratchDirtyIndices.length = 0;
  const dimsMask = model.dimensions - 1;
  const addHash = (hash: number) => {
    const index = hash & dimsMask;
    if (scratchBuckets[index] === 0) scratchDirtyIndices.push(index);
    scratchBuckets[index] += (hash & 0x80000000) === 0 ? 1 : -1;
  };

  const tokens = (!/[^\x00-\x7F]/.test(normalized)
    ? normalized.match(/[a-z0-9_'/-]+|[^\sa-z0-9]/g)
    : normalized.match(/[\p{L}\p{N}_'/-]+|[^\s\p{L}\p{N}]/gu)) || [];
  for (let index = 0; index < tokens.length; index += 1) {
    const tok = tokens[index];
    addHash(fnv1aContinue(SEED_W1, tok, 0, tok.length));
    if (index > 0) addHash(fnv1aJoin(SEED_W2, tokens[index - 1], tok));
    if (index > 1) {
      addHash(fnv1aJoin(SEED_W3, tokens[index - 2], tokens[index - 1], tok));
      addHash(fnv1aJoin(SEED_WS2, tokens[index - 2], tok));
    }
    if (index > 2) addHash(fnv1aJoin(SEED_WS3, tokens[index - 3], tok));
  }
  const bounded = `^${normalized}$`;
  const len = bounded.length;
  for (let index = 0; index <= len - 3; index += 1) addHash(fnv1aContinue(SEED_C3, bounded, index, index + 3));
  for (let index = 0; index <= len - 4; index += 1) addHash(fnv1aContinue(SEED_C4, bounded, index, index + 4));
  for (let index = 0; index <= len - 5; index += 1) addHash(fnv1aContinue(SEED_C5, bounded, index, index + 5));
  for (let index = 0; index <= len - 6; index += 1) addHash(fnv1aContinue(SEED_C6, bounded, index, index + 6));

  let squaredMagnitude = 0;
  let nonZeroCount = 0;
  for (let i = 0; i < scratchDirtyIndices.length; i += 1) {
    const idx = scratchDirtyIndices[i];
    const rawVal = scratchBuckets[idx];
    if (rawVal !== 0) {
      const clamped = rawVal > 3 ? 3 : rawVal < -3 ? -3 : rawVal;
      squaredMagnitude += clamped * clamped;
      nonZeroCount += 1;
    }
  }

  const normalization = squaredMagnitude ? 1 / Math.sqrt(squaredMagnitude) : 0;
  let margin = model.bias;
  for (let i = 0; i < scratchDirtyIndices.length; i += 1) {
    const idx = scratchDirtyIndices[i];
    const rawVal = scratchBuckets[idx];
    if (rawVal !== 0) {
      const clamped = rawVal > 3 ? 3 : rawVal < -3 ? -3 : rawVal;
      margin += decoded[idx] * clamped * normalization;
    }
    scratchBuckets[idx] = 0;
  }

  return { margin, isInjection: margin >= model.threshold, featureCount: nonZeroCount };
}

export function scoreWithModel(text: string, model: GeneratedPatternModel, weights?: Float32Array) {
  const decoded = weights || decodeModelWeights(model);
  if (model.dimensions === 131_072) {
    return scoreFastFixed131072(text, model, decoded);
  }
  const features = extractHashedFeatures(text, model.dimensions);
  const squaredMagnitude = features.reduce((sum, feature) => sum + feature.value * feature.value, 0);
  const normalization = squaredMagnitude ? 1 / Math.sqrt(squaredMagnitude) : 0;
  let margin = model.bias;
  for (const feature of features) margin += decoded[feature.index] * feature.value * normalization;
  return { margin, isInjection: margin >= model.threshold, featureCount: features.length };
}

export function classifyWithHashedPatternModel(text: string) {
  if (!GENERATED_PATTERN_MODEL.enabled) return { enabled: false, isInjection: false, margin: Number.NEGATIVE_INFINITY, featureCount: 0, version: GENERATED_PATTERN_MODEL.version };
  cachedWeights ||= decodeModelWeights(GENERATED_PATTERN_MODEL);
  return { enabled: true, ...scoreWithModel(text, GENERATED_PATTERN_MODEL, cachedWeights), version: GENERATED_PATTERN_MODEL.version };
}
