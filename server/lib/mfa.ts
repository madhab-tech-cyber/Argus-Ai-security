import crypto from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function encodeBase32(input: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of input) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function decodeBase32(value: string): Buffer {
  const normalized = value.toUpperCase().replace(/[\s=-]/g, "");
  if (!normalized || /[^A-Z2-7]/.test(normalized)) throw new Error("Invalid base32 MFA secret.");
  let bits = 0;
  let accumulator = 0;
  const bytes: number[] = [];
  for (const character of normalized) {
    accumulator = (accumulator << 5) | BASE32_ALPHABET.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bytes.push((accumulator >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(): string {
  return encodeBase32(crypto.randomBytes(20));
}

export function generateTotpCode(
  secret: string,
  timeMs = Date.now(),
  digits = 6,
  periodSeconds = 30,
): string {
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) throw new Error("TOTP digits must be between 6 and 8.");
  const counter = Math.floor(timeMs / 1000 / periodSeconds);
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac("sha1", decodeBase32(secret)).update(counterBuffer).digest();
  const offset = digest[digest.length - 1] & 15;
  const binary = (digest.readUInt32BE(offset) & 0x7fffffff) % (10 ** digits);
  return binary.toString().padStart(digits, "0");
}

export function verifyTotpCode(
  secret: string,
  providedCode: string,
  options: { timeMs?: number; window?: number; lastUsedStep?: number | null } = {},
): number | null {
  const normalizedCode = providedCode.replace(/[\s-]/g, "");
  if (!/^\d{6}$/.test(normalizedCode)) return null;
  const timeMs = options.timeMs ?? Date.now();
  const window = Math.max(0, Math.min(2, options.window ?? 1));
  const currentStep = Math.floor(timeMs / 1000 / 30);
  for (let offset = -window; offset <= window; offset++) {
    const step = currentStep + offset;
    if (step < 0 || (options.lastUsedStep !== null && options.lastUsedStep !== undefined && step <= options.lastUsedStep)) continue;
    const expected = Buffer.from(generateTotpCode(secret, step * 30_000), "utf8");
    const provided = Buffer.from(normalizedCode, "utf8");
    if (provided.length === expected.length && crypto.timingSafeEqual(provided, expected)) return step;
  }
  return null;
}

export function normalizeRecoveryCode(value: string): string {
  return value.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

export function hashRecoveryCode(value: string): string {
  return crypto.createHash("sha256").update(normalizeRecoveryCode(value)).digest("hex");
}

export function generateRecoveryCodes(count = 10): string[] {
  return Array.from({ length: count }, () =>
    crypto.randomBytes(8).toString("hex").toUpperCase().match(/.{1,4}/g)!.join("-"),
  );
}
