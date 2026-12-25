import crypto from "crypto";

export interface EncryptedCredential {
  v: number;
  ciphertext: string;
  iv: string;
  authTag: string;
}

const CURRENT_KEY_VERSION = 1;

/**
 * Validates and derives a 32-byte Buffer key for AES-256-GCM encryption.
 * Accepts:
 * - 64-character Hex string (32 bytes)
 * - 44-character Base64/Base64URL string (decoding to 32 bytes)
 * - Direct 32-byte string
 * Throws a safe configuration error without exposing secret values if missing or invalid.
 */
export function validateAndDeriveKey(rawKey?: string): Buffer {
  if (!rawKey || !rawKey.trim()) {
    throw new Error("CREDENTIAL_ENCRYPTION_KEY is not configured");
  }

  const trimmed = rawKey.trim();

  // 1. 64-character Hex representation (32 bytes)
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }

  // 2. Base64 or Base64URL representation of 32 bytes (typically 44 chars with padding or 43 without)
  if (/^[A-Za-z0-9+/_-]{43}=?$|^[A-Za-z0-9+/_-]{42}==$/.test(trimmed)) {
    const buf = Buffer.from(trimmed, "base64");
    if (buf.length === 32) {
      return buf;
    }
  }

  // 3. Raw 32-byte UTF-8 string
  const rawBuf = Buffer.from(trimmed, "utf8");
  if (rawBuf.length === 32) {
    return rawBuf;
  }

  throw new Error(
    "CREDENTIAL_ENCRYPTION_KEY is invalid: must be a 32-byte key (Base64-encoded 32 bytes, 64-character hex, or 32-byte string)"
  );
}

/**
 * Validates that CREDENTIAL_ENCRYPTION_KEY is configured in the environment and represents a valid 32-byte key.
 * Throws a configuration error if missing or invalid.
 */
export function validateStartupCrypto(): Buffer {
  const envKey = process.env.CREDENTIAL_ENCRYPTION_KEY;
  return validateAndDeriveKey(envKey);
}

/**
 * Alias for crypto initialization check during server startup or testing.
 */
export const initCredentialCrypto = validateStartupCrypto;

/**
 * Retrieves the 32-byte Buffer key for AES-256-GCM encryption from process.env.CREDENTIAL_ENCRYPTION_KEY.
 * Strictly requires CREDENTIAL_ENCRYPTION_KEY to be set and valid in the environment.
 * There is NO hardcoded or default fallback.
 */
export function getCredentialEncryptionKey(): Buffer {
  return validateStartupCrypto();
}

function encryptWithDerivedKey(plaintext: string, key: Buffer): EncryptedCredential {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  let ciphertext = cipher.update(plaintext, "utf8", "hex");
  ciphertext += cipher.final("hex");
  return {
    v: CURRENT_KEY_VERSION,
    ciphertext,
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
  };
}

function decryptWithDerivedKey(encrypted: EncryptedCredential, key: Buffer): string {
  const version = "v" in encrypted ? encrypted.v : 0;
  if (version !== CURRENT_KEY_VERSION) {
    throw new Error(`Unsupported credential version: ${version}. Current version: ${CURRENT_KEY_VERSION}.`);
  }
  const iv = Buffer.from(encrypted.iv, "hex");
  const authTag = Buffer.from(encrypted.authTag, "hex");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(authTag);
  let plaintext = decipher.update(encrypted.ciphertext, "hex", "utf8");
  plaintext += decipher.final("utf8");
  return plaintext;
}

/** Explicit-key helpers used only by the offline, transactional rotation command. */
export function encryptCredentialWithKey(plaintext: string, rawKey: string): EncryptedCredential {
  const key = validateAndDeriveKey(rawKey);
  try {
    return encryptWithDerivedKey(plaintext, key);
  } finally {
    key.fill(0);
  }
}

export function decryptCredentialWithKey(encrypted: EncryptedCredential, rawKey: string): string {
  const key = validateAndDeriveKey(rawKey);
  try {
    return decryptWithDerivedKey(encrypted, key);
  } finally {
    key.fill(0);
  }
}

/**
 * Encrypts a plaintext secret using AES-256-GCM.
 */
export function encryptCredential(plaintext: string): EncryptedCredential {
  const key = getCredentialEncryptionKey();
  try {
    return encryptWithDerivedKey(plaintext, key);
  } finally {
    key.fill(0);
  }
}

/**
 * Decrypts an encrypted credential using AES-256-GCM and its authentication tag.
 * Supports key rotation via versioned credentials.
 */
export function decryptCredential(encrypted: EncryptedCredential): string {
  const key = getCredentialEncryptionKey();
  try {
    return decryptWithDerivedKey(encrypted, key);
  } finally {
    key.fill(0);
  }
}

/**
 * Checks whether the serialized credential format needs migration. Key rotation
 * is handled separately by the offline rotation command.
 */
export function needsReEncryption(encrypted: EncryptedCredential): boolean {
  const version = "v" in encrypted ? encrypted.v : 0;
  return version !== CURRENT_KEY_VERSION;
}

/**
 * Re-encrypts a plaintext credential with the current key version.
 * Useful for serialized-format migrations using the configured active key.
 */
export function reEncryptCredential(plaintext: string): EncryptedCredential {
  return encryptCredential(plaintext);
}
