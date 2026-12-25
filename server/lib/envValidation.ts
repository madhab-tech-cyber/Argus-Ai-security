import { validateAndDeriveKey } from "./crypto.js";

/**
 * Known placeholder words and prefixes that indicate an unconfigured or default secret.
 */
const KNOWN_PLACEHOLDER_KEYWORDS = new Set([
  "changeme",
  "change_me",
  "change-me",
  "change.me",
  "placeholder",
  "your_placeholder",
  "example",
  "example_secret",
  "example_password",
  "example_key",
  "sample",
  "dummy",
  "test",
  "testing",
  "secret",
  "mysecret",
  "password",
  "admin",
  "root",
  "toor",
  "123456",
  "12345678",
  "123456789",
  "admin123",
  "password123",
  "qwerty",
  "letmein",
  "default",
  "default_secret",
  "undefined",
  "null",
]);

/**
 * Substrings that indicate an example/template string rather than a true secret.
 */
const PLACEHOLDER_SUBSTRINGS = [
  "changeme",
  "change_me",
  "change-me",
  "placeholder",
  "replace_me",
  "replace-me",
  "your_secret",
  "your_key",
  "your_password",
  "your_jwt",
  "your_db",
  "your_database",
  "your_secure",
  "insert_",
  "_here",
  "min_32_chars",
  "min_12_chars",
  "min_16_chars",
];

/**
 * Checks if a string contains obvious placeholder tokens, template keywords,
 * or degenerate repeating characters that must not be used as production secrets.
 */
export function isObviousPlaceholder(value?: string | null): boolean {
  if (!value) return true;
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;

  const lower = trimmed.toLowerCase();

  // 1. Direct keyword match
  if (KNOWN_PLACEHOLDER_KEYWORDS.has(lower)) {
    return true;
  }

  // 2. Substring matching for template markers
  for (const sub of PLACEHOLDER_SUBSTRINGS) {
    if (lower.includes(sub)) {
      return true;
    }
  }

  // 3. Template angle-bracket or todo prefixes: e.g. <jwt-secret>, TODO_KEY
  if ((lower.startsWith("<") && lower.endsWith(">")) || lower.startsWith("todo")) {
    return true;
  }

  // 4. Repeated identical characters (e.g. "00000000000000000000000000000000", "xxxxxxxxxxxx")
  if (/^(.)\1+$/.test(trimmed) && trimmed.length >= 8) {
    return true;
  }

  // 5. Trivial consecutive or hex sequences
  if (
    trimmed === "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" ||
    trimmed === "1234567890123456789012345678901234567890123456789012345678901234" ||
    trimmed === "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl"
  ) {
    return true;
  }

  return false;
}

/**
 * Helper to identify placeholder database connection strings.
 */
function isPlaceholderDatabaseUrl(url: string): boolean {
  const lower = url.toLowerCase().trim();
  if (isObviousPlaceholder(url)) return true;

  if (
    lower.includes("user:password@") ||
    lower.includes("username:password@") ||
    lower.includes("your_user") ||
    lower.includes("your_secure_db_password") ||
    lower.includes("your-db") ||
    lower.includes("example.com") ||
    lower.includes("@hostname:") ||
    lower.includes("@host:")
  ) {
    return true;
  }

  return false;
}

/**
 * Checks whether a database URL points to an ephemeral in-memory database.
 */
function isMemoryDatabaseUrl(url: string): boolean {
  const trimmed = url.trim();
  return (
    trimmed === "memory" ||
    trimmed === "postgresql://memory" ||
    trimmed === "postgres://memory" ||
    trimmed.includes("://memory")
  );
}

/**
 * Validates all required environment secrets at server startup.
 * Throws a descriptive Error at boot if any required secret
 * (JWT_SECRET, ADMIN_PASSWORD, CREDENTIAL_ENCRYPTION_KEY, DATABASE_URL, ARGUS_API_KEY, ADMIN_EMAIL)
 * is missing or set to an obvious placeholder/example value.
 *
 * This guarantees the application refuses to start with unsafe defaults.
 */
export function validateStartupEnvironmentSecrets(env: NodeJS.ProcessEnv = process.env): void {
  const errors: string[] = [];

  // ---------------------------------------------------------------------------
  // 1. JWT_SECRET / ARGUS_SESSION_SECRET
  // ---------------------------------------------------------------------------
  const jwtSecret = (env.JWT_SECRET || env.ARGUS_SESSION_SECRET || "").trim();
  if (!jwtSecret) {
    errors.push(
      "Required secret 'JWT_SECRET' is missing. Please configure a unique, high-entropy signing secret of at least 32 characters in your environment (generate via: openssl rand -hex 32)."
    );
  } else if (isObviousPlaceholder(jwtSecret)) {
    errors.push(
      "'JWT_SECRET' is set to an obvious placeholder or insecure default value. The configured value is intentionally not logged. You must configure a secure, unique signing secret before starting the server."
    );
  } else if (jwtSecret.length < 32) {
    errors.push(
      `'JWT_SECRET' is too short (${jwtSecret.length} characters). A minimum of 32 characters (256 bits) is required for secure HMAC-SHA256 token signing.`
    );
  }

  // ---------------------------------------------------------------------------
  // 2. ADMIN_PASSWORD
  // ---------------------------------------------------------------------------
  const adminPassword = (env.ADMIN_PASSWORD || "").trim();
  if (!adminPassword) {
    errors.push(
      "Required secret 'ADMIN_PASSWORD' is missing. An initial administrative password is required to bootstrap platform access."
    );
  } else if (isObviousPlaceholder(adminPassword)) {
    errors.push(
      "'ADMIN_PASSWORD' is set to an obvious placeholder or insecure default. Configure a strong password of at least 12 characters."
    );
  } else if (adminPassword.length < 12) {
    errors.push(
      `'ADMIN_PASSWORD' is too short (${adminPassword.length} characters). A minimum of 12 characters is required for administrator credentials.`
    );
  }

  // ---------------------------------------------------------------------------
  // 3. CREDENTIAL_ENCRYPTION_KEY
  // ---------------------------------------------------------------------------
  const encryptionKey = (env.CREDENTIAL_ENCRYPTION_KEY || "").trim();
  if (!encryptionKey) {
    errors.push(
      "Required secret 'CREDENTIAL_ENCRYPTION_KEY' is missing. A 32-byte key is required for AES-256-GCM target credential envelope encryption at rest (generate via: openssl rand -hex 32)."
    );
  } else if (isObviousPlaceholder(encryptionKey)) {
    errors.push(
      `'CREDENTIAL_ENCRYPTION_KEY' is set to an obvious placeholder or insecure example value. You must generate a unique 32-byte key (generate via: openssl rand -hex 32).`
    );
  } else {
    try {
      validateAndDeriveKey(encryptionKey);
    } catch (err: any) {
      errors.push(`'CREDENTIAL_ENCRYPTION_KEY' is invalid: ${err?.message || "must represent a valid 32-byte key"}.`);
    }
  }

  // ---------------------------------------------------------------------------
  // 4. DATABASE_URL
  // ---------------------------------------------------------------------------
  const databaseUrl = (env.DATABASE_URL || "").trim();
  const nodeEnv = (env.NODE_ENV || "development").toLowerCase();
  if (!databaseUrl) {
    errors.push(
      "Required configuration 'DATABASE_URL' is missing. Configure a PostgreSQL connection string (or 'postgresql://memory' for local development)."
    );
  } else if (isPlaceholderDatabaseUrl(databaseUrl)) {
    errors.push(
      "'DATABASE_URL' contains an unconfigured placeholder connection string. Configure your real PostgreSQL connection URL."
    );
  } else if (nodeEnv !== "development" && isMemoryDatabaseUrl(databaseUrl)) {
    errors.push(
      `In-memory database URL (value redacted) is forbidden in NODE_ENV="${nodeEnv}". A persistent PostgreSQL database connection is required in non-development environments.`
    );
  }

  // ---------------------------------------------------------------------------
  // 5. ARGUS_API_KEY
  // ---------------------------------------------------------------------------
  const apiKey = (env.ARGUS_API_KEY || "").trim();
  if (!apiKey) {
    errors.push(
      "Required secret 'ARGUS_API_KEY' is missing. A service-to-service API key is required to authenticate gateway and administrative calls."
    );
  } else if (isObviousPlaceholder(apiKey)) {
    errors.push(
      "'ARGUS_API_KEY' is set to an obvious placeholder or insecure default. Configure a unique API key of at least 16 characters."
    );
  } else if (apiKey.length < 16) {
    errors.push(
      `'ARGUS_API_KEY' is too short (${apiKey.length} characters). A minimum of 16 characters is required for service-to-service authorization.`
    );
  }

  // ---------------------------------------------------------------------------
  // 6. ADMIN_EMAIL
  // ---------------------------------------------------------------------------
  const adminEmail = (env.ADMIN_EMAIL || "").trim();
  if (!adminEmail) {
    errors.push("Required configuration 'ADMIN_EMAIL' is missing.");
  } else if (isObviousPlaceholder(adminEmail) || adminEmail.toLowerCase().includes("@example.com") || !adminEmail.includes("@")) {
    errors.push("'ADMIN_EMAIL' is set to a placeholder or invalid email address.");
  }

  // If any validation failed, halt boot immediately with clear error
  if (errors.length > 0) {
    const formattedErrorList = errors.map((e, idx) => `  ${idx + 1}. ${e}`).join("\n");
    throw new Error(
      `[Argus Boot Error] Server startup aborted due to unsafe or missing environment secrets:\n${formattedErrorList}\n\nPlease check your .env file or review .env.example for guidance.`
    );
  }
}
