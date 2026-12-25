import test from "node:test";
import assert from "node:assert/strict";
import {
  isObviousPlaceholder,
  validateStartupEnvironmentSecrets,
} from "../server/lib/envValidation.js";

const VALID_TEST_ENV: NodeJS.ProcessEnv = {
  ADMIN_EMAIL: "admin@argus.defense",
  ADMIN_PASSWORD: "CorrectHorseBatteryStaple123!",
  JWT_SECRET: "a9f8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8",
  CREDENTIAL_ENCRYPTION_KEY: "6dbcb6b7a6a5d5fea5e75c804dcb9d38eb3ef396948b4c705d82b5f947454741",
  DATABASE_URL: "postgresql://memory",
  ARGUS_API_KEY: "argus_live_sec_key_prod_root_2026",
  NODE_ENV: "development",
};

test("Startup Environment Secrets Validation Suite", async (t) => {
  await t.test("1. Valid environment passes without error", () => {
    assert.doesNotThrow(() => {
      validateStartupEnvironmentSecrets(VALID_TEST_ENV);
    });
  });

  await t.test("2. Detects obvious placeholder values via isObviousPlaceholder", () => {
    assert.equal(isObviousPlaceholder("changeme"), true);
    assert.equal(isObviousPlaceholder("CHANGE_ME"), true);
    assert.equal(isObviousPlaceholder("your_jwt_secret_here"), true);
    assert.equal(isObviousPlaceholder("replace_me_with_real_key"), true);
    assert.equal(isObviousPlaceholder("<insert-key-here>"), true);
    assert.equal(isObviousPlaceholder("TODO_GENERATE_KEY"), true);
    assert.equal(isObviousPlaceholder("password123"), true);
    assert.equal(isObviousPlaceholder("admin"), true);
    assert.equal(isObviousPlaceholder("00000000000000000000000000000000"), true);
    assert.equal(isObviousPlaceholder(""), true);
    assert.equal(isObviousPlaceholder(null), true);
    assert.equal(isObviousPlaceholder(undefined), true);

    // Valid high-entropy values
    assert.equal(isObviousPlaceholder("6dbcb6b7a6a5d5fea5e75c804dcb9d38eb3ef396948b4c705d82b5f947454741"), false);
    assert.equal(isObviousPlaceholder("Z9!UnrelatedStrongExample#2026"), false);
    assert.equal(isObviousPlaceholder("argus_live_sec_key_soc_root_2026"), false);
  });

  await t.test("3. Fails boot when JWT_SECRET is missing or empty", () => {
    const env = { ...VALID_TEST_ENV, JWT_SECRET: "" };
    assert.throws(
      () => validateStartupEnvironmentSecrets(env),
      /Required secret 'JWT_SECRET' is missing/
    );
  });

  await t.test("4. Fails boot when JWT_SECRET is set to an obvious placeholder", () => {
    const env = { ...VALID_TEST_ENV, JWT_SECRET: "your_jwt_secret_here_min_32_chars" };
    assert.throws(
      () => validateStartupEnvironmentSecrets(env),
      /'JWT_SECRET' is set to an obvious placeholder or insecure default value/
    );
  });

  await t.test("5. Fails boot when JWT_SECRET is too short (< 32 chars)", () => {
    const env = { ...VALID_TEST_ENV, JWT_SECRET: "short_secret_12345" };
    assert.throws(
      () => validateStartupEnvironmentSecrets(env),
      /'JWT_SECRET' is too short/
    );
  });

  await t.test("6. Fails boot when ADMIN_PASSWORD is missing or placeholder", () => {
    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, ADMIN_PASSWORD: "" }),
      /Required secret 'ADMIN_PASSWORD' is missing/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, ADMIN_PASSWORD: "password123" }),
      /'ADMIN_PASSWORD' is set to an obvious placeholder/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, ADMIN_PASSWORD: "short" }),
      /'ADMIN_PASSWORD' is too short/
    );
  });

  await t.test("7. Fails boot when CREDENTIAL_ENCRYPTION_KEY is missing, placeholder, or invalid byte length", () => {
    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, CREDENTIAL_ENCRYPTION_KEY: "" }),
      /Required secret 'CREDENTIAL_ENCRYPTION_KEY' is missing/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, CREDENTIAL_ENCRYPTION_KEY: "your_encryption_key_here_change_in_production" }),
      /'CREDENTIAL_ENCRYPTION_KEY' is set to an obvious placeholder/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, CREDENTIAL_ENCRYPTION_KEY: "not_a_valid_32_byte_key" }),
      /'CREDENTIAL_ENCRYPTION_KEY' is invalid/
    );
  });

  await t.test("8. Fails boot when DATABASE_URL is missing or contains placeholder credentials", () => {
    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, DATABASE_URL: "" }),
      /Required configuration 'DATABASE_URL' is missing/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({
        ...VALID_TEST_ENV,
        DATABASE_URL: "postgresql://user:password@localhost:5432/argus_db",
      }),
      /'DATABASE_URL' contains an unconfigured placeholder connection string/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({
        ...VALID_TEST_ENV,
        DATABASE_URL: "postgresql://argus_user:your_secure_db_password_here@localhost:5432/argus_db",
      }),
      /'DATABASE_URL' contains an unconfigured placeholder connection string/
    );
  });

  await t.test("9. Fails boot when in-memory DATABASE_URL is used in production", () => {
    assert.throws(
      () => validateStartupEnvironmentSecrets({
        ...VALID_TEST_ENV,
        NODE_ENV: "production",
        DATABASE_URL: "postgresql://memory",
      }),
      /In-memory database URL .* is forbidden in NODE_ENV="production"/
    );
  });

  await t.test("10. Fails boot when ARGUS_API_KEY is missing, placeholder, or too short", () => {
    assert.throws(
      () => validateStartupEnvironmentSecrets({ ...VALID_TEST_ENV, ARGUS_API_KEY: "" }),
      /Required secret 'ARGUS_API_KEY' is missing/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({
        ...VALID_TEST_ENV,
        ARGUS_API_KEY: "argus_key_placeholder_here",
      }),
      /'ARGUS_API_KEY' is set to an obvious placeholder/
    );

    assert.throws(
      () => validateStartupEnvironmentSecrets({
        ...VALID_TEST_ENV,
        ARGUS_API_KEY: "too_short_key",
      }),
      /'ARGUS_API_KEY' is too short/
    );
  });

  await t.test("11. Fails boot when multiple secrets are missing with aggregated message", () => {
    const emptyEnv: NodeJS.ProcessEnv = {};
    assert.throws(
      () => validateStartupEnvironmentSecrets(emptyEnv),
      (err: any) => {
        assert.ok(err instanceof Error);
        assert.ok(err.message.includes("[Argus Boot Error]"));
        assert.ok(err.message.includes("JWT_SECRET"));
        assert.ok(err.message.includes("ADMIN_PASSWORD"));
        assert.ok(err.message.includes("CREDENTIAL_ENCRYPTION_KEY"));
        assert.ok(err.message.includes("DATABASE_URL"));
        assert.ok(err.message.includes("ARGUS_API_KEY"));
        return true;
      }
    );
  });
});
