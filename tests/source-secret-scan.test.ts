import test from "node:test";
import assert from "node:assert/strict";
import { findSecretFindings, scanReleaseSource } from "../scripts/verify-source-secrets.js";

test("source secret scanner detects representative live credential formats without returning values", () => {
  const googleKey = ["AIza", "AbCdEfGhIjKlMnOpQrStUvWxYz012345678"].join("");
  const githubToken = ["github_pat_", "A".repeat(42)].join("");
  const text = [`const provider = "${googleKey}";`, `const token = "${githubToken}";`].join("\n");
  const findings = findSecretFindings("server/example.ts", text);

  assert.deepEqual(findings.map((finding) => finding.detector).sort(), ["github-token", "google-api-key"]);
  assert.deepEqual(findings.map((finding) => finding.line), [1, 2]);
  assert.equal(JSON.stringify(findings).includes(googleKey), false);
  assert.equal(JSON.stringify(findings).includes(githubToken), false);
});

test("source secret scanner ignores documented placeholders and synthetic test markers", () => {
  const placeholder = ["JWT_", "SECRET=\"CHANGE_ME_GENERATED_VALUE\""].join("");
  const syntheticProviderKey = ["sk-proj-", "integration-test-fixture-12345"].join("");
  assert.deepEqual(findSecretFindings(".env.example", placeholder), []);
  assert.deepEqual(findSecretFindings("tests/example.test.ts", syntheticProviderKey), []);
});

test("current allowlisted release source passes the redacting secret scan", () => {
  const result = scanReleaseSource();
  assert.ok(result.filesScanned > 0);
  assert.deepEqual(result.findings, []);
});
