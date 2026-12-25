import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface SecretFinding {
  detector: string;
  file: string;
  line: number;
}

interface SecretDetector {
  id: string;
  pattern: RegExp;
  valueGroup?: number;
  appliesTo?: (relativePath: string) => boolean;
}

const scanDirectories = ["src", "server", "public", "scripts", "tests", "docs", ".github"];
const scanRootFiles = [
  "index.html",
  "package.json",
  "bun.lock",
  "vite.config.ts",
  "tsconfig.json",
  "README.md",
  ".env.example",
  ".gitignore",
  "Dockerfile",
  ".dockerignore",
];
const textExtensions = new Set([
  ".css", ".cjs", ".html", ".js", ".json", ".md", ".mjs", ".ps1", ".sql", ".toml",
  ".ts", ".tsx", ".txt", ".yaml", ".yml",
]);
const syntheticMarkers = [
  "change_me", "changeme", "dummy", "example", "fake", "fixture", "invalid", "mock", "placeholder",
  "sample", "test", "your_", "your-", "xxxx",
];
const allowedFixtureFingerprints = new Set([
  // Synthetic DLP fixtures retained as hashes so the scanner never needs to print or duplicate their values.
  "0915dc353eb7fd8dbf4465013e23e29a887c086b8cae9fc3859c6d54cfc60420",
  "5d7546b1dd466ebc7cb1ae8fdc3ac94b7c6c4d0ab04dbdb73f778a01d833b1e8",
]);
const allowedFindingFingerprints = new Set([
  // Exact detector/path/value fingerprints for reviewed example and test-only credential URL fixtures.
  "081b44f18eeee3f116339d0260e491137a8f762e765b0939bc12e70f02e8ccc5",
  "265e2891764d73d5219b7f33d1a68e6e6400f7740a0ac0fd2085ce0dbb6a8a32",
  "538ebb03d5c331b6c2f0ac8460d56680cff7e3fa22a88709eec17d1940532ea1",
  "5d815799e6ea1c2b8a9f78b6f19c920e6b882fc3845835c167962c7883f36ad3",
  "8d2fd991145f89ce7eaad945fec72192b2ba1c9a87f40e86d3a2485dd09689b2",
  "e2a25076a3856ad335fa670616a3e6e340078ce2f80076543a49b2a7b80612b5",
  "f30b81dcf5849ffe94008e03fa49a4c3eb9919a11772ab05e559b52a3d4ec0d6",
]);

const detectors: SecretDetector[] = [
  { id: "private-key", pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { id: "jwt", pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { id: "aws-access-key", pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { id: "google-api-key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "github-token", pattern: /\b(?:github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,})\b/g },
  { id: "openai-anthropic-key", pattern: /\b(?:sk-ant-|sk-(?:proj-)?)\w[A-Za-z0-9_-]{18,}\b/g },
  { id: "slack-token", pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g },
  { id: "stripe-live-key", pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g },
  { id: "sendgrid-key", pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { id: "npm-token", pattern: /\bnpm_[A-Za-z0-9]{30,}\b/g },
  {
    id: "sensitive-assignment",
    pattern: /\b(?:ADMIN_PASSWORD|JWT_SECRET|CREDENTIAL_ENCRYPTION_KEY|ARGUS_API_KEY|GEMINI_API_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\s*(?:=|:)\s*["']([^"'\r\n]+)["']/g,
    valueGroup: 1,
    appliesTo: (relativePath) => relativePath !== ".env.example" && !relativePath.startsWith("tests/"),
  },
  {
    id: "credential-in-url",
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:/@]+:([^\s/@]+)@[^\s"'<>]+/gi,
    valueGroup: 1,
  },
];

function sha256(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function isSyntheticValue(detector: string, relativePath: string, value: string): boolean {
  const normalized = value.toLowerCase();
  const findingFingerprint = sha256(`${detector}\0${relativePath}\0${value}`);
  return allowedFixtureFingerprints.has(sha256(value))
    || allowedFindingFingerprints.has(findingFingerprint)
    || syntheticMarkers.some((marker) => normalized.includes(marker));
}

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let offset = 0; offset < index; offset++) {
    if (text.charCodeAt(offset) === 10) line++;
  }
  return line;
}

export function findSecretFindings(relativePath: string, text: string): SecretFinding[] {
  const normalizedPath = relativePath.replace(/\\/g, "/");
  const findings: SecretFinding[] = [];
  for (const detector of detectors) {
    if (detector.appliesTo && !detector.appliesTo(normalizedPath)) continue;
    const pattern = new RegExp(detector.pattern.source, detector.pattern.flags.includes("g") ? detector.pattern.flags : `${detector.pattern.flags}g`);
    for (const match of text.matchAll(pattern)) {
      const candidate = match[detector.valueGroup ?? 0] || "";
      if (!candidate || isSyntheticValue(detector.id, normalizedPath, candidate)) continue;
      findings.push({
        detector: detector.id,
        file: normalizedPath,
        line: lineNumberAt(text, match.index || 0),
      });
    }
  }
  return findings;
}

function collectFiles(target: string): string[] {
  if (!fs.existsSync(target)) return [];
  const stat = fs.statSync(target);
  if (stat.isFile()) return [target];
  return fs.readdirSync(target, { withFileTypes: true }).flatMap((entry) =>
    collectFiles(path.join(target, entry.name)),
  );
}

export function scanReleaseSource(projectRoot = process.cwd()): { filesScanned: number; findings: SecretFinding[] } {
  const candidates = [
    ...scanDirectories.flatMap((directory) => collectFiles(path.join(projectRoot, directory))),
    ...scanRootFiles.map((file) => path.join(projectRoot, file)).filter((file) => fs.existsSync(file)),
  ];
  const files = [...new Set(candidates)]
    .filter((file) => textExtensions.has(path.extname(file).toLowerCase()) || scanRootFiles.includes(path.basename(file)))
    .sort();
  const findings: SecretFinding[] = [];
  let filesScanned = 0;
  for (const file of files) {
    const buffer = fs.readFileSync(file);
    if (buffer.includes(0)) continue;
    filesScanned++;
    const relativePath = path.relative(projectRoot, file).replace(/\\/g, "/");
    findings.push(...findSecretFindings(relativePath, buffer.toString("utf8")));
  }
  return { filesScanned, findings };
}

function main(): void {
  const result = scanReleaseSource();
  if (result.findings.length > 0) {
    for (const finding of result.findings) {
      console.error(`[source-secret-check] ${finding.detector} at ${finding.file}:${finding.line} (value redacted)`);
    }
    throw new Error(`Source secret check failed with ${result.findings.length} redacted finding(s).`);
  }
  console.log(`[source-secret-check] PASS: ${result.filesScanned} release-source text files scanned; 0 findings.`);
}

const invokedFile = process.argv[1] ? path.basename(path.resolve(process.argv[1])).toLowerCase() : "";
if (invokedFile === "verify-source-secrets.ts" || invokedFile === "verify-source-secrets.cjs") {
  try {
    main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Source secret check failed.");
    process.exitCode = 1;
  }
}
