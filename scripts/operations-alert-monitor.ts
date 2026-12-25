import "dotenv/config";
import crypto from "node:crypto";
import path from "node:path";

type OperationsStatus = "OPERATIONAL" | "ATTENTION_REQUIRED" | "CRITICAL";
type ConditionSeverity = "WARNING" | "CRITICAL";
type NotificationType = "ALERT" | "REMINDER" | "RECOVERY";

interface OperationsCondition {
  code: string;
  severity: ConditionSeverity;
  summary: string;
}

interface OperationsSnapshot {
  status: OperationsStatus;
  generatedAt: string;
  conditions: OperationsCondition[];
}

export interface OperationsAlertMonitorConfig {
  operationsUrl: string;
  operationsBearerToken: string;
  webhookUrl: string;
  webhookBearerToken?: string;
  deploymentId: string;
  intervalMs: number;
  reminderMs: number;
  requestTimeoutMs: number;
}

export interface PollResult {
  status: OperationsStatus;
  notificationType: NotificationType | null;
  delivered: boolean;
}

type FetchLike = typeof fetch;

class OperationsResponseError extends Error {
  constructor(readonly alertCode: "OPERATIONS_ENDPOINT_UNREACHABLE" | "OPERATIONS_ENDPOINT_INVALID_RESPONSE") {
    super(alertCode);
  }
}

function boundedInteger(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  const value = Number(env[name]);
  return Number.isInteger(value) && value >= minimum && value <= maximum ? value : fallback;
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return normalized === "localhost" || normalized === "127.0.0.1" || normalized === "::1";
}

function validatedUrl(
  name: string,
  rawValue: string | undefined,
  allowLocalHttp: boolean,
): URL {
  if (!rawValue?.trim()) throw new Error(`${name} is required.`);
  let parsed: URL;
  try {
    parsed = new URL(rawValue.trim());
  } catch {
    throw new Error(`${name} must be a valid absolute URL.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${name} must not contain URL-embedded credentials.`);
  }
  if (parsed.protocol !== "https:" && !(allowLocalHttp && parsed.protocol === "http:" && isLoopbackHostname(parsed.hostname))) {
    throw new Error(`${name} must use HTTPS. Local loopback HTTP is allowed only for an explicit non-production test.`);
  }
  if (parsed.hash) throw new Error(`${name} must not contain a URL fragment.`);
  return parsed;
}

export function loadOperationsAlertMonitorConfig(
  env: NodeJS.ProcessEnv = process.env,
): OperationsAlertMonitorConfig {
  const allowLocalHttp = env.NODE_ENV !== "production"
    && env.OPERATIONS_MONITOR_ALLOW_HTTP_LOCALHOST === "true";
  const operationsUrl = validatedUrl("ARGUS_OPERATIONS_URL", env.ARGUS_OPERATIONS_URL, allowLocalHttp);
  const webhookUrl = validatedUrl("OPERATIONS_ALERT_WEBHOOK_URL", env.OPERATIONS_ALERT_WEBHOOK_URL, allowLocalHttp);
  if (operationsUrl.pathname !== "/api/health/operations" || operationsUrl.search) {
    throw new Error("ARGUS_OPERATIONS_URL must point exactly to /api/health/operations without a query string.");
  }
  const operationsBearerToken = env.OPERATIONS_MONITOR_BEARER_TOKEN?.trim() || "";
  if (operationsBearerToken.length < 16) {
    throw new Error("OPERATIONS_MONITOR_BEARER_TOKEN must contain at least 16 characters.");
  }

  const allowedWebhookHosts = new Set(
    (env.OPERATIONS_ALERT_WEBHOOK_ALLOWED_HOSTS || "")
      .split(",")
      .map((host) => host.trim().toLowerCase())
      .filter(Boolean),
  );
  if (!allowedWebhookHosts.size || !allowedWebhookHosts.has(webhookUrl.hostname.toLowerCase())) {
    throw new Error("The webhook hostname must be explicitly listed in OPERATIONS_ALERT_WEBHOOK_ALLOWED_HOSTS.");
  }

  const deploymentId = env.OPERATIONS_DEPLOYMENT_ID?.trim() || "";
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(deploymentId)) {
    throw new Error("OPERATIONS_DEPLOYMENT_ID must be 1-64 letters, digits, dots, underscores, or hyphens.");
  }

  const webhookBearerToken = env.OPERATIONS_ALERT_WEBHOOK_TOKEN?.trim();
  if (webhookBearerToken && webhookBearerToken.length < 16) {
    throw new Error("OPERATIONS_ALERT_WEBHOOK_TOKEN must contain at least 16 characters when configured.");
  }

  return {
    operationsUrl: operationsUrl.toString(),
    operationsBearerToken,
    webhookUrl: webhookUrl.toString(),
    webhookBearerToken,
    deploymentId,
    intervalMs: boundedInteger(env, "OPERATIONS_MONITOR_INTERVAL_MS", 60_000, 15_000, 300_000),
    reminderMs: boundedInteger(env, "OPERATIONS_MONITOR_REMINDER_MS", 3_600_000, 300_000, 86_400_000),
    requestTimeoutMs: boundedInteger(env, "OPERATIONS_MONITOR_TIMEOUT_MS", 10_000, 1_000, 30_000),
  };
}

async function readBoundedText(response: Response, maximumBytes = 65_536): Promise<string> {
  const contentLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maximumBytes) {
    throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maximumBytes) {
        await reader.cancel();
        throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return text;
  } finally {
    reader.releaseLock();
  }
}

function validateSnapshot(value: unknown): OperationsSnapshot {
  if (!value || typeof value !== "object") {
    throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
  }
  const record = value as Record<string, unknown>;
  if (!["OPERATIONAL", "ATTENTION_REQUIRED", "CRITICAL"].includes(String(record.status))) {
    throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
  }
  if (typeof record.generatedAt !== "string" || !Number.isFinite(Date.parse(record.generatedAt))) {
    throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
  }
  if (!Array.isArray(record.conditions) || record.conditions.length > 20) {
    throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
  }

  const conditions = record.conditions.map((condition): OperationsCondition => {
    if (!condition || typeof condition !== "object") {
      throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
    }
    const item = condition as Record<string, unknown>;
    if (typeof item.code !== "string" || !/^[A-Z0-9_]{1,64}$/.test(item.code)) {
      throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
    }
    if (item.severity !== "WARNING" && item.severity !== "CRITICAL") {
      throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
    }
    if (typeof item.summary !== "string" || item.summary.length < 1 || item.summary.length > 240) {
      throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
    }
    return { code: item.code, severity: item.severity, summary: item.summary };
  });

  const expectedStatus: OperationsStatus = conditions.some((condition) => condition.severity === "CRITICAL")
    ? "CRITICAL"
    : conditions.length
      ? "ATTENTION_REQUIRED"
      : "OPERATIONAL";
  if (record.status !== expectedStatus) {
    throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
  }
  return {
    status: record.status as OperationsStatus,
    generatedAt: record.generatedAt,
    conditions,
  };
}

function unavailableSnapshot(code: OperationsResponseError["alertCode"], nowMs: number): OperationsSnapshot {
  return {
    status: "CRITICAL",
    generatedAt: new Date(nowMs).toISOString(),
    conditions: [{
      code,
      severity: "CRITICAL",
      summary: code === "OPERATIONS_ENDPOINT_UNREACHABLE"
        ? "The Argus authenticated operations endpoint is unreachable or returned a non-success status."
        : "The Argus operations endpoint returned an invalid or inconsistent monitoring response.",
    }],
  };
}

function snapshotFingerprint(snapshot: OperationsSnapshot): string {
  const conditionState = snapshot.conditions
    .map((condition) => `${condition.severity}:${condition.code}`)
    .sort()
    .join("|");
  return crypto.createHash("sha256").update(`${snapshot.status}|${conditionState}`).digest("hex");
}

export class OperationsAlertMonitor {
  private lastDeliveredFingerprint: string | null = null;
  private lastDeliveredStatus: OperationsStatus | null = null;
  private lastDeliveredAtMs = 0;

  constructor(
    private readonly config: OperationsAlertMonitorConfig,
    private readonly fetchImpl: FetchLike = fetch,
    private readonly now: () => number = Date.now,
  ) {}

  private async fetchSnapshot(): Promise<OperationsSnapshot> {
    let response: Response;
    try {
      response = await this.fetchImpl(this.config.operationsUrl, {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${this.config.operationsBearerToken}`,
        },
        redirect: "error",
        signal: AbortSignal.timeout(this.config.requestTimeoutMs),
      });
    } catch {
      throw new OperationsResponseError("OPERATIONS_ENDPOINT_UNREACHABLE");
    }
    if (!response.ok) throw new OperationsResponseError("OPERATIONS_ENDPOINT_UNREACHABLE");
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readBoundedText(response));
    } catch (error) {
      if (error instanceof OperationsResponseError) throw error;
      throw new OperationsResponseError("OPERATIONS_ENDPOINT_INVALID_RESPONSE");
    }
    return validateSnapshot(parsed);
  }

  private async deliver(
    snapshot: OperationsSnapshot,
    notificationType: NotificationType,
    fingerprint: string,
  ): Promise<void> {
    const payload = JSON.stringify({
      schemaVersion: "argus.operations.alert.v1",
      eventId: crypto.createHash("sha256")
        .update(`${this.config.deploymentId}|${notificationType}|${fingerprint}|${snapshot.generatedAt}`)
        .digest("hex")
        .slice(0, 32),
      deploymentId: this.config.deploymentId,
      notificationType,
      status: snapshot.status,
      generatedAt: snapshot.generatedAt,
      conditions: snapshot.conditions,
    });
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
      "User-Agent": "Argus-Operations-Monitor/1.0",
    };
    if (this.config.webhookBearerToken) {
      headers.Authorization = `Bearer ${this.config.webhookBearerToken}`;
    }
    const response = await this.fetchImpl(this.config.webhookUrl, {
      method: "POST",
      headers,
      body: payload,
      redirect: "error",
      signal: AbortSignal.timeout(this.config.requestTimeoutMs),
    });
    if (!response.ok) throw new Error("Operations alert webhook rejected the notification.");
  }

  async pollOnce(): Promise<PollResult> {
    const nowMs = this.now();
    let snapshot: OperationsSnapshot;
    try {
      snapshot = await this.fetchSnapshot();
    } catch (error) {
      const code = error instanceof OperationsResponseError
        ? error.alertCode
        : "OPERATIONS_ENDPOINT_UNREACHABLE";
      snapshot = unavailableSnapshot(code, nowMs);
    }

    const fingerprint = snapshotFingerprint(snapshot);
    let notificationType: NotificationType | null = null;
    if (snapshot.status === "OPERATIONAL") {
      if (this.lastDeliveredStatus && this.lastDeliveredStatus !== "OPERATIONAL") {
        notificationType = "RECOVERY";
      }
    } else if (fingerprint !== this.lastDeliveredFingerprint) {
      notificationType = "ALERT";
    } else if (nowMs - this.lastDeliveredAtMs >= this.config.reminderMs) {
      notificationType = "REMINDER";
    }

    if (!notificationType) {
      return { status: snapshot.status, notificationType: null, delivered: false };
    }

    await this.deliver(snapshot, notificationType, fingerprint);
    this.lastDeliveredFingerprint = fingerprint;
    this.lastDeliveredStatus = snapshot.status;
    this.lastDeliveredAtMs = nowMs;
    return { status: snapshot.status, notificationType, delivered: true };
  }
}

async function main(): Promise<void> {
  const config = loadOperationsAlertMonitorConfig();
  const monitor = new OperationsAlertMonitor(config);
  let running = false;
  const poll = async () => {
    if (running) return;
    running = true;
    try {
      const result = await monitor.pollOnce();
      if (result.delivered) {
        console.log(`[Argus Operations Monitor] ${result.notificationType} delivery succeeded.`);
      }
    } catch {
      console.error("[Argus Operations Monitor] Poll or delivery failed; sensitive details suppressed.");
    } finally {
      running = false;
    }
  };

  await poll();
  const timer = setInterval(() => void poll(), config.intervalMs);
  const stop = () => {
    clearInterval(timer);
    process.exitCode = 0;
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
}

const invokedFile = process.argv[1] ? path.basename(path.resolve(process.argv[1])).toLowerCase() : "";
if (invokedFile === "operations-alert-monitor.ts" || invokedFile === "operations-alert-monitor.cjs") {
  main().catch(() => {
    console.error("[Argus Operations Monitor] Startup failed; configuration details suppressed.");
    process.exitCode = 1;
  });
}
