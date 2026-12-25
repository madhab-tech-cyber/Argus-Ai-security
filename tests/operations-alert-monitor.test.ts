import test from "node:test";
import assert from "node:assert/strict";
import {
  loadOperationsAlertMonitorConfig,
  OperationsAlertMonitor,
  type OperationsAlertMonitorConfig,
} from "../scripts/operations-alert-monitor.js";

const config: OperationsAlertMonitorConfig = {
  operationsUrl: "https://argus.example.test/api/health/operations",
  operationsBearerToken: "platform-monitor-token-32-characters",
  webhookUrl: "https://alerts.example.test/argus",
  webhookBearerToken: "webhook-token-32-characters-long",
  deploymentId: "pilot-staging",
  intervalMs: 60_000,
  reminderMs: 300_000,
  requestTimeoutMs: 5_000,
};

const criticalSnapshot = {
  status: "CRITICAL",
  generatedAt: "2026-10-06T12:00:00.000Z",
  conditions: [{
    code: "DATABASE_UNAVAILABLE",
    severity: "CRITICAL",
    summary: "The live PostgreSQL probe failed.",
  }],
};

test("operations alert monitor sends a bounded alert without leaking its polling credential", async () => {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  const fakeFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    calls.push({ url, init });
    if (url === config.operationsUrl) {
      return new Response(JSON.stringify(criticalSnapshot), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(null, { status: 204 });
  };

  const monitor = new OperationsAlertMonitor(config, fakeFetch as typeof fetch, () => Date.parse(criticalSnapshot.generatedAt));
  const result = await monitor.pollOnce();
  assert.deepEqual(result, { status: "CRITICAL", notificationType: "ALERT", delivered: true });
  assert.equal(calls.length, 2);
  assert.equal((calls[0].init?.headers as Record<string, string>).Authorization, `Bearer ${config.operationsBearerToken}`);
  const webhookBody = String(calls[1].init?.body);
  assert.equal(webhookBody.includes(config.operationsBearerToken), false);
  assert.equal(webhookBody.includes(config.webhookBearerToken!), false);
  assert.equal(webhookBody.includes("DATABASE_UNAVAILABLE"), true);
  assert.equal((calls[1].init?.headers as Record<string, string>).Authorization, `Bearer ${config.webhookBearerToken}`);
});

test("operations alert monitor deduplicates unchanged conditions and sends bounded reminders", async () => {
  let nowMs = Date.parse(criticalSnapshot.generatedAt);
  let deliveries = 0;
  const fakeFetch = async (input: string | URL | Request): Promise<Response> => {
    if (String(input) === config.operationsUrl) {
      return new Response(JSON.stringify(criticalSnapshot), { status: 200 });
    }
    deliveries++;
    return new Response(null, { status: 204 });
  };
  const monitor = new OperationsAlertMonitor(config, fakeFetch as typeof fetch, () => nowMs);

  assert.equal((await monitor.pollOnce()).notificationType, "ALERT");
  assert.equal((await monitor.pollOnce()).notificationType, null);
  nowMs += config.reminderMs;
  assert.equal((await monitor.pollOnce()).notificationType, "REMINDER");
  assert.equal(deliveries, 2);
});

test("operations alert monitor emits recovery only after a delivered unhealthy state", async () => {
  let current: unknown = criticalSnapshot;
  const deliveryBodies: string[] = [];
  const fakeFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    if (String(input) === config.operationsUrl) {
      return new Response(JSON.stringify(current), { status: 200 });
    }
    deliveryBodies.push(String(init?.body));
    return new Response(null, { status: 204 });
  };
  const monitor = new OperationsAlertMonitor(config, fakeFetch as typeof fetch, () => Date.parse(criticalSnapshot.generatedAt));
  await monitor.pollOnce();
  current = {
    status: "OPERATIONAL",
    generatedAt: "2026-10-06T12:05:00.000Z",
    conditions: [],
  };
  const recovery = await monitor.pollOnce();
  assert.deepEqual(recovery, { status: "OPERATIONAL", notificationType: "RECOVERY", delivered: true });
  assert.equal(JSON.parse(deliveryBodies[1]).notificationType, "RECOVERY");
});

test("operations alert monitor converts invalid responses into a fixed critical condition", async () => {
  let deliveredPayload: any;
  const fakeFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    if (String(input) === config.operationsUrl) {
      return new Response(JSON.stringify({ status: "OPERATIONAL", generatedAt: "not-a-date", conditions: [] }), { status: 200 });
    }
    deliveredPayload = JSON.parse(String(init?.body));
    return new Response(null, { status: 204 });
  };
  const monitor = new OperationsAlertMonitor(config, fakeFetch as typeof fetch, () => Date.parse(criticalSnapshot.generatedAt));
  const result = await monitor.pollOnce();
  assert.equal(result.status, "CRITICAL");
  assert.equal(deliveredPayload.conditions[0].code, "OPERATIONS_ENDPOINT_INVALID_RESPONSE");
});

test("operations alert configuration requires HTTPS and an exact webhook-host allowlist", () => {
  const base = {
    NODE_ENV: "production",
    ARGUS_OPERATIONS_URL: "https://argus.example.test/api/health/operations",
    OPERATIONS_MONITOR_BEARER_TOKEN: "platform-monitor-token-32-characters",
    OPERATIONS_ALERT_WEBHOOK_URL: "https://alerts.example.test/argus",
    OPERATIONS_DEPLOYMENT_ID: "pilot-production",
  } as NodeJS.ProcessEnv;
  assert.throws(
    () => loadOperationsAlertMonitorConfig(base),
    /explicitly listed/,
  );
  assert.throws(
    () => loadOperationsAlertMonitorConfig({
      ...base,
      ARGUS_OPERATIONS_URL: "http://argus.example.test/api/health/operations",
      OPERATIONS_ALERT_WEBHOOK_ALLOWED_HOSTS: "alerts.example.test",
    }),
    /must use HTTPS/,
  );
  assert.throws(
    () => loadOperationsAlertMonitorConfig({
      ...base,
      ARGUS_OPERATIONS_URL: "https://argus.example.test/api/health/metrics",
      OPERATIONS_ALERT_WEBHOOK_ALLOWED_HOSTS: "alerts.example.test",
    }),
    /point exactly/,
  );
  const loaded = loadOperationsAlertMonitorConfig({
    ...base,
    OPERATIONS_ALERT_WEBHOOK_ALLOWED_HOSTS: "alerts.example.test",
  });
  assert.equal(loaded.deploymentId, "pilot-production");
});
