import type { NextFunction, Request, Response } from "express";
import { performance } from "node:perf_hooks";

const WINDOW_MINUTES = 15;

interface MinuteBucket {
  minute: number;
  requests: number;
  errors: number;
  durationMs: number;
  maxDurationMs: number;
}

interface RouteTotals {
  requests: number;
  errors: number;
  clientErrors: number;
  serverErrors: number;
  aborted: number;
}

let resetAt = new Date().toISOString();
let inFlight = 0;
let totalRequests = 0;
let totalErrors = 0;
let totalDurationMs = 0;
let maxDurationMs = 0;
const statusClasses = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, aborted: 0 };
const buckets = new Map<number, MinuteBucket>();
const routeTotals = new Map<string, RouteTotals>();

const KNOWN_API_GROUPS = new Set([
  "alerts",
  "audit-logs",
  "auth",
  "benchmark",
  "campaigns",
  "demo-target",
  "gateway",
  "health",
  "organizations",
  "payload-library",
  "policy-rules",
  "proxy",
  "redteam",
  "shadow-ai",
  "target-routes",
  "threat-intel",
  "threat-map",
]);

export function operationalRouteGroup(pathname: string): string {
  const segments = pathname.split("?")[0].split("/").filter(Boolean);
  if (segments[0] !== "api") return "non-api";
  const group = segments[1] || "root";
  if (group === "auth" && ["login", "reauthenticate", "change-password", "guest"].includes(segments[2])) {
    return `/api/auth/${segments[2]}`;
  }
  return KNOWN_API_GROUPS.has(group) ? `/api/${group}` : "/api/other";
}

function currentMinute(nowMs: number): number {
  return Math.floor(nowMs / 60_000);
}

function pruneBuckets(nowMinute: number): void {
  for (const minute of buckets.keys()) {
    if (minute < nowMinute - (WINDOW_MINUTES - 1)) buckets.delete(minute);
  }
}

function recordCompletedRequest(
  routeGroup: string,
  statusCode: number,
  durationMs: number,
  aborted: boolean,
  nowMs = Date.now(),
): void {
  const finiteDuration = Number.isFinite(durationMs) ? Math.max(0, durationMs) : 0;
  const error = aborted || statusCode >= 500;
  totalRequests++;
  if (error) totalErrors++;
  totalDurationMs += finiteDuration;
  maxDurationMs = Math.max(maxDurationMs, finiteDuration);

  if (aborted) statusClasses.aborted++;
  else if (statusCode >= 500) statusClasses["5xx"]++;
  else if (statusCode >= 400) statusClasses["4xx"]++;
  else if (statusCode >= 300) statusClasses["3xx"]++;
  else statusClasses["2xx"]++;

  const route = routeTotals.get(routeGroup) || {
    requests: 0,
    errors: 0,
    clientErrors: 0,
    serverErrors: 0,
    aborted: 0,
  };
  route.requests++;
  if (error) route.errors++;
  if (aborted) route.aborted++;
  else if (statusCode >= 500) route.serverErrors++;
  else if (statusCode >= 400) route.clientErrors++;
  routeTotals.set(routeGroup, route);

  const minute = currentMinute(nowMs);
  pruneBuckets(minute);
  const bucket = buckets.get(minute) || {
    minute,
    requests: 0,
    errors: 0,
    durationMs: 0,
    maxDurationMs: 0,
  };
  bucket.requests++;
  if (error) bucket.errors++;
  bucket.durationMs += finiteDuration;
  bucket.maxDurationMs = Math.max(bucket.maxDurationMs, finiteDuration);
  buckets.set(minute, bucket);
}

export function operationalTelemetryMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const startedAt = performance.now();
  const routeGroup = operationalRouteGroup(req.path);
  let recorded = false;
  inFlight++;

  const finish = (aborted: boolean) => {
    if (recorded) return;
    recorded = true;
    inFlight = Math.max(0, inFlight - 1);
    recordCompletedRequest(
      routeGroup,
      aborted ? 499 : res.statusCode,
      performance.now() - startedAt,
      aborted,
    );
  };

  res.once("finish", () => finish(false));
  res.once("close", () => finish(!res.writableEnded));
  next();
}

export function getOperationalTelemetrySnapshot(nowMs = Date.now()) {
  const minute = currentMinute(nowMs);
  pruneBuckets(minute);
  const recent = [...buckets.values()].filter((bucket) => bucket.minute >= minute - 4);
  const recentRequests = recent.reduce((sum, bucket) => sum + bucket.requests, 0);
  const recentErrors = recent.reduce((sum, bucket) => sum + bucket.errors, 0);
  const recentDuration = recent.reduce((sum, bucket) => sum + bucket.durationMs, 0);
  const recentMaxDuration = recent.reduce(
    (maximum, bucket) => Math.max(maximum, bucket.maxDurationMs),
    0,
  );

  return {
    source: "PROCESS_LOCAL" as const,
    resetAt,
    windowMinutes: 5,
    inFlight,
    lifetime: {
      requests: totalRequests,
      errors: totalErrors,
      errorRatePct: totalRequests ? Number(((totalErrors / totalRequests) * 100).toFixed(2)) : null,
      avgLatencyMs: totalRequests ? Number((totalDurationMs / totalRequests).toFixed(1)) : null,
      maxLatencyMs: totalRequests ? Number(maxDurationMs.toFixed(1)) : null,
      statusClasses: { ...statusClasses },
    },
    recent: {
      requests: recentRequests,
      errors: recentErrors,
      errorRatePct: recentRequests ? Number(((recentErrors / recentRequests) * 100).toFixed(2)) : null,
      avgLatencyMs: recentRequests ? Number((recentDuration / recentRequests).toFixed(1)) : null,
      maxLatencyMs: recentRequests ? Number(recentMaxDuration.toFixed(1)) : null,
    },
    routeGroups: Object.fromEntries(
      [...routeTotals.entries()].sort(([left], [right]) => left.localeCompare(right)),
    ),
  };
}

export function resetOperationalTelemetryForTests(): void {
  resetAt = new Date().toISOString();
  inFlight = 0;
  totalRequests = 0;
  totalErrors = 0;
  totalDurationMs = 0;
  maxDurationMs = 0;
  statusClasses["2xx"] = 0;
  statusClasses["3xx"] = 0;
  statusClasses["4xx"] = 0;
  statusClasses["5xx"] = 0;
  statusClasses.aborted = 0;
  buckets.clear();
  routeTotals.clear();
}
