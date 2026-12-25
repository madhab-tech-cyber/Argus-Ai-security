import net from "node:net";
import tls from "node:tls";

export interface RedisCoordinationStatus {
  mode: "REDIS" | "MEMORY_FALLBACK";
  configured: boolean;
  connected: boolean;
  urlHost: string | null;
  queueDepth: number;
  lastError: string | null;
}

function encodeRespCommand(args: string[]): string {
  let out = `*${args.length}\r\n`;
  for (const arg of args) {
    const byteLen = Buffer.byteLength(arg, "utf8");
    out += `$${byteLen}\r\n${arg}\r\n`;
  }
  return out;
}

export function parseRespReply(raw: string): { value: unknown; consumed: number } | null {
  if (!raw.length) return null;
  const lineEnd = raw.indexOf("\r\n");
  if (lineEnd === -1) return null;
  const prefix = raw[0];
  const header = raw.slice(1, lineEnd);

  if (prefix === "+" || prefix === "-") {
    if (prefix === "-") {
      throw new Error(`Redis error reply: ${header}`);
    }
    return { value: header, consumed: lineEnd + 2 };
  }
  if (prefix === ":") {
    return { value: Number(header), consumed: lineEnd + 2 };
  }
  if (prefix === "$") {
    const len = Number(header);
    if (len === -1) return { value: null, consumed: lineEnd + 2 };
    const start = lineEnd + 2;
    const end = start + len;
    if (raw.length < end + 2) return null;
    return { value: raw.slice(start, end), consumed: end + 2 };
  }
  if (prefix === "*") {
    const count = Number(header);
    if (count === -1) return { value: null, consumed: lineEnd + 2 };
    const items: unknown[] = [];
    let offset = lineEnd + 2;
    for (let i = 0; i < count; i += 1) {
      const parsed = parseRespReply(raw.slice(offset));
      if (!parsed) return null;
      items.push(parsed.value);
      offset += parsed.consumed;
    }
    return { value: items, consumed: offset };
  }
  throw new Error(`Unsupported RESP prefix: ${prefix}`);
}

export async function executeRedisCommand(
  redisUrl: string,
  args: string[],
  timeoutMs = 1500,
): Promise<unknown> {
  const parsedUrl = new URL(redisUrl);
  const useTls = parsedUrl.protocol === "rediss:";
  const host = parsedUrl.hostname || "127.0.0.1";
  const port = parsedUrl.port ? Number(parsedUrl.port) : 6379;
  const password = parsedUrl.password ? decodeURIComponent(parsedUrl.password) : "";
  const dbIndex = parsedUrl.pathname && parsedUrl.pathname.length > 1 ? Number(parsedUrl.pathname.slice(1)) : 0;

  return new Promise((resolve, reject) => {
    const socket = useTls
      ? tls.connect({ host, port, servername: host })
      : net.createConnection({ host, port });

    let settled = false;
    let buffer = "";
    const commandsToSend: string[][] = [];
    if (password) commandsToSend.push(["AUTH", password]);
    if (Number.isInteger(dbIndex) && dbIndex > 0) commandsToSend.push(["SELECT", String(dbIndex)]);
    commandsToSend.push(args);

    const replies: unknown[] = [];
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error(`Redis command timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    };

    socket.on("error", fail);
    socket.on("connect", () => {
      for (const cmd of commandsToSend) {
        socket.write(encodeRespCommand(cmd));
      }
    });
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      try {
        while (buffer.length > 0) {
          const parsed = parseRespReply(buffer);
          if (!parsed) break;
          replies.push(parsed.value);
          buffer = buffer.slice(parsed.consumed);
          if (replies.length === commandsToSend.length) {
            settled = true;
            clearTimeout(timer);
            socket.end();
            resolve(replies[replies.length - 1]);
            return;
          }
        }
      } catch (err: any) {
        fail(err instanceof Error ? err : new Error(String(err)));
      }
    });
  });
}

// Process-local fallback stores (used when REDIS_URL is unset or unreachable)
const memoryJudgeCounters = new Map<string, Map<string, number>>();
const memoryCampaignQueue: string[] = [];
const memoryCampaignStates = new Map<string, Record<string, string>>();
let redisConnected = false;
let redisLastError: string | null = null;
let loggedFallbackNotice = false;

function configuredRedisUrl(): string | null {
  const raw = process.env.REDIS_URL?.trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "redis:" && parsed.protocol !== "rediss:") return null;
    return raw;
  } catch {
    return null;
  }
}

async function tryRedis(args: string[]): Promise<{ ok: true; value: unknown } | { ok: false }> {
  const url = configuredRedisUrl();
  if (!url) {
    if (!loggedFallbackNotice) {
      loggedFallbackNotice = true;
    }
    return { ok: false };
  }
  try {
    const value = await executeRedisCommand(url, args);
    redisConnected = true;
    redisLastError = null;
    return { ok: true, value };
  } catch (err: any) {
    redisConnected = false;
    redisLastError = err?.message || "Redis unreachable";
    return { ok: false };
  }
}

export async function incrementJudgeCounterRedis(
  model: string,
  field: string,
  delta = 1,
): Promise<number> {
  let modelMap = memoryJudgeCounters.get(model);
  if (!modelMap) {
    modelMap = new Map();
    memoryJudgeCounters.set(model, modelMap);
  }
  const nextLocal = (modelMap.get(field) || 0) + delta;
  modelMap.set(field, nextLocal);

  const res = await tryRedis(["HINCRBY", `argus:judge:${model}`, field, String(delta)]);
  if (res.ok && typeof res.value === "number") {
    return res.value;
  }
  return nextLocal;
}

export async function getJudgeCountersRedis(model: string): Promise<Record<string, number>> {
  const res = await tryRedis(["HGETALL", `argus:judge:${model}`]);
  if (res.ok && Array.isArray(res.value)) {
    const out: Record<string, number> = {};
    for (let i = 0; i < res.value.length; i += 2) {
      out[String(res.value[i])] = Number(res.value[i + 1] || 0);
    }
    return out;
  }
  const local = memoryJudgeCounters.get(model);
  return local ? Object.fromEntries(local.entries()) : {};
}

export async function enqueueCampaignWorkerJob(campaignId: string): Promise<void> {
  if (!memoryCampaignQueue.includes(campaignId)) {
    memoryCampaignQueue.push(campaignId);
  }
  await tryRedis(["RPUSH", "argus:campaigns:queue", campaignId]);
}

export async function dequeueCampaignWorkerJob(): Promise<string | null> {
  const res = await tryRedis(["LPOP", "argus:campaigns:queue"]);
  if (res.ok) {
    const id = typeof res.value === "string" ? res.value : null;
    if (id) {
      const idx = memoryCampaignQueue.indexOf(id);
      if (idx !== -1) memoryCampaignQueue.splice(idx, 1);
    }
    return id;
  }
  return memoryCampaignQueue.shift() || null;
}

export async function syncCampaignWorkerState(
  campaignId: string,
  state: Record<string, string | number>,
): Promise<void> {
  const normalized: Record<string, string> = {};
  const args: string[] = ["HSET", `argus:campaigns:state:${campaignId}`];
  for (const [k, v] of Object.entries(state)) {
    normalized[k] = String(v);
    args.push(k, String(v));
  }
  memoryCampaignStates.set(campaignId, {
    ...(memoryCampaignStates.get(campaignId) || {}),
    ...normalized,
  });
  await tryRedis(args);
}

export async function getCampaignWorkerState(campaignId: string): Promise<Record<string, string> | null> {
  const res = await tryRedis(["HGETALL", `argus:campaigns:state:${campaignId}`]);
  if (res.ok && Array.isArray(res.value) && res.value.length > 0) {
    const out: Record<string, string> = {};
    for (let i = 0; i < res.value.length; i += 2) {
      out[String(res.value[i])] = String(res.value[i + 1] ?? "");
    }
    return out;
  }
  return memoryCampaignStates.get(campaignId) || null;
}

export async function getRedisCoordinationStatus(): Promise<RedisCoordinationStatus> {
  const url = configuredRedisUrl();
  let urlHost: string | null = null;
  if (url) {
    try {
      urlHost = new URL(url).host;
    } catch {
      urlHost = null;
    }
    const ping = await tryRedis(["PING"]);
    const lenRes = ping.ok ? await tryRedis(["LLEN", "argus:campaigns:queue"]) : null;
    const queueDepth = lenRes?.ok && typeof lenRes.value === "number" ? lenRes.value : memoryCampaignQueue.length;
    return {
      mode: ping.ok ? "REDIS" : "MEMORY_FALLBACK",
      configured: true,
      connected: ping.ok,
      urlHost,
      queueDepth,
      lastError: ping.ok ? null : redisLastError,
    };
  }
  return {
    mode: "MEMORY_FALLBACK",
    configured: false,
    connected: false,
    urlHost: null,
    queueDepth: memoryCampaignQueue.length,
    lastError: null,
  };
}

export function resetRedisCoordinationMemoryState(): void {
  memoryJudgeCounters.clear();
  memoryCampaignQueue.length = 0;
  memoryCampaignStates.clear();
  redisConnected = false;
  redisLastError = null;
}
