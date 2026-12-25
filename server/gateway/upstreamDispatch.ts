import http from "node:http";
import https from "node:https";
import { isTargetEndpointSafe, resolveSafePinnedIp } from "../lib/ssrfGuard.js";
import { readBoundedUtf8Response } from "../lib/requestLimits.js";
import type { BuiltHttpRequest } from "../lib/providerAdapters.js";

export interface GuardedDispatchResult {
  statusCode: number;
  rawBody: string;
  targetExecutionSource: "LIVE" | "SIMULATED";
}

/**
 * Dispatches a provider HTTP request with SSRF validation, DNS-rebinding IP pinning,
 * and bounded UTF-8 response reading (allowing loopback in non-production for local tests).
 */
export async function dispatchGuardedUpstreamRequest(
  built: BuiltHttpRequest,
  options: {
    forwardedHeaders?: Record<string, string>;
    isInternalTrainingTarget?: boolean;
    timeoutMs?: number;
  } = {},
): Promise<GuardedDispatchResult> {
  const parsedUrl = new URL(built.url);
  const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");
  const isHttps = parsedUrl.protocol === "https:";
  const defaultPort = isHttps ? 443 : 80;
  const port = parsedUrl.port ? parseInt(parsedUrl.port, 10) : defaultPort;
  const requestPath = `${parsedUrl.pathname || "/"}${parsedUrl.search || ""}`;
  const isLoopback = hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
  const isTestOrDev = process.env.NODE_ENV !== "production";
  const timeoutMs = options.timeoutMs ?? 30_000;

  let connectHost = hostname;
  if (!(isLoopback && isTestOrDev)) {
    const builtSafety = isTargetEndpointSafe(built.url);
    if (!builtSafety.safe) {
      throw new Error(builtSafety.reason || "Target endpoint rejected for security reasons (SSRF guardrail).");
    }
    const dnsResolution = await resolveSafePinnedIp(hostname);
    if (!dnsResolution.safe || !dnsResolution.pinnedIp) {
      throw new Error(dnsResolution.error || "Target endpoint rejected: safe public IP could not be resolved.");
    }
    connectHost = dnsResolution.pinnedIp;
  }

  let targetExecutionSource: "LIVE" | "SIMULATED" = "LIVE";
  const httpModule = isHttps ? https : http;

  const { resStatus, bodyText } = await new Promise<{ resStatus: number; bodyText: string }>((resolve, reject) => {
    const reqOpts: any = {
      host: connectHost,
      port,
      path: requestPath,
      method: built.method,
      headers: {
        ...built.headers,
        ...(options.forwardedHeaders || {}),
        Host: parsedUrl.host,
      },
      ...(isHttps ? { servername: hostname } : {}),
      timeout: timeoutMs,
    };
    const clientReq = httpModule.request(reqOpts, async (clientRes) => {
      if (options.isInternalTrainingTarget && clientRes.headers["x-argus-target-execution"] !== "LIVE") {
        targetExecutionSource = "SIMULATED";
      }
      try {
        const bodyText = await readBoundedUtf8Response(clientRes);
        resolve({ resStatus: clientRes.statusCode || 500, bodyText });
      } catch (error) {
        reject(error);
      }
    });
    clientReq.on("timeout", () => {
      clientReq.destroy();
      reject(new Error(`Upstream request timed out after ${timeoutMs}ms.`));
    });
    clientReq.on("error", (err) => reject(err));
    if (built.body) {
      clientReq.write(built.body);
    }
    clientReq.end();
  });

  return {
    statusCode: resStatus,
    rawBody: bodyText,
    targetExecutionSource,
  };
}
