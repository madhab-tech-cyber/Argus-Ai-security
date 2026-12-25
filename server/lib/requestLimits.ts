import express from "express";
import type { IncomingMessage } from "node:http";

const DEFAULT_API_JSON_LIMIT_KB = 256;
const DEFAULT_UPSTREAM_RESPONSE_LIMIT_KB = 1024;

function boundedIntegerEnv(name: string, fallback: number, minimum: number, maximum: number): number {
  const parsed = Number(process.env[name]);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) return fallback;
  return parsed;
}

export function getApiJsonLimitKb(): number {
  return boundedIntegerEnv("API_JSON_LIMIT_KB", DEFAULT_API_JSON_LIMIT_KB, 16, 1024);
}

export function getUpstreamResponseLimitBytes(): number {
  return boundedIntegerEnv(
    "UPSTREAM_RESPONSE_LIMIT_KB",
    DEFAULT_UPSTREAM_RESPONSE_LIMIT_KB,
    16,
    4096,
  ) * 1024;
}

export function createApiJsonParser() {
  return express.json({ limit: `${getApiJsonLimitKb()}kb` });
}

export class UpstreamResponseTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Upstream response exceeded the configured ${maxBytes}-byte limit.`);
    this.name = "UpstreamResponseTooLargeError";
  }
}

/** Buffers an upstream response with a byte limit, aborting before unbounded memory growth. */
export function readBoundedUtf8Response(
  response: IncomingMessage,
  maxBytes = getUpstreamResponseLimitBytes(),
): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let receivedBytes = 0;
    let settled = false;

    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      response.removeListener("data", onData);
      response.removeListener("end", onEnd);
      response.removeListener("error", onError);
      response.removeListener("aborted", onAborted);
      if (error) reject(error);
      else resolve(Buffer.concat(chunks, receivedBytes).toString("utf8"));
    };
    const onData = (chunk: Buffer | string) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      receivedBytes += buffer.byteLength;
      if (receivedBytes > maxBytes) {
        finish(new UpstreamResponseTooLargeError(maxBytes));
        response.destroy();
        return;
      }
      chunks.push(buffer);
    };
    const onEnd = () => finish();
    const onError = (error: Error) => finish(error);
    const onAborted = () => finish(new Error("Upstream response aborted before completion."));

    response.on("data", onData);
    response.once("end", onEnd);
    response.once("error", onError);
    response.once("aborted", onAborted);
  });
}
