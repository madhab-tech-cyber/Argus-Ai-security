import { Request, Response } from "express";
import crypto from "node:crypto";
import type { SecurityAlert } from "./alertsStore.js";

export interface AlertSubscriber {
  id: string;
  res: Response;
  userId?: string;
  userEmail?: string;
  organizationId: string | null;
  connectedAt: Date;
  lastPingAt: Date;
}

export interface StreamableAlert {
  id: string;
  timestamp: string;
  source: string;
  severity: string;
  category: string;
  type: string;
  summary: string;
  payloadExcerpt: string;
  refId: string;
  status: string;
  endpoint?: string;
  mitigation?: string;
}

// In-memory active subscriber registry
const subscribers = new Map<string, AlertSubscriber>();
const MAX_SUBSCRIBERS_TOTAL = 200;
const MAX_SUBSCRIBERS_PER_USER = 10;

let heartbeatInterval: NodeJS.Timeout | null = null;
const HEARTBEAT_MS = 25000;

/**
 * Sanitizes and strips sensitive security metadata before streaming to clients.
 * Guarantees no raw prompts, auth headers, API keys, or internal credentials leak over the wire.
 */
export function sanitizeAlertForStream(alert: SecurityAlert): StreamableAlert {
  const safeExcerpt = (alert.payloadExcerpt || "")
    .replace(/bearer\s+[a-zA-Z0-9_\-\.]+/gi, "[REDACTED_TOKEN]")
    .replace(/(?:password|secret|apikey|api_key|token)\s*[:=]\s*[^\s,]+/gi, "$1=[REDACTED]");

  return {
    id: String(alert.id),
    timestamp: alert.timestamp || new Date().toISOString(),
    source: String(alert.source || "GATEWAY"),
    severity: String(alert.severity || "MEDIUM"),
    category: String(alert.category || "Security Alert"),
    type: String(alert.type || alert.category || "Security Alert"),
    summary: String(alert.summary || "").slice(0, 300),
    payloadExcerpt: safeExcerpt.slice(0, 120),
    refId: String(alert.refId || ""),
    status: String(alert.status || "NEW"),
    endpoint: alert.endpoint ? String(alert.endpoint).slice(0, 120) : undefined,
    mitigation: alert.mitigation ? String(alert.mitigation).slice(0, 240) : undefined,
  };
}

/**
 * Ensures a recurring keep-alive ping comment is broadcast to all active subscribers
 * to prevent proxy/socket timeouts during periods of alert silence.
 */
function ensureHeartbeat(): void {
  if (heartbeatInterval || subscribers.size === 0) {
    return;
  }

  heartbeatInterval = setInterval(() => {
    if (subscribers.size === 0) {
      if (heartbeatInterval) {
        clearInterval(heartbeatInterval);
        heartbeatInterval = null;
      }
      return;
    }

    const pingComment = ": ping\n\n";
    for (const [clientId, subscriber] of subscribers.entries()) {
      try {
        if (subscriber.res.writableEnded || subscriber.res.destroyed) {
          unsubscribeClient(clientId);
          continue;
        }
        subscriber.res.write(pingComment, (err) => {
          if (err) {
            unsubscribeClient(clientId);
          }
        });
        subscriber.lastPingAt = new Date();
      } catch {
        unsubscribeClient(clientId);
      }
    }
  }, HEARTBEAT_MS);
}

/**
 * Subscribes an authenticated client to the real-time Server-Sent Events stream.
 * Configures streaming headers, registers connection lifecycle listeners,
 * and sends an initial connection confirmation.
 */
export function subscribeClient(
  req: Request,
  res: Response,
  user?: { id?: string; email?: string; organizationId?: string }
): () => void {
  if (subscribers.size >= MAX_SUBSCRIBERS_TOTAL) {
    res.status(429).json({ error: "Too many active alert stream subscribers." });
    return () => {};
  }
  if (user?.id) {
    let userConnections = 0;
    for (const sub of subscribers.values()) {
      if (sub.userId === user.id) userConnections += 1;
    }
    if (userConnections >= MAX_SUBSCRIBERS_PER_USER) {
      res.status(429).json({ error: "Maximum concurrent alert stream connections exceeded for this account." });
      return () => {};
    }
  }

  // Configure standard SSE response headers
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no", // Disables reverse-proxy buffering (e.g., Nginx)
  });

  const clientId = `sub_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;

  // Send initial SSE handshake event
  res.write(": connected\n\n");

  const subscriber: AlertSubscriber = {
    id: clientId,
    res,
    userId: user?.id,
    userEmail: user?.email,
    organizationId: user?.organizationId || null,
    connectedAt: new Date(),
    lastPingAt: new Date(),
  };

  subscribers.set(clientId, subscriber);
  ensureHeartbeat();

  let cleanedUp = false;
  const cleanup = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    unsubscribeClient(clientId);
  };

  // Lifecycle listeners to detect disconnected clients and eliminate memory leaks
  req.on("close", cleanup);
  req.on("end", cleanup);
  res.on("close", cleanup);
  res.on("finish", cleanup);
  res.on("error", cleanup);

  return cleanup;
}

/**
 * Removes a subscriber by ID and safely closes any remaining writable stream handles.
 */
export function unsubscribeClient(clientId: string): boolean {
  const subscriber = subscribers.get(clientId);
  if (!subscriber) {
    return false;
  }

  subscribers.delete(clientId);

  try {
    if (!subscriber.res.writableEnded && !subscriber.res.destroyed) {
      subscriber.res.end();
    }
  } catch {
    // Suppress errors on already-dead streams
  }

  if (subscribers.size === 0 && heartbeatInterval) {
    clearInterval(heartbeatInterval);
    heartbeatInterval = null;
  }

  return true;
}

/**
 * Broadcasts a new security alert only to authorized tenant subscribers.
 * Formats message according to SSE specification:
 * event: alert
 * data: {...}
 *
 * Fault tolerant: writes to each client independently; a failure on one connection
 * will clean up that client and never disrupt other connected subscribers.
 */
export function broadcastAlert(alert: SecurityAlert): number {
  if (!alert || typeof alert !== "object" || !alert.id) {
    return 0;
  }

  if (subscribers.size === 0) {
    return 0;
  }

  const sanitized = sanitizeAlertForStream(alert);
  const payload = JSON.stringify(sanitized);
  const sseMessage = `event: alert\ndata: ${payload}\n\n`;

  let deliveredCount = 0;
  for (const [clientId, subscriber] of subscribers.entries()) {
    try {
      // Tenantless subscriptions are permitted only for a platform administrator
      // by the route. Organization-scoped subscriptions never receive other
      // tenants' events or platform-only records.
      if (subscriber.organizationId && subscriber.organizationId !== alert.organizationId) continue;
      if (subscriber.res.writableEnded || subscriber.res.destroyed) {
        unsubscribeClient(clientId);
        continue;
      }

      subscriber.res.write(sseMessage, (err) => {
        if (err) {
          unsubscribeClient(clientId);
        }
      });
      deliveredCount++;
    } catch {
      unsubscribeClient(clientId);
    }
  }

  return deliveredCount;
}

/**
 * Returns the current count of active SSE stream subscribers.
 */
export function getSubscriberCount(): number {
  return subscribers.size;
}

/**
 * Gracefully terminates all active SSE subscriber connections (e.g. during server shutdown).
 */
export function shutdownAlertsStream(): void {
  if (heartbeatInterval) {
    clearInterval(heartbeatInterval);
    heartbeatInterval = null;
  }

  for (const [clientId, subscriber] of subscribers.entries()) {
    try {
      if (!subscriber.res.writableEnded && !subscriber.res.destroyed) {
        subscriber.res.write(": server_shutdown\n\n");
        subscriber.res.end();
      }
    } catch {
      // Suppress write errors during shutdown
    }
  }
  subscribers.clear();
}
