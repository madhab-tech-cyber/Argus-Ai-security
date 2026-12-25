import type { Server } from "node:http";
import { shutdownAlertsStream } from "./alertsStream.js";
import { closeDatabasePool } from "./db.js";
import { markRuntimeShuttingDown } from "./runtimeState.js";

interface GracefulShutdownOptions {
  closeDevelopmentServer?: () => Promise<void>;
  timeoutMs?: number;
}

function closeHttpServer(server: Server): Promise<void> {
  if (!server.listening) return Promise.resolve();
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
    server.closeIdleConnections?.();
  });
}

/**
 * Installs idempotent signal handling for HTTP, SSE, Vite and PostgreSQL.
 * A second signal forces open HTTP connections closed, while the first signal
 * gets a bounded drain window.
 */
export function installGracefulShutdown(
  server: Server,
  options: GracefulShutdownOptions = {},
): () => Promise<void> {
  const timeoutMs = options.timeoutMs ?? 10_000;
  let shutdownPromise: Promise<void> | null = null;

  const shutdown = async (): Promise<void> => {
    if (shutdownPromise) {
      server.closeAllConnections?.();
      return shutdownPromise;
    }

    shutdownPromise = (async () => {
      markRuntimeShuttingDown();
      shutdownAlertsStream();

      let timedOut = false;
      const forceTimer = setTimeout(() => {
        timedOut = true;
        console.error(`[Argus] Graceful shutdown exceeded ${timeoutMs}ms; forcing open connections closed.`);
        server.closeAllConnections?.();
      }, timeoutMs);
      forceTimer.unref();

      try {
        await closeHttpServer(server);
        if (options.closeDevelopmentServer) {
          await options.closeDevelopmentServer();
        }
        await closeDatabasePool();
        process.exitCode = timedOut ? 1 : 0;
        if (!timedOut) {
          console.log("[Argus] Graceful shutdown complete.");
        }
      } catch (error: any) {
        process.exitCode = 1;
        console.error("[Argus] Graceful shutdown failed:", error?.message || error);
        server.closeAllConnections?.();
      } finally {
        clearTimeout(forceTimer);
      }
    })();

    return shutdownPromise;
  };

  const onSignal = (signal: NodeJS.Signals) => {
    console.log(`[Argus] ${signal} received; draining connections.`);
    void shutdown();
  };

  process.once("SIGTERM", onSignal);
  process.once("SIGINT", onSignal);
  return shutdown;
}
