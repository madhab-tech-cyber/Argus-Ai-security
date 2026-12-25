import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { installGracefulShutdown } from "../server/lib/gracefulShutdown.js";
import { query } from "../server/lib/db.js";
import { getRuntimeState, markRuntimeReady, markRuntimeStarting } from "../server/lib/runtimeState.js";

test("graceful shutdown stops accepting traffic and closes runtime dependencies", async () => {
  await query("SELECT 1 AS ready");
  const server = http.createServer((_req, res) => res.end("ok"));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  markRuntimeReady();

  let developmentServerClosed = false;
  const shutdown = installGracefulShutdown(server, {
    timeoutMs: 2_000,
    closeDevelopmentServer: async () => {
      developmentServerClosed = true;
    },
  });

  await shutdown();

  assert.equal(server.listening, false);
  assert.equal(developmentServerClosed, true);
  assert.equal(getRuntimeState(), "SHUTTING_DOWN");
  assert.equal(process.exitCode, 0);

  // Restore process-local state for a clean test worker exit.
  markRuntimeStarting();
  process.exitCode = undefined;
});
