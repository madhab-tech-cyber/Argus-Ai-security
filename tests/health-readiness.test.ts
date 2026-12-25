import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";
import { healthRouter } from "../server/routes/health.js";
import {
  markRuntimeReady,
  markRuntimeShuttingDown,
  markRuntimeStarting,
} from "../server/lib/runtimeState.js";

test("readiness is fail-closed during startup and shutdown", async (t) => {
  const app = express();
  app.use("/api/health", healthRouter);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    markRuntimeStarting();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const address = server.address();
  assert.ok(address && typeof address === "object");
  const url = `http://127.0.0.1:${address.port}/api/health/ready`;

  markRuntimeStarting();
  let response = await fetch(url);
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { status: "not_ready", state: "STARTING" });

  markRuntimeReady();
  response = await fetch(url);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: "ready" });
  assert.equal(response.headers.get("cache-control"), "no-store");

  markRuntimeShuttingDown();
  response = await fetch(url);
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { status: "not_ready", state: "SHUTTING_DOWN" });
});
