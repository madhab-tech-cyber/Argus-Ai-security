import "dotenv/config";
import express from "express";
import http from "http";
import https from "https";
import path from "path";
import { getSslOptions, isHttpsRequested } from "./lib/ssl.js";

import { argusApiKeyAuth, requireAuthorizedDataScope, validateStartupAuthSecrets, hydrateUsersAndTokensFromDb } from "./lib/auth.js";
import { validateStartupCrypto } from "./lib/crypto.js";
import { validateDatabaseConfig } from "./lib/db.js";
import { installGracefulShutdown } from "./lib/gracefulShutdown.js";
import { markRuntimeReady } from "./lib/runtimeState.js";
import { serveProductionFrontend } from "./lib/productionFrontend.js";
import { createApiJsonParser } from "./lib/requestLimits.js";
import { operationalTelemetryMiddleware } from "./lib/operationalTelemetry.js";
import { runMigrations } from "./lib/runMigrations.js";
import { hydrateAlertsFromDb } from "./lib/alertsStore.js";
import { hydrateTargetRoutesFromDb } from "./routes/targetRoutes.js";

import { validateStartupEnvironmentSecrets } from "./lib/envValidation.js";

// Startup security check: Immediately fail boot if any required secret is missing or set to an unsafe placeholder
validateStartupEnvironmentSecrets();

// Startup security checks: Initialize and validate runtime crypto, auth, and database posture
validateStartupAuthSecrets();
validateStartupCrypto();
validateDatabaseConfig();

import { healthRouter } from "./routes/health.js";
import { authRouter } from "./routes/auth.js";
import { targetRoutesRouter } from "./routes/targetRoutes.js";
import { gatewayRouter, hydrateGatewayState } from "./routes/gateway.js";
import { alertsRouter } from "./routes/alerts.js";
import { threatMapRouter } from "./routes/threatMap.js";
import { policyRulesRouter, hydratePolicyRulesFromDb } from "./routes/policyRules.js";
import { shadowAiRouter, hydrateShadowAiFromDb } from "./routes/shadowAi.js";
import { auditLogsRouter } from "./routes/auditLogs.js";
import { threatIntelRouter } from "./routes/threatIntel.js";
import { organizationsRouter } from "./routes/organizations.js";

const app = express();
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

// Configure proxy trusting safely: defaults to "loopback" to prevent X-Forwarded-For IP spoofing
const trustProxyEnv = process.env.TRUST_PROXY?.trim();
if (process.env.NODE_ENV === 'production' && trustProxyEnv === 'true') {
  console.error("FATAL: TRUST_PROXY=true (blanket) is unsafe in production. Specify a CIDR range or hop count (e.g. TRUST_PROXY=1).");
  process.exit(1);
}

if (trustProxyEnv === "true") {
  app.set("trust proxy", true);
} else if (trustProxyEnv === "false") {
  app.set("trust proxy", false);
} else if (trustProxyEnv) {
  app.set("trust proxy", trustProxyEnv);
} else {
  app.set("trust proxy", "loopback");
}

// Security headers & TLS hardening middleware
app.use((req, res, next) => {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("X-XSS-Protection", "0");
  if (process.env.NODE_ENV === "production") {
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; media-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
  }

  // HSTS (HTTP Strict Transport Security) - active on secure connections
  // Uses req.secure which properly respects the trust proxy setting
  if (req.secure) {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  }

  // Force HTTPS redirect if requested via FORCE_HTTPS=true
  // Uses req.secure which properly respects the trust proxy setting
  if (process.env.FORCE_HTTPS === "true" && !req.secure && req.method === "GET") {
    const host = (req.headers.host || "").trim();
    const allowedHosts = process.env.ALLOWED_HOSTS?.split(",").map((h) => h.trim()).filter(Boolean) || [];
    const isLoopbackHost = /^(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(host);
    if ((allowedHosts.length > 0 && !allowedHosts.includes(host)) || (allowedHosts.length === 0 && !isLoopbackHost)) {
      return res.status(400).json({ error: "Invalid host for HTTPS redirect" });
    }
    return res.redirect(301, `https://${host}${req.originalUrl}`);
  }

  next();
});

app.use(operationalTelemetryMiddleware);
app.use(createApiJsonParser());
app.use(express.static(path.join(process.cwd(), "public")));

import { proxyRouter, compatProxyRouter } from './gateway/index.js';

// Unauthenticated health & auth routes
app.use("/api/health", healthRouter);
app.use("/api/auth", authRouter);

// Authentication Middleware for protected /api/* routes (validates session token or ARGUS_API_KEY)
app.use("/api", argusApiKeyAuth);
app.use("/api", requireAuthorizedDataScope);

// Protected API routes
app.use("/api/proxy", proxyRouter);
app.use("/v1", argusApiKeyAuth, requireAuthorizedDataScope, compatProxyRouter);
app.use("/api/target-routes", targetRoutesRouter);
app.use("/api/gateway", gatewayRouter);
app.use("/api/alerts", alertsRouter);
app.use("/api/threat-map", threatMapRouter);
app.use("/api/policy-rules", policyRulesRouter);
app.use("/api/shadow-ai", shadowAiRouter);
app.use("/api/audit-logs", auditLogsRouter);
app.use("/api/threat-intel", threatIntelRouter);
app.use("/api/organizations", organizationsRouter);

app.use(["/api", "/v1"], (_req, res) => {
  res.status(404).json({ error: "API route not found." });
});

// Centralized JSON error handling middleware for all /api routes
// Intercepts malformed JSON body errors and unhandled server errors to prevent HTML/stack trace leaks
app.use((err: any, req: express.Request, res: express.Response, next: express.NextFunction) => {
  const isSyntaxError = err instanceof SyntaxError && "body" in err;
  const isApiRoute = req.path.startsWith("/api");

  if (isSyntaxError && isApiRoute) {
    return res.status(400).json({ error: "Malformed JSON payload in request body." });
  }

  if (isApiRoute) {
    const statusCode = typeof err.status === "number" ? err.status : (typeof err.statusCode === "number" ? err.statusCode : 500);
    console.error(`[Argus API Error] ${req.method} ${req.path}:`, err?.message || err);
    return res.status(statusCode).json({
      error: process.env.NODE_ENV === "production" && statusCode === 500
        ? "Internal server error."
        : (err?.message || "Internal server error."),
    });
  }

  next(err);
});

// Setup Vite development middleware or static production serving
async function startServer() {
  // Execute database schema verification before listening
  try {
    await runMigrations();
    await hydrateGatewayState();
    await hydrateUsersAndTokensFromDb();
    await hydrateTargetRoutesFromDb();
    await hydrateAlertsFromDb();
    await hydratePolicyRulesFromDb();
    await hydrateShadowAiFromDb();

  } catch (err: any) {
    console.error("[Argus Database] FATAL: Failed to execute database migrations:", err?.message || err);
    process.exit(1);
  }

  const httpsRequested = isHttpsRequested();
  if (process.env.NODE_ENV === 'production' && !httpsRequested) {
    console.warn("[SECURITY NOTICE] Running without TLS. Ensure TLS is terminated at your load balancer/CDN.");
  }
  const sslOptions = httpsRequested ? await getSslOptions() : null;
  const isHttps = !!sslOptions;

  const server = isHttps
    ? https.createServer({ key: sslOptions.key, cert: sslOptions.cert, ca: sslOptions.ca }, app)
    : http.createServer(app);

  // Bound slow/incomplete inbound requests independently of provider execution.
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxRequestsPerSocket = 1_000;

  let closeDevelopmentServer: (() => Promise<void>) | undefined;
  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: {
          server,
        },
      },
      appType: "spa",
    });
    app.use(vite.middlewares);
    closeDevelopmentServer = () => vite.close();
  } else {
    const distPath = path.join(process.cwd(), "dist");
    serveProductionFrontend(app, distPath);
  }

  const HOST = process.env.HOST || "127.0.0.1";
  const protocol = isHttps ? "https" : "http";
  installGracefulShutdown(server, { closeDevelopmentServer });
  server.listen(PORT, HOST, () => {
    markRuntimeReady();
    console.log(`[Argus] Platform Server listening on ${protocol}://${HOST}:${PORT}`);
    if (isHttps && sslOptions) {
      console.log(`[Argus TLS] Protocol: TLSv1.3/TLSv1.2 active (${sslOptions.source})`);
      if (sslOptions.isAutoGenerated) {
        console.log("[Argus TLS] Note: Self-signed developer certificate active for localhost.");
      }
    }
  });
  return server;
}

startServer();
