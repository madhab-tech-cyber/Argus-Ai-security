import rateLimit, { ipKeyGenerator } from "express-rate-limit";
import crypto from "node:crypto";

export function rateLimitIdentity(req: any): string {
  const userId = req.user?.id;
  if (typeof userId === "string" && userId.trim()) {
    const organizationId = typeof req.user?.organizationId === "string"
      ? req.user.organizationId
      : "platform";
    return `user:${organizationId}:${userId.trim()}`;
  }

  const rawApiKey = req.headers?.["x-argus-api-key"] || req.headers?.["x-argus-key"] || req.headers?.["x-api-key"];
  const apiKey = Array.isArray(rawApiKey) ? rawApiKey[0] : rawApiKey;
  const authorization = typeof req.headers?.authorization === "string"
    ? req.headers.authorization.replace(/^Bearer\s+/i, "").trim()
    : "";
  const sessionToken = req.headers?.["x-session-token"] || authorization;
  const credential = typeof apiKey === "string" && apiKey.trim()
    ? apiKey.trim()
    : typeof sessionToken === "string" && sessionToken.trim()
      ? sessionToken.trim()
      : "";
  if (credential) {
    return `credential:${crypto.createHash("sha256").update(credential).digest("hex")}`;
  }

  return ipKeyGenerator(req.ip || req.socket?.remoteAddress || "anonymous");
}

// Rate Limiter for Gemini-backed AI analysis & offensive testing endpoints
export const geminiRateLimiter = rateLimit({
  windowMs: 60000, // 1 minute
  max: 200, // Up to 200 requests per minute to allow batch red-team scans and campaigns
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: rateLimitIdentity,
  handler: (req, res, _next, options) => {
    const rateLimitInfo = (req as any).rateLimit;
    const retryAfterSeconds = Math.max(
      1,
      rateLimitInfo?.resetTime instanceof Date
        ? Math.ceil((rateLimitInfo.resetTime.getTime() - Date.now()) / 1000)
        : Math.ceil(options.windowMs / 1000)
    );
    res.setHeader("Retry-After", String(retryAfterSeconds));
    res.status(429).json({
      error: "Rate limit exceeded. Please wait before retrying.",
      retryAfterSeconds,
    });
  },
});

// Live enforcement replays can consume customer model quota and create durable
// security events. Keep this substantially tighter than ordinary inspection.
export const replayRateLimiter = rateLimit({
  windowMs: 60_000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => {
    return rateLimitIdentity(req);
  },
  handler: (req, res, _next, options) => {
    const rateLimitInfo = (req as any).rateLimit;
    const retryAfterSeconds = Math.max(
      1,
      rateLimitInfo?.resetTime instanceof Date
        ? Math.ceil((rateLimitInfo.resetTime.getTime() - Date.now()) / 1000)
        : Math.ceil(options.windowMs / 1000),
    );
    res.setHeader("Retry-After", String(retryAfterSeconds));
    res.status(429).json({
      error: "Replay rate limit exceeded. Please wait before running another measured replay.",
      retryAfterSeconds,
    });
  },
});

/**
 * Dedicated Authentication Rate Limiter for POST /api/auth/login
 * Enforces a policy of maximum 5 failed login attempts per 15-minute window per client IP.
 * - Only failed attempts (status >= 400) count toward the limit (skipSuccessfulRequests: true).
 * - Executes before credential lookup and password hash verification to protect against brute-force attacks.
 * - Returns HTTP 429 Too Many Requests with Retry-After header when threshold is exceeded.
 */
export const authLoginRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 failed attempts allowed before rate limiting
  skipSuccessfulRequests: true, // Successful logins (HTTP < 400) do NOT consume rate limit
  standardHeaders: true, // Return standard RateLimit-* headers
  legacyHeaders: false,
  keyGenerator: (req) => {
    const ip = ipKeyGenerator(req.ip || req.socket.remoteAddress || "anonymous");
    const email = typeof req.body?.email === "string" ? req.body.email.toLowerCase().trim() : "";
    return email ? `${ip}:${crypto.createHash("sha256").update(email).digest("hex").slice(0, 16)}` : ip;
  },
  handler: (req, res, _next, options) => {
    const rateLimitInfo = (req as any).rateLimit;
    const retryAfterSeconds = Math.max(
      1,
      rateLimitInfo?.resetTime instanceof Date
        ? Math.ceil((rateLimitInfo.resetTime.getTime() - Date.now()) / 1000)
        : Math.ceil(options.windowMs / 1000)
    );
    res.setHeader("Retry-After", String(retryAfterSeconds));
    res.status(429).json({
      error: "Too many failed login attempts. Please try again later.",
      retryAfterSeconds,
    });
  },
});

/**
 * IP-wide brute-force/credential-spraying limiter across distinct target accounts.
 */
export const authIpFloodLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => ipKeyGenerator(req.ip || req.socket.remoteAddress || "anonymous"),
  handler: (req, res, _next, options) => {
    const rateLimitInfo = (req as any).rateLimit;
    const retryAfterSeconds = Math.max(
      1,
      rateLimitInfo?.resetTime instanceof Date
        ? Math.ceil((rateLimitInfo.resetTime.getTime() - Date.now()) / 1000)
        : Math.ceil(options.windowMs / 1000)
    );
    res.setHeader("Retry-After", String(retryAfterSeconds));
    res.status(429).json({
      error: "Too many failed authentication attempts from this IP. Please try again later.",
      retryAfterSeconds,
    });
  },
});

/**
 * Rate limiter for guest token issuance to prevent unbounded JWT minting.
 */
export const guestAuthRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => ipKeyGenerator(req.ip || req.socket?.remoteAddress || "anonymous"),
  handler: (req, res, _next, options) => {
    const rateLimitInfo = (req as any).rateLimit;
    const retryAfterSeconds = Math.max(
      1,
      rateLimitInfo?.resetTime instanceof Date
        ? Math.ceil((rateLimitInfo.resetTime.getTime() - Date.now()) / 1000)
        : Math.ceil(options.windowMs / 1000)
    );
    res.setHeader("Retry-After", String(retryAfterSeconds));
    res.status(429).json({
      error: "Too many guest session requests. Please try again later.",
      retryAfterSeconds,
    });
  },
});
