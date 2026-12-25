import crypto from "node:crypto";
import type { SessionUser } from "./auth.js";

export type OidcProviderId = "google" | "microsoft";

export interface OidcProviderConfig {
  id: OidcProviderId;
  name: string;
  clientId: string;
  clientSecret: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  expectedIssuers: string[];
  redirectUri: string;
  tenantId?: string;
}

interface PendingOidcState {
  provider: OidcProviderId;
  codeVerifier: string;
  nonce: string;
  redirectUri: string;
  organizationId: string | null;
  createdAtMs: number;
}

export interface VerifiedOidcClaims {
  sub: string;
  email: string;
  name: string;
  nonce?: string;
  emailVerified: boolean;
  issuer: string;
}

export interface OidcExchangeDeps {
  exchangeCodeForIdToken?: (opts: {
    config: OidcProviderConfig;
    code: string;
    codeVerifier: string;
    redirectUri: string;
  }) => Promise<string>;
  fetchJwks?: (jwksUri: string) => Promise<Array<Record<string, any>>>;
}

const STATE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_STATES = 500;
const pendingStates = new Map<string, PendingOidcState>();

function cleanExpiredStates(): void {
  const cutoff = Date.now() - STATE_TTL_MS;
  for (const [key, entry] of pendingStates.entries()) {
    if (entry.createdAtMs < cutoff) pendingStates.delete(key);
  }
}

export function getOidcProviderConfig(provider: string): OidcProviderConfig | null {
  const normalized = String(provider || "").toLowerCase().trim();
  const baseRedirect = (process.env.OIDC_REDIRECT_BASE_URL || process.env.APP_BASE_URL || "http://localhost:3000").replace(/\/+$/, "");

  if (normalized === "google") {
    const clientId = process.env.OIDC_GOOGLE_CLIENT_ID?.trim() || "";
    const clientSecret = process.env.OIDC_GOOGLE_CLIENT_SECRET?.trim() || "";
    return {
      id: "google",
      name: "Google Workspace OIDC",
      clientId,
      clientSecret,
      authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
      tokenEndpoint: "https://oauth2.googleapis.com/token",
      jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
      expectedIssuers: ["https://accounts.google.com", "accounts.google.com"],
      redirectUri: `${baseRedirect}/api/auth/sso/google/callback`,
    };
  }

  if (normalized === "microsoft") {
    const clientId = process.env.OIDC_MICROSOFT_CLIENT_ID?.trim() || "";
    const clientSecret = process.env.OIDC_MICROSOFT_CLIENT_SECRET?.trim() || "";
    const tenantId = process.env.OIDC_MICROSOFT_TENANT_ID?.trim() || "common";
    return {
      id: "microsoft",
      name: "Microsoft Entra ID OIDC",
      clientId,
      clientSecret,
      tenantId,
      authorizationEndpoint: `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/authorize`,
      tokenEndpoint: `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
      jwksUri: `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/discovery/v2.0/keys`,
      expectedIssuers: [
        `https://login.microsoftonline.com/${tenantId}/v2.0`,
        "https://login.microsoftonline.com/",
      ],
      redirectUri: `${baseRedirect}/api/auth/sso/microsoft/callback`,
    };
  }

  return null;
}

export function getOidcProvidersStatus() {
  return (["google", "microsoft"] as const).map((id) => {
    const cfg = getOidcProviderConfig(id)!;
    return {
      id: cfg.id,
      name: cfg.name,
      configured: Boolean(cfg.clientId && cfg.clientSecret),
      redirectUri: cfg.redirectUri,
      ...(cfg.tenantId ? { tenantId: cfg.tenantId } : {}),
    };
  });
}

function base64UrlEncode(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function beginOidcAuthorization(
  provider: OidcProviderId,
  options: { organizationId?: string | null; clientIdOverride?: string } = {},
) {
  cleanExpiredStates();
  const cfg = getOidcProviderConfig(provider);
  if (!cfg) {
    throw new Error(`Unsupported OIDC provider: ${provider}`);
  }
  const effectiveClientId = options.clientIdOverride || cfg.clientId;
  if (!effectiveClientId) {
    throw new Error(`OIDC provider '${provider}' is not configured (missing client ID).`);
  }

  const state = base64UrlEncode(crypto.randomBytes(24));
  const nonce = base64UrlEncode(crypto.randomBytes(24));
  const codeVerifier = base64UrlEncode(crypto.randomBytes(32));
  const codeChallenge = base64UrlEncode(crypto.createHash("sha256").update(codeVerifier).digest());

  if (pendingStates.size >= MAX_PENDING_STATES) {
    const oldest = pendingStates.keys().next().value;
    if (oldest) pendingStates.delete(oldest);
  }
  pendingStates.set(state, {
    provider,
    codeVerifier,
    nonce,
    redirectUri: cfg.redirectUri,
    organizationId: options.organizationId ?? null,
    createdAtMs: Date.now(),
  });

  const url = new URL(cfg.authorizationEndpoint);
  url.searchParams.set("client_id", effectiveClientId);
  url.searchParams.set("redirect_uri", cfg.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid email profile");
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");

  return {
    provider,
    state,
    nonce,
    authorizationUrl: url.toString(),
  };
}

function decodeJwtPart(segment: string): Record<string, any> {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
}

export function verifySignedOidcIdToken(input: {
  idToken: string;
  jwks: Array<Record<string, any>>;
  expectedAudience: string;
  expectedIssuers: string[];
  expectedNonce?: string;
}): VerifiedOidcClaims {
  const parts = input.idToken.split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed OIDC ID token.");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeJwtPart(headerB64);
  const claims = decodeJwtPart(payloadB64);

  if (header.alg !== "RS256" && header.alg !== "ES256") {
    throw new Error(`Unsupported OIDC ID token algorithm: ${header.alg || "none"}`);
  }

  const candidateKeys = input.jwks.filter((k) => !header.kid || !k.kid || k.kid === header.kid);
  if (!candidateKeys.length) {
    throw new Error("No matching JWKS verification key found for ID token.");
  }

  const signingInput = `${headerB64}.${payloadB64}`;
  const sigNorm = sigB64.replace(/-/g, "+").replace(/_/g, "/");
  const sigBuf = Buffer.from(sigNorm + "=".repeat((4 - (sigNorm.length % 4)) % 4), "base64");

  let verifiedSig = false;
  for (const jwk of candidateKeys) {
    try {
      const publicKey = crypto.createPublicKey({ key: jwk as any, format: "jwk" });
      if (header.alg === "RS256") {
        verifiedSig = crypto.verify("RSA-SHA256", Buffer.from(signingInput), publicKey, sigBuf);
      } else {
        verifiedSig = crypto.verify("sha256", Buffer.from(signingInput), { key: publicKey, dsaEncoding: "ieee-p1363" }, sigBuf);
      }
      if (verifiedSig) break;
    } catch {
      // try next matching key
    }
  }
  if (!verifiedSig) {
    throw new Error("OIDC ID token signature verification failed.");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || claims.exp <= nowSec) {
    throw new Error("OIDC ID token is expired.");
  }

  const audMatch = Array.isArray(claims.aud)
    ? claims.aud.includes(input.expectedAudience)
    : claims.aud === input.expectedAudience;
  if (!audMatch) {
    throw new Error("OIDC ID token audience mismatch.");
  }

  const issuer = String(claims.iss || "");
  const issuerAllowed = input.expectedIssuers.some(
    (allowed) => issuer === allowed || (allowed.endsWith("/") && issuer.startsWith(allowed)),
  );
  if (!issuerAllowed) {
    throw new Error("OIDC ID token issuer mismatch.");
  }

  if (input.expectedNonce && claims.nonce !== input.expectedNonce) {
    throw new Error("OIDC ID token nonce mismatch.");
  }

  const email = String(claims.email || claims.preferred_username || "").toLowerCase().trim();
  if (!email || !email.includes("@")) {
    throw new Error("OIDC ID token does not include a valid email claim.");
  }
  if (claims.email_verified === false) {
    throw new Error("OIDC email claim must be verified.");
  }

  const allowedDomainsRaw = process.env.OIDC_ALLOWED_DOMAINS?.trim();
  if (allowedDomainsRaw) {
    const allowedDomains = new Set(
      allowedDomainsRaw.split(",").map((d) => d.trim().toLowerCase()).filter(Boolean),
    );
    const domain = email.split("@")[1] || "";
    if (!allowedDomains.has(domain)) {
      throw new Error(`Email domain '${domain}' is not permitted for OIDC SSO.`);
    }
  }

  return {
    sub: String(claims.sub || email),
    email,
    name: String(claims.name || email.split("@")[0]),
    nonce: claims.nonce ? String(claims.nonce) : undefined,
    emailVerified: claims.email_verified !== false,
    issuer,
  };
}

export async function exchangeAndVerifyOidcCallback(
  provider: OidcProviderId,
  params: { code: string; state: string },
  deps: OidcExchangeDeps = {},
  overrides: { clientId?: string; clientSecret?: string } = {},
): Promise<{ claims: VerifiedOidcClaims; organizationId: string | null }> {
  cleanExpiredStates();
  const pending = pendingStates.get(params.state);
  if (!pending || pending.provider !== provider) {
    throw new Error("Invalid or expired OIDC state parameter.");
  }
  pendingStates.delete(params.state);

  const baseCfg = getOidcProviderConfig(provider);
  if (!baseCfg) {
    throw new Error(`Unsupported OIDC provider: ${provider}`);
  }
  const cfg: OidcProviderConfig = {
    ...baseCfg,
    clientId: overrides.clientId || baseCfg.clientId,
    clientSecret: overrides.clientSecret || baseCfg.clientSecret,
  };
  if (!cfg.clientId || !cfg.clientSecret) {
    throw new Error(`OIDC provider '${provider}' is missing client credentials.`);
  }

  let idToken: string;
  if (deps.exchangeCodeForIdToken) {
    idToken = await deps.exchangeCodeForIdToken({
      config: cfg,
      code: params.code,
      codeVerifier: pending.codeVerifier,
      redirectUri: pending.redirectUri,
    });
  } else {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code: params.code,
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      redirect_uri: pending.redirectUri,
      code_verifier: pending.codeVerifier,
    });
    const tokenRes = await fetch(cfg.tokenEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    if (!tokenRes.ok) {
      throw new Error(`OIDC token exchange failed with HTTP ${tokenRes.status}.`);
    }
    const tokenJson: any = await tokenRes.json();
    if (!tokenJson?.id_token) {
      throw new Error("OIDC token endpoint did not return an id_token.");
    }
    idToken = String(tokenJson.id_token);
  }

  let jwks: Array<Record<string, any>>;
  if (deps.fetchJwks) {
    jwks = await deps.fetchJwks(cfg.jwksUri);
  } else {
    const jwksRes = await fetch(cfg.jwksUri);
    if (!jwksRes.ok) {
      throw new Error(`Failed to fetch JWKS from provider (HTTP ${jwksRes.status}).`);
    }
    const jwksJson: any = await jwksRes.json();
    jwks = Array.isArray(jwksJson?.keys) ? jwksJson.keys : [];
  }

  const claims = verifySignedOidcIdToken({
    idToken,
    jwks,
    expectedAudience: cfg.clientId,
    expectedIssuers: cfg.expectedIssuers,
    expectedNonce: pending.nonce,
  });

  return { claims, organizationId: pending.organizationId };
}

export function resetOidcPendingStates(): void {
  pendingStates.clear();
}

export function isSsoProvisionedUser(user: SessionUser | null): boolean {
  return Boolean(user && user.email);
}
