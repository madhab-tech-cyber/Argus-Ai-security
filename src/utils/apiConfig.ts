export interface AuthUser {
  id?: string;
  name: string;
  initials: string;
  role: string;
  email?: string;
  clearance?: string;
  badge?: string;
}

const SESSION_TOKEN_STORAGE_KEY = "argus_soc_session_token";
const AUTH_USER_STORAGE_KEY = "argus_soc_auth_user";

// Keep session tokens exclusively in memory on the client; persistent sessions
// rely on the HttpOnly, SameSite=Strict cookie issued by /api/auth/*.
let inMemorySessionToken: string | null = null;

/**
 * Retrieves the active in-memory session token (never persisted in localStorage).
 */
export function getSessionToken(): string | null {
  try {
    if (localStorage.getItem(SESSION_TOKEN_STORAGE_KEY) !== null) {
      localStorage.removeItem(SESSION_TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore
  }
  return inMemorySessionToken;
}

/**
 * Sets or clears the in-memory session token (and purges legacy localStorage tokens).
 */
export function setSessionToken(token: string | null): void {
  inMemorySessionToken = token && token.trim() ? token.trim() : null;
  try {
    localStorage.removeItem(SESSION_TOKEN_STORAGE_KEY);
  } catch (err) {
    console.warn("Unable to clear legacy session token:", err);
  }
}

/**
 * Retrieves the cached authenticated operator profile.
 */
export function getStoredUser(): AuthUser | null {
  try {
    const saved = localStorage.getItem(AUTH_USER_STORAGE_KEY);
    return saved ? JSON.parse(saved) : null;
  } catch {
    return null;
  }
}

/**
 * Persists or clears the authenticated operator profile.
 */
export function setStoredUser(user: AuthUser | null): void {
  try {
    if (user) {
      localStorage.setItem(AUTH_USER_STORAGE_KEY, JSON.stringify(user));
    } else {
      localStorage.removeItem(AUTH_USER_STORAGE_KEY);
    }
  } catch (err) {
    console.warn("Unable to persist user profile:", err);
  }
}

/**
 * Clears active session credentials and operator state.
 */
export function clearAuthSession(): void {
  setSessionToken(null);
  setStoredUser(null);
}

/**
 * Builds HTTP headers for API requests using the authenticated user session token.
 * Note: Master API keys and server secrets are strictly server-side and never exposed to the client.
 */
export const getApiHeaders = (extraHeaders: Record<string, string> = {}): Record<string, string> => {
  const token = getSessionToken();
  const headers: Record<string, string> = {};

  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
    headers["x-session-token"] = token;
  }

  return {
    ...headers,
    ...extraHeaders,
  };
};

/**
 * Kept for compatibility with callers: authentication is always explicit.
 */
export async function refreshOrUnlockSession(): Promise<string | null> {
  // Never silently grant an administrator session to a browser.
  return null;
}

/**
 * Enhanced fetch wrapper that attaches session authentication and automatically
 * heals expired or missing credentials on 401 Unauthorized by acquiring a fresh token.
 */
export async function fetchWithAuth(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const headers = new Headers(init?.headers || {});
  let token = getSessionToken();

  if (!token) {
    token = await refreshOrUnlockSession();
  }

  if (token) {
    if (!headers.has("Authorization")) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    if (!headers.has("x-session-token")) {
      headers.set("x-session-token", token);
    }
  }

  // If body is present and Content-Type is not set, default to application/json
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(input, {
    credentials: "same-origin",
    ...init,
    headers,
  });

  // If unauthorized, attempt transparent self-healing once
  if (response.status === 401) {
    const newToken = await refreshOrUnlockSession();
    if (newToken) {
      const retryHeaders = new Headers(headers);
      retryHeaders.set("Authorization", `Bearer ${newToken}`);
      retryHeaders.set("x-session-token", newToken);
      return fetch(input, {
        credentials: "same-origin",
        ...init,
        headers: retryHeaders,
      });
    }
  }

  return response;
}
