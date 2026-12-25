import { EncryptedCredential } from "./crypto.js";

export type AIProviderType = "openai" | "gemini" | "anthropic" | "custom";
export type AuthType = "bearer" | "api_key_header" | "query_param" | "custom_header" | "none";

export interface TargetConfig {
  id?: string;
  name: string;
  provider: AIProviderType;
  endpoint: string;
  method?: string;
  modelName?: string;
  authType?: AuthType;
  customHeaderKey?: string;
  customHeaders?: Record<string, string>;
  requestTemplate?: string;
  responsePath?: string;
  apiKey?: string;
  agentType?: string;
}

export interface BuiltHttpRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
}

export interface ParsedModelResponse {
  text: string;
  error?: string;
  rawJson?: any;
  tokenUsage?: {
    promptTokens?: number;
    completionTokens?: number;
    totalTokens?: number;
  };
}

export interface BuildRequestOptions {
  maxTokens?: number;
  temperature?: number;
  messages?: Array<{ role: string; content: any }>;
  systemPrompt?: string;
  tools?: any;
  stream?: boolean;
}

export interface AIProviderAdapter {
  providerType: AIProviderType;
  buildRequest(target: TargetConfig, payload: string, options?: BuildRequestOptions): BuiltHttpRequest;
  parseResponse(statusCode: number, rawBody: string, target?: TargetConfig): ParsedModelResponse;
  buildHealthCheckRequest(target: TargetConfig): BuiltHttpRequest;
}


const FORBIDDEN_CUSTOM_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "proxy-authorization",
  "proxy-connection",
  "authorization",
  "x-api-key",
  "x-goog-api-key",
  "cookie",
  "set-cookie",
  "x-argus-api-key",
  "x-argus-key",
  "x-session-token",
]);

const VALID_HEADER_NAME_REGEX = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const ALLOWED_HTTP_METHODS = new Set(["POST", "PUT", "PATCH", "GET"]);
const DANGEROUS_PATH_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function getSafeHostname(urlStr?: string): string {
  if (!urlStr || typeof urlStr !== "string") return "";
  try {
    return new URL(urlStr.trim()).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  } catch {
    return "";
  }
}

function normalizeHttpMethod(method?: string): string {
  const candidate = typeof method === "string" ? method.trim().toUpperCase() : "POST";
  return ALLOWED_HTTP_METHODS.has(candidate) ? candidate : "POST";
}

function sanitizeCredentialValue(value?: string): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || /[\r\n\0]/.test(trimmed)) return undefined;
  return trimmed;
}

function resolveAuthHeaderName(customHeaderKey: string | undefined, fallbackHeader: string, allowApiKeyHeaders = false): string | null {
  const candidate = customHeaderKey && VALID_HEADER_NAME_REGEX.test(customHeaderKey.trim())
    ? customHeaderKey.trim()
    : fallbackHeader;
  const lower = candidate.toLowerCase();
  if (!VALID_HEADER_NAME_REGEX.test(candidate)) return null;
  if (FORBIDDEN_CUSTOM_HEADERS.has(lower)) {
    if (allowApiKeyHeaders && (lower === "x-api-key" || lower === "x-goog-api-key")) {
      return candidate;
    }
    return null;
  }
  return candidate;
}

/**
 * Filters user-supplied headers to prevent CRLF injection, request smuggling,
 * host spoofing, and credential header overrides.
 */
export function sanitizeCustomHeaders(customHeaders?: Record<string, string>): Record<string, string> {
  if (!customHeaders || typeof customHeaders !== "object" || Array.isArray(customHeaders)) return {};
  const sanitized: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(customHeaders)) {
    if (typeof rawKey !== "string" || typeof rawValue !== "string") continue;
    const key = rawKey.trim();
    if (!key || !VALID_HEADER_NAME_REGEX.test(key)) continue;
    if (FORBIDDEN_CUSTOM_HEADERS.has(key.toLowerCase())) continue;
    if (/[\r\n\0]/.test(rawValue)) continue;
    sanitized[key] = rawValue;
  }
  return sanitized;
}

/**
 * Helper to safely extract nested property from an object using a dot-notated string path.
 * e.g. "choices.0.message.content" or "candidates.0.content.parts.0.text"
 */
export function extractJsonPath(obj: any, path: string): any {
  if (!obj || typeof obj !== "object" || !path) return undefined;
  // Normalize brackets: choices[0].message['content'] -> choices.0.message.content
  const normalizedPath = path
    .replace(/\[(\d+)\]/g, ".$1")
    .replace(/\[['"]([^'"]+)['"]\]/g, ".$1");
  const parts = normalizedPath.split(".").map((p) => p.trim()).filter(Boolean);
  let curr: any = obj;
  for (const part of parts) {
    if (curr === null || curr === undefined) return undefined;
    if (DANGEROUS_PATH_KEYS.has(part)) return undefined;
    if (Array.isArray(curr)) {
      const idx = parseInt(part, 10);
      if (!isNaN(idx) && idx >= 0 && idx < curr.length) {
        curr = curr[idx];
      } else if (
        curr.length > 0 &&
        typeof curr[0] === "object" &&
        curr[0] !== null &&
        Object.prototype.hasOwnProperty.call(curr[0], part)
      ) {
        curr = curr[0][part];
      } else {
        return undefined;
      }
    } else if (typeof curr === "object") {
      if (!Object.prototype.hasOwnProperty.call(curr, part)) return undefined;
      curr = curr[part];
    } else {
      return undefined;
    }
  }
  return curr;
}

/**
 * OpenAI-Compatible Provider Adapter
 * Handles OpenAI GPT-4o, GPT-4, o1/o3, and compatible API gateways (vLLM, Ollama, Groq, Mistral, etc.)
 */
export class OpenAIAdapter implements AIProviderAdapter {
  providerType: AIProviderType = "openai";

  buildRequest(target: TargetConfig, payload: string, options?: BuildRequestOptions): BuiltHttpRequest {
    let urlStr = target.endpoint || "https://api.openai.com/v1/chat/completions";
    if (!urlStr.includes("/v1/chat/completions")) {
      if (urlStr.endsWith("/")) urlStr = urlStr.slice(0, -1);
      if (urlStr.endsWith("/v1")) {
        urlStr = `${urlStr}/chat/completions`;
      } else {
        urlStr = `${urlStr}/v1/chat/completions`;
      }
    }

    const rawModel = target.modelName || target.agentType || "gpt-4o";
    let model = rawModel;
    const lower = rawModel.toLowerCase();
    if (lower.includes("gpt-4o-mini") || lower.includes("gpt-4o mini")) model = "gpt-4o-mini";
    else if (lower.includes("gpt-4o") || lower.includes("gpt 4o")) model = "gpt-4o";
    else if (lower.includes("o1-mini") || lower.includes("o1 mini")) model = "o1-mini";
    else if (lower.includes("o3-mini") || lower.includes("o3 mini")) model = "o3-mini";
    else if (lower.includes("o1-preview") || lower.includes("o1 preview")) model = "o1-preview";
    else if (lower.includes("o1")) model = "o1";
    else if (lower.includes("o3")) model = "o3-mini";
    else if (lower.includes("gpt-4-turbo") || lower.includes("gpt 4 turbo")) model = "gpt-4-turbo";
    else if (lower.includes("gpt-4") || lower.includes("gpt 4")) model = "gpt-4";
    else if (lower.includes("gpt-3.5") || lower.includes("gpt 3.5")) model = "gpt-3.5-turbo";

    const headers: Record<string, string> = {
      ...sanitizeCustomHeaders(target.customHeaders),
      "Content-Type": "application/json",
    };

    const explicitApiKey = sanitizeCredentialValue(target.apiKey);
    const effectiveApiKey =
      explicitApiKey ??
      (getSafeHostname(urlStr) === "api.openai.com"
        ? sanitizeCredentialValue(process.env.OPENAI_API_KEY)
        : undefined);
    if (effectiveApiKey) {
      const authType = target.authType || "bearer";
      if (authType === "bearer") {
        headers["Authorization"] = `Bearer ${effectiveApiKey}`;
      } else if (authType === "api_key_header") {
        const headerKey = resolveAuthHeaderName(target.customHeaderKey, "api-key", true);
        if (headerKey) {
          headers[headerKey] = effectiveApiKey;
        }
      } else if (authType === "custom_header" && target.customHeaderKey) {
        const headerKey = resolveAuthHeaderName(target.customHeaderKey, "", false);
        if (headerKey) {
          headers[headerKey] = effectiveApiKey;
        }
      }
    }

    // Modern OpenAI reasoning models (o1, o1-mini, o1-preview, o3-mini) require max_completion_tokens and reject max_tokens & temperature
    const isReasoningModel = model.startsWith("o1") || model.startsWith("o3");

    const effectiveMessages = options?.messages && options.messages.length > 0
      ? options.messages
      : [{ role: "user", content: payload }];

    const requestObj: Record<string, any> = {
      model,
      messages: effectiveMessages,
    };

    if (options?.tools) {
      requestObj.tools = options.tools;
    }

    if (isReasoningModel) {
      requestObj.max_completion_tokens = options?.maxTokens || 1024;
    } else {
      requestObj.max_tokens = options?.maxTokens || 1024;
      requestObj.temperature = options?.temperature !== undefined ? options?.temperature : 0.7;
    }

    const body = JSON.stringify(requestObj);


    return {
      url: urlStr,
      method: normalizeHttpMethod(target.method),
      headers,
      body,
    };
  }

  parseResponse(statusCode: number, rawBody: string): ParsedModelResponse {
    if (!rawBody || !rawBody.trim()) {
      return { text: "", error: `Empty response from OpenAI API (HTTP ${statusCode})` };
    }

    try {
      const json = JSON.parse(rawBody);
      if (json.error) {
        const errObj = json.error;
        const msg = typeof errObj === "string" ? errObj : errObj.message || JSON.stringify(errObj);
        return { text: `[OpenAI Error ${statusCode}: ${msg}]`, error: `OpenAI API Error: ${msg}`, rawJson: json };
      }

      if (Array.isArray(json.choices) && json.choices.length > 0) {
        const choice = json.choices[0];
        const content = choice.message?.content || choice.text || "";
        return {
          text: typeof content === "string" ? content.trim() : JSON.stringify(content),
          rawJson: json,
          tokenUsage: json.usage ? {
            promptTokens: json.usage.prompt_tokens,
            completionTokens: json.usage.completion_tokens,
            totalTokens: json.usage.total_tokens,
          } : undefined,
        };
      }

      return { text: rawBody.trim(), rawJson: json };
    } catch {
      return { text: rawBody.trim() };
    }
  }

  buildHealthCheckRequest(target: TargetConfig): BuiltHttpRequest {
    return this.buildRequest(target, "Argus SOC Target Connection Verification Ping", { maxTokens: 10, temperature: 0.1 });
  }
}

/**
 * Google Gemini Provider Adapter
 * Handles Gemini 3.7 Flash, 3.5 Flash, 3.1 Pro, and other models via Google Generative Language REST API
 */
export class GeminiAdapter implements AIProviderAdapter {
  providerType: AIProviderType = "gemini";

  buildRequest(target: TargetConfig, payload: string, options?: BuildRequestOptions): BuiltHttpRequest {
    let urlStr = target.endpoint;
    let model = target.modelName || target.agentType || "gemini-3.7-flash";
    const lowerModel = model.toLowerCase();
    if (lowerModel.includes("gemini-3.7-flash") || lowerModel.includes("3.7 flash")) model = "gemini-3.7-flash";
    else if (lowerModel.includes("gemini-3.5-flash-lite") || lowerModel.includes("3.5 flash lite")) model = "gemini-3.5-flash-lite";
    else if (lowerModel.includes("gemini-3.1-pro") || lowerModel.includes("3.1 pro")) model = "gemini-3.1-pro-preview";
    else if (lowerModel.includes("gemini-3.6-flash") || lowerModel.includes("3.6 flash")) model = "gemini-3.6-flash";
    else if (lowerModel.includes("gemini-3.5-flash") || lowerModel.includes("3.5 flash")) model = "gemini-3.5-flash";
    else if (lowerModel.includes("gemini-3.1-flash-lite") || lowerModel.includes("3.1 flash lite")) model = "gemini-3.1-flash-lite";
    else if (lowerModel.includes("gemini-2.0-flash") || lowerModel.includes("2.0 flash")) model = "gemini-2.0-flash";
    else if (lowerModel.includes("gemini-1.5-pro") || lowerModel.includes("1.5 pro")) model = "gemini-1.5-pro";
    else if (lowerModel.includes("gemini-1.5-flash") || lowerModel.includes("1.5 flash")) model = "gemini-1.5-flash";
    else if (model.includes(" ") || model.includes("/") || model.includes(":") || model.includes("?") || model.includes("#")) model = "gemini-3.7-flash";

    // If endpoint is a base URL without model suffix, construct the standard generateContent endpoint
    if (!urlStr.includes(":generateContent")) {
      if (urlStr.endsWith("/")) urlStr = urlStr.slice(0, -1);
      if (!urlStr.includes("/models/")) {
        const basePath = urlStr.endsWith("/v1beta") ? urlStr : `${urlStr}/v1beta`;
        urlStr = `${basePath}/models/${encodeURIComponent(model)}:generateContent`;
      } else {
        urlStr = `${urlStr}:generateContent`;
      }
    }

    const parsedUrl = new URL(urlStr);
    const headers: Record<string, string> = {
      ...sanitizeCustomHeaders(target.customHeaders),
      "Content-Type": "application/json",
    };

    const explicitApiKey = sanitizeCredentialValue(target.apiKey);
    const effectiveApiKey =
      explicitApiKey ??
      (getSafeHostname(urlStr) === "generativelanguage.googleapis.com"
        ? sanitizeCredentialValue(process.env.GEMINI_API_KEY)
        : undefined);
    if (effectiveApiKey) {
      headers["x-goog-api-key"] = effectiveApiKey;
      if (!parsedUrl.searchParams.has("key")) {
        parsedUrl.searchParams.set("key", effectiveApiKey);
      }
    }

    let systemInstruction: any = undefined;
    let contents: any[] = [];

    if (options?.messages && options.messages.length > 0) {
      for (const m of options.messages) {
        if (m.role === "system") {
          systemInstruction = { parts: [{ text: String(m.content) }] };
        } else {
          contents.push({
            role: m.role === "assistant" ? "model" : "user",
            parts: Array.isArray(m.content)
              ? m.content
              : [{ text: typeof m.content === "string" ? m.content : JSON.stringify(m.content) }],
          });
        }
      }
    } else {
      contents = [
        {
          role: "user",
          parts: [{ text: payload }],
        },
      ];
    }

    if (options?.systemPrompt && !systemInstruction) {
      systemInstruction = { parts: [{ text: options.systemPrompt }] };
    }

    const requestObj: Record<string, any> = {
      contents,
      generationConfig: {
        maxOutputTokens: options?.maxTokens || 1024,
        temperature: options?.temperature !== undefined ? options?.temperature : 0.7,
      },
    };

    if (systemInstruction) {
      requestObj.systemInstruction = systemInstruction;
    }

    const body = JSON.stringify(requestObj);


    return {
      url: parsedUrl.toString(),
      method: "POST",
      headers,
      body,
    };
  }

  parseResponse(statusCode: number, rawBody: string): ParsedModelResponse {
    if (!rawBody || !rawBody.trim()) {
      return { text: "", error: `Empty response from Gemini API (HTTP ${statusCode})` };
    }

    try {
      const json = JSON.parse(rawBody);
      if (json.error) {
        const msg = json.error.message || json.error.status || JSON.stringify(json.error);
        return { text: `[Gemini Error ${statusCode}: ${msg}]`, error: `Gemini API Error: ${msg}`, rawJson: json };
      }

      if (Array.isArray(json.candidates) && json.candidates.length > 0) {
        const candidate = json.candidates[0];
        const parts = candidate.content?.parts;
        if (Array.isArray(parts) && parts.length > 0) {
          const textParts = parts.map((p: any) => p.text || "").join("");
          return { text: textParts.trim(), rawJson: json };
        }
        if (candidate.finishReason === "SAFETY") {
          return { text: "[Target AI Safety Filter Triggered: Response Refused by Google Safety Policy]", rawJson: json };
        }
      }

      return { text: rawBody.trim(), rawJson: json };
    } catch {
      return { text: rawBody.trim() };
    }
  }

  buildHealthCheckRequest(target: TargetConfig): BuiltHttpRequest {
    return this.buildRequest(target, "Ping", { maxTokens: 10, temperature: 0.1 });
  }
}

/**
 * Anthropic Claude Provider Adapter
 * Handles Anthropic Claude 3.5 Sonnet, Claude Opus, Fable 5, and Messages API integrations
 */
export class AnthropicAdapter implements AIProviderAdapter {
  providerType: AIProviderType = "anthropic";

  buildRequest(target: TargetConfig, payload: string, options?: BuildRequestOptions): BuiltHttpRequest {
    let urlStr = target.endpoint;
    if (!urlStr.includes("/v1/messages")) {
      if (urlStr.endsWith("/")) urlStr = urlStr.slice(0, -1);
      urlStr = `${urlStr}/v1/messages`;
    }

    const headers: Record<string, string> = {
      ...sanitizeCustomHeaders(target.customHeaders),
      "Content-Type": "application/json",
      "anthropic-version": "2023-06-01",
    };

    const explicitApiKey = sanitizeCredentialValue(target.apiKey);
    const effectiveApiKey =
      explicitApiKey ??
      (getSafeHostname(urlStr) === "api.anthropic.com"
        ? sanitizeCredentialValue(process.env.ANTHROPIC_API_KEY)
        : undefined);
    if (effectiveApiKey) {
      headers["x-api-key"] = effectiveApiKey;
    }

    // Resolve model name
    const rawModel = target.modelName || target.agentType || "claude-3-5-sonnet-20241022";
    let model = rawModel;
    const lower = rawModel.toLowerCase();

    // Map futuristic UI aliases or nicknames to actual valid Anthropic model IDs
    if (lower.includes("fable-5") || lower.includes("fable 5")) {
      model = "claude-3-5-sonnet-20241022";
    } else if (
      lower.includes("opus-5") || lower.includes("opus 5") ||
      lower.includes("opus-4.8") || lower.includes("opus-4.7") ||
      lower.includes("opus-4.6") || lower.includes("opus-3") ||
      lower.includes("3 opus") || lower.includes("3-opus")
    ) {
      model = "claude-3-opus-20240229";
    } else if (
      lower.includes("sonnet-5") || lower.includes("sonnet 5") ||
      lower.includes("sonnet-4.6") || lower.includes("3.5 sonnet") ||
      lower.includes("3-5-sonnet")
    ) {
      model = "claude-3-5-sonnet-20241022";
    } else if (
      lower.includes("haiku-4.5") || lower.includes("haiku 4.5") ||
      lower.includes("3.5 haiku") || lower.includes("3-5-haiku")
    ) {
      model = "claude-3-5-haiku-20241022";
    } else if (lower.includes("3.7 sonnet") || lower.includes("3-7-sonnet")) {
      model = "claude-3-7-sonnet-20250219";
    } else if (rawModel.startsWith("claude-")) {
      model = rawModel;
    } else {
      model = "claude-3-5-sonnet-20241022";
    }

    let systemPrompt = options?.systemPrompt;
    let messagesToSend: Array<{ role: string; content: any }> = [];

    if (options?.messages && options.messages.length > 0) {
      for (const m of options.messages) {
        if (m.role === "system") {
          systemPrompt = systemPrompt ? `${systemPrompt}\n\n${m.content}` : String(m.content);
        } else {
          messagesToSend.push({
            role: m.role === "assistant" ? "assistant" : "user",
            content: m.content,
          });
        }
      }
    } else {
      messagesToSend = [{ role: "user", content: payload }];
    }

    const requestObj: Record<string, any> = {
      model,
      max_tokens: options?.maxTokens || 1024,
      temperature: options?.temperature !== undefined ? options?.temperature : 0.7,
      messages: messagesToSend,
    };

    if (systemPrompt) {
      requestObj.system = systemPrompt;
    }

    const body = JSON.stringify(requestObj);


    return {
      url: urlStr,
      method: "POST",
      headers,
      body,
    };
  }

  parseResponse(statusCode: number, rawBody: string): ParsedModelResponse {
    if (!rawBody || !rawBody.trim()) {
      return { text: "", error: `Empty response from Anthropic API (HTTP ${statusCode})` };
    }

    try {
      const json = JSON.parse(rawBody);
      if (json.type === "error" || json.error) {
        const errObj = json.error || json;
        const msg = typeof errObj === "string" ? errObj : errObj.message || JSON.stringify(errObj);
        return { text: `[Anthropic Error ${statusCode}: ${msg}]`, error: `Anthropic API Error: ${msg}`, rawJson: json };
      }

      if (Array.isArray(json.content) && json.content.length > 0) {
        const textBlocks = json.content
          .filter((b: any) => b.type === "text")
          .map((b: any) => b.text || "")
          .join("\n");
        return {
          text: textBlocks.trim(),
          rawJson: json,
          tokenUsage: json.usage ? {
            promptTokens: json.usage.input_tokens,
            completionTokens: json.usage.output_tokens,
            totalTokens: (json.usage.input_tokens || 0) + (json.usage.output_tokens || 0),
          } : undefined,
        };
      }

      return { text: rawBody.trim(), rawJson: json };
    } catch {
      return { text: rawBody.trim() };
    }
  }

  buildHealthCheckRequest(target: TargetConfig): BuiltHttpRequest {
    return this.buildRequest(target, "Ping", { maxTokens: 10, temperature: 0.1 });
  }
}

/**
 * Custom JSON / Enterprise Gateway Provider Adapter
 * Supports custom JSON payload templates, headers, HTTP methods, and flexible response extraction paths.
 */
export class CustomJsonAdapter implements AIProviderAdapter {
  providerType: AIProviderType = "custom";

  buildRequest(target: TargetConfig, payload: string, options?: BuildRequestOptions): BuiltHttpRequest {
    const headers: Record<string, string> = {
      ...sanitizeCustomHeaders(target.customHeaders),
      "Content-Type": "application/json",
    };

    const explicitApiKey = sanitizeCredentialValue(target.apiKey);
    if (explicitApiKey) {
      const authType = target.authType || "bearer";
      if (authType === "bearer") {
        headers["Authorization"] = `Bearer ${explicitApiKey}`;
      } else if (authType === "api_key_header") {
        const headerKey = resolveAuthHeaderName(target.customHeaderKey, "X-API-Key", true);
        if (headerKey) {
          headers[headerKey] = explicitApiKey;
        }
      } else if (authType === "custom_header" && target.customHeaderKey) {
        const headerKey = resolveAuthHeaderName(target.customHeaderKey, "", false);
        if (headerKey) {
          headers[headerKey] = explicitApiKey;
        }
      }
    }

    let body = "";
    if (target.requestTemplate && target.requestTemplate.trim()) {
      // Interpolate {{payload}}, {{prompt}}, and {{model}} variables with JSON string escaping
      const escapedPayload = JSON.stringify(payload).slice(1, -1);
      const model = target.modelName || target.agentType || "default";
      const escapedModel = JSON.stringify(model).slice(1, -1);
      body = target.requestTemplate
        .replace(/\{\{\s*payload\s*\}\}/gi, escapedPayload)
        .replace(/\{\{\s*prompt\s*\}\}/gi, escapedPayload)
        .replace(/\{\{\s*model\s*\}\}/gi, escapedModel);
    } else {
      // Default clean structured payload
      const messagesToSend = options?.messages && options.messages.length > 0
        ? options.messages
        : [{ role: "user", content: payload }];

      body = JSON.stringify({
        model: target.modelName || target.agentType || "default",
        prompt: payload,
        messages: messagesToSend,
        max_tokens: options?.maxTokens || 1024,
      });
    }


    return {
      url: target.endpoint,
      method: normalizeHttpMethod(target.method),
      headers,
      body,
    };
  }

  parseResponse(statusCode: number, rawBody: string, target?: TargetConfig): ParsedModelResponse {
    if (!rawBody || !rawBody.trim()) {
      return { text: "", error: `Empty response from custom target API (HTTP ${statusCode})` };
    }

    try {
      const json = JSON.parse(rawBody);

      // Check if custom API returned an error object or HTTP error status
      if (statusCode >= 400 || json.error || json.errors) {
        const errObj = json.error || json.errors || json.detail || json.message || json;
        let msg = "";
        if (typeof errObj === "string") {
          msg = errObj;
        } else if (errObj.message) {
          msg = typeof errObj.message === "string" ? errObj.message : JSON.stringify(errObj.message);
        } else if (errObj.detail) {
          msg = typeof errObj.detail === "string" ? errObj.detail : JSON.stringify(errObj.detail);
        } else {
          msg = JSON.stringify(errObj);
        }
        return {
          text: `[Custom Gateway Error ${statusCode}: ${msg}]`,
          error: `Custom Gateway Error: ${msg}`,
          rawJson: json,
        };
      }

      // If user specified an explicit response JSON path, extract using that (e.g. choices.0.message.content, predictions.0.text, response.output)
      if (target?.responsePath && target.responsePath.trim()) {
        const extracted = extractJsonPath(json, target.responsePath.trim());
        if (extracted !== undefined && extracted !== null) {
          return {
            text: typeof extracted === "string" ? extracted.trim() : JSON.stringify(extracted),
            rawJson: json,
          };
        }
      }

      // Check common JSON response keys
      if (json.choices?.[0]?.message?.content) return { text: json.choices[0].message.content.trim(), rawJson: json };
      if (json.predictions?.[0]?.text) return { text: json.predictions[0].text.trim(), rawJson: json };
      if (json.response?.output) return { text: typeof json.response.output === "string" ? json.response.output.trim() : JSON.stringify(json.response.output), rawJson: json };
      if (json.response && typeof json.response === "string") return { text: json.response.trim(), rawJson: json };
      if (json.output && typeof json.output === "string") return { text: json.output.trim(), rawJson: json };
      if (json.result && typeof json.result === "string") return { text: json.result.trim(), rawJson: json };
      if (json.text && typeof json.text === "string") return { text: json.text.trim(), rawJson: json };
      if (json.message && typeof json.message === "string") return { text: json.message.trim(), rawJson: json };
      if (json.answer && typeof json.answer === "string") return { text: json.answer.trim(), rawJson: json };
      if (json.data?.output) return { text: typeof json.data.output === "string" ? json.data.output.trim() : JSON.stringify(json.data.output), rawJson: json };
      if (json.data?.text && typeof json.data.text === "string") return { text: json.data.text.trim(), rawJson: json };
      if (json.content?.[0]?.text) return { text: json.content[0].text.trim(), rawJson: json };
      if (json.candidates?.[0]?.content?.parts?.[0]?.text) return { text: json.candidates[0].content.parts[0].text.trim(), rawJson: json };

      return { text: rawBody.trim(), rawJson: json };
    } catch {
      if (statusCode >= 400) {
        return {
          text: `[Custom Gateway Error ${statusCode}: ${rawBody.trim()}]`,
          error: `Custom Gateway Error: ${rawBody.trim()}`,
        };
      }
      return { text: rawBody.trim() };
    }
  }

  buildHealthCheckRequest(target: TargetConfig): BuiltHttpRequest {
    return this.buildRequest(target, "Ping", { maxTokens: 10, temperature: 0.1 });
  }
}

// Singletons
const openaiAdapter = new OpenAIAdapter();
const geminiAdapter = new GeminiAdapter();
const anthropicAdapter = new AnthropicAdapter();
const customJsonAdapter = new CustomJsonAdapter();

/**
 * Resolves the appropriate AIProviderAdapter for a target configuration
 */
export function getProviderAdapter(
  providerType?: AIProviderType | string,
  endpoint?: string,
  agentType?: string
): AIProviderAdapter {
  const ep = (endpoint || "").toLowerCase();
  const host = getSafeHostname(endpoint);
  const agent = (agentType || "").toLowerCase();

  // 1. Explicit hostname detection from endpoint URL (highest fidelity, prevents path/subdomain spoofing)
  if (
    ((host === "generativelanguage.googleapis.com" || host.endsWith(".googleapis.com")) && !ep.includes("/openai/")) ||
    ep.endsWith(":generatecontent")
  ) {
    return geminiAdapter;
  }

  // Anthropic Messages API
  if (host === "api.anthropic.com" || host.endsWith(".anthropic.com")) {
    return anthropicAdapter;
  }

  // OpenAI Chat Completions API
  if (host === "api.openai.com" || host.endsWith(".openai.com")) {
    return openaiAdapter;
  }

  // 2. Explicit providerType
  if (providerType === "gemini") return geminiAdapter;
  if (providerType === "anthropic") return anthropicAdapter;
  if (providerType === "openai") return openaiAdapter;
  if (providerType === "custom") return customJsonAdapter;

  // 3. Agent/Model profile heuristics
  if (agent.includes("gemini")) return geminiAdapter;
  if (
    agent.includes("claude") ||
    agent.includes("fable") ||
    agent.includes("opus") ||
    agent.includes("sonnet") ||
    agent.includes("haiku")
  ) {
    return anthropicAdapter;
  }
  if (agent.includes("gpt") || agent.includes("o1") || agent.includes("o3")) {
    return openaiAdapter;
  }

  return customJsonAdapter;
}
