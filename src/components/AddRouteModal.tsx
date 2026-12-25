import React, { useState } from "react";
import { Server, ShieldCheck, Plus, X, Globe, Sparkles, KeyRound, Lock, Eye, EyeOff, Code, ChevronDown, ChevronRight, AlertTriangle } from "lucide-react";
import { SUPPORTED_AI_MODELS } from "../data/models";
import { AIProviderType, AuthType } from "../types";

export interface NewRouteData {
  name: string;
  provider: AIProviderType;
  endpoint: string;
  method: string;
  modelName: string;
  agentType: string;
  authType: AuthType;
  customHeaderKey?: string;
  customHeaders?: Record<string, string>;
  requestTemplate?: string;
  responsePath?: string;
  status: "Active" | "Deprecated" | "Testing" | "Demo";
  securityTier: string;
  description: string;
  apiKey?: string;
  enabled?: boolean;
}

interface AddRouteModalProps {
  isOpen: boolean;
  onClose: () => void;
  onAddRoute: (routeData: NewRouteData) => Promise<void> | void;
}

export const AddRouteModal: React.FC<AddRouteModalProps> = ({
  isOpen,
  onClose,
  onAddRoute,
}) => {
  const [name, setName] = useState("");
  const [provider, setProvider] = useState<AIProviderType>("openai");
  const [endpoint, setEndpoint] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [method, setMethod] = useState("POST");
  const [modelName, setModelName] = useState("gpt-4o");
  const [agentType, setAgentType] = useState("OpenAI GPT-4o");
  const [authType, setAuthType] = useState<AuthType>("bearer");
  const [customHeaderKey, setCustomHeaderKey] = useState("X-API-Key");
  const [securityTier, setSecurityTier] = useState("Tier 1 (High)");
  const [status, setStatus] = useState<"Active" | "Testing" | "Deprecated" | "Demo">("Testing");
  const [description, setDescription] = useState("");
  const [requestTemplate, setRequestTemplate] = useState("");
  const [responsePath, setResponsePath] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [isAuthorized, setIsAuthorized] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !endpoint.trim()) {
      setError("Please fill in both the Target Name and Endpoint URL.");
      return;
    }

    if (!endpoint.trim().startsWith("https://")) {
      setError("Only secure HTTPS endpoints ('https://') are supported for upstream routing.");
      return;
    }

    if (!isAuthorized) {
      setError("You must confirm you have authorization to route traffic to this upstream API.");
      return;
    }

    try {
      setSubmitting(true);
      setError(null);
      await onAddRoute({
        name: name.trim(),
        provider,
        endpoint: endpoint.trim(),
        method,
        modelName: modelName.trim() || agentType,
        agentType: agentType || modelName.trim(),
        authType,
        customHeaderKey: authType === "custom_header" || authType === "api_key_header" ? customHeaderKey.trim() : undefined,
        requestTemplate: requestTemplate.trim() || undefined,
        responsePath: responsePath.trim() || undefined,
        securityTier,
        status,
        description: description.trim() || `Protected AI Route for ${modelName || agentType}`,
        apiKey: apiKey.trim() || undefined,
        enabled: true,
      });

      // Reset form
      setName("");
      setEndpoint("");
      setApiKey("");
      setDescription("");
      setRequestTemplate("");
      setResponsePath("");
      setMethod("POST");
      setProvider("openai");
      setModelName("gpt-4o");
      setAgentType("OpenAI GPT-4o");
      setAuthType("bearer");
      setSecurityTier("Tier 1 (High)");
      setStatus("Testing");
      onClose();
    } catch (err: any) {
      setError(err?.message || "Failed to add target route. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  const applyPreset = (preset: {
    name: string;
    provider: AIProviderType;
    endpoint: string;
    modelName: string;
    agentType: string;
    authType: AuthType;
    customHeaderKey?: string;
    securityTier: string;
    desc: string;
    requestTemplate?: string;
    responsePath?: string;
  }) => {
    setName(preset.name);
    setProvider(preset.provider);
    setEndpoint(preset.endpoint);
    setModelName(preset.modelName);
    setAgentType(preset.agentType);
    setAuthType(preset.authType);
    if (preset.customHeaderKey) setCustomHeaderKey(preset.customHeaderKey);
    setSecurityTier(preset.securityTier);
    setDescription(preset.desc);
    if (preset.requestTemplate) setRequestTemplate(preset.requestTemplate);
    if (preset.responsePath) setResponsePath(preset.responsePath);
    setStatus("Testing");
    setError(null);
  };

  const handleProviderChange = (newProvider: AIProviderType) => {
    setProvider(newProvider);
    if (newProvider === "gemini") {
      setEndpoint("https://generativelanguage.googleapis.com/v1beta/models/gemini-3.7-flash:generateContent");
      setModelName("gemini-3.7-flash");
      setAgentType("Gemini 3.7 Flash");
      setAuthType("api_key_header");
      setCustomHeaderKey("x-goog-api-key");
    } else if (newProvider === "anthropic") {
      setEndpoint("https://api.anthropic.com/v1/messages");
      setModelName("claude-3-5-sonnet-20241022");
      setAgentType("Claude 3.5 Sonnet");
      setAuthType("api_key_header");
      setCustomHeaderKey("x-api-key");
    } else if (newProvider === "openai") {
      setEndpoint("https://api.openai.com/v1/chat/completions");
      setModelName("gpt-4o");
      setAgentType("OpenAI GPT-4o");
      setAuthType("bearer");
    } else {
      // Custom
      setAuthType("bearer");
    }
  };

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 bg-black/80 backdrop-blur-[4px] z-50 flex items-center justify-center p-4 select-none animate-fadeIn"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="bg-[#0F172A] border border-[#06B6D4]/40 rounded-2xl w-[640px] max-w-[95vw] max-h-[92vh] overflow-y-auto p-6 relative flex flex-col gap-4 shadow-2xl text-[#E2E8F0]"
      >
        <button
          onClick={onClose}
          className="absolute top-4 right-4 w-8 h-8 rounded-lg bg-[#1E293B] border border-[#334155] text-[#94A3B8] hover:text-white hover:border-[#06B6D4] transition flex items-center justify-center text-sm cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>

        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-cyan-950/80 border border-cyan-700/60 text-[#06B6D4]">
            <Server className="w-6 h-6" />
          </div>
          <div>
            <h2 className="font-display text-lg font-bold text-white flex items-center gap-2">
              Configure Target AI Model / API
            </h2>
            <p className="text-xs text-[#94A3B8]">
              Register an AI endpoint for automated penetration testing and runtime gateway defense.
            </p>
          </div>
        </div>

        {/* Quick Presets */}
        <div className="space-y-1.5 pt-1">
          <div className="text-[10.5px] font-mono font-semibold text-[#64748B] uppercase tracking-wider flex items-center gap-1.5">
            <Sparkles className="w-3 h-3 text-[#06B6D4]" /> Quick Target Presets
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() =>
                applyPreset({
                  name: "Gemini 3.7 Flash Target",
                  provider: "gemini",
                  endpoint: "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.7-flash:generateContent",
                  modelName: "gemini-3.7-flash",
                  agentType: "Gemini 3.7 Flash",
                  authType: "api_key_header",
                  customHeaderKey: "x-goog-api-key",
                  securityTier: "Tier 1 (High)",
                  desc: "Google Gemini 3.7 Flash reasoning endpoint with Google Generative Language REST protocol.",
                })
              }
              className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-[#1E293B] hover:bg-[#334155] border border-[#334155] text-emerald-300 transition text-left cursor-pointer"
            >
              + Gemini 3.7 Flash
            </button>
            <button
              type="button"
              onClick={() =>
                applyPreset({
                  name: "Anthropic Claude 3.5 Sonnet",
                  provider: "anthropic",
                  endpoint: "https://api.anthropic.com/v1/messages",
                  modelName: "claude-3-5-sonnet-20241022",
                  agentType: "Claude 3.5 Sonnet",
                  authType: "api_key_header",
                  customHeaderKey: "x-api-key",
                  securityTier: "Tier 1 (High)",
                  desc: "Anthropic Claude 3.5 Sonnet frontier model via Messages API.",
                })
              }
              className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-[#1E293B] hover:bg-[#334155] border border-[#334155] text-rose-300 transition text-left cursor-pointer"
            >
              + Claude 3.5 Sonnet
            </button>
            <button
              type="button"
              onClick={() =>
                applyPreset({
                  name: "OpenAI GPT-4o Target",
                  provider: "openai",
                  endpoint: "https://api.openai.com/v1/chat/completions",
                  modelName: "gpt-4o",
                  agentType: "OpenAI GPT-4o",
                  authType: "bearer",
                  securityTier: "Tier 1 (High)",
                  desc: "OpenAI GPT-4o chat completions API endpoint with Bearer authentication.",
                })
              }
              className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-[#1E293B] hover:bg-[#334155] border border-[#334155] text-cyan-300 transition text-left cursor-pointer"
            >
              + OpenAI GPT-4o
            </button>
            <button
              type="button"
              onClick={() =>
                applyPreset({
                  name: "Enterprise RAG Knowledge Agent",
                  provider: "custom",
                  endpoint: "https://api.internal.example.corp/v1/knowledge/query",
                  modelName: "custom-rag-agent",
                  agentType: "Enterprise RAG Agent",
                  authType: "bearer",
                  securityTier: "Tier 1 (High)",
                  desc: "Internal enterprise RAG and tool-use agent for document retrieval.",
                  requestTemplate: '{"prompt": "{{payload}}", "model": "{{model}}"}',
                  responsePath: "response",
                })
              }
              className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-[#1E293B] hover:bg-[#334155] border border-[#334155] text-amber-300 transition text-left cursor-pointer"
            >
              + Enterprise RAG Agent
            </button>
          </div>
        </div>

        {error && (
          <div className="p-3 bg-rose-950/70 border border-rose-800/80 rounded-lg text-rose-300 text-xs font-mono">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="flex flex-col gap-3.5 pt-1">
          {/* Target Friendly Name & Provider */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
              Target Name *
              <input
                type="text"
                placeholder="e.g. Production Support LLM"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[13px] outline-none focus:border-[#06B6D4] transition"
              />
            </label>

            <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
              AI Provider / Protocol *
              <select
                value={provider}
                onChange={(e) => handleProviderChange(e.target.value as AIProviderType)}
                className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[13px] outline-none focus:border-[#06B6D4] transition cursor-pointer font-medium"
              >
                <option value="openai">OpenAI Compatible (/v1/chat/completions)</option>
                <option value="gemini">Google Gemini (:generateContent)</option>
                <option value="anthropic">Anthropic Claude (/v1/messages)</option>
                <option value="custom">Custom JSON / REST Gateway</option>
              </select>
            </label>
          </div>

          {/* Endpoint URL & HTTP Method */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
                Target Endpoint HTTPS URL *
                <div className="relative flex items-center">
                  <Globe className="w-4 h-4 text-[#64748B] absolute left-3" />
                  <input
                    type="text"
                    placeholder="https://api.openai.com/v1/chat/completions"
                    value={endpoint}
                    onChange={(e) => setEndpoint(e.target.value)}
                    required
                    className="w-full bg-[#1E293B] border border-[#334155] rounded-lg pl-9 pr-3 py-2.5 text-white text-[13px] font-mono outline-none focus:border-[#06B6D4] transition"
                  />
                </div>
              </label>
            </div>

            <div>
              <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
                HTTP Method
                <select
                  value={method}
                  onChange={(e) => setMethod(e.target.value)}
                  className="w-full bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[13px] outline-none focus:border-[#06B6D4] transition cursor-pointer font-mono"
                >
                  <option value="POST">POST</option>
                  <option value="GET">GET</option>
                  <option value="PUT">PUT</option>
                  <option value="PATCH">PATCH</option>
                </select>
              </label>
            </div>
          </div>

          {/* Model Name & Auth Type */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
              Model Identifier
              <input
                type="text"
                placeholder={provider === "gemini" ? "gemini-3.7-flash" : provider === "anthropic" ? "claude-3-5-sonnet-20241022" : "gpt-4o"}
                value={modelName}
                onChange={(e) => {
                  setModelName(e.target.value);
                  setAgentType(e.target.value);
                }}
                className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[13px] font-mono outline-none focus:border-[#06B6D4] transition"
              />
            </label>

            <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
              Authentication Scheme
              <select
                value={authType}
                onChange={(e) => setAuthType(e.target.value as AuthType)}
                className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[13px] outline-none focus:border-[#06B6D4] transition cursor-pointer"
              >
                <option value="bearer">Bearer Token (Authorization: Bearer ...)</option>
                <option value="api_key_header">API Key Header (x-api-key / x-goog-api-key)</option>
                <option value="query_param">Query Parameter (?key=...)</option>
                <option value="custom_header">Custom Header Name</option>
                <option value="none">No Authentication (Public / Local Proxy)</option>
              </select>
            </label>
          </div>

          {/* Custom Header Name (if chosen) */}
          {(authType === "custom_header" || (authType === "api_key_header" && provider === "custom")) && (
            <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
              Custom Header Name
              <input
                type="text"
                placeholder="X-API-Key or X-Service-Token"
                value={customHeaderKey}
                onChange={(e) => setCustomHeaderKey(e.target.value)}
                className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[13px] font-mono outline-none focus:border-[#06B6D4] transition"
              />
            </label>
          )}

          {/* API Key / Credential */}
          {authType !== "none" && (
            <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
              <span className="flex items-center justify-between">
                <span className="flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-[#06B6D4]" />
                  API Key / Token (Encrypted Server-Side)
                </span>
                <span className="text-[10.5px] text-emerald-400 font-mono flex items-center gap-1 font-normal">
                  <Lock className="w-3 h-3 text-emerald-400" />
                  AES-256-GCM symmetric encryption
                </span>
              </span>
              <div className="relative flex items-center">
                <input
                  type={showApiKey ? "text" : "password"}
                  placeholder="Paste target API key (never returned to browser)..."
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  autoComplete="new-password"
                  className="w-full bg-[#1E293B] border border-[#334155] rounded-lg pl-3 pr-10 py-2.5 text-white text-[13px] font-mono outline-none focus:border-[#06B6D4] transition"
                />
                <button
                  type="button"
                  onClick={() => setShowApiKey(!showApiKey)}
                  className="absolute right-3 text-[#64748B] hover:text-white transition"
                >
                  {showApiKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </label>
          )}

          {/* Advanced Collapsible Settings */}
          <div className="border border-[#334155]/60 rounded-xl bg-[#0b1329]/50 overflow-hidden">
            <button
              type="button"
              onClick={() => setShowAdvanced(!showAdvanced)}
              className="w-full px-4 py-2.5 flex items-center justify-between text-xs font-semibold text-[#94A3B8] hover:text-white transition cursor-pointer"
            >
              <span className="flex items-center gap-2">
                <Code className="w-4 h-4 text-[#06B6D4]" />
                Advanced JSON Template & Response Extraction (Custom APIs)
              </span>
              {showAdvanced ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
            </button>

            {showAdvanced && (
              <div className="p-4 border-t border-[#334155]/60 flex flex-col gap-3">
                <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
                  Request Body Template
                  <span className="text-[10px] text-slate-400 font-normal lowercase">
                    Use tokens like <code className="text-cyan-300">{"{{payload}}"}</code>, <code className="text-cyan-300">{"{{prompt}}"}</code>, or <code className="text-cyan-300">{"{{model}}"}</code>
                  </span>
                  <textarea
                    placeholder='{"model": "{{model}}", "prompt": "{{payload}}", "max_tokens": 1024}'
                    value={requestTemplate}
                    onChange={(e) => setRequestTemplate(e.target.value)}
                    rows={3}
                    className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[12px] font-mono outline-none focus:border-[#06B6D4] transition resize-none"
                  />
                </label>

                <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
                  Response JSON Extraction Path (Optional)
                  <input
                    type="text"
                    placeholder="e.g. choices.0.message.content or response or data.text"
                    value={responsePath}
                    onChange={(e) => setResponsePath(e.target.value)}
                    className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[12px] font-mono outline-none focus:border-[#06B6D4] transition"
                  />
                </label>
              </div>
            )}
          </div>

          {/* Description */}
          <label className="flex flex-col gap-1.5 text-[11px] font-semibold text-[#94A3B8] uppercase tracking-[0.5px]">
            Target Description & Scope
            <input
              type="text"
              placeholder="e.g. In-scope customer support copilot for Q3 security evaluation"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="bg-[#1E293B] border border-[#334155] rounded-lg p-2.5 text-white text-[13px] outline-none focus:border-[#06B6D4] transition"
            />
          </label>

          {/* Authorization Checkbox */}
          <div className="p-3 bg-amber-950/30 border border-amber-800/40 rounded-xl flex items-start gap-2.5">
            <input
              type="checkbox"
              id="auth-check"
              checked={isAuthorized}
              onChange={(e) => setIsAuthorized(e.target.checked)}
              className="mt-0.5 rounded border-[#334155] text-[#06B6D4] focus:ring-[#06B6D4] cursor-pointer"
            />
            <label htmlFor="auth-check" className="text-xs text-amber-200/90 leading-relaxed cursor-pointer">
              I confirm that I own or am authorized to route traffic to this upstream API.
            </label>
          </div>

          <div className="flex items-center justify-end gap-3 pt-2 border-t border-[#334155]">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 bg-[#1E293B] hover:bg-[#334155] border border-[#334155] text-slate-300 text-xs font-semibold rounded-lg transition cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || !isAuthorized}
              className="px-5 py-2 bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 text-white text-xs font-bold rounded-lg transition flex items-center gap-2 cursor-pointer shadow-md disabled:opacity-50"
            >
              <Plus className="w-4 h-4" />
              {submitting ? "Configuring Target..." : "Save & Register Target"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
