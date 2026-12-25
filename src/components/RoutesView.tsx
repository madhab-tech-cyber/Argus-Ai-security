import React, { useState, useEffect } from "react";
import {
  Server,
  Activity,
  CheckCircle2,
  ShieldOff,
  Search,
  Plus,
  Trash2,
  Play,
  ShieldCheck,
  Zap,
  Lock,
  ExternalLink,
  RefreshCw,
  AlertTriangle,
  Cpu,
  Check,
} from "lucide-react";
import { AddRouteModal, NewRouteData } from "./AddRouteModal";
import { getApiHeaders } from "../utils/apiConfig";
import { TargetRoute, AIProviderType } from "../types";

interface RoutesViewProps {
  onToast?: (msg: string) => void;
}

export function RoutesView({ onToast }: RoutesViewProps) {
  const [routes, setRoutes] = useState<TargetRoute[]>([]);
  const [loading, setLoading] = useState(true);
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [providerFilter, setProviderFilter] = useState<string>("ALL");
  const [testingRouteId, setTestingRouteId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{
    routeId: string;
    connected: boolean;
    statusCode?: number;
    latencyMs: number;
    message?: string;
    error?: string;
    sampleResponse?: string;
  } | null>(null);

  const fetchRoutes = () => {
    setLoading(true);
    fetch("/api/target-routes", {
      headers: getApiHeaders(),
    })
      .then((res) => res.json())
      .then((data) => {
        setRoutes(data.routes || []);
        setLoading(false);
      })
      .catch((err) => {
        console.error("Failed to fetch target routes:", err);
        setLoading(false);
      });
  };

  useEffect(() => {
    fetchRoutes();
  }, []);

  const handleAddRoute = async (newRouteData: NewRouteData) => {
    try {
      const res = await fetch("/api/target-routes", {
        method: "POST",
        headers: getApiHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(newRouteData),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.error || "Server rejected route creation.");
      }

      const data = await res.json();
      if (data.route) {
        setRoutes((prev) => [data.route, ...prev]);
        if (onToast) {
          onToast(`✅ Target AI "${data.route.name}" configured successfully.`);
        }
      }
    } catch (err: any) {
      if (onToast) {
        onToast(`⚠️ ${err?.message || "Failed to add target route."}`);
      }
      throw err;
    }
  };

  const handleDeleteRoute = async (id: string, name: string) => {
    try {
      await fetch(`/api/target-routes/${id}`, {
        method: "DELETE",
        headers: getApiHeaders(),
      });
      setRoutes((prev) => prev.filter((r) => r.id !== id));
      if (onToast) {
        onToast(`🗑️ Target "${name}" deregistered.`);
      }
    } catch {
      setRoutes((prev) => prev.filter((r) => r.id !== id));
      if (onToast) {
        onToast(`🗑️ Target "${name}" removed.`);
      }
    }
  };

  const handleToggleStatus = (id: string) => {
    setRoutes((prev) =>
      prev.map((r) => {
        if (r.id === id) {
          const nextStatus: "Active" | "Testing" | "Deprecated" | "Demo" =
            r.status === "Demo"
              ? "Testing"
              : r.status === "Active"
              ? "Testing"
              : r.status === "Testing"
              ? "Deprecated"
              : "Active";
          if (onToast) {
            onToast(`🔄 Target "${r.name}" status switched to ${nextStatus}.`);
          }
          return { ...r, status: nextStatus };
        }
        return r;
      })
    );
  };

  const handleTestRoute = async (route: TargetRoute) => {
    setTestingRouteId(route.id);
    setTestResult(null);
    try {
      const res = await fetch(`/api/target-routes/${route.id}/test-connection`, {
        method: "POST",
        headers: getApiHeaders(),
      });
      const data = await res.json();
      setTestingRouteId(null);
      setTestResult({
        routeId: route.id,
        connected: !!data.connected,
        statusCode: data.statusCode,
        latencyMs: data.latencyMs,
        message: data.message,
        error: data.error,
        sampleResponse: data.sampleResponse,
      });

      if (data.connected) {
        setRoutes((prev) =>
          prev.map((r) =>
            r.id === route.id
              ? {
                  ...r,
                  status: "Active",
                  lastTestedAt: new Date().toISOString(),
                  lastTestLatencyMs: data.latencyMs,
                  lastTestStatus: "OK",
                }
              : r
          )
        );
        if (onToast) {
          onToast(`⚡ Connection OK: ${route.name} verified in ${data.latencyMs}ms.`);
        }
      } else {
        if (onToast) {
          onToast(`⚠️ Connection Test Failed for ${route.name}: ${data.error || "Endpoint error"}`);
        }
      }
    } catch (err: any) {
      setTestingRouteId(null);
      setTestResult({
        routeId: route.id,
        connected: false,
        latencyMs: 0,
        error: err?.message || "Failed to initiate probe.",
      });
      if (onToast) {
        onToast(`⚠️ Test Connection Error: ${err?.message || "Failed to reach target."}`);
      }
    }
  };

  const filteredRoutes = routes.filter((r) => {
    const matchesStatus = statusFilter === "ALL" || r.status === statusFilter;
    const matchesProvider = providerFilter === "ALL" || r.provider === providerFilter;
    const matchesSearch =
      r.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      r.endpoint.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (r.modelName && r.modelName.toLowerCase().includes(searchQuery.toLowerCase())) ||
      (r.agentType && r.agentType.toLowerCase().includes(searchQuery.toLowerCase())) ||
      (r.description && r.description.toLowerCase().includes(searchQuery.toLowerCase()));
    return matchesStatus && matchesProvider && matchesSearch;
  });

  const getProviderBadge = (provider: AIProviderType) => {
    switch (provider) {
      case "gemini":
        return {
          label: "Google Gemini",
          className: "bg-emerald-950/80 border-emerald-700/60 text-emerald-300",
        };
      case "anthropic":
        return {
          label: "Anthropic Claude",
          className: "bg-rose-950/80 border-rose-700/60 text-rose-300",
        };
      case "openai":
        return {
          label: "OpenAI API",
          className: "bg-cyan-950/80 border-cyan-700/60 text-cyan-300",
        };
      case "custom":
      default:
        return {
          label: "Custom JSON",
          className: "bg-amber-950/80 border-amber-700/60 text-amber-300",
        };
    }
  };

  return (
    <div className="h-full flex flex-col space-y-6 text-white max-w-7xl mx-auto w-full">
      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <h1 className="text-2xl font-bold font-display text-white tracking-tight">Target AI Scanning & Routes</h1>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-300">
              {routes.length} Targets Configured
            </span>
          </div>
          <p className="text-xs text-[#94A3B8] mt-1">
            Configure live AI target APIs (OpenAI, Gemini, Anthropic, Custom REST) for automated red-team security scans and gateway protection.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={fetchRoutes}
            className="p-2 bg-[#1E293B] hover:bg-[#334155] border border-[#334155] text-slate-300 rounded-lg transition cursor-pointer"
            title="Refresh routes list"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
          </button>
          <button
            onClick={() => setIsAddModalOpen(true)}
            className="px-4 py-2 bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 text-white text-xs font-bold rounded-lg transition flex items-center gap-2 w-fit cursor-pointer shadow-md"
          >
            <Plus className="w-4 h-4" />
            Add Target AI Model
          </button>
        </div>
      </div>

      {/* Test Result Toast/Banner */}
      {testResult && (
        <div
          className={`p-3.5 rounded-xl border flex items-start justify-between gap-3 text-xs font-mono animate-fadeIn ${
            testResult.connected
              ? "bg-emerald-950/70 border-emerald-700 text-emerald-200"
              : "bg-rose-950/70 border-rose-700 text-rose-200"
          }`}
        >
          <div className="flex items-start gap-2.5">
            {testResult.connected ? (
              <Check className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            )}
            <div>
              <div className="font-bold flex items-center gap-2">
                {testResult.connected ? "Connection Verification Succeeded" : "Connection Verification Failed"}
                <span className="text-[10px] opacity-80">({testResult.latencyMs}ms)</span>
                {testResult.statusCode && (
                  <span className="px-1.5 py-0.2 rounded bg-black/40 text-[10px]">
                    HTTP {testResult.statusCode}
                  </span>
                )}
              </div>
              <div className="text-[11px] mt-0.5 opacity-90">
                {testResult.connected
                  ? testResult.message || "Model responded with valid payload."
                  : testResult.error || "Unable to reach target endpoint."}
              </div>
              {testResult.sampleResponse && (
                <div className="mt-1 text-[10px] text-emerald-300/80 bg-black/30 p-1.5 rounded font-mono truncate max-w-xl">
                  Sample: {testResult.sampleResponse}
                </div>
              )}
            </div>
          </div>
          <button
            onClick={() => setTestResult(null)}
            className="text-slate-400 hover:text-white text-xs cursor-pointer"
          >
            ✕
          </button>
        </div>
      )}

      {/* Main Table Container */}
      <div className="bg-[#0B1221] rounded-xl border border-[#1E2D50] overflow-hidden flex flex-col shadow-lg">
        <div className="p-4 border-b border-[#1E2D50] bg-[#111827] flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          {/* Search Box */}
          <div className="flex-1 relative">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-[#64748B]" />
            <input
              type="text"
              placeholder="Search targets by name, URL, provider, model, or description..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-[#1A233A] border border-[#2A3F6E] rounded-lg pl-9 pr-4 py-2 text-xs text-white placeholder-[#64748B] focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>

          {/* Filters */}
          <div className="flex flex-wrap items-center gap-2">
            {/* Provider Filter */}
            <div className="flex items-center space-x-1 text-xs font-mono">
              {["ALL", "openai", "gemini", "anthropic", "custom"].map((p) => (
                <button
                  key={p}
                  onClick={() => setProviderFilter(p)}
                  className={`px-2 py-1 rounded-lg transition border cursor-pointer uppercase text-[10.5px] ${
                    providerFilter === p
                      ? "bg-cyan-950 border-cyan-700 text-cyan-300 font-semibold"
                      : "bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {p === "ALL" ? "All Providers" : p}
                </button>
              ))}
            </div>

            {/* Status Filter */}
            <div className="flex items-center space-x-1 text-xs font-mono">
              {["ALL", "Active", "Testing", "Demo"].map((status) => (
                <button
                  key={status}
                  onClick={() => setStatusFilter(status)}
                  className={`px-2 py-1 rounded-lg transition border cursor-pointer text-[10.5px] ${
                    statusFilter === status
                      ? "bg-indigo-950 border-indigo-700 text-indigo-300 font-semibold"
                      : "bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {status}
                </button>
              ))}
            </div>
          </div>
        </div>

        {loading ? (
          <div className="p-8 text-center text-[#94A3B8] text-xs font-mono">Loading configured target AI models...</div>
        ) : filteredRoutes.length === 0 ? (
          <div className="p-12 text-center text-[#94A3B8] text-xs font-mono space-y-2">
            <div>No target AI models found matching filter criteria.</div>
            <button
              onClick={() => setIsAddModalOpen(true)}
              className="text-cyan-400 underline hover:text-cyan-300 text-xs font-mono cursor-pointer"
            >
              + Click here to configure a new target AI
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#111827] border-b border-[#1E2D50] text-[11px] font-semibold text-[#94A3B8] uppercase tracking-wider font-mono">
                  <th className="px-4 py-3">Target AI / Protocol</th>
                  <th className="px-4 py-3">Endpoint URL</th>
                  <th className="px-4 py-3">Model / Auth</th>
                  <th className="px-4 py-3">Security Tier</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2D50]">
                {filteredRoutes.map((route) => {
                  const providerBadge = getProviderBadge(route.provider);
                  return (
                    <tr key={route.id} className="hover:bg-[#131B2F] transition group">
                      {/* Target Name & Provider */}
                      <td className="px-4 py-3 align-middle">
                        <div className="flex items-start gap-3">
                          <div className="mt-0.5 p-1.5 rounded-lg bg-[#1E2D50] text-cyan-400 shrink-0">
                            <Cpu className="w-4 h-4" />
                          </div>
                          <div>
                            <div className="font-semibold text-xs text-white flex items-center gap-1.5 flex-wrap">
                              {route.name}
                              <span className={`inline-flex items-center px-1.5 py-0.2 rounded border text-[9.5px] font-mono font-medium ${providerBadge.className}`}>
                                {providerBadge.label}
                              </span>
                              {route.hasCredential && (
                                <span
                                  className="inline-flex items-center gap-1 px-1.5 py-0.2 rounded bg-emerald-950/70 border border-emerald-800/60 text-[9.5px] font-mono text-emerald-300"
                                  title="API key stored encrypted with AES-256-GCM"
                                >
                                  <Lock className="w-2.5 h-2.5 text-emerald-400" />
                                  AES-256 Auth
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] text-[#94A3B8] mt-0.5 max-w-xs leading-relaxed">
                              {route.description}
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* Endpoint */}
                      <td className="px-4 py-3 align-middle">
                        <div className="flex items-center gap-2">
                          <span className="px-1.5 py-0.5 rounded bg-[#1E2D50] text-cyan-300 text-[10px] font-bold font-mono">
                            {route.method}
                          </span>
                          <span
                            className="text-xs text-[#E2E8F0] font-mono truncate max-w-[220px]"
                            title={route.endpoint}
                          >
                            {route.endpoint}
                          </span>
                        </div>
                      </td>

                      {/* Model & Auth Scheme */}
                      <td className="px-4 py-3 align-middle">
                        <div className="flex flex-col gap-1">
                          <span className="inline-flex items-center px-2 py-0.5 rounded bg-[#1A233A] border border-[#2A3F6E] text-[11px] font-mono text-cyan-200 w-fit">
                            {route.modelName || route.agentType}
                          </span>
                          <span className="text-[10px] font-mono text-slate-400">
                            Auth: {route.authType.replace("_", " ")}
                          </span>
                        </div>
                      </td>

                      {/* Security Tier */}
                      <td className="px-4 py-3 align-middle">
                        <span
                          className={`text-xs font-semibold ${
                            route.securityTier.includes("High")
                              ? "text-[#EF4444]"
                              : route.securityTier.includes("Medium")
                              ? "text-[#F59E0B]"
                              : "text-[#10B981]"
                          }`}
                        >
                          {route.securityTier}
                        </span>
                      </td>

                      {/* Status */}
                      <td className="px-4 py-3 align-middle">
                        <button
                          onClick={() => handleToggleStatus(route.id)}
                          title="Click to toggle status"
                          className="flex items-center gap-1.5 cursor-pointer group-hover:underline"
                        >
                          {route.status === "Active" ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-[#10B981]" />
                          ) : route.status === "Testing" ? (
                            <Activity className="w-3.5 h-3.5 text-[#F59E0B]" />
                          ) : route.status === "Demo" ? (
                            <Zap className="w-3.5 h-3.5 text-[#06B6D4]" />
                          ) : (
                            <ShieldOff className="w-3.5 h-3.5 text-[#64748B]" />
                          )}
                          <span
                            className={`text-xs font-medium font-mono ${
                              route.status === "Active"
                                ? "text-[#10B981]"
                                : route.status === "Testing"
                                ? "text-[#F59E0B]"
                                : route.status === "Demo"
                                ? "text-[#06B6D4]"
                                : "text-[#64748B]"
                            }`}
                          >
                            {route.status}
                          </span>
                        </button>
                      </td>

                      {/* Actions */}
                      <td className="px-4 py-3 align-middle text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          {/* Test Connection Button */}
                          <button
                            onClick={() => handleTestRoute(route)}
                            disabled={testingRouteId === route.id}
                            title="Verify target reachability and credentials"
                            className="px-2.5 py-1 bg-[#1E293B] hover:bg-[#334155] border border-[#334155] text-cyan-300 text-[11px] font-mono rounded transition flex items-center gap-1 cursor-pointer disabled:opacity-50"
                          >
                            <Play className={`w-3 h-3 text-cyan-400 ${testingRouteId === route.id ? "animate-spin" : ""}`} />
                            {testingRouteId === route.id ? "Testing..." : "Test"}
                          </button>

                          {/* Delete */}
                          <button
                            onClick={() => handleDeleteRoute(route.id, route.name)}
                            title="Delete target route"
                            className="p-1 text-slate-500 hover:text-rose-400 transition cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add Target Route Modal */}
      <AddRouteModal
        isOpen={isAddModalOpen}
        onClose={() => setIsAddModalOpen(false)}
        onAddRoute={handleAddRoute}
      />
    </div>
  );
}
