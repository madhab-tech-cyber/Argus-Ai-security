import React, { useState, useEffect, useMemo } from "react";
import { ProvenanceBadge } from "./common/ProvenanceBadge";
import {
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Search,
  ShieldAlert,
  ShieldCheck,
  Filter,
  CheckCircle2,
  AlertTriangle,
  AlertOctagon,
  Clock,
  Terminal,
  RefreshCw,
  X,
  Lock,
  Loader2,
  Activity,
  Layers,
  Trash2,
} from "lucide-react";
import { getApiHeaders, getSessionToken } from "../utils/apiConfig";

export interface SecurityAlert {
  id: string;
  timestamp: string;
  source: "GATEWAY" | "REDTEAM" | "CAMPAIGN" | string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  category: string;
  summary: string;
  refId: string;
  status: "NEW" | "INVESTIGATING" | "TRIAGED" | "RESOLVED";
  endpoint?: string;
  mitigation?: string;
}

interface AlertsViewProps {
  onToast?: (message: string) => void;
  userRole?: string;
}

export const AlertsView: React.FC<AlertsViewProps> = ({ onToast, userRole }) => {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(15);
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null);

  // Synchronization & rollback tracking states
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingAlertIds, setPendingAlertIds] = useState<Set<string>>(new Set());
  const [isDismissingAll, setIsDismissingAll] = useState<boolean>(false);
  const [isTriagingPage, setIsTriagingPage] = useState<boolean>(false);

  /**
   * Helper to inspect response status and extract meaningful error details without swallowing.
   */
  const parseApiError = async (res: Response, defaultMessage: string): Promise<string> => {
    let errorDetail = "";
    try {
      const contentType = res.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        const data = await res.json();
        errorDetail = data.error || data.message || "";
      } else {
        const text = await res.text();
        errorDetail = text.slice(0, 100);
      }
    } catch {
      // ignore
    }

    const status = res.status;
    if (status === 401) {
      return errorDetail
        ? `Unauthorized (401): ${errorDetail}`
        : "Unauthorized (401): Session expired or invalid authentication credentials.";
    }
    if (status === 403) {
      return errorDetail
        ? `Forbidden (403): ${errorDetail}`
        : "Forbidden (403): Insufficient operator permissions to modify security alert.";
    }
    if (status === 404) {
      return errorDetail
        ? `Not Found (404): ${errorDetail}`
        : "Not Found (404): Security alert does not exist on backend.";
    }
    if (status === 500) {
      return errorDetail
        ? `Internal Server Error (500): ${errorDetail}`
        : "Internal Server Error (500): Backend processing failure.";
    }
    return errorDetail || `${defaultMessage} (HTTP ${status})`;
  };

  const fetchAlerts = async () => {
    try {
      setLoading(true);
      const res = await fetch("/api/alerts", {
        headers: getApiHeaders(),
      });
      if (res.ok) {
        const contentType = res.headers.get("content-type") || "";
        if (contentType.includes("application/json")) {
          const data = await res.json();
          setAlerts(Array.isArray(data) ? data : data.alerts || []);
        } else {
          throw new Error("Malformed API response: Expected JSON array of alerts.");
        }
      } else if (res.status === 429) {
        console.warn("[Argus] Rate limit reached while fetching alerts. Retaining current alerts state.");
      } else {
        const errorMsg = await parseApiError(res, "Failed to fetch alerts");
        setActionError(errorMsg);
        if (onToast) onToast(`⚠️ ${errorMsg}`);
        console.warn("[Argus] Failed to fetch alerts:", errorMsg);
      }
    } catch (err: any) {
      const isNet =
        err instanceof TypeError &&
        (err.message?.toLowerCase().includes("fetch") ||
          err.message?.toLowerCase().includes("network"));
      const msg = isNet
        ? "Network failure: Unable to reach backend alerts service."
        : err?.message || "Failed to load security alerts.";
      setActionError(msg);
      if (onToast) onToast(`⚠️ ${msg}`);
      console.warn("[Argus] Error fetching alerts:", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();

    // Real-time SSE subscription: incoming gateway and system alerts appear dynamically without page refresh
    let isUnmounted = false;
    const token = getSessionToken();
    const streamUrl = token
      ? `/api/alerts/stream?token=${encodeURIComponent(token)}`
      : `/api/alerts/stream`;

    let eventSource: EventSource | null = null;
    let handleAlertEvent: ((event: MessageEvent) => void) | null = null;

    try {
      eventSource = new EventSource(streamUrl);

      handleAlertEvent = (event: MessageEvent) => {
        if (isUnmounted) return;
        try {
          const raw = typeof event.data === "string" ? JSON.parse(event.data) : event.data;
          if (!raw || typeof raw !== "object" || !raw.id) return;

          setAlerts((prev) => {
            if (prev.some((a) => a.id === raw.id)) return prev;
            return [raw, ...prev];
          });
        } catch (err) {
          console.warn("[AlertsView] Failed to parse SSE alert event:", err);
        }
      };

      eventSource.addEventListener("alert", handleAlertEvent);
      eventSource.onmessage = handleAlertEvent;
    } catch (err) {
      console.warn("[AlertsView] EventSource initialization failed:", err);
    }

    return () => {
      isUnmounted = true;
      if (eventSource) {
        if (handleAlertEvent) {
          eventSource.removeEventListener("alert", handleAlertEvent);
        }
        eventSource.close();
      }
    };
  }, []);

  // Filtered dataset
  const filteredAlerts = useMemo(() => {
    return alerts.filter((alert) => {
      // Severity filter
      if (severityFilter !== "ALL" && alert.severity !== severityFilter) {
        return false;
      }
      // Status filter
      if (statusFilter !== "ALL" && alert.status !== statusFilter) {
        return false;
      }
      // Search query (matches id, category, source, endpoint, or summary)
      if (searchQuery.trim() !== "") {
        const q = searchQuery.toLowerCase();
        const matchesId = alert.id?.toLowerCase().includes(q);
        const matchesCategory = alert.category?.toLowerCase().includes(q);
        const matchesSource = alert.source?.toLowerCase().includes(q);
        const matchesEndpoint = alert.endpoint?.toLowerCase().includes(q);
        const matchesSummary = alert.summary?.toLowerCase().includes(q);
        if (!matchesId && !matchesCategory && !matchesSource && !matchesEndpoint && !matchesSummary) {
          return false;
        }
      }
      return true;
    });
  }, [alerts, severityFilter, statusFilter, searchQuery]);

  // Pagination calculation
  const totalCount = filteredAlerts.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));

  // Ensure current page is valid
  const safePage = Math.min(Math.max(1, currentPage), totalPages);
  const startIndex = (safePage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, totalCount);
  const paginatedAlerts = useMemo(() => {
    return filteredAlerts.slice(startIndex, endIndex);
  }, [filteredAlerts, startIndex, endIndex]);

  const handlePageChange = (newPage: number) => {
    const target = Math.max(1, Math.min(newPage, totalPages));
    setCurrentPage(target);
  };

  /**
   * Dismiss/Delete a single alert:
   * User clicks dismiss -> API DELETE -> success -> remove from UI.
   * If DELETE fails: keep alert visible.
   */
  const handleDismissAlert = async (alertId: string) => {
    const alertExists = alerts.some((a) => a.id === alertId);
    if (!alertExists) return;

    setActionError(null);
    setPendingAlertIds((prev) => new Set(prev).add(alertId));

    try {
      // Send DELETE request while alert remains visible in UI
      const res = await fetch(`/api/alerts/${encodeURIComponent(alertId)}`, {
        method: "DELETE",
        headers: getApiHeaders(),
      });

      if (!res.ok) {
        const errorDetail = await parseApiError(res, `Failed to dismiss alert`);
        throw new Error(errorDetail);
      }

      // Validate JSON response
      try {
        const text = await res.text();
        const data = JSON.parse(text);
        if (!data || typeof data !== "object") {
          throw new Error("Malformed API response: Invalid confirmation payload from server.");
        }
      } catch (parseErr: any) {
        throw new Error(
          parseErr.message?.includes("Malformed")
            ? parseErr.message
            : "Malformed API response: Expected JSON payload."
        );
      }

      // Success -> remove from UI
      setAlerts((prev) => prev.filter((a) => a.id !== alertId));
      if (selectedAlert && selectedAlert.id === alertId) {
        setSelectedAlert(null);
      }
      if (onToast) onToast(`🗑️ Alert ${alertId} dismissed successfully.`);
    } catch (err: any) {
      // If DELETE fails: keep alert visible in UI!
      const isNetwork =
        err instanceof TypeError &&
        (err.message?.toLowerCase().includes("fetch") ||
          err.message?.toLowerCase().includes("network"));
      const finalMsg = isNetwork
        ? "Network failure: Unable to reach backend to dismiss alert."
        : err?.message || "Failed to dismiss alert.";

      const notification = `Failed to dismiss alert [${alertId}]: ${finalMsg}. Alert kept in UI.`;
      setActionError(notification);
      if (onToast) onToast(`❌ ${notification}`);
      console.error("[AlertsView] Dismiss alert failed, alert retained:", err);
    } finally {
      setPendingAlertIds((prev) => {
        const next = new Set(prev);
        next.delete(alertId);
        return next;
      });
    }
  };

  /**
   * Dismiss All alerts:
   * User clicks Dismiss All -> request backend -> wait for successful response -> clear UI.
   * If backend fails: do not clear the UI.
   */
  const handleDismissAll = async () => {
    if (!confirm("Are you sure you want to dismiss all security alerts in this view?")) {
      return;
    }

    setIsDismissingAll(true);
    setActionError(null);

    try {
      const res = await fetch("/api/alerts", {
        method: "DELETE",
        headers: getApiHeaders(),
      });

      if (!res.ok) {
        const errorDetail = await parseApiError(res, "Failed to dismiss all alerts");
        throw new Error(errorDetail);
      }

      // Validate JSON response
      try {
        const text = await res.text();
        const data = JSON.parse(text);
        if (!data || typeof data !== "object") {
          throw new Error("Malformed API response: Expected JSON confirmation.");
        }
      } catch (parseErr: any) {
        throw new Error(
          parseErr.message?.includes("Malformed")
            ? parseErr.message
            : "Malformed API response: Non-JSON confirmation."
        );
      }

      // Wait for successful response -> clear frontend state
      setAlerts([]);
      setSelectedAlert(null);
      setCurrentPage(1);
      if (onToast) onToast("🗑️ All security alerts dismissed.");
    } catch (err: any) {
      // If backend fails: DO NOT clear UI!
      const isNetwork =
        err instanceof TypeError &&
        (err.message?.toLowerCase().includes("fetch") ||
          err.message?.toLowerCase().includes("network"));
      const finalMsg = isNetwork
        ? "Network failure: Could not reach backend server to dismiss alerts."
        : err?.message || "Failed to dismiss all alerts.";

      const notification = `Dismiss All failed: ${finalMsg}. Alerts retained in UI.`;
      setActionError(notification);
      if (onToast) onToast(`❌ ${notification}`);
      console.error("[AlertsView] Dismiss All failed, UI retained:", err);
    } finally {
      setIsDismissingAll(false);
    }
  };

  const handleResetAlerts = async () => {
    try {
      const res = await fetch("/api/alerts/reset", {
        method: "POST",
        headers: getApiHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setAlerts(Array.isArray(data) ? data : []);
        setCurrentPage(1);
        setSearchQuery("");
        setSeverityFilter("ALL");
        setStatusFilter("ALL");
        setActionError(null);
        if (onToast) onToast("🔄 Restored baseline security alerts.");
      } else {
        const errorDetail = await parseApiError(res, "Failed to reset alerts");
        setActionError(errorDetail);
        if (onToast) onToast(`⚠️ ${errorDetail}`);
      }
    } catch (e: any) {
      fetchAlerts();
    }
  };

  /**
   * Alert Status Synchronization & Rollback:
   * 1. Store the previous alert object.
   * 2. Apply optimistic UI update.
   * 3. Send PATCH request.
   * 4. If backend succeeds: keep the new state.
   * 5. If backend fails: restore the previous state.
   * 6. Display an error notification.
   */
  const handleUpdateAlertStatus = async (
    alertId: string,
    newStatus: "NEW" | "INVESTIGATING" | "TRIAGED" | "RESOLVED"
  ) => {
    // 1. Store the previous alert object
    const previousAlert = alerts.find((a) => a.id === alertId);
    if (!previousAlert) return;
    if (previousAlert.status === newStatus) return;

    setActionError(null);
    setPendingAlertIds((prev) => new Set(prev).add(alertId));

    // 2. Apply optimistic UI update
    setAlerts((prev) =>
      prev.map((a) => (a.id === alertId ? { ...a, status: newStatus } : a))
    );
    if (selectedAlert && selectedAlert.id === alertId) {
      setSelectedAlert((prev) => (prev ? { ...prev, status: newStatus } : null));
    }

    try {
      // 3. Send PATCH request
      const res = await fetch(`/api/alerts/${encodeURIComponent(alertId)}`, {
        method: "PATCH",
        headers: getApiHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ status: newStatus }),
      });

      if (!res.ok) {
        const errorDetail = await parseApiError(res, `Failed to update alert ${alertId}`);
        throw new Error(errorDetail);
      }

      // Validate JSON response
      let updatedData: any;
      try {
        const text = await res.text();
        updatedData = JSON.parse(text);
        if (!updatedData || typeof updatedData !== "object" || !updatedData.id || !updatedData.status) {
          throw new Error("Malformed API response: Missing required alert fields in response.");
        }
      } catch (parseErr: any) {
        throw new Error(
          parseErr.message?.includes("Malformed API response")
            ? parseErr.message
            : "Malformed API response: Server returned non-JSON payload."
        );
      }

      // 4. If backend succeeds: keep the new state
      setAlerts((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, ...updatedData } : a))
      );
      if (selectedAlert && selectedAlert.id === alertId) {
        setSelectedAlert((prev) => (prev ? { ...prev, ...updatedData } : null));
      }
      if (onToast) onToast(`Updated ${alertId} status to ${newStatus}`);
    } catch (err: any) {
      // 5. If backend fails: restore the previous state
      setAlerts((prev) =>
        prev.map((a) => (a.id === alertId ? { ...previousAlert } : a))
      );
      if (selectedAlert && selectedAlert.id === alertId) {
        setSelectedAlert({ ...previousAlert });
      }

      // 6. Display an error notification
      const isNetwork =
        err instanceof TypeError &&
        (err.message?.toLowerCase().includes("fetch") ||
          err.message?.toLowerCase().includes("network"));
      const finalMsg = isNetwork
        ? "Network failure: Unable to communicate with alerts backend."
        : err?.message || `Failed to update alert status.`;

      const notification = `Failed to update alert [${alertId}] to ${newStatus}: ${finalMsg}. Reverted to ${previousAlert.status}.`;
      setActionError(notification);
      if (onToast) onToast(`❌ ${notification}`);
      console.error("[AlertsView] Status update failed, restored state:", err);
    } finally {
      setPendingAlertIds((prev) => {
        const next = new Set(prev);
        next.delete(alertId);
        return next;
      });
    }
  };

  /**
   * Triage Page Synchronization & Rollback:
   * 1. Store previous alert objects.
   * 2. Apply optimistic UI update.
   * 3. Send PATCH requests.
   * 4. If backend succeeds: keep new state.
   * 5. If backend fails: restore previous state for failed alerts.
   * 6. Display an error notification.
   */
  const handleMarkPageTriaged = async () => {
    const targets = paginatedAlerts.filter((a) => a.status !== "TRIAGED");
    if (targets.length === 0) {
      if (onToast) onToast("All alerts on the current page are already triaged.");
      return;
    }

    // 1. Store previous alert objects
    const previousAlertsMap = new Map<string, SecurityAlert>();
    for (const a of targets) {
      previousAlertsMap.set(a.id, { ...a });
    }
    const targetIds = new Set(targets.map((a) => a.id));

    setIsTriagingPage(true);
    setActionError(null);

    // 2. Apply optimistic UI update
    setAlerts((prev) =>
      prev.map((a) => (targetIds.has(a.id) ? { ...a, status: "TRIAGED" } : a))
    );
    if (selectedAlert && targetIds.has(selectedAlert.id)) {
      setSelectedAlert((prev) => (prev ? { ...prev, status: "TRIAGED" } : null));
    }

    // 3. Send PATCH requests
    const failedRollbacks: SecurityAlert[] = [];
    const errorMessages: string[] = [];

    await Promise.all(
      targets.map(async (target) => {
        try {
          const res = await fetch(`/api/alerts/${encodeURIComponent(target.id)}`, {
            method: "PATCH",
            headers: getApiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ status: "TRIAGED" }),
          });

          if (!res.ok) {
            const errMsg = await parseApiError(res, `HTTP ${res.status}`);
            errorMessages.push(`[${target.id}]: ${errMsg}`);
            const prev = previousAlertsMap.get(target.id);
            if (prev) failedRollbacks.push(prev);
            return;
          }

          const text = await res.text();
          const updated = JSON.parse(text);
          if (!updated || typeof updated !== "object" || !updated.id) {
            errorMessages.push(`[${target.id}]: Malformed response`);
            const prev = previousAlertsMap.get(target.id);
            if (prev) failedRollbacks.push(prev);
          }
        } catch (err: any) {
          const isNet =
            err instanceof TypeError &&
            (err.message?.toLowerCase().includes("fetch") ||
              err.message?.toLowerCase().includes("network"));
          errorMessages.push(
            `[${target.id}]: ${isNet ? "Network failure" : err?.message || "Request failed"}`
          );
          const prev = previousAlertsMap.get(target.id);
          if (prev) failedRollbacks.push(prev);
        }
      })
    );

    setIsTriagingPage(false);

    // 5. If backend fails: restore previous state for failed alerts
    if (failedRollbacks.length > 0) {
      const rollbackMap = new Map(failedRollbacks.map((a) => [a.id, a]));
      setAlerts((prev) =>
        prev.map((a) => rollbackMap.get(a.id) || a)
      );
      if (selectedAlert && rollbackMap.has(selectedAlert.id)) {
        setSelectedAlert(rollbackMap.get(selectedAlert.id)!);
      }

      // 6. Display an error notification
      const summaryMsg = `Triage failed for ${failedRollbacks.length} of ${targets.length} alert(s) on Page ${safePage}. Restored previous state. ${errorMessages.slice(0, 2).join("; ")}`;
      setActionError(summaryMsg);
      if (onToast) onToast(`⚠️ ${summaryMsg}`);
      console.error("[AlertsView] Triage batch partial/full failure:", errorMessages);
    } else {
      if (onToast) onToast(`✅ Marked ${targets.length} alerts on Page ${safePage} as TRIAGED`);
    }
  };

  const formatTimestamp = (ts: string) => {
    try {
      const d = new Date(ts);
      if (isNaN(d.getTime())) return ts;
      return d.toISOString().replace("T", " ").substring(0, 19);
    } catch {
      return ts;
    }
  };

  return (
    <div className="flex-1 overflow-y-auto p-5 flex flex-col gap-3 relative font-body text-[#E2E8F0]">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 shrink-0">
        <div>
          <h1 className="font-display text-xl font-bold text-white flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-[#DC2626]" />
            Security Alerts
            <span className="bg-[#1E2D50] text-[#06B6D4] text-xs px-2.5 py-0.5 rounded-full font-mono font-bold border border-[#1E2D50]">
              Total: {alerts.length.toLocaleString()}
            </span>
          </h1>
          <p className="text-xs text-[#64748B] mt-0.5">
            Real-time automated threat detections, LLM guardrail breaches, and DLP policy violations
          </p>
        </div>

        {/* Top Actions */}
        <div className="flex items-center gap-2">
          {paginatedAlerts.some((a) => a.status === "NEW" || a.status === "INVESTIGATING") && (
            <button
              id="btn-triage-page"
              disabled={isTriagingPage}
              onClick={handleMarkPageTriaged}
              className="px-3 py-1.5 rounded-lg bg-[#172040] hover:bg-[#1E2D50] text-[#CBD5E1] hover:text-white text-xs font-mono font-semibold border border-[#1E2D50] transition flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              title="Mark current page alerts as Triaged"
            >
              <CheckCircle2 className={`w-3.5 h-3.5 text-[#10B981] ${isTriagingPage ? "animate-spin" : ""}`} />
              <span>{isTriagingPage ? "Triaging..." : "Triage Page"}</span>
            </button>
          )}

          <button
            id="btn-refresh-alerts"
            onClick={fetchAlerts}
            className="px-3 py-1.5 rounded-lg bg-[#172040] hover:bg-[#1E2D50] text-[#06B6D4] hover:text-white text-xs font-semibold border border-[#1E2D50] transition flex items-center gap-1.5 cursor-pointer"
            title="Refresh alerts from backend"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>

          {alerts.length > 0 && (
            <button
              id="btn-dismiss-all"
              disabled={isDismissingAll}
              onClick={handleDismissAll}
              className="px-3 py-1.5 rounded-lg bg-[#DC2626]/20 hover:bg-[#DC2626] text-[#DC2626] hover:text-white text-xs font-semibold border border-[#DC2626]/40 transition cursor-pointer disabled:opacity-50 flex items-center gap-1.5"
            >
              {isDismissingAll ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Dismissing...</span>
                </>
              ) : (
                <span>Dismiss All</span>
              )}
            </button>
          )}
        </div>
      </div>

      {/* Action Error Notification Banner */}
      {actionError && (
        <div
          id="alerts-action-error-banner"
          className="bg-[#DC2626]/10 border border-[#DC2626]/40 text-[#EF4444] px-4 py-2.5 rounded-xl text-xs font-mono flex items-center justify-between gap-3 shrink-0"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertOctagon className="w-4 h-4 text-[#DC2626] shrink-0" />
            <span className="break-words font-medium">{actionError}</span>
          </div>
          <button
            id="btn-dismiss-action-error"
            onClick={() => setActionError(null)}
            className="p-1 rounded text-[#DC2626] hover:text-white hover:bg-[#DC2626]/20 transition cursor-pointer shrink-0"
            title="Dismiss error notice"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Filter Toolbar & Search */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 bg-[#0F1729] border border-[#1E2D50] p-2.5 rounded-xl shrink-0">
        {/* Severity Filters */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-mono text-[#64748B] mr-1 flex items-center gap-1">
            <Filter className="w-3 h-3" /> Severity:
          </span>
          {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((f) => {
            const count =
              f === "ALL"
                ? alerts.length
                : alerts.filter((a) => a.severity === f).length;
            const isSelected = severityFilter === f;

            return (
              <button
                key={f}
                onClick={() => {
                  setSeverityFilter(f);
                  setCurrentPage(1);
                }}
                className={`text-[10px] font-mono font-bold px-2.5 py-1 rounded-md transition border cursor-pointer flex items-center gap-1.5 ${
                  isSelected
                    ? f === "CRITICAL"
                      ? "bg-[#DC2626]/20 border-[#DC2626] text-[#DC2626]"
                      : f === "HIGH"
                      ? "bg-[#F59E0B]/20 border-[#F59E0B] text-[#F59E0B]"
                      : f === "MEDIUM"
                      ? "bg-[#8B5CF6]/20 border-[#8B5CF6] text-[#A78BFA]"
                      : f === "LOW"
                      ? "bg-[#10B981]/20 border-[#10B981] text-[#10B981]"
                      : "bg-[#06B6D4]/20 border-[#06B6D4] text-[#06B6D4]"
                    : "bg-[#131D35] border-[#1E2D50] text-[#94A3B8] hover:border-[#2A3F6E] hover:text-[#E2E8F0]"
                }`}
              >
                <span>{f}</span>
                <span className="text-[9px] opacity-75">({count})</span>
              </button>
            );
          })}
        </div>

        {/* Search Input & Status Filter */}
        <div className="flex items-center gap-2 w-full sm:w-auto">
          {/* Status Dropdown */}
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-[#131D35] border border-[#1E2D50] text-[#CBD5E1] text-[11px] font-mono rounded-lg px-2.5 py-1.5 outline-none focus:border-[#06B6D4] cursor-pointer"
          >
            <option value="ALL">Status: All</option>
            <option value="NEW">Status: New</option>
            <option value="INVESTIGATING">Status: Investigating</option>
            <option value="TRIAGED">Status: Triaged</option>
            <option value="RESOLVED">Status: Resolved</option>
          </select>

          {/* Search Box */}
          <div className="relative flex-1 sm:w-60">
            <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search by ID, category, source, summary..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setCurrentPage(1);
              }}
              className="w-full bg-[#131D35] border border-[#1E2D50] text-white text-xs pl-8 pr-3 py-1.5 rounded-lg outline-none focus:border-[#06B6D4] transition placeholder:text-[#64748B]"
            />
            {searchQuery && (
              <button
                onClick={() => {
                  setSearchQuery("");
                  setCurrentPage(1);
                }}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-white text-xs"
              >
                ×
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Main Alerts Table Container */}
      <div className="bg-[#131D35] border border-[#1E2D50] rounded-xl flex flex-col flex-1 min-h-0 overflow-hidden shadow-xl">
        {/* Table Column Headers */}
        <div className="grid grid-cols-12 gap-2 px-4 py-3 bg-[#0F1729] text-[11px] font-mono text-[#64748B] border-b border-[#1E2D50] shrink-0 items-center">
          <span className="col-span-2">ALERT ID / TIME</span>
          <span className="col-span-1">SEVERITY</span>
          <span className="col-span-4">THREAT CATEGORY & SUMMARY</span>
          <span className="col-span-2">SOURCE / ENDPOINT</span>
          <span className="col-span-2">STATUS</span>
          <span className="col-span-1 text-right">ACTION</span>
        </div>

        {/* Scrollable Rows */}
        <div className="flex-1 overflow-y-auto divide-y divide-[#1E2D50]/60">
          {loading && alerts.length === 0 ? (
            <div className="p-12 text-center flex flex-col items-center justify-center space-y-2">
              <Loader2 className="w-7 h-7 text-[#06B6D4] animate-spin" />
              <div className="text-sm font-mono text-[#94A3B8]">Loading security alerts...</div>
            </div>
          ) : (
            paginatedAlerts.map((alert) => {
              const isCritical = alert.severity === "CRITICAL";
              const isHigh = alert.severity === "HIGH";
              const isMedium = alert.severity === "MEDIUM";

              return (
                <div
                  key={alert.id}
                  onClick={() => setSelectedAlert(alert)}
                  className="grid grid-cols-12 gap-2 px-4 py-2.5 text-xs font-mono hover:bg-[#172040] transition items-center cursor-pointer group"
                >
                  {/* ID & Timestamp */}
                  <div className="col-span-2 flex flex-col">
                    <span className="font-bold text-[#06B6D4] group-hover:underline">
                      {alert.id}
                    </span>
                    <span className="text-[10px] text-[#64748B]">
                      {formatTimestamp(alert.timestamp)}
                    </span>
                  </div>

                  {/* Severity Badge */}
                  <div className="col-span-1">
                    <span
                      className={`text-[9px] font-bold px-2 py-0.5 rounded-full inline-block ${
                        isCritical
                          ? "bg-[#DC2626]/20 border border-[#DC2626] text-[#EF4444] animate-pulse"
                          : isHigh
                          ? "bg-[#F59E0B]/20 border border-[#F59E0B] text-[#F59E0B]"
                          : isMedium
                          ? "bg-[#8B5CF6]/20 border border-[#8B5CF6] text-[#A78BFA]"
                          : "bg-[#10B981]/20 border border-[#10B981] text-[#10B981]"
                      }`}
                    >
                      {alert.severity}
                    </span>
                  </div>

                  {/* Threat Category & Summary */}
                  <div className="col-span-4 flex flex-col pr-2">
                    <span className="text-[#F1F5F9] font-sans font-medium text-xs truncate">
                      {alert.category}
                    </span>
                    <span className="text-[10px] text-[#94A3B8] truncate font-mono">
                      {alert.summary}
                    </span>
                  </div>

                  {/* Source & Endpoint */}
                  <div className="col-span-2 flex flex-col">
                    <span className="text-[#CBD5E1] font-semibold">{alert.source}</span>
                    <span className="text-[10px] text-[#64748B] truncate">
                      {alert.endpoint || "/api/gateway/inspect"}
                    </span>
                  </div>

                  {/* Status */}
                  <div className="col-span-2">
                    <span
                      className={`text-[10px] font-bold px-2 py-0.5 rounded border inline-block ${
                        alert.status === "NEW"
                          ? "bg-[#DC2626]/10 border-[#DC2626]/40 text-[#EF4444]"
                          : alert.status === "INVESTIGATING"
                          ? "bg-[#F59E0B]/10 border-[#F59E0B]/40 text-[#F59E0B]"
                          : alert.status === "RESOLVED"
                          ? "bg-[#10B981]/10 border-[#10B981]/40 text-[#10B981]"
                          : "bg-[#1E2D50] border-[#2A3F6E] text-[#94A3B8]"
                      }`}
                    >
                      {alert.status}
                    </span>
                  </div>

                  {/* Quick Action */}
                  <div className="col-span-1 text-right flex items-center justify-end gap-1">
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedAlert(alert);
                      }}
                      className="px-2 py-1 rounded bg-[#172040] hover:bg-[#1E2D50] text-[#CBD5E1] hover:text-white text-[10px] font-mono border border-[#1E2D50] transition cursor-pointer"
                    >
                      Inspect
                    </button>
                    <button
                      id={`btn-dismiss-${alert.id}`}
                      disabled={pendingAlertIds.has(alert.id)}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDismissAlert(alert.id);
                      }}
                      title="Dismiss alert"
                      className="p-1 rounded bg-[#172040] hover:bg-[#DC2626]/20 text-[#64748B] hover:text-[#DC2626] border border-[#1E2D50] hover:border-[#DC2626]/40 transition cursor-pointer disabled:opacity-40"
                    >
                      {pendingAlertIds.has(alert.id) ? (
                        <Loader2 className="w-3 h-3 animate-spin text-[#06B6D4]" />
                      ) : (
                        <Trash2 className="w-3 h-3" />
                      )}
                    </button>
                  </div>
                </div>
              );
            })
          )}

          {!loading && filteredAlerts.length === 0 && (
            <div className="p-12 text-center flex flex-col items-center justify-center space-y-2">
              <ShieldCheck className="w-8 h-8 text-[#06B6D4]" />
              <div className="text-sm font-bold text-[#CBD5E1]">
                {actionError ? "Alert data unavailable" : alerts.length === 0 ? "No Security Alerts Logged" : "No Security Alerts Matched"}
              </div>
              <p className="text-xs text-[#64748B] max-w-sm">
                {alerts.length === 0
                  ? actionError ? "The alert feed could not be loaded. Authentication or connectivity may be required; this does not indicate a healthy system." : "No alerts have been loaded. New gateway and red-team findings will appear here as they arrive."
                  : `No alerts matched "${searchQuery}" with severity "${severityFilter}" and status "${statusFilter}".`}
              </p>
              {alerts.length > 0 && (
                <button
                  onClick={() => {
                    setSearchQuery("");
                    setSeverityFilter("ALL");
                    setStatusFilter("ALL");
                    setCurrentPage(1);
                  }}
                  className="mt-2 px-3 py-1 bg-[#172040] text-xs font-mono text-[#06B6D4] hover:text-white rounded-lg border border-[#1E2D50] cursor-pointer"
                >
                  Clear All Filters
                </button>
              )}
            </div>
          )}
        </div>

        {/* Pagination Footer with Navigation Controls */}
        <div className="bg-[#0F1729] border-t border-[#1E2D50] px-4 py-2.5 flex flex-col sm:flex-row items-center justify-between gap-3 shrink-0">
          {/* Item Count Range */}
          <div className="flex items-center gap-3 text-xs font-mono text-[#94A3B8]">
            <span>
              Showing{" "}
              <strong className="text-white">
                {totalCount === 0 ? 0 : startIndex + 1}
              </strong>{" "}
              to{" "}
              <strong className="text-white">
                {Math.min(endIndex, totalCount)}
              </strong>{" "}
              of <strong className="text-white">{totalCount}</strong> alerts
            </span>

            {/* Page Size Selector */}
            <select
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setCurrentPage(1);
              }}
              className="bg-[#131D35] border border-[#1E2D50] text-[#CBD5E1] text-[11px] font-mono rounded px-2 py-0.5 outline-none cursor-pointer"
            >
              <option value={15}>15 / page</option>
              <option value={30}>30 / page</option>
              <option value={50}>50 / page</option>
              <option value={100}>100 / page</option>
            </select>
          </div>

          {/* Page Buttons with First, Prev, Next, Last */}
          <div className="flex items-center gap-1.5 text-xs font-mono">
            <button
              id="btn-alerts-first-page"
              onClick={() => handlePageChange(1)}
              disabled={safePage <= 1}
              className="p-1.5 rounded bg-[#131D35] border border-[#1E2D50] text-[#94A3B8] hover:text-white hover:bg-[#1E2D50] disabled:opacity-30 disabled:pointer-events-none transition cursor-pointer"
              title="First Page"
            >
              <ChevronsLeft className="w-3.5 h-3.5" />
            </button>

            <button
              id="btn-alerts-prev-page"
              onClick={() => handlePageChange(safePage - 1)}
              disabled={safePage <= 1}
              className="p-1.5 rounded bg-[#131D35] border border-[#1E2D50] text-[#94A3B8] hover:text-white hover:bg-[#1E2D50] disabled:opacity-30 disabled:pointer-events-none transition cursor-pointer"
              title="Previous Page"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>

            <span className="px-3 py-1 bg-[#131D35] border border-[#1E2D50] rounded text-[#CBD5E1] font-bold text-[11px]">
              Page {safePage} of {totalPages}
            </span>

            <button
              id="btn-alerts-next-page"
              onClick={() => handlePageChange(safePage + 1)}
              disabled={safePage >= totalPages}
              className="p-1.5 rounded bg-[#131D35] border border-[#1E2D50] text-[#94A3B8] hover:text-white hover:bg-[#1E2D50] disabled:opacity-30 disabled:pointer-events-none transition cursor-pointer"
              title="Next Page"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>

            <button
              id="btn-alerts-last-page"
              onClick={() => handlePageChange(totalPages)}
              disabled={safePage >= totalPages}
              className="p-1.5 rounded bg-[#131D35] border border-[#1E2D50] text-[#94A3B8] hover:text-white hover:bg-[#1E2D50] disabled:opacity-30 disabled:pointer-events-none transition cursor-pointer"
              title="Last Page"
            >
              <ChevronsRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Alert Detail Modal */}
      {selectedAlert && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0F1729] border border-[#1E2D50] rounded-2xl max-w-2xl w-full shadow-2xl p-6 space-y-4">
            {/* Modal Header */}
            <div className="flex items-center justify-between border-b border-[#1E2D50] pb-3">
              <div className="flex items-center space-x-3">
                <div
                  className={`p-2 rounded-lg ${
                    selectedAlert.severity === "CRITICAL"
                      ? "bg-[#DC2626]/20 text-[#EF4444]"
                      : selectedAlert.severity === "HIGH"
                      ? "bg-[#F59E0B]/20 text-[#F59E0B]"
                      : selectedAlert.severity === "MEDIUM"
                      ? "bg-[#8B5CF6]/20 text-[#A78BFA]"
                      : "bg-[#10B981]/20 text-[#10B981]"
                  }`}
                >
                  <ShieldAlert className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-base font-bold text-white font-display">
                      {selectedAlert.category}
                    </h2>
                    <span className="text-xs font-mono text-[#06B6D4] font-bold">
                      [{selectedAlert.id}]
                    </span>
                  </div>
                  <p className="text-xs text-[#64748B] font-mono mt-0.5">
                    Logged at {formatTimestamp(selectedAlert.timestamp)} • Origin: {selectedAlert.source}
                  </p>
                </div>
              </div>

              <button
                onClick={() => setSelectedAlert(null)}
                className="p-1.5 rounded-lg bg-[#131D35] hover:bg-[#1E2D50] text-[#94A3B8] hover:text-white transition cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Quick Metadata Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs font-mono">
              <div className="p-2.5 bg-[#131D35] rounded-lg border border-[#1E2D50]">
                <span className="text-[#64748B] text-[10px] block">Severity</span>
                <span
                  className={`font-bold ${
                    selectedAlert.severity === "CRITICAL"
                      ? "text-[#EF4444]"
                      : selectedAlert.severity === "HIGH"
                      ? "text-[#F59E0B]"
                      : selectedAlert.severity === "MEDIUM"
                      ? "text-[#A78BFA]"
                      : "text-[#10B981]"
                  }`}
                >
                  {selectedAlert.severity}
                </span>
              </div>
              <div className="p-2.5 bg-[#131D35] rounded-lg border border-[#1E2D50]">
                <span className="text-[#64748B] text-[10px] block">Status</span>
                <span className="font-bold text-[#CBD5E1]">
                  {selectedAlert.status}
                </span>
              </div>
              <div className="p-2.5 bg-[#131D35] rounded-lg border border-[#1E2D50]">
                <span className="text-[#64748B] text-[10px] block">Target Endpoint</span>
                <span className="text-[#06B6D4] truncate block">
                  {selectedAlert.endpoint || "/api/gateway/inspect"}
                </span>
              </div>
              <div className="p-2.5 bg-[#131D35] rounded-lg border border-[#1E2D50]">
                <span className="text-[#64748B] text-[10px] block">Event Source</span>
                <span className="text-white font-semibold">{selectedAlert.source}</span>
              </div>
            </div>

            {/* Incident Summary (Sanitized, Human-Readable) */}
            <div className="space-y-1.5 text-xs">
              <span className="text-[#94A3B8] font-semibold flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-[#06B6D4]" />
                Threat Detection Summary:
              </span>
              <div className="bg-[#070B16] p-3 rounded-lg border border-[#1E2D50] font-mono text-[#F1F5F9] text-xs whitespace-pre-wrap break-words select-text">
                {selectedAlert.summary}
              </div>
            </div>

            {/* Enforcement & Mitigation Note */}
            <div className="p-3 bg-[#131D35] rounded-lg border border-[#1E2D50] text-xs space-y-1">
              <span className="font-bold text-white flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-[#10B981]" />
                Automated Gateway Mitigation:
              </span>
              <p className="text-[#94A3B8] font-mono">
                {selectedAlert.mitigation || "Policy enforcement applied by Argus Gateway."}
              </p>
            </div>

            {/* Status Modification Buttons & Footer */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#1E2D50]">
              <div className="flex items-center gap-1.5 text-xs font-mono">
                <span className="text-[#64748B]">Set Status:</span>
                {(["NEW", "INVESTIGATING", "TRIAGED", "RESOLVED"] as const).map(
                  (st) => {
                    const isPending = pendingAlertIds.has(selectedAlert.id);
                    return (
                      <button
                        key={st}
                        id={`btn-modal-status-${st.toLowerCase()}`}
                        disabled={isPending}
                        onClick={() => handleUpdateAlertStatus(selectedAlert.id, st)}
                        className={`px-2 py-1 rounded text-[10px] font-bold border transition cursor-pointer ${
                          selectedAlert.status === st
                            ? "bg-[#06B6D4] border-[#06B6D4] text-black"
                            : "bg-[#131D35] border-[#1E2D50] text-[#94A3B8] hover:text-white"
                        } ${isPending ? "opacity-50 cursor-not-allowed" : ""}`}
                      >
                        {st}
                      </button>
                    );
                  }
                )}
              </div>

              <div className="flex items-center gap-2">
                <button
                  id={`btn-modal-dismiss-${selectedAlert.id}`}
                  disabled={pendingAlertIds.has(selectedAlert.id)}
                  onClick={() => handleDismissAlert(selectedAlert.id)}
                  className="px-3 py-1.5 bg-[#DC2626]/20 hover:bg-[#DC2626] text-[#DC2626] hover:text-white rounded-lg text-xs font-semibold border border-[#DC2626]/40 transition cursor-pointer disabled:opacity-40 flex items-center gap-1.5"
                  title="Dismiss this alert"
                >
                  {pendingAlertIds.has(selectedAlert.id) ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Trash2 className="w-3.5 h-3.5" />
                  )}
                  <span>Dismiss</span>
                </button>
                <button
                  id="btn-modal-close"
                  onClick={() => setSelectedAlert(null)}
                  className="px-4 py-1.5 bg-[#1E2D50] hover:bg-[#2A3F6E] text-white rounded-lg text-xs font-semibold transition cursor-pointer"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
