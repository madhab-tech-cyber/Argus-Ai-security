import React, { useState, useEffect } from "react";
import { Info, ShieldCheck, RefreshCw } from "lucide-react";
import { getApiHeaders } from "../utils/apiConfig";

interface AuditItem {
  id: string;
  user: string;
  action: string;
  resource: string;
  timestamp: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "INFO" | string;
}

export const AuditLogsView: React.FC = () => {
  const [logs, setLogs] = useState<AuditItem[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [filter, setFilter] = useState("ALL");

  const fetchAuditLogs = async () => {
    try {
      setIsLoading(true);
      const res = await fetch("/api/audit-logs", {
        headers: getApiHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) {
          setLogs(data);
        }
      }
    } catch (err) {
      console.warn("Could not fetch audit logs from backend:", err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchAuditLogs();
  }, []);

  const filteredLogs = filter === "ALL" ? logs : logs.filter(l => l.severity === filter);

  const escapeCsvCell = (cell: any): string => {
    if (cell === null || cell === undefined) return "";
    let str = String(cell);
    const trimmed = str.trimStart();
    if (
      trimmed.startsWith("=") ||
      trimmed.startsWith("+") ||
      trimmed.startsWith("-") ||
      trimmed.startsWith("@") ||
      trimmed.startsWith("\t") ||
      trimmed.startsWith("\r")
    ) {
      str = `'${str}`;
    }
    return `"${str.replace(/"/g, '""')}"`;
  };

  const handleExportCsv = () => {
    const headers = ["Audit ID", "Timestamp", "Severity", "User / Actor", "Action", "Resource Target"];
    const rows = filteredLogs.map(l => [l.id, l.timestamp, l.severity, l.user, l.action, l.resource]);
    const csv = [headers.map(escapeCsvCell).join(","), ...rows.map(r => r.map(escapeCsvCell).join(","))].join("\r\n");
    const blob = new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `audit_security_logs_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex-1 overflow-y-auto p-5 flex flex-col gap-3">
      {/* Live Telemetry Badge */}
      <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0F172A] border border-emerald-500/30 text-emerald-400 text-xs font-mono w-fit shrink-0">
        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
        <span>Immutable Security Audit Trail • PostgreSQL Backed</span>
      </div>

      <div className="flex items-center justify-between shrink-0">
        <div>
          <h1 className="font-display text-xl font-bold text-white">Audit Logs</h1>
          <p className="text-xs text-[#64748B]">Immutable security audit records of system and user activity</p>
        </div>
        <button
          onClick={handleExportCsv}
          className="px-3 py-1.5 rounded bg-[#131D35] border border-[#1E2D50] text-xs font-mono text-[#06B6D4] hover:text-white hover:border-[#06B6D4] transition cursor-pointer flex items-center gap-1.5"
        >
          <span>⬇ Export CSV</span>
        </button>
      </div>

      <div className="flex gap-2 mt-2 shrink-0">
        {["ALL", "CRITICAL", "HIGH", "MEDIUM", "INFO"].map(f => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`text-[10px] font-mono font-bold px-3 py-1 rounded transition border cursor-pointer ${
              filter === f
                ? "bg-[rgba(6,182,212,0.15)] border-[#06B6D4] text-[#06B6D4]"
                : "bg-[#172040] border-[#1E2D50] text-[#94A3B8] hover:border-[#2A3F6E] hover:text-[#E2E8F0]"
            }`}
          >
            {f}
          </button>
        ))}
      </div>

      <div className="bg-[#131D35] border border-[#1E2D50] rounded-xl flex flex-col flex-1 min-h-0 overflow-hidden mt-2">
        <div className="grid grid-cols-6 gap-2 p-3 bg-[#0F1729] text-[11px] font-mono text-[#64748B] border-b border-[#1E2D50] shrink-0">
          <span>TIMESTAMP</span>
          <span>SEVERITY</span>
          <span>USER / ACTOR</span>
          <span className="col-span-2">ACTION</span>
          <span>RESOURCE</span>
        </div>
        <div className="flex-1 overflow-y-auto divide-y divide-[#1E2D50]">
          {filteredLogs.map((log) => (
            <div key={log.id} className="grid grid-cols-6 gap-2 p-3 text-xs font-mono hover:bg-[#172040] transition items-center">
              <span className="text-[#94A3B8]">{log.timestamp}</span>
              <span className={`text-[10px] font-bold px-2 py-0.5 rounded w-fit ${
                log.severity === 'CRITICAL' ? 'bg-[#DC2626] text-white animate-pulse' :
                log.severity === 'HIGH' ? 'bg-[#F59E0B] text-black animate-pulse' :
                log.severity === 'MEDIUM' ? 'bg-[#8B5CF6] text-white' :
                'bg-[#10B981] text-black'
              }`}>
                {log.severity}
              </span>
              <span className="text-[#CBD5E1] truncate" title={log.user}>{log.user}</span>
              <span className="col-span-2 text-[#E2E8F0] font-sans">{log.action}</span>
              <span className="text-[#94A3B8] truncate">{log.resource}</span>
            </div>
          ))}
          {filteredLogs.length === 0 && (
            <div className="p-8 text-center text-[#64748B] text-xs font-mono">
              {logs.length === 0
                ? "No audit logs recorded yet. Real user, authentication, and security operations will be logged here in real time."
                : "No logs match the selected filter."}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
