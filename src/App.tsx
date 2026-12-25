import { useEffect, useRef, useState, type FormEvent } from "react";
import { Bell, ClipboardList, LogOut, Server, ShieldCheck } from "lucide-react";
import { AlertsView } from "./components/AlertsView";
import { AuditLogsView } from "./components/AuditLogsView";
import { DefensiveGatewayView } from "./components/DefensiveGatewayView";
import { RoutesView } from "./components/RoutesView";
import type { GatewayLogEvent } from "./types";
import { clearAuthSession, getApiHeaders, setSessionToken, type AuthUser } from "./utils/apiConfig";

type InspectionInput = {
  prompt: string;
  modelResponse?: string;
  targetModel: string;
  department: string;
  userRole: string;
};

const sections = [
  { id: "gateway", label: "Gateway", icon: ShieldCheck },
  { id: "routes", label: "Upstreams", icon: Server },
  { id: "alerts", label: "Alerts", icon: Bell },
  { id: "audit", label: "Audit log", icon: ClipboardList },
] as const;

const panel = "rounded-xl border border-slate-700 bg-slate-900 p-6";
const inputClass = "w-full rounded-md border border-slate-600 bg-slate-950 px-3 py-2";
const primary = "rounded-md bg-cyan-300 px-4 py-2 font-semibold text-slate-950 disabled:opacity-50";

export default function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [section, setSection] = useState<(typeof sections)[number]["id"]>("gateway");
  const [logs, setLogs] = useState<GatewayLogEvent[]>([]);
  const [selected, setSelected] = useState<GatewayLogEvent | null>(null);
  const [notice, setNotice] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const detail = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/auth/me", { signal: controller.signal })
      .then((response) => response.ok ? response.json() : null)
      .then((result) => { if (!controller.signal.aborted) setUser(result?.user ?? null); })
      .catch(() => {})
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (selected && detail.current && !detail.current.open) detail.current.showModal();
  }, [selected]);

  async function signOut() {
    const response = await fetch("/api/auth/logout", { method: "POST", headers: getApiHeaders() }).catch(() => null);
    if (!response?.ok) {
      setNotice("Sign-out failed. Try again.");
      return;
    }
    clearAuthSession();
    setUser(null);
    setLogs([]);
    setSelected(null);
    setRecoveryCodes([]);
    setSection("gateway");
    setNotice("");
  }

  async function inspect(input: InspectionInput): Promise<GatewayLogEvent> {
    const response = await fetch("/api/gateway/inspect", {
      method: "POST",
      headers: getApiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(input),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || "Inspection failed.");
    const entry: GatewayLogEvent = {
      ...result,
      timestamp: result.timestamp || new Date().toISOString(),
      verdict: result.finalVerdict || result.verdict,
      rawPrompt: result.rawPrompt || "",
      redactedPrompt: result.redactedPrompt ?? null,
      dlpFindings: result.dlpFindings || [],
      ruleMatches: result.ruleMatches || [],
      latencyMs: result.latencyMs ?? 0,
    };
    setLogs((current) => [entry, ...current].slice(0, 100));
    return entry;
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div className="flex items-center gap-2 text-lg font-semibold">
            <ShieldCheck className="text-cyan-300" size={21} />
            Argus AI Security
          </div>
          {user && (
            <div className="flex items-center gap-4 text-sm">
              <span className="text-slate-400">{user.name || user.email}</span>
              <button type="button" onClick={signOut} className="inline-flex items-center gap-1.5 text-cyan-300">
                <LogOut size={16} /> Sign out
              </button>
            </div>
          )}
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-5 py-7">
        {notice && <p role="status" className="mb-4 rounded-md border border-cyan-900 px-3 py-2 text-sm text-cyan-200">{notice}</p>}
        {loading && <p role="status">Checking session…</p>}
        {!loading && !user && <SignIn onSuccess={(profile, codes) => {
          setUser(profile);
          setRecoveryCodes(codes);
          setNotice("");
        }} />}
        {user && recoveryCodes.length > 0 && (
          <section className={panel + " mb-6"} aria-labelledby="recovery">
            <h2 id="recovery" className="font-semibold">Save your recovery codes</h2>
            <ul className="my-3 grid gap-1 font-mono text-sm sm:grid-cols-2">
              {recoveryCodes.map((code) => <li key={code}>{code}</li>)}
            </ul>
            <button type="button" className={primary} onClick={() => setRecoveryCodes([])}>Done</button>
          </section>
        )}
        {user && (
          <>
            <nav aria-label="Security console" className="mb-6 flex flex-wrap gap-2 border-b border-slate-800 pb-3">
              {sections.map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={section === id}
                  onClick={() => { setSection(id); setNotice(""); }}
                  className={"flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium "
                    + (section === id ? "bg-cyan-300 text-slate-950" : "text-slate-300 hover:bg-slate-800")}
                >
                  <Icon size={16} /> {label}
                </button>
              ))}
            </nav>
            {section === "gateway" && <DefensiveGatewayView
              logs={logs}
              onInspectPrompt={inspect}
              onSelectLog={setSelected}
              onRequestAuthentication={() => setNotice("Sign out and sign in again to refresh your access.")}
              canAccessPrivateApi
            />}
            {section === "routes" && <RoutesView onToast={setNotice} />}
            {section === "alerts" && <AlertsView onToast={setNotice} userRole={user.role} />}
            {section === "audit" && <AuditLogsView />}
          </>
        )}
        <dialog ref={detail} onClose={() => setSelected(null)} className={panel + " m-auto w-[min(90vw,36rem)] text-slate-100 backdrop:bg-slate-950/80"}>
          {selected && <>
            <h2 className="text-lg font-semibold">Inspection {selected.id}</h2>
            <p className="mt-3 text-sm">{selected.verdict} · {selected.severity} · Risk {selected.riskScore}</p>
            <p className="my-3 text-sm text-slate-300">{selected.mitigation}</p>
            <form method="dialog"><button type="submit" className={primary}>Close</button></form>
          </>}
        </dialog>
      </main>
    </div>
  );
}

function SignIn({ onSuccess }: { onSuccess: (user: AuthUser, recoveryCodes: string[]) => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needsCode, setNeedsCode] = useState(false);
  const [enrollmentSecret, setEnrollmentSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const credentials = { email: email.trim(), password };
      const response = await fetch(enrollmentSecret ? "/api/auth/mfa/confirm" : "/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(enrollmentSecret ? { ...credentials, code } : { ...credentials, mfaCode: code }),
      });
      const result = await response.json();
      if (result.code === "MFA_ENROLLMENT_REQUIRED") {
        const setupResponse = await fetch("/api/auth/mfa/setup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(credentials),
        });
        const setup = await setupResponse.json();
        if (!setupResponse.ok || !setup.secret) throw new Error(setup.error || "MFA setup failed.");
        setEnrollmentSecret(setup.secret);
        setNeedsCode(true);
        return;
      }
      if (result.code === "MFA_REQUIRED") setNeedsCode(true);
      if (!response.ok || !result.user) throw new Error(result.error || "Sign-in failed.");
      setSessionToken(result.token ?? null);
      onSuccess(result.user, result.recoveryCodes ?? []);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className={panel + " mx-auto mt-8 grid max-w-md gap-4"}>
      <h1 className="text-xl font-semibold">Sign in to Argus</h1>
      <label className="grid gap-1 text-sm">Email
        <input className={inputClass} type="email" autoComplete="username" required value={email}
          onChange={(event) => setEmail(event.target.value)} />
      </label>
      <label className="grid gap-1 text-sm">Password
        <input className={inputClass} type="password" autoComplete="current-password" required value={password}
          onChange={(event) => setPassword(event.target.value)} />
      </label>
      {enrollmentSecret && <p className="text-sm">Add this key to your authenticator app. <code className="block break-all text-cyan-300">{enrollmentSecret}</code></p>}
      {needsCode && <label className="grid gap-1 text-sm">Authenticator or recovery code
        <input className={inputClass} autoComplete="one-time-code" required value={code}
          onChange={(event) => setCode(event.target.value)} />
      </label>}
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      <button type="submit" disabled={busy} className={primary}>
        {busy ? "Signing in…" : "Sign in"}
      </button>
    </form>
  );
}
