import { Router, Request, Response } from "express";
import { resolveIpGeolocation, buildThreatNode, liveThreatNodes, ThreatNode } from "./threatMap.js";
import { recordAuditLog } from "./auditLogs.js";
import { Permission, requirePermission, authorizedDataScope } from "../lib/auth.js";

export const threatIntelRouter = Router();

export interface AiVulnerabilityAdvisory {
  id: string;
  summary: string;
  details?: string;
  package: string;
  ecosystem: string;
  published: string;
  modified: string;
  severity?: string;
  aliases: string[];
  referenceUrls: string[];
}

// In-memory cache of synced AI CVEs
let cachedAiVulnerabilities: AiVulnerabilityAdvisory[] = [];
let lastSyncTimestamp: string | null = null;

const TARGET_AI_PACKAGES = [
  { name: "langchain", ecosystem: "PyPI" },
  { name: "llama-index", ecosystem: "PyPI" },
  { name: "transformers", ecosystem: "PyPI" },
  { name: "ollama", ecosystem: "PyPI" },
  { name: "vllm", ecosystem: "PyPI" },
];

/**
 * Fetches genuine AI framework security vulnerabilities from OSV.dev
 */
export async function fetchLiveAiVulnerabilities(): Promise<AiVulnerabilityAdvisory[]> {
  const allVulns: AiVulnerabilityAdvisory[] = [];

  for (const pkg of TARGET_AI_PACKAGES) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 4000);

      const res = await fetch("https://api.osv.dev/v1/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ package: { name: pkg.name, ecosystem: pkg.ecosystem } }),
        signal: controller.signal,
        redirect: "error",
      });
      clearTimeout(timeoutId);

      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.vulns)) {
          for (const item of data.vulns.slice(0, 4)) {
            allVulns.push({
              id: item.id,
              summary: item.summary || `Security vulnerability in ${pkg.name}`,
              details: item.details,
              package: pkg.name,
              ecosystem: pkg.ecosystem,
              published: item.published || new Date().toISOString(),
              modified: item.modified || new Date().toISOString(),
              severity: item.database_specific?.severity || "HIGH",
              aliases: Array.isArray(item.aliases) ? item.aliases : [],
              referenceUrls: Array.isArray(item.references)
                ? item.references.map((r: any) => r.url).filter(Boolean)
                : [],
            });
          }
        }
      }
    } catch (err: any) {
      console.warn(`[ThreatIntel] Could not fetch OSV vulns for ${pkg.name}:`, err?.message || err);
    }
  }

  if (allVulns.length > 0) {
    cachedAiVulnerabilities = allVulns;
    lastSyncTimestamp = new Date().toISOString();
  }

  return cachedAiVulnerabilities;
}

// GET /api/threat-intel/cves - List real synced AI CVEs
threatIntelRouter.get("/cves", requirePermission(Permission.VIEWER), async (req: Request, res: Response) => {
  if (cachedAiVulnerabilities.length === 0) {
    await fetchLiveAiVulnerabilities();
  }

  res.json({
    count: cachedAiVulnerabilities.length,
    lastSync: lastSyncTimestamp,
    vulnerabilities: cachedAiVulnerabilities,
  });
});

// POST /api/threat-intel/sync - Live synchronization from Internet feeds (OSV + Abuse.ch)
threatIntelRouter.post("/sync", requirePermission(Permission.ORG_ADMIN), async (req: Request, res: Response) => {
  if (authorizedDataScope((req as any).user) !== null) {
    return res.status(403).json({ error: "Only a platform administrator can update shared threat intelligence." });
  }
  try {
    // 1. Fetch real AI CVEs from OSV.dev
    const vulns = await fetchLiveAiVulnerabilities();

    // 2. Fetch real active threat botnet IPs from Abuse.ch
    let newThreatNodesCount = 0;
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 5000);
      const feedRes = await fetch("https://feodotracker.abuse.ch/downloads/ipblocklist.json", {
        signal: controller.signal,
        headers: { "User-Agent": "Argus-AI-Security/2.4" },
        redirect: "error",
      });
      clearTimeout(timeoutId);

      if (feedRes.ok) {
        const feedData = await feedRes.json();
        if (Array.isArray(feedData)) {
          const slice = feedData.slice(0, 8);
          for (const item of slice) {
            const ip = item.ip_address;
            if (!ip) continue;
            const geoInfo = await resolveIpGeolocation(ip);
            const node = buildThreatNode({
              id: `INTEL-${geoInfo.geo}-${ip.replace(/[\.:]/g, "-")}`,
              ip,
              geo: geoInfo.geo,
              country: geoInfo.country,
              city: geoInfo.city,
              lat: geoInfo.lat,
              lng: geoInfo.lng,
              type: `Botnet Ingress Probe (${item.malware || "Adversarial Ingress"})`,
              category: "Threat Intel Feed",
              count: 1,
              sev: "CRITICAL",
              status: "BLOCKED",
              threatScore: 95,
              asn: geoInfo.asn || `AS${item.as_number || "UNKNOWN"}`,
              isp: geoInfo.isp || "Commercial Host",
              lastDetected: item.first_seen || new Date().toISOString(),
              mitigation: "IP Blacklisted at Gateway (Abuse.ch Feed)",
              owaspId: "LLM01:2025 Prompt Injection",
              isLiveLookup: true,
              organizationId: null,
              isGlobalThreatIntel: true,
            });

            const idx = liveThreatNodes.findIndex((n) => n.ip === ip);
            if (idx !== -1) {
              liveThreatNodes[idx] = node;
            } else {
              liveThreatNodes.unshift(node);
            }
            newThreatNodesCount++;
          }
        }
      }
    } catch (feedErr: any) {
      console.warn("[ThreatIntel] Feed sync error:", feedErr?.message || feedErr);
    }

    recordAuditLog({
      action: "Threat Intelligence Internet Sync",
      resource: "Global Threat Feeds (OSV & Abuse.ch)",
      severity: "INFO",
      details: {
        aiVulnerabilitiesSynced: vulns.length,
        maliciousNodesIngested: newThreatNodesCount,
        timestamp: new Date().toISOString(),
      },
    });

    res.json({
      success: true,
      message: `Threat intel synchronized: ${vulns.length} real AI framework CVEs from OSV.dev and ${newThreatNodesCount} active attacker nodes from internet feeds.`,
      cveCount: vulns.length,
      threatNodeCount: newThreatNodesCount,
      lastSync: lastSyncTimestamp,
      vulnerabilities: vulns.slice(0, 10),
    });
  } catch (err: any) {
    console.error("[ThreatIntel Sync Error]", err?.message || err);
    res.status(500).json({ error: "Failed to sync threat intelligence from internet." });
  }
});
