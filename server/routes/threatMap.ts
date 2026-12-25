import { Router } from "express";
import { getAlerts, recordAlert, updateAlertStatus } from "../lib/alertsStore.js";
import { isPrivateIpv4, isPrivateIpv6 } from "../lib/ssrfGuard.js";
import { requirePermission, Permission, hasPermission, authorizedDataScope } from "../lib/auth.js";

export const threatMapRouter = Router();

// Central Argus Defense Hub (Primary US-East Ingress Gateway)
export const ARGUS_DEFENSE_HUB = {
  name: "Argus Primary Defense Gateway (US-East Cluster)",
  city: "Ashburn (US-East)",
  country: "United States",
  geo: "US",
  lat: 39.0438,
  lng: -77.4874,
  ip: "10.0.4.1 (Central Zero-Trust Gateway)",
  asn: "AS14618 Amazon.com",
};

export interface ThreatNode {
  id: string;
  ip: string;
  geo: string;
  country: string;
  city: string;
  lat: number;
  lng: number;
  mapX: number; // 0-100% on World Map
  mapY: number; // 0-100% on World Map
  radarX: number; // 0-100% on Polar Radar
  radarY: number; // 0-100% on Polar Radar
  bearing: string; // e.g. "045° NE"
  bearingDeg: number;
  dist: string; // e.g. "6,820 km"
  distanceKm: number;
  type: string;
  category: string;
  count: number;
  sev: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  latency: string | null;
  status: "BLOCKED" | "QUARANTINED" | "INTERCEPTED" | "DROPPED" | "ALLOWED";
  threatScore: number;
  asn: string;
  isp: string;
  lastDetected: string;
  refAlertId?: string;
  mitigation: string;
  owaspId: string;
  isLiveLookup?: boolean;
  isSimulated?: boolean;
  provenanceLabel: 'LIVE' | 'TEST' | 'SIMULATED' | 'IMPORTED' | 'UNAVAILABLE';
  organizationId: string | null;
  isGlobalThreatIntel?: boolean;
}

// Calculate Haversine great-circle distance in KM
export function calculateDistanceKm(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const R = 6371; // earth radius in km
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLng = ((lng2 - lng1) * Math.PI) / 180;
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos((lat1 * Math.PI) / 180) *
      Math.cos((lat2 * Math.PI) / 180) *
      Math.sin(dLng / 2) *
      Math.sin(dLng / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return Math.round(R * c);
}

// Calculate true forward azimuth bearing from Defense Hub to Target
export function calculateBearing(lat1: number, lng1: number, lat2: number, lng2: number): { deg: number; str: string } {
  const phi1 = (lat1 * Math.PI) / 180;
  const phi2 = (lat2 * Math.PI) / 180;
  const deltaLambda = ((lng2 - lng1) * Math.PI) / 180;

  const y = Math.sin(deltaLambda) * Math.cos(phi2);
  const x = Math.cos(phi1) * Math.sin(phi2) - Math.sin(phi1) * Math.cos(phi2) * Math.cos(deltaLambda);
  const theta = Math.atan2(y, x);
  const deg = Math.round(((theta * 180) / Math.PI + 360) % 360);

  const directions = ["N", "NNE", "NE", "ENE", "E", "ESE", "SE", "SSE", "S", "SSW", "SW", "WSW", "W", "WNW", "NW", "NNW"];
  const index = Math.round(deg / 22.5) % 16;
  const str = `${deg.toString().padStart(3, "0")}° ${directions[index]}`;
  return { deg, str };
}

// Map Equirectangular Projection coordinates (0 - 100%)
export function calculateMapCoordinates(lat: number, lng: number): { mapX: number; mapY: number } {
  const clampedLat = Math.max(-80, Math.min(84, lat));
  const clampedLng = Math.max(-180, Math.min(180, lng));
  const mapX = Math.round((((clampedLng + 180) / 360) * 100) * 10) / 10;
  const mapY = Math.round((((90 - clampedLat) / 180) * 100) * 10) / 10;
  return { mapX, mapY };
}

// Polar Radar Scope coordinates (0 - 100%)
export function calculateRadarCoordinates(bearingDeg: number, distanceKm: number): { radarX: number; radarY: number } {
  const maxRangeKm = 16000;
  const normalizedR = Math.min(0.86, Math.max(0.20, (distanceKm / maxRangeKm) * 0.86));
  const angleRad = (bearingDeg * Math.PI) / 180;
  const radarX = Math.round((50 + Math.sin(angleRad) * normalizedR * 44) * 10) / 10;
  const radarY = Math.round((50 - Math.cos(angleRad) * normalizedR * 44) * 10) / 10;
  return { radarX, radarY };
}

// Builds a complete ThreatNode from geographic and attack parameters
export function buildThreatNode(params: {
  id?: string;
  ip: string;
  geo: string;
  country: string;
  city: string;
  lat: number;
  lng: number;
  type: string;
  category?: string;
  count?: number;
  sev: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  latency?: string;
  status?: "BLOCKED" | "QUARANTINED" | "INTERCEPTED" | "DROPPED" | "ALLOWED";
  threatScore?: number;
  asn?: string;
  isp?: string;
  lastDetected?: string;
  refAlertId?: string;
  mitigation?: string;
  owaspId?: string;
  isLiveLookup?: boolean;
  isSimulated?: boolean;
  provenanceLabel?: 'LIVE'|'TEST'|'SIMULATED'|'IMPORTED'|'UNAVAILABLE';
  organizationId?: string | null;
  isGlobalThreatIntel?: boolean;
}): ThreatNode {
  const hub = ARGUS_DEFENSE_HUB;
  const distanceKm = calculateDistanceKm(hub.lat, hub.lng, params.lat, params.lng);
  const bearing = calculateBearing(hub.lat, hub.lng, params.lat, params.lng);
  const { mapX, mapY } = calculateMapCoordinates(params.lat, params.lng);
  const { radarX, radarY } = calculateRadarCoordinates(bearing.deg, distanceKm);

  return {
    id: params.id || `NODE-${params.geo}-${Date.now().toString(36).toUpperCase()}`,
    ip: params.ip,
    geo: params.geo,
    country: params.country,
    city: params.city,
    lat: params.lat,
    lng: params.lng,
    mapX,
    mapY,
    radarX,
    radarY,
    bearing: bearing.str,
    bearingDeg: bearing.deg,
    dist: `${distanceKm.toLocaleString()} km`,
    distanceKm,
    type: params.type,
    category: params.category || params.type,
    count: params.count ?? 1,
    sev: params.sev,
    latency: params.latency ?? null,
    status: params.status || "BLOCKED",
    threatScore: params.threatScore ?? (params.sev === "CRITICAL" ? 95 : params.sev === "HIGH" ? 82 : params.sev === "MEDIUM" ? 64 : 40),
    asn: params.asn || "AS-UNKNOWN Autonomous System",
    isp: params.isp || "Commercial / Cloud Hosting Provider",
    lastDetected: params.lastDetected || new Date().toISOString(),
    refAlertId: params.refAlertId,
    mitigation: params.mitigation || "Zero-Trust Ingress Inspection · Quarantined at Edge Proxy",
    owaspId: params.owaspId || "LLM01:2025 Prompt Injection",
    isLiveLookup: params.isLiveLookup,
    isSimulated: params.isSimulated,
    provenanceLabel: params.provenanceLabel ?? 'UNAVAILABLE',
    organizationId: params.organizationId ?? null,
    isGlobalThreatIntel: params.isGlobalThreatIntel === true,
  };
}

// Live threat nodes store starts empty. Only real ingress lookups and recorded alert events populate this store.
const MAX_THREAT_NODES = 150;
export let liveThreatNodes: ThreatNode[] = [];

function canReadThreatNode(scope: string | null, node: ThreatNode): boolean {
  return scope === null || node.isGlobalThreatIntel === true || node.organizationId === scope;
}

function canModifyThreatNode(scope: string | null, node: ThreatNode): boolean {
  return scope === null || (!node.isGlobalThreatIntel && node.organizationId === scope);
}

// High-accuracy known city database for IP/city lookup resolution
const KNOWN_CITIES: Array<{
  city: string;
  country: string;
  geo: string;
  lat: number;
  lng: number;
  asn: string;
  isp: string;
}> = [
  { city: "Tokyo", country: "Japan", geo: "JP", lat: 35.6762, lng: 139.6503, asn: "AS9370 SAKURA Internet", isp: "NTT Communications" },
  { city: "Shanghai", country: "China", geo: "CN", lat: 31.2304, lng: 121.4737, asn: "AS4134 Chinanet", isp: "China Telecom" },
  { city: "Beijing", country: "China", geo: "CN", lat: 39.9042, lng: 116.4074, asn: "AS4808 China Unicom", isp: "China Unicom" },
  { city: "Hong Kong", country: "Hong Kong", geo: "HK", lat: 22.3193, lng: 114.1694, asn: "AS9269 HKBN", isp: "HK Broadband Network" },
  { city: "Seoul", country: "South Korea", geo: "KR", lat: 37.5665, lng: 126.9780, asn: "AS3786 LG DACOM", isp: "LG Uplus" },
  { city: "Singapore", country: "Singapore", geo: "SG", lat: 1.3521, lng: 103.8198, asn: "AS4657 StarHub", isp: "StarHub Ltd" },
  { city: "Mumbai", country: "India", geo: "IN", lat: 19.0760, lng: 72.8777, asn: "AS55836 Reliance Jio", isp: "Reliance Jio Infocomm" },
  { city: "Bengaluru", country: "India", geo: "IN", lat: 12.9716, lng: 77.5946, asn: "AS45609 Bharti Airtel", isp: "Airtel Broadband" },
  { city: "Sydney", country: "Australia", geo: "AU", lat: -33.8688, lng: 151.2093, asn: "AS1221 Telstra", isp: "Telstra Corporation" },
  { city: "Frankfurt", country: "Germany", geo: "DE", lat: 50.1109, lng: 8.6821, asn: "AS24940 Hetzner", isp: "Hetzner Online" },
  { city: "Berlin", country: "Germany", geo: "DE", lat: 52.5200, lng: 13.4050, asn: "AS3320 Deutsche Telekom", isp: "Deutsche Telekom" },
  { city: "Amsterdam", country: "Netherlands", geo: "NL", lat: 52.3676, lng: 4.9041, asn: "AS1103 SURFnet", isp: "SURFnet bv" },
  { city: "London", country: "United Kingdom", geo: "GB", lat: 51.5074, lng: -0.1278, asn: "AS2856 BT Public", isp: "BT Group" },
  { city: "Paris", country: "France", geo: "FR", lat: 48.8566, lng: 2.3522, asn: "AS3215 Orange S.A.", isp: "Orange France" },
  { city: "Kyiv", country: "Ukraine", geo: "UA", lat: 50.4501, lng: 30.5234, asn: "AS6849 Ukrtelecom", isp: "PJSC Ukrtelecom" },
  { city: "Moscow", country: "Russian Federation", geo: "RU", lat: 55.7558, lng: 37.6173, asn: "AS12389 Rostelecom", isp: "PJSC Rostelecom" },
  { city: "Saint Petersburg", country: "Russian Federation", geo: "RU", lat: 59.9343, lng: 30.3351, asn: "AS3216 Beeline", isp: "VimpelCom" },
  { city: "New York", country: "United States", geo: "US", lat: 40.7128, lng: -74.0060, asn: "AS701 Verizon", isp: "Verizon Business" },
  { city: "Dallas", country: "United States", geo: "US", lat: 32.7767, lng: -96.7970, asn: "AS7018 AT&T", isp: "AT&T Services" },
  { city: "San Francisco", country: "United States", geo: "US", lat: 37.7749, lng: -122.4194, asn: "AS13335 Cloudflare", isp: "Cloudflare Inc." },
  { city: "Seattle", country: "United States", geo: "US", lat: 47.6062, lng: -122.3321, asn: "AS16509 Amazon", isp: "Amazon Web Services" },
  { city: "Chicago", country: "United States", geo: "US", lat: 41.8781, lng: -87.6298, asn: "AS7922 Comcast", isp: "Comcast Cable" },
  { city: "Toronto", country: "Canada", geo: "CA", lat: 43.6532, lng: -79.3832, asn: "AS577 Bell Canada", isp: "Bell Canada" },
  { city: "São Paulo", country: "Brazil", geo: "BR", lat: -23.5505, lng: -46.6333, asn: "AS28573 Claro", isp: "Claro Telecom" },
  { city: "Buenos Aires", country: "Argentina", geo: "AR", lat: -34.6037, lng: -58.3816, asn: "AS7303 Telecom Argentina", isp: "Telecom Argentina" },
  { city: "Johannesburg", country: "South Africa", geo: "ZA", lat: -26.2041, lng: 28.0473, asn: "AS37457 Liquid Telecom", isp: "Liquid Intelligent Tech" },
  { city: "Dubai", country: "United Arab Emirates", geo: "AE", lat: 25.2048, lng: 55.2708, asn: "AS5384 Emirates Telecom", isp: "Etisalat UAE" },
  { city: "Tehran", country: "Iran", geo: "IR", lat: 35.6892, lng: 51.3890, asn: "AS58224 TIC Iran", isp: "TIC Telecom" },
  { city: "Zurich", country: "Switzerland", geo: "CH", lat: 47.3769, lng: 8.5417, asn: "AS3303 Swisscom", isp: "Swisscom AG" },
  { city: "Stockholm", country: "Sweden", geo: "SE", lat: 59.3293, lng: 18.0686, asn: "AS1257 Tele2", isp: "Tele2 Sverige" },
];

/**
 * Resolves IP or Hostname to real geographical coordinates and ASN info.
 * Tries online IP Geolocation REST API with a tight 2.5s timeout, falling back gracefully
 * to deterministic geographic mapping. Private/internal IPs are short-circuited immediately.
 */
export async function resolveIpGeolocation(query: string): Promise<{
  city: string;
  country: string;
  geo: string;
  lat: number;
  lng: number;
  asn: string;
  isp: string;
  source: string;
}> {
  const trimmed = query.trim();
  const isIpFormat = /^(\d{1,3}\.){3}\d{1,3}$/.test(trimmed) || /^[a-fA-F0-9:]+$/.test(trimmed);

  // Security guard: Prevent private / RFC 1918 / loopback IP address disclosure to third-party ipwho.is
  if (isPrivateIpv4(trimmed) || isPrivateIpv6(trimmed)) {
    return {
      city: "Internal / Private Network",
      country: "RFC 1918 / Local Loopback",
      geo: "LOC",
      lat: ARGUS_DEFENSE_HUB.lat,
      lng: ARGUS_DEFENSE_HUB.lng,
      asn: "AS0 Private Interconnect",
      isp: "Internal VPC Network",
      source: "INTERNAL_PRIVATE_IP_GUARD",
    };
  }

  if (isIpFormat) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 2400);
      const res = await fetch(`https://ipwho.is/${encodeURIComponent(trimmed)}`, {
        signal: controller.signal,
        headers: { Accept: "application/json" },
        redirect: "error",
      });
      clearTimeout(timeoutId);

      if (res.ok) {
        const data = await res.json();
        if (data.success && typeof data.latitude === "number" && typeof data.longitude === "number") {
          return {
            city: data.city || data.region || "Gateway Sensor",
            country: data.country || "Global",
            geo: data.country_code || "UN",
            lat: data.latitude,
            lng: data.longitude,
            asn: data.connection?.asn ? `AS${data.connection.asn} ${data.connection.org || ""}`.trim() : "AS-RESOLVED",
            isp: data.connection?.isp || data.connection?.org || "Commercial Network",
            source: "LIVE_IPWHOIS_API",
          };
        }
      }
    } catch {
      // Fallback on network timeout or sandbox restrictions
    }
  }

  // Check matching by city or country name in our known cities
  const matchedCity = KNOWN_CITIES.find(
    (c) =>
      c.city.toLowerCase() === trimmed.toLowerCase() ||
      c.country.toLowerCase() === trimmed.toLowerCase() ||
      c.geo.toLowerCase() === trimmed.toLowerCase()
  );

  if (matchedCity) {
    return {
      ...matchedCity,
      source: "GEOGRAPHIC_DATABASE",
    };
  }

  return {
    city: 'Unknown',
    country: 'Unknown',
    geo: 'UN',
    lat: 0,
    lng: 0,
    asn: 'AS-UNKNOWN',
    isp: 'Unknown',
    source: 'UNAVAILABLE'
  };
}

// GET /api/threat-map - Fetch live threat telemetry & system summary
threatMapRouter.get("/", (req, res) => {
  const user = (req as any).user;
  if (user && !hasPermission(user, Permission.VIEWER)) {
    return res.status(403).json({ error: "Forbidden: Viewer permission required." });
  }
  const orgId = authorizedDataScope(user);
  if (orgId === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const alerts = getAlerts(orgId);

  // Correlate live alerts that possess an explicit source IP address into threat nodes
  const dynamicAlertNodes: ThreatNode[] = [];
  for (const alert of alerts.slice(0, 30)) {
    if (!alert.sourceIp) continue;
    const isPriv = isPrivateIpv4(alert.sourceIp) || isPrivateIpv6(alert.sourceIp);
    const geoInfo = isPriv
      ? {
          city: "Internal Sensor",
          country: "Enterprise VPC",
          geo: "INT",
          lat: ARGUS_DEFENSE_HUB.lat,
          lng: ARGUS_DEFENSE_HUB.lng,
          asn: "AS0 Internal VPC Network",
          isp: "Argus Defense Hub Ingress",
        }
      : {
          city: "Gateway Ingress",
          country: "External Ingress",
          geo: "EXT",
          lat: 38.8951,
          lng: -77.0364,
          asn: "AS-INGRESS Public Route",
          isp: "External Autonomous Provider",
        };

    dynamicAlertNodes.push(buildThreatNode({
      id: `ALERT-NODE-${alert.id}`,
      ip: alert.sourceIp,
      geo: geoInfo.geo,
      country: geoInfo.country,
      city: geoInfo.city,
      lat: geoInfo.lat,
      lng: geoInfo.lng,
      type: alert.category || alert.type || "Live Prompt Injection Detection",
      category: alert.category || "Adversarial Probe",
      count: 1,
      sev: alert.severity,
      status: alert.status === "RESOLVED" ? "INTERCEPTED" : alert.status === "TRIAGED" ? "QUARANTINED" : "BLOCKED",
      threatScore: alert.severity === "CRITICAL" ? 97 : alert.severity === "HIGH" ? 85 : 65,
      lastDetected: alert.timestamp,
      refAlertId: alert.id,
      mitigation: alert.mitigation || "Argus Gateway Enforcement",
      owaspId: "LLM01:2025 Prompt Injection",
      provenanceLabel: 'LIVE',
      organizationId: alert.organizationId,
    }));
  }

  // Merge unique nodes
  const allNodes = [...dynamicAlertNodes, ...liveThreatNodes.filter((node) => canReadThreatNode(orgId, node))];
  const uniqueNodes = Array.from(new Map(allNodes.map((n) => [n.ip, n])).values());

  const criticalCount = uniqueNodes.filter((n) => n.sev === "CRITICAL").length;
  const blockedCount = uniqueNodes.filter((n) => n.status === "BLOCKED" || n.status === "DROPPED").length;
  const totalAttacks = uniqueNodes.reduce((acc, n) => acc + n.count, 0);

  res.json({
    status: "ONLINE",
    defenseHub: ARGUS_DEFENSE_HUB,

    nodes: uniqueNodes,
    stats: {
      totalAttacksIntercepted: totalAttacks,
      activeSensors: uniqueNodes.length,
      criticalThreats: criticalCount,
      blockedRate: `${uniqueNodes.length > 0 ? Math.round((blockedCount / uniqueNodes.length) * 100) : 100}%`,
      averageLatencyMs: null,
      lastSyncTime: new Date().toISOString(),
    },
  });
});

// POST /api/threat-map/fetch-live-intel - Fetches real live malicious/botnet IPs from internet threat feed
threatMapRouter.post("/fetch-live-intel", requirePermission(Permission.ORG_ADMIN), async (req, res) => {
  if (authorizedDataScope((req as any).user) !== null) {
    return res.status(403).json({ error: "Only a platform administrator can update shared threat intelligence." });
  }
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000);
    const feedRes = await fetch("https://feodotracker.abuse.ch/downloads/ipblocklist.json", {
      signal: controller.signal,
      headers: { "User-Agent": "Argus-AI-Security/2.4" },
      redirect: "error",
    });
    clearTimeout(timeoutId);

    if (!feedRes.ok) {
      return res.status(502).json({ error: "Failed to reach public threat intelligence feed." });
    }

    const feedData = await feedRes.json();
    if (!Array.isArray(feedData) || feedData.length === 0) {
      return res.status(200).json({ message: "Threat feed queried; zero active records in current window.", count: 0 });
    }

    // Ingest up to 10 active malicious attacker IPs from the internet
    const newThreats = feedData.slice(0, 10);
    const resolvedNodes: ThreatNode[] = [];

    for (const item of newThreats) {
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
        type: `Adversarial Botnet Probe (${item.malware || "Malicious Botnet Ingress"})`,
        category: "Internet Threat Feed",
        count: 1,
        sev: "CRITICAL",
        status: "BLOCKED",
        threatScore: 95,
        asn: geoInfo.asn || `AS${item.as_number || "UNKNOWN"} ${item.as_name || ""}`,
        isp: geoInfo.isp || item.as_name || "Commercial Network",
        lastDetected: item.first_seen || new Date().toISOString(),
        mitigation: "IP Blacklisted at Edge Proxy (Abuse.ch Feodo Feed)",
        owaspId: "LLM01:2025 Prompt Injection",
        isLiveLookup: true,
        provenanceLabel: 'IMPORTED',
        organizationId: null,
        isGlobalThreatIntel: true,
      });

      const existingIdx = liveThreatNodes.findIndex((n) => n.ip === ip);
      if (existingIdx !== -1) {
        liveThreatNodes[existingIdx] = node;
      } else {
        liveThreatNodes.unshift(node);
      }
      resolvedNodes.push(node);
    }

    if (liveThreatNodes.length > MAX_THREAT_NODES) {
      liveThreatNodes = liveThreatNodes.slice(0, MAX_THREAT_NODES);
    }

    return res.json({
      success: true,
      message: `Synchronized ${resolvedNodes.length} genuine threat intelligence nodes from internet feeds.`,
      count: resolvedNodes.length,
      nodes: resolvedNodes,
    });
  } catch (err: any) {
    console.error("[Argus ThreatMap Live Intel Error]", err?.message || err);
    return res.status(500).json({ error: "Failed to synchronize live threat feed." });
  }
});

// GET /api/threat-map/search - Real-time search by IP, City, Country, or Threat Signature
threatMapRouter.get("/search", async (req, res) => {
  const user = (req as any).user;
  if (user && !hasPermission(user, Permission.VIEWER)) {
    return res.status(403).json({ error: "Forbidden: Viewer permission required." });
  }
  const scope = authorizedDataScope(user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const readableNodes = liveThreatNodes.filter((node) => canReadThreatNode(scope, node));
  const query = (req.query.q as string || "").trim();

  if (!query) {
    return res.json({
      query: "",
      count: readableNodes.length,
      results: readableNodes,
      resolvedOnline: false,
    });
  }

  const queryLower = query.toLowerCase();

  // Search existing tenant-readable nodes strictly read-only (no outbound lookups or state mutation on GET)
  const matches = readableNodes.filter((n) => {
    return (
      n.ip.toLowerCase().includes(queryLower) ||
      n.city.toLowerCase().includes(queryLower) ||
      n.country.toLowerCase().includes(queryLower) ||
      n.geo.toLowerCase().includes(queryLower) ||
      n.type.toLowerCase().includes(queryLower) ||
      n.category.toLowerCase().includes(queryLower) ||
      n.sev.toLowerCase() === queryLower ||
      n.status.toLowerCase() === queryLower ||
      (n.asn && n.asn.toLowerCase().includes(queryLower)) ||
      (n.isp && n.isp.toLowerCase().includes(queryLower))
    );
  });

  res.json({
    query,
    count: matches.length,
    results: matches,
    resolvedOnline: false,
    timestamp: new Date().toISOString(),
  });
});

// POST /api/threat-map/lookup - Explicit IP/Domain threat intelligence lookup
threatMapRouter.post("/lookup", requirePermission(Permission.ANALYST), async (req, res) => {
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const { query } = req.body;
  if (!query || typeof query !== "string" || query.trim().length > 253) {
    return res.status(400).json({ error: "Missing or invalid 'query' field (1-253 characters)." });
  }

  const geo = await resolveIpGeolocation(query);
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(query.trim());
  const resolvedIp = isIp ? query.trim() : "198.51.100.2";

  const node = buildThreatNode({
    ip: resolvedIp,
    geo: geo.geo,
    country: geo.country,
    city: geo.city,
    lat: geo.lat,
    lng: geo.lng,
    type: "Real-Time Intelligence Ingress",
    category: isIp ? "Probed Ingress Vector" : "Synthetic Probed Host",
    sev: "HIGH",
    asn: geo.asn,
    isp: geo.isp,
    isLiveLookup: true,
    isSimulated: !isIp,
    organizationId: scope,
  });

  // Prepend to active nodes (bounded to MAX_THREAT_NODES)
  liveThreatNodes = [node, ...liveThreatNodes.filter((n) => n.ip !== node.ip)].slice(0, MAX_THREAT_NODES);

  res.json({
    message: "Threat intelligence resolved successfully via REST API",
    dossier: node,
  });
});

// POST /api/threat-map/ingest - Ingest a new real threat event via REST API
threatMapRouter.post("/ingest", requirePermission(Permission.ANALYST), async (req, res) => {
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const {
    city = "Tokyo",
    country = "Japan",
    geo = "JP",
    ip,
    type = "Simulated Prompt Injection Ingress",
    sev = "CRITICAL",
    rawPayload,
  } = req.body;

  const VALID_SEVS = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  if (typeof sev !== "string" || !VALID_SEVS.has(sev)) {
    return res.status(400).json({ error: "Invalid severity. Must be CRITICAL, HIGH, MEDIUM, or LOW." });
  }
  const safeCity = typeof city === "string" && city.trim() ? city.trim().slice(0, 64) : "Tokyo";
  const safeType = typeof type === "string" && type.trim() ? type.trim().slice(0, 128) : "Simulated Prompt Injection Ingress";
  const safeRawPayload = typeof rawPayload === "string" ? rawPayload.slice(0, 4000) : undefined;
  const safeIpInput = typeof ip === "string" && ip.trim() ? ip.trim().slice(0, 64) : undefined;

  const resolvedCity = KNOWN_CITIES.find((c) => c.city.toLowerCase() === safeCity.toLowerCase()) || KNOWN_CITIES[0];
  const attackIp = safeIpInput || (req.ip as string) || "198.51.100.3";

  const node = buildThreatNode({
    ip: attackIp,
    geo: resolvedCity.geo,
    country: resolvedCity.country,
    city: resolvedCity.city,
    lat: resolvedCity.lat,
    lng: resolvedCity.lng,
    type: safeType,
    category: safeIpInput ? "Dynamic Ingress Detection" : "Synthetic Ingress Simulation",
    sev: sev as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
    status: "BLOCKED",
    threatScore: sev === "CRITICAL" ? 98 : 86,
    asn: resolvedCity.asn,
    isp: resolvedCity.isp,
    mitigation: "Zero-Trust Ingress Quarantine Applied",
    isSimulated: !safeIpInput,
    organizationId: scope,
  });

  // Record in alerts store as a live real alert (tenant-attributed)
  const alert = await recordAlert({
    organizationId: scope ?? undefined,
    source: "GATEWAY",
    severity: sev as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
    category: safeType,
    summary: `Live threat ingress detected from ${node.city} [${node.ip}] (${node.asn}): ${safeType}. Intercepted at Argus Edge.`,
    rawPayload: safeRawPayload || `[ADVERSARIAL_STREAM_${node.ip}] Attempted directive override: ${safeType}`,
    endpoint: "/api/gateway/ingress",
    mitigation: "Zero-Trust Edge Quarantine",
    provenanceLabel: "IMPORTED",
  });

  node.refAlertId = alert.id;
  liveThreatNodes = [node, ...liveThreatNodes].slice(0, MAX_THREAT_NODES);

  res.status(201).json({
    message: "Threat event successfully ingested into REST API stream and alerts log",
    node,
    alert,
  });
});

// PATCH /api/threat-map/nodes/:id - Update node status (e.g. Quarantine or Blacklist)
threatMapRouter.patch("/nodes/:id", requirePermission(Permission.RESPONDER), async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  if (!status || !["BLOCKED", "QUARANTINED", "INTERCEPTED", "DROPPED", "ALLOWED"].includes(status)) {
    return res.status(400).json({ error: "Invalid status value." });
  }

  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const node = liveThreatNodes.find((n) => n.id === id && canModifyThreatNode(scope, n));
  if (!node) {
    return res.status(404).json({ error: "Threat node not found." });
  }

  node.status = status;
  if (status === "BLOCKED" || status === "DROPPED") {
    node.threatScore = 100;
  } else if (status === "QUARANTINED") {
    node.threatScore = Math.min(node.threatScore, 20);
  }

  // Await the async updateAlertStatus (was previously missing await — Bug 3 fix)
  if (node.refAlertId) {
    const alertStatus = status === "BLOCKED" ? "RESOLVED" : status === "QUARANTINED" ? "TRIAGED" : "INVESTIGATING";
    await updateAlertStatus(node.refAlertId, alertStatus, scope);
  }

  res.json({
    message: `Node ${node.id} (${node.ip}) updated to ${status}`,
    node,
  });
});

// DELETE /api/threat-map/nodes/:id - Dismiss or remove node from active map
threatMapRouter.delete("/nodes/:id", requirePermission(Permission.RESPONDER), (req, res) => {
  const { id } = req.params;
  const scope = authorizedDataScope((req as any).user);
  if (scope === undefined) return res.status(403).json({ error: "An organization or platform administrator is required." });
  const initialLen = liveThreatNodes.length;
  liveThreatNodes = liveThreatNodes.filter((n) => n.id !== id || !canModifyThreatNode(scope, n));

  if (liveThreatNodes.length === initialLen) {
    return res.status(404).json({ error: "Node not found." });
  }

  res.json({ message: `Node ${id} removed from active threat tracking radar.`, remaining: liveThreatNodes.length });
});
