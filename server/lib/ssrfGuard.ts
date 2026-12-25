import dns from "dns";

/**
 * Checks if a port number is a commonly sensitive internal service port.
 */
export function isSensitivePort(port: number | string | undefined): boolean {
  if (port === undefined || port === null || port === "") return false;
  const portNum = typeof port === "string" ? parseInt(port, 10) : port;
  if (isNaN(portNum)) return false;

  // Common internal service ports that should not be accessible via SSRF
  const sensitivePorts = new Set([
    22,    // SSH
    23,    // Telnet
    25,    // SMTP
    53,    // DNS
    110,   // POP3
    143,   // IMAP
    389,   // LDAP
    445,   // SMB
    631,   // IPP
    1433,  // MSSQL
    1521,  // Oracle
    3306,  // MySQL
    3389,  // RDP
    5432,  // PostgreSQL
    5900,  // VNC
    6379,  // Redis
    8080,  // HTTP Alt
    8081,  // HTTP Alt
    8443,  // HTTPS Alt
    9000,  // PHP-FPM / Portainer
    9090,  // Prometheus
    9200,  // Elasticsearch
    9300,  // Elasticsearch
    11211, // Memcached
    27017, // MongoDB
    27018, // MongoDB
    27019, // MongoDB
  ]);

  return sensitivePorts.has(portNum);
}
/**
 * Checks if a string represents an IPv4 address belonging to private, loopback, link-local or reserved ranges.
 * Fully supports octal octets (e.g. 0177.0.0.1), hex (0x7f.0.0.1), 32-bit decimal integer IPs (2130706433),
 * and hex integers (0x7f000001).
 */
export function isPrivateIpv4(ip: string): boolean {
  if (!ip || typeof ip !== "string") return false;
  const clean = ip.trim();

  // 1. Check for 32-bit decimal integer format (e.g. 2130706433 for 127.0.0.1)
  if (/^\d{8,10}$/.test(clean)) {
    const num = parseInt(clean, 10);
    if (!isNaN(num) && num >= 0 && num <= 4294967295) {
      const o1 = (num >>> 24) & 255;
      const o2 = (num >>> 16) & 255;
      const o3 = (num >>> 8) & 255;
      const o4 = num & 255;
      return isPrivateIpv4(`${o1}.${o2}.${o3}.${o4}`);
    }
  }

  // 2. Check for hex format (e.g. 0x7f000001)
  if (/^0x[0-9a-fA-F]{1,8}$/.test(clean)) {
    const num = parseInt(clean, 16);
    if (!isNaN(num) && num >= 0 && num <= 4294967295) {
      const o1 = (num >>> 24) & 255;
      const o2 = (num >>> 16) & 255;
      const o3 = (num >>> 8) & 255;
      const o4 = num & 255;
      return isPrivateIpv4(`${o1}.${o2}.${o3}.${o4}`);
    }
  }

  // 3. Match 4 octets (decimal, octal, or hex per-octet)
  const parts = clean.split(".");
  if (parts.length !== 4) return false;

  const parsedOctets: number[] = [];
  for (const part of parts) {
    let val: number;
    if (/^0x[0-9a-fA-F]+$/i.test(part)) {
      val = parseInt(part, 16);
    } else if (/^0[0-7]+$/.test(part)) {
      // Octal notation with leading zero (e.g. 0177 -> 127)
      val = parseInt(part, 8);
    } else if (/^\d+$/.test(part)) {
      val = parseInt(part, 10);
    } else {
      return true; // Treat unrecognized/malformed octet as unsafe
    }

    if (isNaN(val) || val < 0 || val > 255) {
      return true; // Treat out-of-range octets as unsafe
    }
    parsedOctets.push(val);
  }

  const [o1, o2, o3] = parsedOctets;

  // 0.0.0.0/8 (Current network / default route)
  if (o1 === 0) return true;
  // Loopback (127.0.0.0/8)
  if (o1 === 127) return true;
  // Private Class A (10.0.0.0/8)
  if (o1 === 10) return true;
  // CGNAT / Shared Address Space (100.64.0.0/10: 100.64.0.0 - 100.127.255.255)
  if (o1 === 100 && o2 >= 64 && o2 <= 127) return true;
  // Private Class B (172.16.0.0/12: 172.16.0.0 - 172.31.255.255)
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return true;
  // Link-local / Cloud metadata (169.254.0.0/16)
  if (o1 === 169 && o2 === 254) return true;
  // IETF Protocol Assignments (192.0.0.0/24)
  if (o1 === 192 && o2 === 0 && o3 === 0) return true;
  // Private Class C (192.168.0.0/16)
  if (o1 === 192 && o2 === 168) return true;
  // Benchmark testing (198.18.0.0/15: 198.18.0.0 - 198.19.255.255)
  if (o1 === 198 && (o2 === 18 || o2 === 19)) return true;
  // Multicast (224.0.0.0/4: 224.0.0.0 - 239.255.255.255)
  if (o1 >= 224 && o1 <= 239) return true;
  // Reserved / Future Use (240.0.0.0/4: 240.0.0.0 - 255.255.255.255)
  if (o1 >= 240) return true;

  return false;
}

/**
 * Checks if an IPv6 string belongs to private, loopback, link-local, unique-local,
 * or IPv4-mapped/compatible ranges.
 */
export function isPrivateIpv6(ip: string): boolean {
  if (!ip || typeof ip !== "string") return false;
  const clean = ip.toLowerCase().trim().replace(/^\[|\]$/g, "");

  // 1. Unspecified address (:: or 0:0:0:0:0:0:0:0) and Loopback (::1 or 0:0:...:1)
  if (clean === "::" || clean === "::0" || clean === "::1" || /^0*(:0*)*:0*1?$/.test(clean)) return true;

  // 2. Unique Local Addresses (fc00::/7)
  if (/^f[cd][0-9a-f]{2}:/i.test(clean)) return true;

  // 3. Link-Local Addresses (fe80::/10 -> fe80:: - febf::)
  if (/^fe[89ab][0-9a-f]:/i.test(clean)) return true;

  // 4. Multicast (ff00::/8)
  if (/^ff[0-9a-f]{2}:/i.test(clean)) return true;

  // 5. 6to4 addresses (2002::/16) embedding private IPv4
  if (clean.startsWith("2002:")) {
    const parts = clean.split(":");
    if (parts.length >= 3) {
      const w1 = parseInt(parts[1], 16);
      const w2 = parseInt(parts[2], 16);
      if (!isNaN(w1) && !isNaN(w2)) {
        const o1 = (w1 >> 8) & 0xff;
        const o2 = w1 & 0xff;
        const o3 = (w2 >> 8) & 0xff;
        const o4 = w2 & 0xff;
        if (isPrivateIpv4(`${o1}.${o2}.${o3}.${o4}`)) return true;
      }
    }
  }

  // 5b. NAT64 (64:ff9b::/96, 64:ff9b:1::/48) & Teredo (2001:0::/32 / 2001::/32)
  if (/^64:ff9b(?::1)?:/i.test(clean) || /^2001:(?:0{0,4}:|0*:)/i.test(clean)) {
    return true;
  }

  // 6. IPv4-mapped IPv6 addresses (compressed ::ffff:x.x.x.x or uncompressed 0:0:0:0:0:ffff:x.x.x.x)
  if (clean.includes("ffff:")) {
    const lastPart = clean.substring(clean.lastIndexOf("ffff:") + 5);
    if (lastPart) {
      if (lastPart.includes(".")) {
        return isPrivateIpv4(lastPart);
      }
      // Hex representation e.g. ffff:7f00:0001
      const hexParts = lastPart.split(":");
      if (hexParts.length >= 2) {
        const w1 = parseInt(hexParts[0], 16);
        const w2 = parseInt(hexParts[1], 16);
        if (!isNaN(w1) && !isNaN(w2)) {
          const dotted = `${(w1 >> 8) & 0xff}.${w1 & 0xff}.${(w2 >> 8) & 0xff}.${w2 & 0xff}`;
          return isPrivateIpv4(dotted);
        }
      }
    }
  }

  // 7. IPv4-compatible IPv6 addresses (e.g. ::127.0.0.1 or 0:0:0:0:0:0:127.0.0.1)
  if (clean.includes(".")) {
    const lastColon = clean.lastIndexOf(":");
    if (lastColon !== -1) {
      const embeddedIpv4 = clean.substring(lastColon + 1);
      return isPrivateIpv4(embeddedIpv4);
    }
  }

  return false;
}

/**
 * SSRF (Server-Side Request Forgery) Prevention Guardrail:
 * Validates user-supplied targetEndpoint URLs before making outbound HTTP requests.
 * Prevents attackers from using this server as an open proxy to scan, query, or attack
 * internal microservices, cloud metadata APIs (e.g. 169.254.169.254), or loopback interfaces.
 */
export function isTargetEndpointSafe(urlStr: string): { safe: boolean; reason?: string } {
  try {
    const parsed = new URL(urlStr);

    // 1. Protocol validation: strictly allow only HTTPS (reject http:, file:, ftp:, gopher:, etc.)
    if (parsed.protocol !== "https:") {
      return {
        safe: false,
        reason: `Target endpoint rejected: protocol '${parsed.protocol}' is not allowed. Only HTTPS ('https:') is permitted for security reasons.`,
      };
    }

    // 1a. Embedded credentials rejection: reject userinfo (https://user:pass@host)
    if (parsed.username || parsed.password) {
      return {
        safe: false,
        reason: "Target endpoint rejected: embedded URL credentials are not allowed for security reasons.",
      };
    }

    // 1b. Port validation: reject sensitive internal service ports
    if (isSensitivePort(parsed.port)) {
      return {
        safe: false,
        reason: `Target endpoint rejected: port '${parsed.port}' is a sensitive internal service port and is not allowed.`,
      };
    }

    const rawHostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");

    // 2. Named local & internal domain check (localhost, .local, .internal)
    if (
      rawHostname === "localhost" ||
      rawHostname.endsWith(".local") ||
      rawHostname.endsWith(".internal") ||
      rawHostname.endsWith(".localhost")
    ) {
      return {
        safe: false,
        reason: "Target endpoint rejected: private/internal domain names (localhost, .local, .internal) are not allowed for security reasons.",
      };
    }

    // 3. IPv4 private and reserved IP range validation
    if (isPrivateIpv4(rawHostname)) {
      return {
        safe: false,
        reason: "Target endpoint rejected: private or reserved IPv4 address is not allowed for security reasons.",
      };
    }

    // 4. IPv6 loopback and private/reserved ranges (fc00::/7, fe80::/10)
    if (isPrivateIpv6(rawHostname)) {
      return {
        safe: false,
        reason: "Target endpoint rejected: private or reserved IPv6 address is not allowed for security reasons.",
      };
    }

    return { safe: true };
  } catch (err: any) {
    return { safe: false, reason: `Target endpoint rejected: malformed URL (${err?.message || "Invalid URL"}).` };
  }
}

/**
 * Resolves a hostname and checks for DNS rebinding attacks against private/reserved IPs.
 * Returns the first safe public IP (for IP pinning) or null with an error reason.
 */
export async function resolveSafePinnedIp(hostname: string): Promise<{
  safe: boolean;
  pinnedIp?: string;
  isIpv6?: boolean;
  error?: string;
}> {
  try {
    const lookupResult = await dns.promises.lookup(hostname, { all: true });
    const hasPrivateResolvedIp = lookupResult.some((addr) => {
      if (addr.family === 4) {
        return isPrivateIpv4(addr.address);
      } else if (addr.family === 6) {
        return isPrivateIpv6(addr.address);
      }
      return false;
    });

    if (hasPrivateResolvedIp) {
      return {
        safe: false,
        error: "Target endpoint rejected: hostname resolves to a private/internal IP address (possible DNS rebinding attempt).",
      };
    }

    const safeEntry = lookupResult.find((addr) => {
      if (addr.family === 4) return !isPrivateIpv4(addr.address);
      if (addr.family === 6) return !isPrivateIpv6(addr.address);
      return false;
    });

    if (safeEntry) {
      return {
        safe: true,
        pinnedIp: safeEntry.address,
        isIpv6: safeEntry.family === 6,
      };
    } else {
      return {
        safe: false,
        error: "Target endpoint rejected: no safe public IP addresses resolved for hostname.",
      };
    }
  } catch (dnsErr: any) {
    return {
      safe: false,
      error: `Target endpoint DNS resolution failed: ${dnsErr?.message || "Hostname could not be resolved."}`,
    };
  }
}
