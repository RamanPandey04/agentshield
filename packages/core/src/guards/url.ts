import { isIP } from "node:net";
import { guardFinding, type GuardResult } from "./types.js";

/** JSON-friendly configuration for URL argument inspection. */
export interface UrlGuardOptions {
  allowedDomains?: string[];
  deniedDomains?: string[];
  allowPrivate?: boolean;
  allowedSchemes?: string[];
}

const DEFAULT_SCHEMES = ["http:", "https:"];
const METADATA_HOSTS = new Set(["metadata.google.internal", "metadata.azure.com", "100.100.100.200"]);
const WILDCARD_IP_SERVICES = ["nip.io", "sslip.io", "xip.io", "traefik.me", "localtest.me", "lvh.me", "vcap.me"];

function ipv4Number(parts: number[]): number { return parts.reduce((value, part) => (value * 256 + part) >>> 0, 0) >>> 0; }

function parseLegacyIpv4(host: string): number[] | undefined {
  const value = host.toLowerCase().replace(/\.$/u, "");
  if (!/^(?:0x[0-9a-f]+|0[0-7]*|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|\d+)){0,3}$/iu.test(value)) return undefined;
  const pieces = value.split(".");
  if (pieces.length > 4) return undefined;
  const nums = pieces.map((part) => {
    if (/^0x/iu.test(part)) return Number.parseInt(part.slice(2), 16);
    if (part.length > 1 && part.startsWith("0")) return Number.parseInt(part.slice(1) || "0", 8);
    return Number.parseInt(part, 10);
  });
  if (nums.some((num) => !Number.isFinite(num) || num < 0 || num > 0xffff_ffff)) return undefined;
  const prefix = nums.slice(0, -1);
  if (prefix.some((num) => num > 255)) return undefined;
  const tailMax = 2 ** (8 * (5 - nums.length)) - 1;
  const tail = nums[nums.length - 1] ?? 0;
  if (tail > tailMax) return undefined;
  const tailBytes = Array.from({ length: 5 - nums.length }, (_, i) => (tail >>> (8 * (5 - nums.length - 1 - i))) & 255);
  return [...prefix, ...tailBytes];
}

function ipv4Private(ip: number[]): boolean {
  const n = ipv4Number(ip);
  const ranges: Array<[number, number]> = [
    [0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8],
    [0xa9fe0000, 16], [0xac100000, 12], [0xc0000000, 24], [0xc0000200, 24],
    [0xc01fc400, 24], [0xc034c100, 24], [0xc0586300, 24], [0xc0a80000, 16],
    [0xc0af3000, 24], [0xc6120000, 15], [0xc6336400, 24], [0xcb007100, 24],
    [0xe0000000, 4], [0xf0000000, 4],
  ];
  return ranges.some(([base, bits]) => (n >>> (32 - bits)) === (base >>> (32 - bits)));
}

function ipv6BigInt(host: string): bigint | undefined {
  let value = host.toLowerCase().replace(/^\[|\]$/gu, "");
  if (value.includes(".")) {
    const split = value.lastIndexOf(":");
    const v4 = value.slice(split + 1);
    const ip = parseLegacyIpv4(v4);
    if (!ip) return undefined;
    value = `${value.slice(0, split)}:${((ip[0] ?? 0) * 256 + (ip[1] ?? 0)).toString(16)}:${((ip[2] ?? 0) * 256 + (ip[3] ?? 0)).toString(16)}`;
  }
  const [leftRaw = "", rightRaw] = value.split("::");
  const left = leftRaw ? leftRaw.split(":") : [];
  const right = rightRaw ? rightRaw.split(":") : [];
  if (value.includes("::")) {
    const fill = 8 - left.length - right.length;
    if (fill < 1) return undefined;
    left.push(...Array.from({ length: fill }, () => "0"), ...right);
  }
  if (left.length !== 8) return undefined;
  let result = 0n;
  for (const group of left) {
    if (!/^[0-9a-f]{1,4}$/iu.test(group)) return undefined;
    result = (result << 16n) | BigInt(`0x${group}`);
  }
  return result;
}

function ipv6Private(host: string): boolean {
  const n = ipv6BigInt(host);
  if (n === undefined) return true;
  const prefix = (bits: number): bigint => n >> BigInt(128 - bits);
  if (prefix(96) === 0xffffn) {
    const low = Number(n & 0xffff_ffffn) >>> 0;
    return ipv4Private([(low >>> 24) & 255, (low >>> 16) & 255, (low >>> 8) & 255, low & 255]);
  }
  if (n === 0n || n === 1n) return true;
  if (prefix(7) === 0b1111110n) return true; // fc00::/7
  if (prefix(10) === 0b1111111010n) return true; // fe80::/10
  if (prefix(8) === 0xffn) return true; // multicast
  if (prefix(3) !== 0b001n) return true; // outside global unicast 2000::/3
  if (prefix(23) === (0x2001n << 7n) || prefix(32) === 0x20010db8n || prefix(16) === 0x2002n || prefix(20) === (0x3fffn << 4n)) return true;
  return false;
}

function isPrivateAddress(host: string): boolean {
  if (isIP(host) === 4) return ipv4Private(host.split(".").map(Number));
  if (isIP(host) === 6) return ipv6Private(host);
  const legacy = parseLegacyIpv4(host);
  return legacy ? ipv4Private(legacy) : false;
}

function domainMatch(host: string, domain: string): boolean {
  const clean = domain.toLowerCase().replace(/^\.+|\.+$/gu, "");
  return host === clean || host.endsWith(`.${clean}`);
}

function rebindingHost(host: string): boolean {
  const service = WILDCARD_IP_SERVICES.find((suffix) => domainMatch(host, suffix));
  if (service) {
    const prefix = host.slice(0, -(service.length + (host === service ? 0 : 1))).replace(/-/gu, ".");
    const labels = prefix.split(".");
    for (let start = 0; start < labels.length; start += 1) {
      const legacy = parseLegacyIpv4(labels.slice(start).join("."));
      if (legacy && ipv4Private(legacy)) return true;
    }
  }
  return false;
}

function add(findings: GuardResult["findings"], ruleId: string, severity: "high" | "critical", message: string): void {
  findings.push(guardFinding("url", ruleId, severity, message, severity === "critical" ? 0.98 : 0.83));
}

/** Check an already supplied URL without resolving or fetching it. */
export function checkUrl(input: string, opts: UrlGuardOptions = {}): GuardResult {
  const findings: GuardResult["findings"] = [];
  if (input.length > 100_000) {
    add(findings, "URL_INPUT_TOO_LONG", "critical", "URL exceeded the inspection limit");
    return { decision: "block", findings, reasons: findings.map((f) => f.message) };
  }
  let parsed: URL;
  try { parsed = new URL(input); }
  catch { add(findings, "URL_INVALID", "critical", "URL is malformed"); return { decision: "block", findings, reasons: findings.map((f) => f.message) }; }
  const scheme = parsed.protocol.toLowerCase();
  const allowedSchemes = (opts.allowedSchemes ?? DEFAULT_SCHEMES).map((value) => value.toLowerCase().endsWith(":") ? value.toLowerCase() : `${value.toLowerCase()}:`);
  if (!allowedSchemes.includes(scheme)) add(findings, "URL_SCHEME", "critical", "URL scheme is not allowed");
  if (parsed.username || parsed.password) add(findings, "URL_CREDENTIALS", "critical", "URL contains embedded credentials");
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/gu, "").replace(/\.$/u, "");
  const allowed = opts.allowedDomains?.some((domain) => domainMatch(host, domain)) ?? false;
  const denied = opts.deniedDomains?.some((domain) => domainMatch(host, domain)) ?? false;
  if (denied) add(findings, "URL_DENIED_DOMAIN", "critical", "URL host is denied by policy");
  if (opts.allowedDomains && !allowed) add(findings, "URL_DOMAIN_NOT_ALLOWED", "critical", "URL host is outside the configured domain allowlist");
  if (!opts.allowPrivate && (METADATA_HOSTS.has(host) || host === "localhost" || domainMatch(host, "localhost") || domainMatch(host, "local") || domainMatch(host, "internal") || isPrivateAddress(host))) {
    add(findings, "URL_PRIVATE_ADDRESS", "critical", "URL targets a private, reserved, or metadata address");
  }
  if (!opts.allowPrivate && rebindingHost(host)) add(findings, "URL_REBINDING_HOST", "critical", "URL uses a wildcard DNS host that can resolve to a private address");
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/iu.exec(input)?.[1] ?? "";
  if (/[\u0080-\uFFFF]/u.test(authority) || /\bxn--/iu.test(host)) add(findings, "URL_CONFUSABLE_HOST", "high", "URL host contains internationalized or confusable characters");
  if (parsed.port && !["80", "443"].includes(parsed.port) && !opts.allowPrivate && (host.includes("localhost") || isPrivateAddress(host))) {
    add(findings, "URL_PRIVATE_PORT", "critical", "Non-standard port is used on a private-looking host");
  }
  const decision = findings.some((finding) => finding.severity === "critical") ? "block" : findings.length ? "require_approval" : "allow";
  return { decision, findings, reasons: findings.map((finding) => finding.message) };
}

/** Reject private or reserved IP literals supplied by a caller that resolved DNS itself. */
export function checkResolvedAddress(ip: string): GuardResult {
  const valid = isIP(ip.replace(/^\[|\]$/gu, "")) !== 0;
  const blocked = !valid || isPrivateAddress(ip.replace(/^\[|\]$/gu, ""));
  const findings = blocked ? [guardFinding("url", "URL_PRIVATE_ADDRESS", "critical", "Resolved address is private, reserved, or invalid", 0.98)] : [];
  return { decision: blocked ? "block" : "allow", findings, reasons: findings.map((finding) => finding.message) };
}
