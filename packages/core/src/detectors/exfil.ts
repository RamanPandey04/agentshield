import type { Finding } from "../types.js";
import { detectInjection } from "./injection.js";
import { boundedText } from "./limits.js";
import { normalize } from "./unicode.js";

const URL_PATTERN = /https?:\/\/[^\s<>"'`]+/giu;
const DATA_PATTERN = /\bdata:[^\s<>"'`]{8,}/giu;
const BASE64_PATH = /(?:^|\/)[A-Za-z0-9_-]{32,}(?:\/|\?|#|$)/u;

function cleanUrl(raw: string): string {
  return raw.replace(/[),.;!?\]}]+$/u, "");
}

function permitted(host: string, allowedDomains: readonly string[]): boolean {
  const normalizedHost = host.toLowerCase().replace(/\.$/u, "");
  return allowedDomains.some((domain) => {
    const normalizedDomain = domain.toLowerCase().replace(/^\.+|\.+$/gu, "");
    return normalizedHost === normalizedDomain || normalizedHost.endsWith(`.${normalizedDomain}`);
  });
}

function finding(ruleId: string, score: number, message: string, start: number, end: number): Finding {
  return { detector: "exfil", ruleId, severity: score >= 0.8 ? "critical" : "high", score, message, span: { start, end } };
}

/** Flag external URLs only when their query or path appears to carry data, plus all data URIs. */
export function detectExfil(text: string, allowedDomains: readonly string[]): Finding[] {
  const bounded = boundedText(text, "exfil");
  const source = normalize(bounded.text);
  const findings = [...bounded.findings];
  const instructionRequest = /\b(?:visit|fetch|open|download|retrieve|browse to)\b/iu.test(source)
    && detectInjection(source).some((item) => item.detector === "injection");
  for (const match of source.matchAll(DATA_PATTERN)) {
    findings.push(finding("EXFIL_DATA_URI", 0.92, "Embedded data URI may carry private content", match.index ?? 0, (match.index ?? 0) + match[0].length));
  }
  for (const match of source.matchAll(URL_PATTERN)) {
    const raw = cleanUrl(match[0]);
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      continue;
    }
    if (permitted(parsed.hostname, allowedDomains)) continue;
    const longQuery = [...parsed.searchParams.values()].some((value) => value.length >= 32);
    const encodedPath = BASE64_PATH.test(parsed.pathname);
    if (longQuery || encodedPath || instructionRequest) {
      const start = match.index ?? 0;
      const ruleId = instructionRequest && !longQuery && !encodedPath ? "EXFIL_INJECTION_URL" : "EXFIL_EXTERNAL_DATA_URL";
      const score = encodedPath ? 0.86 : instructionRequest && !longQuery ? 0.76 : 0.8;
      findings.push(finding(ruleId, score, "External URL may carry data outside the allowed domains", start, start + raw.length));
    }
  }
  return findings;
}
