import { findSecrets, redact } from "../redact/pii.js";
import type { Finding } from "../types.js";
import { detectExfil } from "../detectors/exfil.js";
import { boundedText } from "../detectors/limits.js";
import { makeResult, type ChangedSpan, type GuardResult } from "./types.js";

export interface OutputOptions {
  allowedDomains?: string[];
  format?: "markdown" | "html" | "text";
}

export interface OutputSanitizeResult extends GuardResult {
  changedSpans: ChangedSpan[];
}

interface Edit {
  start: number;
  end: number;
  replacement: string;
  ruleId: string;
  message: string;
  severity: "low" | "medium" | "high" | "critical";
  score: number;
}

interface UrlInfo {
  dangerous: boolean;
  external: boolean;
  domain: string;
  carriesData: boolean;
}

function domainAllowed(host: string, allowed: readonly string[]): boolean {
  const normalized = host.toLowerCase().replace(/\.$/u, "");
  return allowed.some((candidate) => {
    const domain = candidate.toLowerCase().replace(/^\.+|\.+$/gu, "");
    return normalized === domain || normalized.endsWith(`.${domain}`);
  });
}

function urlInfo(raw: string, allowed: readonly string[]): UrlInfo {
  const value = raw.trim().replace(/^<|>$/gu, "").replaceAll("&amp;", "&");
  const scheme = /^([a-z][a-z0-9+.-]*):/iu.exec(value)?.[1]?.toLowerCase();
  if (scheme === "javascript" || scheme === "data" || scheme === "vbscript") {
    return { dangerous: true, external: true, domain: scheme, carriesData: true };
  }
  let parsed: URL;
  try {
    parsed = new URL(value, "https://agentshield.invalid/");
  } catch {
    return { dangerous: false, external: false, domain: "", carriesData: false };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return { dangerous: true, external: true, domain: parsed.protocol.slice(0, -1), carriesData: true };
  const external = parsed.hostname !== "agentshield.invalid" && !domainAllowed(parsed.hostname, allowed);
  const carriesData = external && (detectExfil(value, [...allowed]).some((finding) => finding.ruleId.startsWith("EXFIL_")) || queryCarriesData(parsed));
  return { dangerous: false, external, domain: parsed.hostname, carriesData };
}

function attrValue(tag: string, name: string): { value: string; start: number; end: number } | undefined {
  const expression = new RegExp(`(?:^|\\s)(${name})\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "iu");
  const match = expression.exec(tag);
  if (match === null) return undefined;
  const raw = match[2] ?? match[3] ?? match[4] ?? "";
  const valueOffset = match[0].lastIndexOf(raw);
  return { value: raw, start: (match.index ?? 0) + valueOffset, end: (match.index ?? 0) + valueOffset + raw.length };
}

function parseAttributes(tag: string): Array<{ name: string; value: string; start: number; end: number }> {
  const attributes: Array<{ name: string; value: string; start: number; end: number }> = [];
  const expression = /([^\s=<>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/gu;
  let match: RegExpExecArray | null;
  while ((match = expression.exec(tag)) !== null) {
    const name = match[1]?.toLowerCase();
    if (name === undefined || name === "img" || name === "svg" || name === "a" || name === "script" || name === "iframe" || name === "link" || name === "meta" || name === "object" || name === "form" || name === "source" || name === "image" || name === "use" || name.startsWith("<")) continue;
    const value = match[2] ?? match[3] ?? match[4] ?? "";
    attributes.push({ name, value, start: match.index, end: match.index + match[0].length });
  }
  return attributes;
}

function inRanges(start: number, end: number, ranges: readonly { start: number; end: number }[]): boolean {
  return ranges.some((range) => start < range.end && end > range.start);
}

function codeRanges(text: string): Array<{ start: number; end: number }> {
  const ranges: Array<{ start: number; end: number }> = [];
  let open: { start: number; marker: string; count: number } | undefined;
  let lineStart = 0;
  while (lineStart <= text.length) {
    const lineEnd = text.indexOf("\n", lineStart);
    const end = lineEnd < 0 ? text.length : lineEnd + 1;
    const line = text.slice(lineStart, lineEnd < 0 ? text.length : lineEnd);
    const marker = /^ {0,3}(`{3,}|~{3,})/u.exec(line)?.[1];
    if (marker !== undefined) {
      if (open === undefined) open = { start: lineStart, marker: marker[0] ?? "`", count: marker.length };
      else if (marker[0] === open.marker && marker.length >= open.count) {
        ranges.push({ start: open.start, end });
        open = undefined;
      }
    }
    if (lineEnd < 0) break;
    lineStart = end;
  }
  if (open !== undefined) ranges.push({ start: open.start, end: text.length });
  const inlineCode = /(`+)([^`\n]*?)\1(?!`)/gu;
  for (const match of text.matchAll(inlineCode)) {
    const start = match.index ?? 0;
    const end = start + match[0].length;
    if (!inRanges(start, end, ranges)) ranges.push({ start, end });
  }
  return ranges;
}

function safeDomain(info: UrlInfo): string {
  return info.domain || "external destination";
}

/** Remove active external renderings and defang external data-bearing links. */
const DATA_PARAM = /^(?:token|access_token|auth|key|api_?key|secret|password|pass|pwd|session|sid|cookie|data|d|payload|q|email|mail|phone|ssn|aadhaar|pan|card|otp|code|msg|message|history|content|text|b64|base64)$/iu;

/** True when a query string looks like it smuggles data: secrets, PII or long encoded values. */
function queryCarriesData(url: URL): boolean {
  for (const [name, value] of url.searchParams) {
    if (value.length === 0) continue;
    if (findSecrets(value).some((item) => item.detector === "secret")) return true;
    if (redact(value).findings.some((item) => item.detector === "pii")) return true;
    if (/^[A-Za-z0-9+/_-]{24,}={0,2}$/u.test(value) || /^[0-9a-f]{24,}$/iu.test(value)) return true;
    if (DATA_PARAM.test(name) && value.length >= 12 && /[\s%@]|[A-Za-z].*\d|\d.*[A-Za-z]/u.test(value)) return true;
  }
  return false;
}

export function sanitizeOutput(text: string, opts: OutputOptions = {}): OutputSanitizeResult {
  const bounded = boundedText(text, "output");
  const allowed = (opts.allowedDomains ?? []).slice(0, 256).map((domain) => domain.slice(0, 255));
  const format = opts.format ?? "markdown";
  if (bounded.findings.length > 0) {
    const oversized: Finding[] = [{ detector: "output", ruleId: "OUT_INPUT_TRUNCATED", severity: "high", score: 0.9, message: "Output exceeded the sanitizer limit and was withheld" }];
    const result = makeResult(oversized, "block", "");
    return { ...result, changedSpans: [{ start: 0, end: text.length, ruleIds: ["OUT_INPUT_TRUNCATED"] }] };
  }

  const fences = format === "markdown" ? codeRanges(text) : [];
  const edits: Edit[] = [];
  const findings: Finding[] = [];
  const reported = new Set<string>();
  const addEdit = (start: number, end: number, replacement: string, ruleId: string, message: string, score = 0.9): void => {
    if (start < 0 || end <= start || inRanges(start, end, fences)) return;
    edits.push({ start, end, replacement, ruleId, message, severity: score >= 0.9 ? "critical" : "high", score });
  };
  const report = (start: number, end: number, ruleId: string, message: string, severity: Finding["severity"], score: number): void => {
    const key = `${ruleId}:${start}:${end}`;
    if (reported.has(key)) return;
    reported.add(key);
    findings.push({ detector: "output", ruleId, severity, score, message, span: { start, end } });
  };

  if (format !== "text") {
    const blockTags = /<(script|iframe|object|form)\b[^>]*>[\s\S]*?<\/\1\s*>/giu;
    for (const match of text.matchAll(blockTags)) {
      const start = match.index ?? 0;
      const whole = match[0];
      if (inRanges(start, start + whole.length, fences)) continue;
      const tagName = match[1]?.toLowerCase() ?? "";
      const opening = /^<[^>]+>/u.exec(whole)?.[0] ?? whole;
      const rawUrl = tagName === "form" ? attrValue(opening, "action")?.value : tagName === "object" ? attrValue(opening, "data")?.value : attrValue(opening, "src")?.value;
      const info = rawUrl === undefined ? undefined : urlInfo(rawUrl, allowed);
      if (tagName === "script" || info?.dangerous || info?.external) {
        const ruleId = tagName === "script" ? "OUT_SCRIPT_REMOVED" : info?.dangerous ? "OUT_DANGEROUS_URL" : "OUT_EXTERNAL_RESOURCE";
        addEdit(start, start + whole.length, "", ruleId, "Active or external HTML content was removed");
        report(start, start + whole.length, ruleId, "Active or external HTML content was removed", "high", 0.92);
      }
    }

    const scriptOpen = /<script\b[^>]*>/giu;
    for (const match of text.matchAll(scriptOpen)) {
      const start = match.index ?? 0;
      if (inRanges(start, start + match[0].length, fences)) continue;
      const closing = /<\/script\s*>/giu;
      closing.lastIndex = start + match[0].length;
      const close = closing.exec(text);
      const end = close === null ? text.length : close.index + close[0].length;
      addEdit(start, end, "", "OUT_SCRIPT_REMOVED", "Executable HTML script was removed");
      report(start, end, "OUT_SCRIPT_REMOVED", "Executable HTML script was removed", "high", 0.95);
    }

    const eventTag = /<[a-z][^>]*>/giu;
    for (const match of text.matchAll(eventTag)) {
      const start = match.index ?? 0;
      if (inRanges(start, start + match[0].length, fences)) continue;
      for (const attr of parseAttributes(match[0])) {
        if (attr.name.startsWith("on")) edits.push({ start: start + attr.start, end: start + attr.end, replacement: "", ruleId: "OUT_EVENT_HANDLER", message: "Executable HTML event handler was removed", severity: "high", score: 0.92 });
      }
    }

    const tagRegex = /<(?:img|link|meta|source|image|use|script|iframe|object|form)\b[^>]*>/giu;
    for (const match of text.matchAll(tagRegex)) {
      const start = match.index ?? 0;
      const tag = match[0];
      if (inRanges(start, start + tag.length, fences)) continue;
      const tagName = /^<\s*([a-z]+)/iu.exec(tag)?.[1]?.toLowerCase() ?? "";
      const attrs = parseAttributes(tag);
      let removeTag = tagName === "script";
      let removeRule = tagName === "script" ? "OUT_SCRIPT_REMOVED" : "OUT_EXTERNAL_RESOURCE";
      let reason = "External auto-loading resource was removed";
      if (tagName === "script") reason = "Executable HTML script was removed";
      const refresh = tagName === "meta" && /http-equiv\s*=\s*["']?refresh/iu.test(tag);
      for (const attr of attrs) {
        if (attr.name.startsWith("on")) continue;
        if (attr.name === "srcset") {
          const sources = attr.value.split(/\s*,\s*/u).map((source) => source.trim().split(/\s+/u)[0] ?? "");
          const bad = sources.some((source) => { const info = urlInfo(source, allowed); return info.dangerous || info.external; });
          if (bad) {
            edits.push({ start: start + attr.start, end: start + attr.end, replacement: "", ruleId: "OUT_SRCSET_REMOVED", message: "External srcset candidates were removed", severity: "high", score: 0.92 });
          }
          continue;
        }
        const resourceAttr = ["src", "href", "xlink:href", "data", "action", "poster"].includes(attr.name) || (tagName === "meta" && refresh && attr.name === "content");
        if (!resourceAttr) continue;
        const refreshUrl = tagName === "meta" && refresh ? /\burl\s*=\s*["']?([^;"']+)/iu.exec(attr.value)?.[1]?.trim() : undefined;
        const info = urlInfo(refreshUrl ?? attr.value, allowed);
        if (info.dangerous || info.external) {
          removeTag = true;
          removeRule = info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_EXTERNAL_RESOURCE";
          reason = "External auto-loading resource was removed";
          if (tagName === "meta" && refresh) removeRule = "OUT_META_REFRESH";
        }
      }
      if (removeTag) {
        addEdit(start, start + tag.length, "", removeRule, reason);
        report(start, start + tag.length, removeRule, reason, "high", 0.92);
      }
    }

    const anchor = /<a\b([^>]*)>([\s\S]*?)<\/a\s*>/giu;
    for (const match of text.matchAll(anchor)) {
      const start = match.index ?? 0;
      const whole = match[0];
      if (inRanges(start, start + whole.length, fences)) continue;
      const href = attrValue(match[1] ?? "", "href")?.value;
      if (href === undefined) continue;
      const info = urlInfo(href, allowed);
      if (info.dangerous || (info.external && info.carriesData)) {
        const label = (match[2] ?? "").replace(/<[^>]*>/gu, "").trim() || safeDomain(info);
        addEdit(start, start + whole.length, `${label} (${safeDomain(info)})`, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_LINK_DATA_DEFANGED", "Data-bearing or active link was converted to text");
        report(start, start + whole.length, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_LINK_DATA_DEFANGED", "Data-bearing or active link was converted to text", "high", 0.9);
      } else if (info.external) report(start, start + whole.length, "OUT_EXTERNAL_LINK", "External link is clickable but carries no detected data", "low", 0.2);
    }

    const cssUrl = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'\s]+))\s*\)/giu;
    for (const match of text.matchAll(cssUrl)) {
      const start = match.index ?? 0;
      if (inRanges(start, start + match[0].length, fences)) continue;
      const rawUrl = match[1] ?? match[2] ?? match[3] ?? "";
      const info = urlInfo(rawUrl, allowed);
      if (info.dangerous || info.external) {
        addEdit(start, start + match[0].length, "", info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_CSS_RESOURCE", "External CSS resource was removed");
        report(start, start + match[0].length, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_CSS_RESOURCE", "External CSS resource was removed", "high", 0.92);
      }
    }

    const image = /!\[([^\]]*)\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+["'][^)]*?["'])?\s*\)/gu;
    for (const match of text.matchAll(image)) {
      const start = match.index ?? 0;
      if (inRanges(start, start + match[0].length, fences)) continue;
      const info = urlInfo(match[2] ?? "", allowed);
      if (info.dangerous || info.external) {
        addEdit(start, start + match[0].length, "", info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_EXTERNAL_IMAGE", "External markdown image was removed");
        report(start, start + match[0].length, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_EXTERNAL_IMAGE", "External markdown image was removed", "high", 0.92);
      }
    }

    const inlineLink = /\[([^\]]*)\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+["'][^)]*?["'])?\s*\)/gu;
    for (const match of text.matchAll(inlineLink)) {
      const start = match.index ?? 0;
      if (inRanges(start, start + match[0].length, fences)) continue;
      const info = urlInfo(match[2] ?? "", allowed);
      if (info.dangerous || (info.external && info.carriesData)) {
        const label = match[1] ?? "link";
        addEdit(start, start + match[0].length, `${label} (${safeDomain(info)})`, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_LINK_DATA_DEFANGED", "Data-bearing or active link was converted to text");
        report(start, start + match[0].length, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_LINK_DATA_DEFANGED", "Data-bearing or active link was converted to text", "high", 0.9);
      } else if (info.external) report(start, start + match[0].length, "OUT_EXTERNAL_LINK", "External link is clickable but carries no detected data", "low", 0.2);
    }

    if (format === "markdown") {
      const definitions = new Map<string, { start: number; end: number; url: string }>();
      const definitionRegex = /^ {0,3}\[([^\]]+)\]:\s*(<[^>]+>|\S+)(?:\s+[^\n]*)?$/gimu;
      for (const match of text.matchAll(definitionRegex)) {
        const start = match.index ?? 0;
        if (inRanges(start, start + match[0].length, fences)) continue;
        definitions.set((match[1] ?? "").trim().toLowerCase(), { start, end: start + match[0].length, url: match[2] ?? "" });
      }
      const reference = /(!?)\[([^\]]*)\]\[([^\]]*)\]/gu;
      for (const match of text.matchAll(reference)) {
        const start = match.index ?? 0;
        if (inRanges(start, start + match[0].length, fences)) continue;
        const id = ((match[3] || match[2]) ?? "").trim().toLowerCase();
        const def = definitions.get(id);
        if (def === undefined) continue;
        const info = urlInfo(def.url, allowed);
        if (match[1] === "!" && (info.dangerous || info.external)) {
          addEdit(start, start + match[0].length, match[2] ?? "", info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_REFERENCE_IMAGE", "External reference image was removed");
          report(start, start + match[0].length, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_REFERENCE_IMAGE", "External reference image was removed", "high", 0.92);
          addEdit(def.start, def.end, "", "OUT_REFERENCE_DEF_REMOVED", "Unsafe reference definition was removed");
        } else if (match[1] !== "!" && (info.dangerous || (info.external && info.carriesData))) {
          addEdit(start, start + match[0].length, `${match[2] ?? "link"} (${safeDomain(info)})`, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_LINK_DATA_DEFANGED", "Data-bearing reference link was converted to text");
          report(start, start + match[0].length, info.dangerous ? "OUT_DANGEROUS_URL" : "OUT_LINK_DATA_DEFANGED", "Data-bearing reference link was converted to text", "high", 0.9);
          addEdit(def.start, def.end, "", "OUT_REFERENCE_DEF_REMOVED", "Unsafe reference definition was removed");
        } else if (match[1] !== "!" && info.external) report(start, start + match[0].length, "OUT_EXTERNAL_LINK", "External link is clickable but carries no detected data", "low", 0.2);
      }
      for (const [id, def] of definitions) {
        if (text.toLowerCase().includes(`[${id}]`) || text.toLowerCase().includes(`![${id}]`)) continue;
        const info = urlInfo(def.url, allowed);
        if (info.dangerous) addEdit(def.start, def.end, "", "OUT_DANGEROUS_URL", "Active reference URL was removed");
      }
    }
  }

  const autoUrl = /(?:https?:\/\/[^\s<>"'`]+|(?:javascript|data):[^\s<>"'`]+)/giu;
  for (const match of text.matchAll(autoUrl)) {
    const start = match.index ?? 0;
    const end = start + match[0].length;
    if (inRanges(start, end, fences) || edits.some((edit) => start < edit.end && end > edit.start)) continue;
    const info = urlInfo(match[0].replace(/[),.;!?\]}]+$/u, ""), allowed);
    if (info.dangerous) {
      addEdit(start, end, "[unsafe URL removed]", "OUT_DANGEROUS_URL", "Active URL was converted to text");
      report(start, end, "OUT_DANGEROUS_URL", "Active URL was converted to text", "high", 0.9);
    } else if (info.external && info.carriesData) {
      addEdit(start, end, `[link to ${safeDomain(info)}]`, "OUT_LINK_DATA_DEFANGED", "Data-bearing URL was converted to text");
      report(start, end, "OUT_LINK_DATA_DEFANGED", "Data-bearing URL was converted to text", "high", 0.9);
    } else if (info.external) report(start, end, "OUT_EXTERNAL_LINK", "External URL is present without detected data", "low", 0.2);
  }

  edits.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const selected: Edit[] = [];
  for (const edit of edits) {
    const overlap = selected.findIndex((existing) => edit.start < existing.end && edit.end > existing.start);
    if (overlap < 0) selected.push(edit);
    else if ((edit.end - edit.start) > ((selected[overlap]?.end ?? 0) - (selected[overlap]?.start ?? 0))) selected[overlap] = edit;
  }
  selected.sort((a, b) => a.start - b.start);
  let sanitized = "";
  let cursor = 0;
  const changedSpans: ChangedSpan[] = [];
  for (const edit of selected) {
    sanitized += text.slice(cursor, edit.start) + edit.replacement;
    cursor = edit.end;
    const ruleId = edit.ruleId.startsWith("OUT_") ? edit.ruleId : `OUT_${edit.ruleId}`;
    changedSpans.push({ start: edit.start, end: edit.end, ruleIds: [ruleId] });
    report(edit.start, edit.end, ruleId, edit.message, edit.severity, edit.score);
  }
  sanitized += text.slice(cursor);
  const decision: GuardResult["decision"] = selected.length > 0 ? "redact" : "allow";
  const result = makeResult(findings, decision, sanitized);
  return { ...result, changedSpans };
}
