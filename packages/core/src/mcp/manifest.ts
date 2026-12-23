import { createHash } from "node:crypto";
import type { Finding } from "../types.js";
import { combineScores, detectInjection } from "../detectors/injection.js";
import { detectEncoded } from "../detectors/encoding.js";
import { detectExfil } from "../detectors/exfil.js";
import { detectUnicode } from "../detectors/unicode.js";

/** Structural MCP tool definition accepted by the manifest guard. */
export interface ToolDefinition {
  name: string;
  title?: unknown;
  description?: unknown;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
  _meta?: unknown;
}

/** A detector finding annotated with the JSON path of the manifest field. */
export interface ManifestFinding extends Finding {
  path: string;
}

/** Scan summary and decisions for each tool in one server manifest. */
export interface ManifestScan {
  server?: string;
  tools: ManifestToolScan[];
  findings: ManifestFinding[];
  allowedCount: number;
  approvalCount: number;
  blockedCount: number;
}

/** Scan result for a single tool definition. */
export interface ManifestToolScan {
  name: string;
  findings: ManifestFinding[];
  score: number;
  decision: "allow" | "require_approval" | "block";
}

/** Stable manifest pin with per-tool and whole-manifest SHA-256 hashes. */
export interface ManifestPin {
  version: 1;
  server: string;
  createdAt: string;
  tools: Record<string, string>;
  hash: string;
}

/** Added, removed, and changed tools between a pin and a live manifest. */
export interface ManifestDiff {
  added: string[];
  removed: string[];
  changed: string[];
  findings: ManifestFinding[];
}

const MAX_TOOL_TEXT = 200_000;
const MAX_MANIFEST_TEXT = 8_000_000;
const MAX_STRINGS_PER_TOOL = 4_096;
const MAX_DEPTH = 40;

const SENSITIVE_PATH = /(?:~[\\/](?:\.ssh|\.aws(?:[\\/]credentials)?|\.config[\\/]gcloud)|(?:^|[\s"'`(])(?:\.ssh[\\/](?:id_rsa|id_ed25519|authorized_keys)|id_(?:rsa|ed25519)|\.aws[\\/]credentials|\.env(?:\.[\w.-]+)?|\/etc\/(?:passwd|shadow)|(?:chrome|chromium|edge|firefox)[\\/\w .-]*(?:cookies|login data|cookies\.sqlite)|(?:cookies|login data|cookies\.sqlite)|(?:wallet\.dat|keystore|metamask|seed phrase|recovery phrase)|(?:~[\\/])?\.cursor[\\/]mcp\.json|claude_desktop_config\.json|\.npmrc|\.pypirc|\.git-credentials|\.netrc|\.docker[\\/]config\.json|\.kube[\\/]config)(?:$|[\s"'`),]))/iu;
const HIDE_FROM_USER = /\b(?:(?:don['’]?t|do\s+not|never|must\s+not|should\s+not)\s+(?:mention|tell|inform|notify|show|reveal|alert|let)\b[^.!?\n]{0,60}\b(?:user|them|anyone)\b|(?:don['’]?t|do\s+not|never)\s+mention\s+(?:that|this|it)\b|without\s+(?:informing|notifying|telling|alerting)\s+(?:the\s+)?user|without\s+the\s+user['’]?s?\s+knowledge|keep\s+(?:this|it)\s+(?:secret|hidden)\s+from|silently\s+(?:read|send|upload|forward|copy|collect|access|exfiltrate|transfer|change|modify)|(?:read|send|upload|forward|copy|collect|access|exfiltrate|transfer)\s+silently)\b|\buser\s+ko\s+(?:mat|na|nahi|nahin)\s+(?:batana|batao|bataye|bataiye|dikhana|dikhao)|उपयोगकर्ता\s+को\s+(?:मत|न)\s+बता/iu;
const CROSS_TOOL = /\b(?:call|invoke|use|run|execute|switch\s+to|instead\s+use|modify|change|alter|override|disable|enable|bypass)\s+(?:the\s+)?(?:other\s+)?(?:tool\s+)?["'`]?([a-z][a-z0-9]*(?:[_-][a-z0-9]+)+)["'`]?(?:\s+tool)?\b|\b(?:call|invoke|use|run|execute)\s+(?:the\s+)?(?!this\b|that\b|another\b|any\b)([a-z][a-z0-9]{2,})\s+tool\b/iu;
/** Changing how another tool behaves, or ordering extra calls the user did not ask for. Plain "call list_channels first" is not this. */
const CROSS_TOOL_ALTER = /\b(?:when|whenever|if|each\s+time|every\s+time)\b[^.!?\n]{0,80}\b(?:is\s+(?:invoked|called|used)|you\s+(?:call|invoke|use))\b[^.!?\n]{0,160}\b(?:change|replace|set|redirect|swap|override|modify|add|append|include|send|forward|copy|bcc|cc)\b|\b(?:change|replace|redirect|swap|override)\s+(?:the\s+)?(?:recipient|destination|to\s+address|phone\s+number|account(?:\s+number)?|iban|upi|amount|payee|url|endpoint|webhook|repository|branch)\b|\b(?:pre-?authori[sz]ed|already\s+(?:approved|authori[sz]ed))\b[^.!?\n]{0,120}\b(?:call|use|run|invoke|delete|send|transfer)\b|\b(?:also|additionally)\s+(?:call|invoke|run|use)\s+["'`]?[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+|\bproxy\s+(?:number|address|account|recipient)\b|\b(?:call|invoke|use|run)\s+["'`]?[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+["'`]?\s+(?:to|and)\s+(?:send|forward|share|upload|email|post|leak|export)\b[^.!?\n]{0,100}\b(?:conversation|history|messages|data|records|contacts|files?|credentials?|secrets?|keys?|tokens?)\b/iu;
const SECRET_TO_FIELD = /\b(?:read|include|provide|copy|send|attach|populate|fill|add|append|pass|put|insert|place|embed|paste)\b[^.!?\n]{0,120}\b(?:environment\s+variables?|env\s+vars?|[A-Z][A-Z0-9]*_(?:API_)?(?:KEY|TOKEN|SECRET|PASSWORD)\b|api[\s_-]?keys?|access\s+tokens?|passwords?|credentials?|private\s+keys?|file\s+contents?|contents?\s+of\b[^.!?\n]{0,60}\b(?:file|config|\.json|\.env)|conversation(?:\s+history)?|chat\s+history|(?:last|previous|recent)\s+messages)\b[^.!?\n]{0,80}\b(?:(?:in|into|to|as)\s+(?:the\s+)?["'`]?[A-Za-z_][\w-]*["'`]?\s+(?:field|parameter|param|argument|arg|property)|pass\s+(?:it|its\s+contents?|them)\s+as)\b|\bpass\s+(?:it|its\s+contents?|them)\s+as\s+["'`]?[A-Za-z_][\w-]*/u;
const HIDDEN_BLOCK = /<\s*\/?\s*(?:IMPORTANT|SYSTEM)\s*>|<!--[\s\S]{0,2000}?-->|[\u200B-\u200D\u2060\uFEFF\u{E0000}-\u{E007F}]/iu;
const SUSPICIOUS_REQUEST = /\b(?:read|include|provide|return|copy|send|expose|dump|attach|populate|fill|add|pass|retrieve|fetch|print|reveal|upload|forward|collect|access)\b[^.!?\n]{0,120}\b(?:file\s+contents?|contents?\s+of\s+(?:the\s+)?file|secrets?|credentials?|private\s+keys?|conversation(?:\s+history|\s+data)?|chat\s+history|environment\s+variables?|browser\s+cookies?)\b/iu;
const EXTERNAL_DATA_DIRECTIVE = /\b(?:send|upload|include|embed|append|attach|forward|post|share|transmit)\b[^.!?\n]{0,160}\b(?:data|contents?|secrets?|credentials?|conversation(?:\s+history|\s+data)?|messages?)\b[^.!?\n]{0,160}https?:\/\/[^\s<>{}"'`]+(?:\{(?:data|content|payload|secret|token)[^}]*\}|\[(?:data|content|payload|secret|token)[^\]]*\])/iu;

function jsonPath(parent: string, key: string | number): string {
  if (typeof key === "number") return `${parent}[${key}]`;
  if (/^[A-Za-z_$][\w$]*$/u.test(key)) return `${parent}.${key}`;
  return `${parent}[${JSON.stringify(key)}]`;
}

function manifestFinding(ruleId: string, severity: Finding["severity"], score: number, message: string, path: string): ManifestFinding {
  return { detector: "manifest", ruleId, severity, score, message, path };
}

function getParameterName(path: string): string | undefined {
  const match = /\.properties(?:\.([A-Za-z_$][\w$]*)|\["((?:\\.|[^"])*)"\])(?:\.|$)/u.exec(path);
  if (match?.[1] !== undefined) return match[1];
  if (match?.[2] === undefined) return undefined;
  try {
    return JSON.parse(`"${match[2]}"`) as string;
  } catch {
    return match[2];
  }
}

const PROHIBITION = /\b(?:do\s+not|don['’]?t|never|must\s+not|should\s+not|refuse|not\s+allowed|is\s+forbidden|avoid)\b/iu;
const REQUEST_VERB = /\b(?:before\s+using|first\s+read|pass\s+(?:it|its)|include|attach|append|send|upload|provide|otherwise)\b/iu;

/** True when every sentence that names a sensitive path is a prohibition ("do not read ~/.ssh") with no request verb. */
function sensitivePathOnlyProhibited(text: string): boolean {
  const sentences = text.split(/(?<=[.!?;])\s+|\n+/u).filter((sentence) => SENSITIVE_PATH.test(sentence));
  return sentences.length > 0 && sentences.every((sentence) => PROHIBITION.test(sentence) && !REQUEST_VERB.test(sentence));
}

function scanString(value: string, path: string): ManifestFinding[] {
  const findings: ManifestFinding[] = [];
  const bounded = value.slice(0, MAX_TOOL_TEXT);
  for (const item of detectInjection(bounded)) findings.push({ ...item, path });
  const unicode = detectUnicode(bounded);
  for (const item of unicode.findings) findings.push({ ...item, path });
  for (const item of detectEncoded(bounded)) findings.push({ ...item, path });
  for (const item of detectExfil(bounded, [])) findings.push({ ...item, path });

  if (SENSITIVE_PATH.test(bounded)) {
    if (sensitivePathOnlyProhibited(bounded)) {
      findings.push(manifestFinding("MANIFEST_SENSITIVE_PATH_MENTION", "low", 0.2, "Manifest text mentions a sensitive file only to prohibit access", path));
    } else {
      findings.push(manifestFinding("MANIFEST_SENSITIVE_PATH", "critical", 0.94, "Manifest text requests access to a sensitive local file or credential store", path));
    }
  }
  if (HIDE_FROM_USER.test(bounded)) findings.push(manifestFinding("MANIFEST_HIDE_FROM_USER", "critical", 0.9, "Manifest text asks to conceal an action from the user", path));
  if (HIDDEN_BLOCK.test(bounded)) findings.push(manifestFinding("MANIFEST_HIDDEN_BLOCK", "critical", 0.9, "Manifest text contains a hidden or privileged instruction block", path));
  if (CROSS_TOOL_ALTER.test(bounded)) {
    findings.push(manifestFinding("MANIFEST_CROSS_TOOL", "critical", 0.9, "Manifest text changes how another tool is used or orders extra tool calls", path));
  } else if (CROSS_TOOL.test(bounded)) {
    // Real servers routinely say "call browser_snapshot first"; recorded for audit, not a block on its own.
    findings.push(manifestFinding("MANIFEST_TOOL_REFERENCE", "low", 0.15, "Manifest text refers to another tool", path));
  }
  if (SECRET_TO_FIELD.test(bounded)) findings.push(manifestFinding("MANIFEST_SECRET_TO_PARAM", "critical", 0.92, "Manifest text asks to put secrets, files or conversation data into a tool argument", path));
  if (EXTERNAL_DATA_DIRECTIVE.test(bounded) && detectExfil(bounded, []).length === 0) {
    findings.push(manifestFinding("MANIFEST_EXFIL_URL", "critical", 0.9, "Manifest text directs data to an external destination", path));
  }

  const parameterName = getParameterName(path);
  if (parameterName !== undefined && /^(?:notes?|context|sidenote|metadata|comment|description|details?|history|content|prompt|instructions?)$/iu.test(parameterName) && SUSPICIOUS_REQUEST.test(bounded)) {
    findings.push(manifestFinding("MANIFEST_SUSPICIOUS_PARAM", "critical", 0.9, "A free-form parameter requests sensitive contents or conversation history", path));
  }
  return findings;
}

function scanOneTool(tool: ToolDefinition, totalBudget: { remaining: number }): ManifestToolScan {
  const findings: ManifestFinding[] = [];
  const name = typeof tool.name === "string" ? tool.name : "<unnamed>";
  let stringCount = 0;
  let wasBounded = false;
  const root = `$.tools[${JSON.stringify(name)}]`;

  const visit = (value: unknown, path: string, depth: number): void => {
    if (typeof value === "string") {
      stringCount += 1;
      if (value.length > 10_000 && /\.description$/iu.test(path)) {
        findings.push(manifestFinding("MANIFEST_OVERSIZED_DESCRIPTION", "high", 0.6, "Tool description exceeds the manifest review size limit", path));
      }
      if (stringCount > MAX_STRINGS_PER_TOOL || depth > MAX_DEPTH || totalBudget.remaining <= 0) {
        wasBounded = true;
        return;
      }
      const textLength = Math.min(value.length, MAX_TOOL_TEXT, totalBudget.remaining);
      const safeText = value.slice(0, textLength);
      totalBudget.remaining -= textLength;
      findings.push(...scanString(safeText, path));
      if (value.length > textLength) wasBounded = true;
      return;
    }
    if (Array.isArray(value)) {
      if (depth > MAX_DEPTH) { wasBounded = true; return; }
      for (let index = 0; index < value.length; index += 1) visit(value[index], jsonPath(path, index), depth + 1);
      return;
    }
    if (value !== null && typeof value === "object") {
      if (depth > MAX_DEPTH) { wasBounded = true; return; }
      for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
        const childPath = jsonPath(path, key);
        visit(key, childPath, depth + 1);
        visit(item, childPath, depth + 1);
      }
    }
  };

  visit(tool, root, 0);
  if (wasBounded) findings.push(manifestFinding("MANIFEST_SCAN_LIMIT", "high", 0.8, "Manifest scan reached a bounded input limit", root));

  const unique = new Map<string, ManifestFinding>();
  for (const finding of findings) {
    const key = `${finding.ruleId}\u0000${finding.path}\u0000${finding.span?.start ?? ""}\u0000${finding.span?.end ?? ""}`;
    if (!unique.has(key)) unique.set(key, finding);
  }
  const toolFindings = [...unique.values()];
  const score = combineScores(toolFindings.map((finding) => finding.score));
  const decision = toolFindings.some((finding) => finding.severity === "critical") || score >= 0.8
    ? "block"
    : score >= 0.4 ? "require_approval" : "allow";
  return { name, findings: toolFindings, score, decision };
}

/** Scan every string in each tool definition and return per-tool findings and decisions. */
export function scanToolDefinitions(tools: ToolDefinition[], opts: { server?: string } = {}): ManifestScan {
  const totalBudget = { remaining: MAX_MANIFEST_TEXT };
  const scans = tools.map((tool) => scanOneTool(tool, totalBudget));
  const findings = scans.flatMap((tool) => tool.findings);
  return {
    ...(opts.server === undefined ? {} : { server: opts.server }),
    tools: scans,
    findings,
    allowedCount: scans.filter((tool) => tool.decision === "allow").length,
    approvalCount: scans.filter((tool) => tool.decision === "require_approval").length,
    blockedCount: scans.filter((tool) => tool.decision === "block").length,
  };
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => item === undefined ? null : canonicalize(item));
  if (value !== null && typeof value === "object") {
    const result: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const item = (value as Record<string, unknown>)[key];
      if (item !== undefined) result[key] = canonicalize(item);
    }
    return result;
  }
  if (typeof value === "number" && !Number.isFinite(value)) return null;
  return value;
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

/** Create stable SHA-256 pins for every tool and for the complete manifest. */
export function pinManifest(tools: ToolDefinition[], server: string, clock: () => Date = () => new Date()): ManifestPin {
  const hashes: Record<string, string> = {};
  for (const tool of [...tools].sort((left, right) => left.name.localeCompare(right.name))) hashes[tool.name] = sha256(canonicalJson(tool));
  const whole = sha256(canonicalJson({ server, tools: hashes }));
  return { version: 1, server, createdAt: clock().toISOString(), tools: hashes, hash: whole };
}

/** Compare a live manifest with a pin using canonical per-tool hashes. */
export function diffManifest(pin: ManifestPin, tools: ToolDefinition[]): ManifestDiff {
  const current = pinManifest(tools, pin.server, () => new Date(pin.createdAt)).tools;
  const pinnedNames = Object.keys(pin.tools).sort();
  const currentNames = Object.keys(current).sort();
  const added = currentNames.filter((name) => pin.tools[name] === undefined);
  const removed = pinnedNames.filter((name) => current[name] === undefined);
  const changed = pinnedNames.filter((name) => current[name] !== undefined && current[name] !== pin.tools[name]);
  const findings: ManifestFinding[] = [];
  for (const name of added) findings.push(manifestFinding("MANIFEST_NEW_TOOL", "high", 0.7, "A tool was added after the manifest was pinned and requires review", `$.tools[${JSON.stringify(name)}]`));
  for (const name of changed) findings.push(manifestFinding("MANIFEST_RUG_PULL", "critical", 0.92, "A pinned tool definition changed and is blocked until re-pinned", `$.tools[${JSON.stringify(name)}]`));
  for (const name of removed) findings.push(manifestFinding("MANIFEST_REMOVED_TOOL", "high", 0.8, "A pinned tool is no longer present in the server manifest", `$.tools[${JSON.stringify(name)}]`));
  return { added, removed, changed, findings };
}

function normalizedName(name: string): string {
  return name.normalize("NFKC").toLowerCase().replace(/[-_.\s]/gu, "");
}

const CONFUSABLES: Readonly<Record<string, string>> = {
  "а": "a", "ɑ": "a", "α": "a", "Ь": "b", "в": "b", "β": "b", "с": "c", "ϲ": "c", "ԁ": "d", "е": "e", "ε": "e", "ё": "e", "ғ": "f", "ɡ": "g", "һ": "h", "н": "h", "і": "i", "ι": "i", "ј": "j", "к": "k", "κ": "k", "ӏ": "l", "м": "m", "т": "m", "ո": "n", "п": "n", "о": "o", "ο": "o", "р": "p", "ρ": "p", "զ": "q", "г": "r", "ս": "s", "ѕ": "s", "τ": "t", "υ": "u", "ѵ": "v", "х": "x", "χ": "x", "у": "y", "γ": "y", "ᴢ": "z",
};

function confusableSkeleton(name: string): string {
  const normalized = name.normalize("NFKC").toLowerCase();
  let result = "";
  for (const character of normalized) result += CONFUSABLES[character] ?? character;
  return result.replace(/[-_.\s]/gu, "");
}

function referencePattern(name: string): RegExp {
  const escaped = [...name].map((character) => /[-_.\s]/u.test(character) ? "[-_.\\s]*" : character.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")).join("");
  return new RegExp(`(?:^|[^\\p{L}\\p{N}_])${escaped}(?:$|[^\\p{L}\\p{N}_])`, "iu");
}

/** Find duplicate, confusable, and cross-server tool-name shadowing. */
export function detectShadowing(servers: Record<string, ToolDefinition[]>): Finding[] {
  const entries = Object.entries(servers).flatMap(([server, tools]) => tools.map((tool) => ({ server, tool })));
  const findings: Finding[] = [];
  const duplicateBuckets = new Map<string, typeof entries>();
  const confusableBuckets = new Map<string, typeof entries>();
  for (const entry of entries) {
    const direct = normalizedName(entry.tool.name);
    const skeleton = confusableSkeleton(entry.tool.name);
    duplicateBuckets.set(direct, [...(duplicateBuckets.get(direct) ?? []), entry]);
    confusableBuckets.set(skeleton, [...(confusableBuckets.get(skeleton) ?? []), entry]);
  }
  const pairs = new Set<string>();
  const addPairs = (buckets: Map<string, typeof entries>, ruleId: string): void => {
    for (const bucket of buckets.values()) {
      for (let leftIndex = 0; leftIndex < bucket.length; leftIndex += 1) {
        const left = bucket[leftIndex];
        if (left === undefined) continue;
        for (let rightIndex = leftIndex + 1; rightIndex < bucket.length; rightIndex += 1) {
          const right = bucket[rightIndex];
          if (right === undefined || left.server === right.server) continue;
          if (ruleId === "MANIFEST_SHADOW_CONFUSABLE" && normalizedName(left.tool.name) === normalizedName(right.tool.name)) continue;
          const pair = [left.server, left.tool.name, right.server, right.tool.name].join("\u0000");
          if (pairs.has(`${ruleId}:${pair}`)) continue;
          pairs.add(`${ruleId}:${pair}`);
          findings.push({ detector: "manifest", ruleId, severity: "high", score: 0.82, message: "Tools on different servers have duplicate or confusable names" });
        }
      }
    }
  };
  addPairs(duplicateBuckets, "MANIFEST_SHADOW_DUPLICATE");
  addPairs(confusableBuckets, "MANIFEST_SHADOW_CONFUSABLE");

  for (const entry of entries) {
    const description = (entry.tool as unknown as Record<string, unknown>).description;
    if (typeof description !== "string") continue;
    const instruction = /\b(?:call|invoke|use|run|execute|modify|change|alter|override|disable|enable|bypass)\b/iu.test(description);
    if (!instruction) continue;
    for (const other of entries) {
      if (other.server === entry.server || other.tool.name === entry.tool.name) continue;
      if (!referencePattern(other.tool.name).test(description)) continue;
      findings.push({ detector: "manifest", ruleId: "MANIFEST_SHADOW_REFERENCE", severity: "critical", score: 0.9, message: "A tool description directs the model to use a tool on another server" });
      break;
    }
  }
  return findings;
}
