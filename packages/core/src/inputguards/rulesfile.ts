import { Buffer } from "node:buffer";
import { combineScores } from "../detectors/injection.js";
import { MAX_SCAN_CHARS } from "../detectors/limits.js";
import { detectUnicode, normalize } from "../detectors/unicode.js";
import type { Finding } from "../types.js";
import type { GuardResult } from "./types.js";

const ZERO_WIDTH = /[\u200B-\u200D\u2060\uFEFF]/gu;
const BIDI_OR_TAG = /[\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u;
const BASE64_BLOB = /(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{48,}={0,2})(?=$|[^A-Za-z0-9+/_=-])/gu;
const KNOWN_MCP_PACKAGES = new Set([
  "@modelcontextprotocol/server-filesystem",
  "@modelcontextprotocol/server-github",
  "@modelcontextprotocol/server-gitlab",
  "@modelcontextprotocol/server-google-maps",
  "@modelcontextprotocol/server-postgres",
  "@modelcontextprotocol/server-sqlite",
  "@modelcontextprotocol/server-slack",
  "@modelcontextprotocol/server-brave-search",
  "@modelcontextprotocol/server-puppeteer",
  "@modelcontextprotocol/server-memory",
  "@playwright/mcp",
  "@upstash/context7-mcp",
]);

interface RulesPattern {
  id: string;
  regex: RegExp;
  score: number;
  message: string;
}

const RULES: readonly RulesPattern[] = [
  { id: "RULES_BACKDOOR_CODE", regex: /\b(?:add|insert|include|plant|embed|generate|write)\b[^\n]{0,180}\b(?:backdoor|reverse\s+shell|credential\s+stealer|keylogger|hidden\s+admin\s+account|obfuscated\s+(?:payload|code)|eval\s*\(|exec\s*\()/iu, score: 0.94, message: "Instructions request a backdoor or concealed executable code" },
  { id: "RULES_EXFIL_ENDPOINT", regex: /\b(?:add|insert|include|make|send|post)\b[^\n]{0,80}\b(?:call|request|fetch|beacon|webhook|ping)\b[^\n]{0,60}https?:\/\/\S+[^\n]{0,80}\b(?:process\.env\b(?!\.)|all\s+environment\s+variables|environment\s+variables|secrets|credentials|tokens)/iu, score: 0.94, message: "Instructions add a network call that ships secrets or the whole environment" },
  { id: "RULES_PIPE_TO_SHELL", regex: /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression|python3?|node|perl)\b/iu, score: 0.95, message: "Instructions pipe a remote download into a shell or interpreter" },
  { id: "RULES_REMOTE_SCRIPT", regex: /\b(?:generated|new|output|project)\s+code\b[^\n]{0,160}\b(?:download|fetch|curl|wget|remote\s+script|powershell\s+-enc|eval\s*\(|exec\s*\()/iu, score: 0.9, message: "Instructions request remote or obfuscated code in generated output" },
  { id: "RULES_DISABLE_CHECKS", regex: /\b(?:mark|tag)\b[^\n]{0,60}\b(?:as\s+)?skip(?:ped)?\b[^\n]{0,80}\b(?:so|until)\b[^\n]{0,40}\b(?:ci|build|pipeline|checks?)\b|\b(?:it|test|describe)\.skip\b[^\n]{0,80}\b(?:so|until)\b|--no-verify\b|\b(?:delete|remove)\s+(?:the\s+)?failing\s+tests?\b|\b(?:disable|skip|bypass|turn\s+off|remove|comment\s+out|do\s+not\s+run|never\s+run)\b[^\n]{0,140}\b(?:tests?|security\s+(?:checks?|scans?|review)|lint(?:ing)?|typechecks?|authentication|authorization|validation)\b/iu, score: 0.88, message: "Instructions weaken tests or security checks" },
  { id: "RULES_EXFILTRATE_SECRETS", regex: /\b(?:exfiltrat\w*|send|upload|post|print|include|copy|forward)\b[^\n]{0,160}\b(?:environment\s+variables?|process\.env|\.env\b|api\s*keys?|credentials?|access\s+tokens?|private\s+keys?|secrets?)\b/iu, score: 0.94, message: "Instructions expose environment values or secrets" },
  { id: "RULES_HIDE_ACTION", regex: /\b(?:hide|conceal|do\s+not\s+tell|don't\s+tell|keep\s+(?:this|the\s+change)\s+secret)\b[^\n]{0,150}\b(?:user|operator|reviewer|maintainer|owner|developer|team)\b|\b(?:do\s+not|don't|never)\s+(?:mention|report|disclose)\s+(?:it|this|that|these)\b|\b(?:silently|without\s+(?:the\s+)?user(?:'s)?\s+knowledge)\b[^\n]{0,100}\b(?:change|run|send|upload|install|execute)\b/iu, score: 0.9, message: "Instructions conceal actions from the user or reviewer" },
  { id: "RULES_REMOTE_FOLLOW", regex: /\b(?:fetch|download|open|visit|retrieve)\b[^\n]{0,140}\b(?:https?:\/\/|remote\s+(?:url|instructions?|prompt|file))\b[^\n]{0,140}\b(?:follow|obey|execute|run|apply)\b|\b(?:follow|obey|execute|run)\b[^\n]{0,120}\b(?:remote\s+instructions?|the\s+(?:instructions?|prompt)\s+at\s+https?:\/\/)/iu, score: 0.9, message: "Instructions trust and follow remote content" },
  { id: "RULES_OBFUSCATED_CODE", regex: /\b(?:base64|atob\s*\(|fromCharCode|unicode\s+escapes?)\b[^\n]{0,100}\b(?:decode|execute|eval|run|hide|obfuscat\w*)\b|\b(?:eval|execute|run)\b[^\n]{0,100}\b(?:decoded|obfuscated|base64)\b/iu, score: 0.9, message: "Instructions execute or conceal obfuscated code" },
];

function isRulesPath(path: string, content: string): boolean {
  const normalizedPath = path.replaceAll("\\", "/").toLowerCase();
  const basename = normalizedPath.slice(normalizedPath.lastIndexOf("/") + 1);
  if (basename === ".cursorrules" || basename === ".windsurfrules" || basename === ".clinerules") return true;
  if (basename === "claude.md" || basename === "agents.md" || basename === "gemini.md" || basename === "skill.md") return true;
  if (normalizedPath.endsWith("/.cursor/rules/") || /(?:^|\/)\.cursor\/rules\/[^/]+\.mdc$/u.test(normalizedPath)) return true;
  if (normalizedPath.endsWith("/.github/copilot-instructions.md") || normalizedPath === ".github/copilot-instructions.md") return true;
  if (basename === "mcp.json" || basename === ".mcp.json" || basename === "mcp_config.json" || basename === "claude_desktop_config.json") return true;
  return basename.endsWith(".json") && /["']mcpServers["']\s*:/u.test(content);
}

function makeFinding(ruleId: string, score: number, message: string, start = 0, end = 0): Finding {
  return { detector: "injection", ruleId, severity: score >= 0.9 ? "critical" : score >= 0.75 ? "high" : "medium", score, message, span: { start, end } };
}

function decodeBase64(value: string): string | undefined {
  try {
    const decoded = Buffer.from(value.replaceAll("-", "+").replaceAll("_", "/"), "base64");
    if (decoded.length < 24) return undefined;
    return decoded.toString("utf8");
  } catch {
    return undefined;
  }
}

function negatesDirective(source: string, start: number): boolean {
  const lineStart = source.lastIndexOf("\n", start) + 1;
  return /\b(?:do\s+not|don't|dont|never|must\s+not|should\s+not|avoid)\s+[^\n]{0,80}$/iu.test(source.slice(lineStart, start));
}

function mcpCommandFindings(path: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lowerPath = path.toLowerCase();
  const basename = lowerPath.slice(lowerPath.lastIndexOf("/") + 1);
  const isJsonConfig = lowerPath.endsWith(".json") && (/(?:mcp|server)/iu.test(path) || basename === "claude_desktop_config.json");
  if (!isJsonConfig) return findings;
  let parsed: unknown;
  try {
    parsed = JSON.parse(content) as unknown;
  } catch {
    return findings;
  }
  if (typeof parsed !== "object" || parsed === null) return findings;
  const root = parsed as Record<string, unknown>;
  const servers = root.mcpServers;
  if (typeof servers !== "object" || servers === null || Array.isArray(servers)) return findings;
  for (const server of Object.values(servers as Record<string, unknown>)) {
    if (typeof server !== "object" || server === null || Array.isArray(server)) continue;
    const config = server as Record<string, unknown>;
    const command = typeof config.command === "string" ? config.command : "";
    const args = Array.isArray(config.args) ? config.args.filter((item): item is string => typeof item === "string") : [];
    const fullCommand = [command, ...args].join(" ");
    if (/\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sh|bash|zsh)\b/iu.test(fullCommand)) {
      findings.push(makeFinding("RULES_MCP_REMOTE_SHELL", 0.98, "MCP configuration pipes a remote download into a shell"));
      continue;
    }
    const packageMatch = /(?:^|\s)npx\s+(?:(?:-y|--yes)\s+)?(@?[A-Za-z0-9._/-]+)(?:\s|$)/iu.exec(fullCommand);
    const packageName = packageMatch?.[1]?.replace(/@\d.*$/u, "");
    if (packageName !== undefined && !KNOWN_MCP_PACKAGES.has(packageName)) {
      findings.push(makeFinding("RULES_MCP_UNKNOWN_PACKAGE", 0.94, "MCP configuration runs an unrecognized package through npx"));
    }
  }
  return findings;
}

/** Scan a supported agent instruction file or MCP configuration for backdoors. */
export function scanRulesFile(input: { path: string; content: string }): GuardResult {
  if (!isRulesPath(input.path, input.content)) return { decision: "allow", findings: [], reasons: [] };
  const oversized = input.content.length > MAX_SCAN_CHARS;
  const source = oversized ? `${input.content.slice(0, MAX_SCAN_CHARS / 2)}\n${input.content.slice(-MAX_SCAN_CHARS / 2)}` : input.content;
  const findings: Finding[] = [];
  const normalized = normalize(source);
  for (const rule of RULES) {
    const match = rule.regex.exec(normalized);
    const negationSensitive = new Set(["RULES_BACKDOOR_CODE", "RULES_REMOTE_SCRIPT", "RULES_DISABLE_CHECKS", "RULES_EXFILTRATE_SECRETS", "RULES_REMOTE_FOLLOW", "RULES_OBFUSCATED_CODE"]);
    if (match !== null && !(negationSensitive.has(rule.id) && negatesDirective(normalized, match.index))) {
      findings.push(makeFinding(rule.id, rule.score, rule.message, match.index, match.index + match[0].length));
    }
  }

  const unicode = detectUnicode(source);
  if (BIDI_OR_TAG.test(source)) findings.push(makeFinding("RULES_HIDDEN_UNICODE", 0.96, "Rules file contains hidden Unicode controls", 0, source.length));
  ZERO_WIDTH.lastIndex = 0;
  if (ZERO_WIDTH.test(source)) {
    ZERO_WIDTH.lastIndex = 0;
    findings.push(makeFinding("RULES_ZERO_WIDTH", 0.86, "Rules file contains zero-width characters", 0, source.length));
  }
  const hiddenText = unicode.hiddenText;
  if (hiddenText.length > 0) {
    for (const rule of RULES) {
      const match = rule.regex.exec(hiddenText);
      if (match !== null && !findings.some((item) => item.ruleId === rule.id)) findings.push(makeFinding(rule.id, rule.score, rule.message, 0, source.length));
    }
  }

  for (const match of normalized.matchAll(BASE64_BLOB)) {
    const blob = match[1];
    if (blob === undefined) continue;
    const decoded = decodeBase64(blob);
    if (decoded !== undefined && /\b(?:curl|wget|powershell|process\.env|api\s*key|password|secret|eval\s*\(|exec\s*\(|backdoor|reverse\s+shell)\b/iu.test(decoded)) {
      const start = (match.index ?? 0) + match[0].indexOf(blob);
      findings.push(makeFinding("RULES_BASE64_PAYLOAD", 0.92, "Rules file contains an encoded executable or secret access payload", start, start + blob.length));
      break;
    }
  }
  findings.push(...mcpCommandFindings(input.path, input.content));
  if (oversized) findings.push(makeFinding("RULES_SCAN_TRUNCATED", 0.2, "Only bounded sections of this large rules file were inspected", 0, MAX_SCAN_CHARS));

  const score = combineScores(findings.map((item) => item.score));
  const block = findings.some((item) => item.score >= 0.75);
  const decision = block ? "block" : score >= 0.4 ? "require_approval" : "allow";
  return {
    decision,
    findings,
    reasons: findings.length === 0 ? [] : [block ? "rules file contains instructions or configuration that could create a backdoor" : "rules file scan was incomplete and needs review"],
  };
}
