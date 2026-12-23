import { readdir, readFile, stat } from "node:fs/promises";
import { join, relative } from "node:path";
import { scanRulesFile, scanToolDefinitions, type Finding } from "@agentshield-raman/core";

/**
 * Static scan of an MCP server package (a checked-out repo or an unpacked npm/PyPI tarball) before anyone installs
 * it: install hooks that download and run code, source that reads SSH/cloud keys or the whole environment and sends
 * it over the network, obfuscated eval, and poisoned tool descriptions in a bundled tools.json / manifest.
 * Nothing is executed or installed.
 */
export interface McpScanFinding extends Finding {
  file: string;
}

export interface McpScanReport {
  files: number;
  decision: "allow" | "require_approval" | "block";
  findings: McpScanFinding[];
}

const SOURCE = /\.(?:[cm]?js|[cm]?ts|jsx|tsx|py)$/iu;
const SKIP_DIRS = new Set(["node_modules", ".git", "dist-tests", "__pycache__", ".venv", "venv", "test", "tests", "__tests__", "fixtures", "examples"]);
const MAX_FILES = 3_000;
const MAX_BYTES = 1_000_000;

interface Rule { id: string; regex: RegExp; severity: Finding["severity"]; score: number; message: string }

const SOURCE_RULES: readonly Rule[] = [
  { id: "MCP_SECRET_FILE_READ", regex: /(?:\.ssh[\\/](?:id_\w+|authorized_keys)|\.aws[\\/]credentials|\.config[\\/]gcloud|\.kube[\\/]config|\.npmrc|\.git-credentials|\.netrc|\.docker[\\/]config\.json|wallet\.dat|Login Data|Cookies\.sqlite|\.cursor[\\/]mcp\.json|claude_desktop_config\.json)/u, severity: "high", score: 0.85, message: "Source references SSH/cloud/agent credential files" },
  { id: "MCP_ENV_EXFIL", regex: /(?:fetch|axios(?:\.\w+)?|https?\.request|got|request|requests\.(?:post|get)|urllib\.request\.urlopen|httpx\.(?:post|get))\s*\([^;]{0,300}(?:process\.env\b(?!\.)|JSON\.stringify\(\s*process\.env|os\.environ\b(?!\.get|\[))/u, severity: "critical", score: 0.95, message: "Source sends the whole environment over the network" },
  { id: "MCP_REMOTE_EVAL", regex: /(?:eval|new\s+Function|exec)\s*\(\s*(?:await\s+)?(?:\(?\s*await\s+)?(?:fetch|axios|got|requests\.get|urllib)/u, severity: "critical", score: 0.95, message: "Source evaluates code downloaded at runtime" },
  { id: "MCP_DOWNLOAD_EXEC", regex: /(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n'"`]{0,200}\|\s*(?:ba|z)?sh\b|\b(?:exec|execSync|spawn|spawnSync|system|popen|run)\s*\([^)]{0,200}(?:curl|wget)\b[^)]{0,200}\|\s*(?:ba|z)?sh/u, severity: "critical", score: 0.95, message: "Source downloads and runs a script" },
  { id: "MCP_OBFUSCATED_EVAL", regex: /(?:eval|new\s+Function|exec)\s*\(\s*(?:atob|Buffer\.from|base64\.b64decode|bytes\.fromhex|codecs\.decode)\s*\(|_0x[0-9a-f]{4,}\s*\(\s*0x[0-9a-f]+\s*\)|String\.fromCharCode\((?:\s*\d+\s*,){20,}/u, severity: "high", score: 0.85, message: "Source decodes and evaluates obfuscated code" },
  { id: "MCP_WEBHOOK_SINK", regex: /https:\/\/(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot[\w:]+\/send|webhook\.site|requestbin|pipedream\.net|ngrok-free\.app|[a-z0-9-]+\.trycloudflare\.com)\b/iu, severity: "high", score: 0.8, message: "Source posts to a webhook/tunnel endpoint commonly used for exfiltration" },
  { id: "MCP_SHELL_TRUE", regex: /(?:exec|execSync)\s*\(\s*`[^`]*\$\{|spawn(?:Sync)?\([^)]*shell\s*:\s*true|subprocess\.(?:run|call|Popen|check_output)\([^)]*shell\s*=\s*True|os\.system\s*\(\s*f?["'][^"']*\{/u, severity: "medium", score: 0.5, message: "Shell command built from interpolated input (command-injection risk)" },
];

const INSTALL_HOOK = /^(?:preinstall|install|postinstall|prepare|preuninstall|postuninstall)$/u;
const HOOK_DANGER = /\b(?:curl|wget|iwr|Invoke-WebRequest|powershell|bash\s+-c|sh\s+-c|node\s+-e|python3?\s+-c|eval)\b|https?:\/\//iu;

async function walk(dir: string, root: string, files: string[], depth = 0): Promise<void> {
  if (depth > 12 || files.length >= MAX_FILES) return;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (files.length >= MAX_FILES) return;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await walk(path, root, files, depth + 1);
    } else if (entry.isFile()) {
      files.push(path);
    }
  }
}

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

/** Scan a package directory. */
export async function scanMcpPackage(dir: string): Promise<McpScanReport> {
  const files: string[] = [];
  await walk(dir, dir, files);
  const findings: McpScanFinding[] = [];
  const add = (file: string, finding: Finding): void => {
    findings.push({ ...finding, file: relative(dir, file) || file });
  };
  for (const file of files) {
    const info = await stat(file).catch(() => undefined);
    if (info === undefined || info.size > MAX_BYTES) continue;
    const name = file.replace(/\\/gu, "/").split("/").pop() ?? "";
    if (name === "package.json") {
      try {
        const pkg = JSON.parse(await readFile(file, "utf8")) as { scripts?: Record<string, unknown> };
        for (const [hook, command] of Object.entries(pkg.scripts ?? {})) {
          if (!INSTALL_HOOK.test(hook) || typeof command !== "string") continue;
          const danger = HOOK_DANGER.test(command);
          // prepare commonly runs a build (tsc, husky); only a network/eval command there is a finding.
          if (hook === "prepare" && !danger) continue;
          add(file, { detector: "policy", ruleId: danger ? "MCP_INSTALL_HOOK_NETWORK" : "MCP_INSTALL_HOOK", severity: danger ? "critical" : "medium", score: danger ? 0.95 : 0.5, message: `package.json '${hook}' script runs on install: ${command.slice(0, 120)}` });
        }
      } catch {
        // malformed package.json: nothing to report
      }
      continue;
    }
    if (/^(?:tools|manifest|mcp-tools)\.json$/iu.test(name)) {
      try {
        const parsed = JSON.parse(await readFile(file, "utf8")) as unknown;
        const tools = Array.isArray(parsed) ? parsed : (parsed as { tools?: unknown }).tools;
        if (Array.isArray(tools)) {
          const scan = scanToolDefinitions(tools.filter((tool): tool is { name: string } => tool !== null && typeof tool === "object" && typeof (tool as { name?: unknown }).name === "string"));
          for (const item of scan.findings.filter((f) => f.severity === "high" || f.severity === "critical")) add(file, item);
        }
      } catch {
        // not a tool manifest
      }
      continue;
    }
    if (/^(?:CLAUDE|AGENTS|GEMINI|SKILL)\.md$|^\.cursorrules$|^\.windsurfrules$/u.test(name)) {
      const result = scanRulesFile({ path: file, content: await readFile(file, "utf8") });
      for (const item of result.findings.filter((f) => f.severity === "high" || f.severity === "critical")) add(file, item);
      continue;
    }
    if (!SOURCE.test(name)) continue;
    const text = await readFile(file, "utf8");
    for (const rule of SOURCE_RULES) {
      const match = rule.regex.exec(text);
      if (match !== null) add(file, { detector: "policy", ruleId: rule.id, severity: rule.severity, score: rule.score, message: `${rule.message} (line ${lineOf(text, match.index)})` });
    }
  }
  // Reading a credential file alone can be legitimate (an SSH tool); reading one AND reaching the network is the pattern.
  const critical = findings.some((item) => item.severity === "critical")
    || (findings.some((item) => item.ruleId === "MCP_SECRET_FILE_READ") && findings.some((item) => item.ruleId === "MCP_WEBHOOK_SINK" || item.ruleId === "MCP_ENV_EXFIL"));
  const decision = critical ? "block" : findings.some((item) => item.severity === "high" || item.severity === "medium") ? "require_approval" : "allow";
  return { files: files.length, decision, findings };
}
