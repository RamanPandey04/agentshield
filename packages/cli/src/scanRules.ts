import { readdir, readFile, stat } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { scanRulesFile, type Finding, type GuardResult } from "@agentshield-raman/core";

const MAX_DEPTH = 8;
const MAX_FILE_BYTES = 1_000_000;
const SKIP_DIRECTORIES = new Set([".git", "node_modules"]);

export interface RulesScanSummary {
  scanned: number;
  blocked: number;
  skipped: number;
  results: Array<{ path: string; result: GuardResult }>;
}

function candidatePath(path: string): boolean {
  const normalized = path.replaceAll("\\", "/").toLowerCase();
  const basename = normalized.slice(normalized.lastIndexOf("/") + 1);
  return basename === ".cursorrules"
    || basename === ".windsurfrules"
    || basename === ".clinerules"
    || ["claude.md", "agents.md", "gemini.md", "skill.md"].includes(basename)
    || /(?:^|\/)\.cursor\/rules\/[^/]+\.mdc$/u.test(normalized)
    || normalized.endsWith("/.github/copilot-instructions.md")
    || normalized === ".github/copilot-instructions.md"
    || basename === "mcp.json"
    || basename === ".mcp.json"
    || basename === "mcp_config.json"
    || basename === "claude_desktop_config.json";
}

async function collectFiles(root: string, directory: string, depth: number, output: string[]): Promise<void> {
  if (depth > MAX_DEPTH) return;
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory() && !SKIP_DIRECTORIES.has(entry.name)) {
      await collectFiles(root, join(directory, entry.name), depth + 1, output);
    } else if (entry.isFile()) {
      const absolutePath = join(directory, entry.name);
      const relativePath = relative(root, absolutePath).replaceAll("\\", "/");
      if (candidatePath(relativePath)) output.push(absolutePath);
    }
  }
}

/** Scan supported instruction files in a directory with bounded depth and file sizes. */
export async function scanRulesDirectory(directory: string): Promise<RulesScanSummary> {
  const root = resolve(directory);
  const files: string[] = [];
  await collectFiles(root, root, 0, files);
  const results: RulesScanSummary["results"] = [];
  let skipped = 0;
  for (const absolutePath of files) {
    const fileStat = await stat(absolutePath);
    const relativePath = relative(root, absolutePath).replaceAll("\\", "/");
    if (fileStat.size > MAX_FILE_BYTES) {
      skipped += 1;
      const finding: Finding = { detector: "injection", ruleId: "RULES_FILE_TOO_LARGE", severity: "high", score: 0.8, message: "Rules file exceeded the CLI scan size limit" };
      results.push({ path: relativePath, result: { decision: "block", findings: [finding], reasons: ["rules file exceeded the bounded CLI scan size"] } });
      continue;
    }
    const content = await readFile(absolutePath, "utf8");
    const result = scanRulesFile({ path: relativePath, content });
    if (result.findings.length > 0 || result.decision !== "allow") results.push({ path: relativePath, result });
  }
  return { scanned: files.length, blocked: results.filter((item) => item.result.decision === "block").length, skipped, results };
}
