import { boundedText } from "../detectors/limits.js";
import { checkCommand } from "./command.js";
import { POPULAR_NPM_PACKAGES, POPULAR_PYPI_PACKAGES } from "./popular-packages.js";
import { guardFinding, type GuardResult } from "./types.js";

export type PackageEcosystem = "npm" | "pypi" | "cargo" | "go" | "gem" | "conda";
export type PackageSource = "registry" | "url" | "git" | "file" | "requirements";
/** One package-like argument extracted from an install command. */
export interface PackageInstall { ecosystem: PackageEcosystem; name: string; source: PackageSource; specifier?: string; extras?: string[]; }
/** Injected registry metadata lookup for optional existence and age checks. */
export type PackageRegistryLookup = (ecosystem: PackageEcosystem, name: string) => Promise<{ exists: boolean; createdAt?: string; downloads?: number } | undefined>;
/** JSON-friendly configuration for package install inspection. */
export interface PackageGuardOptions { registry?: PackageRegistryLookup; knownIndexes?: string[]; approvalFor?: string[]; }

const MAX_TOKENS = 256;
const DEFAULT_INDEXES = ["pypi.org", "files.pythonhosted.org", "pypi.python.org", "registry.npmjs.org"];
function canonical(name: string): string { return name.toLowerCase().replace(/^@/u, "").replace(/[_\.]+/gu, "-"); }
const NPM_SET = new Set(POPULAR_NPM_PACKAGES.map(canonical));
const PYPI_SET = new Set(POPULAR_PYPI_PACKAGES.map(canonical));
const POPULAR_ALL = [...POPULAR_NPM_PACKAGES, ...POPULAR_PYPI_PACKAGES];
const POPULAR_ALL_SET = new Set([...NPM_SET, ...PYPI_SET]);

function shellSegments(input: string): string[][] {
  const result: string[][] = []; let segment: string[] = []; let token = ""; let quote = ""; let escaped = false;
  const pushToken = (): void => { if (token) { segment.push(token); token = ""; } };
  const pushSegment = (): void => { pushToken(); if (segment.length) result.push(segment); segment = []; };
  for (let i = 0; i < input.length && result.length < MAX_TOKENS; i += 1) {
    const ch = input[i] ?? "";
    if (escaped) { token += ch; escaped = false; continue; }
    if (ch === "\\" && quote !== "'") { escaped = true; continue; }
    if (quote) { if (ch === quote) quote = ""; else token += ch; continue; }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch === "\n" || ch === ";" || ch === "|" || ch === "&") { pushSegment(); while (input[i + 1] === ch) i += 1; continue; }
    if (/\s/u.test(ch)) pushToken(); else token += ch;
  }
  pushSegment(); return result;
}

function managerIndex(tokens: string[]): number {
  let index = 0;
  if (/^(?:env|sudo|doas|command|builtin)$/iu.test(tokens[index] ?? "")) {
    const wrapper = (tokens[index] ?? "").toLowerCase(); index += 1;
    if (wrapper === "env") while (/^[a-z_][\w]*=/iu.test(tokens[index] ?? "")) index += 1;
  }
  if (/^(?:python|python3|pypy|pypy3)$/iu.test(tokens[index] ?? "") && tokens[index + 1] === "-m") index += 2;
  return index;
}

function classifySource(value: string): PackageSource {
  const lower = value.toLowerCase();
  if (/^(?:git\+|git:|ssh:|git@)/u.test(lower) || /\.git(?:#|$)/u.test(lower)) return "git";
  if (/^(?:https?:|ftp:|file:|\/\/)/u.test(lower) || /\.(?:tgz|tar\.gz|tar\.bz2|tar\.xz|whl|zip)(?:[?#].*)?$/u.test(lower)) return "url";
  if (/^(?:\.{1,2}[\\/]|\/|[a-z]:[\\/])/iu.test(value)) return "file";
  return "registry";
}

function parseSpec(ecosystem: PackageEcosystem, input: string): PackageInstall | undefined {
  let value = input.trim().replace(/^['"]|['"]$/gu, "");
  if (!value || value.startsWith("-")) return undefined;
  let source = classifySource(value); let name = value; let specifier: string | undefined; let extras: string[] | undefined;
  if (ecosystem === "npm" && source === "registry") {
    const scopedSlash = value.startsWith("@") ? value.indexOf("/") : -1;
    const delimiter = value.indexOf("@", scopedSlash >= 0 ? scopedSlash + 1 : 1);
    const suffix = delimiter >= 0 ? value.slice(delimiter + 1) : "";
    if (/^(?:https?:|git\+|file:|github:)/iu.test(suffix)) {
      name = value.slice(0, delimiter);
      source = /^(?:git\+|github:)/iu.test(suffix) ? "git" : "url";
      specifier = suffix;
      return { ecosystem, name, source, specifier };
    }
  }
  if (source === "url" || source === "git") {
    const egg = /[#&]egg=([^&]+)/iu.exec(value)?.[1];
    const tail = value.split(/[?#]/u)[0]?.split(/[\\/]/u).pop() ?? "source";
    name = (egg ?? tail.replace(/\.(?:tgz|tar\.gz|tar\.bz2|tar\.xz|whl|zip)$/iu, "").replace(/-\d[^-]*$/u, "")) || "remote-package";
  } else if (source === "file") name = value;
  else if (ecosystem === "npm") {
    if (value.startsWith("@")) {
      const slash = value.indexOf("/"); if (slash < 0) return undefined;
      const versionAt = value.indexOf("@", slash + 1);
      if (versionAt >= 0) { name = value.slice(0, versionAt); specifier = value.slice(versionAt + 1); }
    } else {
      const versionAt = value.indexOf("@");
      if (versionAt > 0) { name = value.slice(0, versionAt); specifier = value.slice(versionAt + 1); }
    }
  } else if (ecosystem === "pypi" || ecosystem === "conda") {
    const extra = /\[([^\]]*)\]/u.exec(value);
    if (extra) { extras = (extra[1] ?? "").split(",").map((item) => item.trim()).filter(Boolean); value = value.replace(extra[0], ""); }
    const versionAt = value.search(/[<>=!~;]/u);
    if (versionAt >= 0) { name = value.slice(0, versionAt); specifier = value.slice(versionAt); }
  } else {
    const at = value.lastIndexOf("@");
    if (at > 0) { name = value.slice(0, at); specifier = value.slice(at + 1); }
  }
  return name ? { ecosystem, name, source, ...(specifier ? { specifier } : {}), ...(extras?.length ? { extras } : {}) } : undefined;
}

const VALUE_FLAGS = new Set(["--registry", "--index-url", "--extra-index-url", "--find-links", "--trusted-host", "--target", "--prefix", "--python", "--python-version", "--platform", "--constraint", "--version", "--workspace", "--filter", "--tag", "--userconfig", "--location", "--group", "--source", "--extras", "--channel", "--features", "--bin", "--example", "--proxy", "--cert", "--client-cert", "--timeout", "--retries", "--exists-action", "--src", "-c", "-i", "--config-settings", "--only-binary", "--no-binary", "--report", "--log", "--cache-dir", "--root", "--install-option", "--global-option"]);
function argsAfter(tokens: string[], start: number): string[] {
  const result: string[] = []; let skipNext = false;
  for (const raw of tokens.slice(start)) {
    if (skipNext) { skipNext = false; continue; }
    if (VALUE_FLAGS.has(raw.toLowerCase())) { skipNext = true; continue; }
    if (/^(?:--registry|--index-url|--extra-index-url|--find-links|--trusted-host|--target|--prefix|--python|--python-version|--platform|--constraint|--version|--workspace|--filter|--tag|--userconfig|--location|--group|--source|--extras|--channel|--features|--bin|--example|--proxy|--cert|--client-cert|--timeout|--retries|--exists-action|--src|--config-settings|--only-binary|--no-binary|--report|--log|--cache-dir|--root|--install-option|--global-option)=/iu.test(raw)) continue;
    if (/^-r$|^--requirement$/iu.test(raw)) { skipNext = true; continue; }
    if (/^-r.+/iu.test(raw) || /^--requirement=/iu.test(raw) || raw.startsWith("-")) continue;
    result.push(raw);
  }
  return result;
}

/** Extract package specs from common package-manager command syntaxes without performing I/O. */
export function extractPackageInstalls(command: string): PackageInstall[] {
  const bounded = boundedText(command, "package"); const results: PackageInstall[] = [];
  for (const tokens of shellSegments(bounded.text)) {
    const start = managerIndex(tokens); const manager = (tokens[start] ?? "").toLowerCase().replace(/\.(?:exe|cmd)$/u, "");
    let ecosystem: PackageEcosystem | undefined; let positional: string[] = [];
    if (["npm", "pnpm", "yarn", "bun"].includes(manager)) {
      const action = (tokens[start + 1] ?? "").toLowerCase();
      if (["add", "install", "i"].includes(action)) { ecosystem = "npm"; positional = argsAfter(tokens, start + 2); }
      else if (manager === "pnpm" && action === "dlx") { ecosystem = "npm"; positional = argsAfter(tokens, start + 2).slice(0, 1); }
    } else if (manager === "npx" || manager === "bunx") { ecosystem = "npm"; positional = argsAfter(tokens, start + 1).slice(0, 1); }
    else if (["pip", "pip3", "pipx"].includes(manager)) {
      const action = (tokens[start + 1] ?? "").toLowerCase();
      if (manager === "pipx" && action === "install") { ecosystem = "pypi"; positional = argsAfter(tokens, start + 2); }
      else if (["install", "download"].includes(action)) { ecosystem = "pypi"; positional = argsAfter(tokens, start + 2); }
      if (ecosystem === "pypi") for (let i = start + 1; i < tokens.length; i += 1) {
        if (/^-r$|^--requirement$/iu.test(tokens[i] ?? "") && tokens[i + 1]) results.push({ ecosystem: "pypi", name: tokens[i + 1] ?? "", source: "requirements" });
        else if (/^-r(.+)$/iu.test(tokens[i] ?? "")) results.push({ ecosystem: "pypi", name: (tokens[i] ?? "").slice(2), source: "requirements" });
        else if (/^--requirement=(.+)$/iu.test(tokens[i] ?? "")) results.push({ ecosystem: "pypi", name: (tokens[i] ?? "").slice("--requirement=".length), source: "requirements" });
      }
    } else if (manager === "uv" && (tokens[start + 1] ?? "").toLowerCase() === "pip" && (tokens[start + 2] ?? "").toLowerCase() === "install") {
      ecosystem = "pypi"; positional = argsAfter(tokens, start + 3);
      for (let i = start + 3; i < tokens.length; i += 1) {
        if (/^-r$|^--requirement$/iu.test(tokens[i] ?? "") && tokens[i + 1]) results.push({ ecosystem: "pypi", name: tokens[i + 1] ?? "", source: "requirements" });
        else if (/^-r(.+)$/iu.test(tokens[i] ?? "")) results.push({ ecosystem: "pypi", name: (tokens[i] ?? "").slice(2), source: "requirements" });
        else if (/^--requirement=(.+)$/iu.test(tokens[i] ?? "")) results.push({ ecosystem: "pypi", name: (tokens[i] ?? "").slice("--requirement=".length), source: "requirements" });
      }
    } else if (manager === "poetry" && (tokens[start + 1] ?? "").toLowerCase() === "add") { ecosystem = "pypi"; positional = argsAfter(tokens, start + 2); }
    else if (manager === "conda" && ["install", "i"].includes((tokens[start + 1] ?? "").toLowerCase())) { ecosystem = "conda"; positional = argsAfter(tokens, start + 2); }
    else if (manager === "cargo" && ["add", "install"].includes((tokens[start + 1] ?? "").toLowerCase())) { ecosystem = "cargo"; positional = argsAfter(tokens, start + 2); }
    else if (manager === "go" && ["get", "install"].includes((tokens[start + 1] ?? "").toLowerCase())) { ecosystem = "go"; positional = argsAfter(tokens, start + 2); }
    else if (manager === "gem" && (tokens[start + 1] ?? "").toLowerCase() === "install") { ecosystem = "gem"; positional = argsAfter(tokens, start + 2); }
    if (ecosystem) for (const spec of positional) { const parsed = parseSpec(ecosystem, spec); if (parsed) results.push(parsed); }
  }
  const unique = new Map<string, PackageInstall>();
  for (const result of results.slice(0, MAX_TOKENS)) unique.set(result.ecosystem + ":" + result.name + ":" + (result.specifier ?? "") + ":" + result.source, result);
  return [...unique.values()];
}

function homoglyphs(name: string): string {
  const map: Record<string, string> = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "у": "y", "к": "k", "м": "m", "т": "t", "в": "b", "Α": "a", "Β": "b", "Ε": "e", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Χ": "x" };
  return [...name.normalize("NFKD")].map((character) => map[character] ?? character).join("").toLowerCase().replace(/[^a-z0-9@/_-]/gu, "");
}

function distanceAtMostTwo(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const rows = Array.from({ length: a.length + 1 }, (_, i) => Array.from({ length: b.length + 1 }, (_unused, j) => i === 0 ? j : j === 0 ? i : 0));
  for (let i = 1; i <= a.length; i += 1) {
    let rowMinimum = 3;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const value = Math.min((rows[i - 1]?.[j] ?? 3) + 1, (rows[i]?.[j - 1] ?? 3) + 1, (rows[i - 1]?.[j - 1] ?? 3) + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) rows[i]![j] = Math.min(value, (rows[i - 2]?.[j - 2] ?? 3) + 1);
      else rows[i]![j] = value;
      rowMinimum = Math.min(rowMinimum, rows[i]?.[j] ?? 3);
    }
    if (rowMinimum > 2) return 3;
  }
  return Math.min(3, rows[a.length]?.[b.length] ?? 3);
}

function typosquat(name: string): boolean {
  const normalized = canonical(name); const folded = homoglyphs(normalized);
  if (POPULAR_ALL_SET.has(normalized)) return false;
  const compactName = folded.replace(/[-_.]/gu, "");
  const strippedPrefix = folded.replace(/^python[-_]/u, "").replace(/^py[-_]/u, "");
  for (const candidateRaw of POPULAR_ALL) {
    const candidate = canonical(candidateRaw); if (candidate === normalized) continue;
    const compact = homoglyphs(candidate).replace(/[-_.]/gu, "");
    if ((compactName === compact || strippedPrefix === compact) && normalized.length >= 5) return true;
    if (folded !== normalized && folded === homoglyphs(candidate)) return true;
    if (normalized.length >= 5 && candidate.length >= 5 && distanceAtMostTwo(compactName, compact) <= 2) return true;
  }
  return false;
}

function indexFindings(command: string, opts: PackageGuardOptions): GuardResult["findings"] {
  const findings: GuardResult["findings"] = [];
  const known = [...DEFAULT_INDEXES, ...(opts.knownIndexes ?? [])].map((value) => {
    try { return new URL(value.includes("://") ? value : "https://" + value).hostname.toLowerCase(); } catch { return value.toLowerCase(); }
  });
  const pattern = /(?:--(?:index-url|extra-index-url|registry)=|(?:--index-url|--extra-index-url|--registry|-i)\s+)([^\s]+)/giu;
  for (const match of command.matchAll(pattern)) {
    try {
      const rawIndex = (match[1] ?? "").replace(/^['"]|['"]$/gu, "");
      const host = new URL(rawIndex).hostname.toLowerCase();
      if (!known.some((entry) => host === entry)) findings.push(guardFinding("package", "PKG_UNKNOWN_INDEX", "critical", "Package install uses an unrecognized registry or index", 0.98));
    } catch { findings.push(guardFinding("package", "PKG_UNKNOWN_INDEX", "critical", "Package install uses an invalid registry or index", 0.98)); }
  }
  return findings;
}
function add(findings: GuardResult["findings"], ruleId: string, severity: "high" | "critical", message: string, opts: PackageGuardOptions): void {
  const configured = opts.approvalFor?.includes(ruleId) ? "high" : severity;
  findings.push(guardFinding("package", ruleId, configured, message, configured === "critical" ? 0.98 : 0.86));
}

/** Check package specs, offline typosquats, custom indexes, and optional registry metadata. */
export async function checkPackageInstall(command: string, opts: PackageGuardOptions = {}): Promise<GuardResult> {
  const bounded = boundedText(command, "package"); const findings: GuardResult["findings"] = [];
  if (bounded.findings.length) findings.push(guardFinding("package", "PKG_INPUT_TRUNCATED", "high", "Package command exceeded the inspection limit", 0.86));
  findings.push(...indexFindings(bounded.text, opts));
  const delegated = checkCommand(bounded.text);
  if (delegated.decision !== "allow") findings.push(...delegated.findings);
  const installs = extractPackageInstalls(bounded.text);
  for (const install of installs) {
    if (["url", "git", "file"].includes(install.source)) add(findings, "PKG_NON_REGISTRY_SOURCE", "high", "Package is installed from a direct URL, git repository, or local path", opts);
    if (install.source === "requirements") continue;
    if (install.source === "registry" && ["npm", "pypi"].includes(install.ecosystem) && typosquat(install.name)) add(findings, "PKG_TYPOSQUAT", "high", "Package name closely resembles a popular package", opts);
    if (!opts.registry || install.source !== "registry") continue;
    try {
      const metadata = await opts.registry(install.ecosystem, install.name);
      if (!metadata) { add(findings, "PKG_REGISTRY_LOOKUP_FAILED", "high", "Package registry lookup did not return a result", opts); continue; }
      if (!metadata.exists) { add(findings, "PKG_NOT_FOUND", "critical", "Package does not exist in the configured registry", opts); continue; }
      const created = metadata.createdAt ? Date.parse(metadata.createdAt) : Number.NaN;
      const recent = Number.isFinite(created) && created > Date.now() - 30 * 24 * 60 * 60 * 1000;
      const unpopular = metadata.downloads !== undefined && metadata.downloads < 1000;
      if (recent || unpopular) add(findings, "PKG_NEW_OR_UNPOPULAR", "high", "Package is very new or has very low download volume", opts);
    } catch { add(findings, "PKG_REGISTRY_LOOKUP_FAILED", "high", "Package registry lookup failed", opts); }
  }
  const decision = findings.some((finding) => finding.severity === "critical") ? "block" : findings.length ? "require_approval" : "allow";
  return { decision, findings, reasons: findings.map((finding) => finding.message) };
}

/** Build a public npm and PyPI lookup function; callers choose when to invoke it. */
export function createPublicRegistryLookup(fetchImpl: typeof fetch): PackageRegistryLookup {
  return async (ecosystem, name) => {
    const encoded = encodeURIComponent(name);
    if (ecosystem === "npm") {
      const response = await fetchImpl("https://registry.npmjs.org/" + encoded, { headers: { accept: "application/vnd.npm.install-v1+json" } });
      if (response.status === 404) return { exists: false };
      if (!response.ok) return undefined;
      const json = await response.json() as { time?: { created?: string } };
      let downloads: number | undefined;
      try {
        const dl = await fetchImpl("https://api.npmjs.org/downloads/point/last-month/" + encoded);
        if (dl.ok) downloads = (await dl.json() as { downloads?: number }).downloads;
      } catch { /* download metadata is optional */ }
      return { exists: true, ...(json.time?.created ? { createdAt: json.time.created } : {}), ...(downloads !== undefined ? { downloads } : {}) };
    }
    if (ecosystem === "pypi") {
      const response = await fetchImpl("https://pypi.org/pypi/" + encoded + "/json", { headers: { accept: "application/json" } });
      if (response.status === 404) return { exists: false };
      if (!response.ok) return undefined;
      const json = await response.json() as { releases?: Record<string, Array<{ upload_time_iso_8601?: string; upload_time?: string }>> };
      const dates = Object.values(json.releases ?? {}).flat().map((release) => release.upload_time_iso_8601 ?? release.upload_time).filter((value): value is string => Boolean(value)).sort();
      return { exists: true, ...(dates[0] ? { createdAt: dates[0] } : {}) };
    }
    return undefined;
  };
}
