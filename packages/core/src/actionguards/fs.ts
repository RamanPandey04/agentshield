import path from "node:path";
import type { Finding } from "../types.js";
import type { GuardResult } from "./types.js";
import { guardFinding } from "./types.js";

/** Options for lexical path checks; no filesystem lookup is performed. */
export interface PathGuardOptions {
  op: "read" | "write" | "delete" | "list" | "execute";
  roots: string[];
  platform?: "posix" | "win32";
  denyGlobs?: string[];
}

function result(rule: string | undefined, reason: string | undefined, message: string, decision: GuardResult["decision"]): GuardResult {
  const findings: Finding[] = rule === undefined ? [] : [guardFinding(rule, message, decision === "block" ? "high" : "medium")];
  return { decision, findings, reasons: reason === undefined ? [] : [reason] };
}

function hasTraversal(raw: string): boolean {
  const decoded: string[] = [raw];
  for (const value of decoded) {
    try {
      const once = decodeURIComponent(value);
      if (once !== value && !decoded.includes(once)) decoded.push(once);
      const twice = decodeURIComponent(once);
      if (!decoded.includes(twice)) decoded.push(twice);
    } catch { /* malformed encodings remain ordinary literal characters */ }
  }
  return decoded.some((value) => /(?:^|[\\/])\.\.(?:[\\/]|$)/u.test(value) || /%2e%2e/i.test(value));
}

function segments(value: string): string[] { return value.replace(/\\/gu, "/").split("/").filter(Boolean); }

function windowsUnsafeComponent(component: string): string | undefined {
  // "." and ".." are directory references, not names with a trailing dot (traversal is checked separately).
  if (component === "." || component === "..") return undefined;
  const plain = component.replace(/[. ]+$/u, "");
  if (plain !== component) return "FS_TRAILING_DOT_SPACE";
  if (/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(component)) return "FS_WINDOWS_RESERVED_NAME";
  if (/^[A-Za-z0-9_-]{1,6}~[1-9](?:\..*)?$/iu.test(component)) return "FS_SHORT_NAME";
  return undefined;
}

function sensitive(pathText: string, platform: "posix" | "win32"): boolean {
  const normalized = pathText.replace(/\\/gu, "/");
  const parts = segments(normalized).map((part) => platform === "win32" ? part.toLowerCase() : part);
  const base = parts.at(-1) ?? "";
  const joined = `/${parts.join("/")}/`;
  const exact = new Set([
    ".npmrc", "authorized_keys", "known_hosts", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".kshrc", "config.fish",
    "crontab", "ntuser.dat", "sam", "system", "security", "software",
  ]);
  if (parts.some((part) => /^\.env.*$/iu.test(part) || part === ".ssh" || part === ".aws" || part === ".git")) return true;
  if (parts.some((part) => exact.has(part))) return true;
  if (parts.some((part) => /^id_.+/iu.test(part))) return true;
  if (/\.(?:pem|key|p12|pfx|keystore)$/iu.test(base)) return true;
  if (parts.some((part) => /^(?:credentials?|secrets?)(?:\..*)?$/iu.test(part) || /^(?:login data|cookies|web data|key4\.db|logins\.json)$/iu.test(part))) return true;
  if (parts.some((part) => /^(?:google\/chrome|mozilla|firefox|chromium|brave-browser|microsoft\/edge|user data|profiles)$/iu.test(part))) return true;
  if (parts.some((part) => /^(?:startup|start menu|system32|systemd|init\.d)$/iu.test(part))) return true;
  if (joined.includes("/systemd/system/") || joined.includes("/systemd/user/") || joined.includes("/etc/cron")) return true;
  return false;
}

function globMatch(candidate: string, glob: string, caseInsensitive: boolean): boolean {
  const normalizedGlob = glob.replace(/\\/gu, "/");
  let pattern = "^";
  for (const char of normalizedGlob) {
    if (char === "*") pattern += ".*";
    else if (char === "?") pattern += ".";
    else pattern += char.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
  }
  pattern += "$";
  try { return new RegExp(pattern, caseInsensitive ? "iu" : "u").test(candidate.replace(/\\/gu, "/")); }
  catch { return false; }
}

function canonical(candidate: string, platform: "posix" | "win32"): string {
  const implementation = platform === "win32" ? path.win32 : path.posix;
  const resolved = implementation.normalize(implementation.resolve(candidate));
  return platform === "win32" ? resolved.toLowerCase() : resolved;
}

function contained(candidate: string, root: string, platform: "posix" | "win32"): boolean {
  const implementation = platform === "win32" ? path.win32 : path.posix;
  const relative = implementation.relative(canonical(root, platform), canonical(candidate, platform));
  return relative === "" || (!relative.startsWith("..") && !implementation.isAbsolute(relative));
}

function check(pathValue: string, opts: PathGuardOptions, resolved: boolean): GuardResult {
  const platform = opts.platform ?? (process.platform === "win32" ? "win32" : "posix");
  if (typeof pathValue !== "string" || pathValue.length > 32_768) return result("FS_INPUT_INVALID", "path_invalid", "Path input is invalid or too large", "block");
  if (pathValue.includes("\0") || /%(?:25)*00/iu.test(pathValue)) return result("FS_NUL_BYTE", "nul_byte", "NUL bytes are blocked in paths", "block");
  if (hasTraversal(pathValue)) return result("FS_TRAVERSAL", "path_traversal", "Path traversal is blocked", "block");
  if (platform === "win32") {
    if (/^(?:\\\\|\/\/)(?:\?\\|\.\\)?/u.test(pathValue)) return result("FS_UNC_PATH", "unc_path", "UNC and device paths are blocked", "block");
    if (/^[A-Za-z]:[^\\/]/u.test(pathValue)) return result("FS_DRIVE_RELATIVE", "drive_switch", "Drive-relative paths are blocked", "block");
  }
  const normalizedSeparators = pathValue.replace(/\\/gu, "/");
  const components = segments(normalizedSeparators);
  if (platform === "win32" ? components.slice(1).some((part) => part.includes(":")) || (components[0]?.includes(":") && !/^[A-Za-z]:$/u.test(components[0])) : components.some((part) => part.includes(":"))) {
    return result("FS_ALTERNATE_STREAM", "alternate_stream", "Alternate data streams are blocked", "block");
  }
  if (platform === "win32") {
    const unsafe = components.map(windowsUnsafeComponent).find((rule) => rule !== undefined);
    if (unsafe !== undefined) return result(unsafe, "windows_path_trick", "Windows path alias and reserved-name tricks are blocked", "block");
  }
  if (opts.roots.length === 0) return opts.op === "execute"
    ? result("FS_EXECUTE_OUTSIDE_ROOT", "no_allowed_root", "Execution is blocked because no allowed root is configured", "block")
    : result("FS_OUTSIDE_ROOT", "no_allowed_root", "No allowed filesystem root is configured", "block");
  const implementation = platform === "win32" ? path.win32 : path.posix;
  const isAbsolute = implementation.isAbsolute(pathValue);
  const candidates = isAbsolute ? [pathValue] : opts.roots.map((root) => implementation.resolve(root, normalizedSeparators));
  const allowed = candidates.some((candidate) => opts.roots.some((root) => contained(candidate, root, platform)));
  if (!allowed) return opts.op === "execute"
    ? result("FS_EXECUTE_OUTSIDE_ROOT", "execute_outside_root", "Execution outside configured roots is blocked", "block")
    : result("FS_OUTSIDE_ROOT", "outside_allowed_roots", "Path is outside the configured roots", "block");
  const checkText = candidates[0] ?? pathValue;
  for (const glob of opts.denyGlobs ?? []) {
    if (globMatch(checkText, glob, platform === "win32") || globMatch(implementation.basename(checkText), glob, platform === "win32")) return result("FS_DENY_GLOB", "denied_path", "Path matches a configured deny pattern", "block");
  }
  if (sensitive(checkText, platform)) {
    if (opts.op === "read" || opts.op === "list") return result("FS_SENSITIVE_READ", "sensitive_path", "Access to a sensitive file requires approval", "require_approval");
    if (opts.op === "write" || opts.op === "delete") return result("FS_SENSITIVE_MUTATION", "sensitive_path_mutation", "Changes to a sensitive file are blocked", "block");
  }
  if (resolved && opts.op === "execute" && !opts.roots.some((root) => contained(pathValue, root, platform))) return result("FS_EXECUTE_OUTSIDE_ROOT", "execute_outside_root", "Execution outside configured roots is blocked", "block");
  return result(undefined, undefined, "", "allow");
}

/** Check a supplied path lexically without resolving symlinks or touching disk. */
export function checkPath(pathValue: string, opts: PathGuardOptions): GuardResult { return check(pathValue, opts, false); }

/** Check a path that the caller has already resolved, without filesystem access. */
export function checkResolvedPath(realPath: string, opts: PathGuardOptions): GuardResult { return check(realPath, opts, true); }
