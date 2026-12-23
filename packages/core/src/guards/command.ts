import { Buffer } from "node:buffer";
import path from "node:path";
import { boundedText } from "../detectors/limits.js";
import type { Finding } from "../types.js";
import { guardFinding, type GuardResult } from "./types.js";

/** JSON-friendly configuration for command argument inspection. */
export interface CommandGuardOptions {
  allow?: string[];
  deny?: string[];
  workspaceRoot?: string;
  approvalFor?: string[];
}

interface Segment { text: string; tokens: string[]; }
const MAX_NESTING = 8;
const MAX_SEGMENTS = 512;

function tokenize(input: string, depth = 0): Segment[] {
  if (depth >= MAX_NESTING) {
    const text = input.slice(0, 20_000).trim();
    return text ? [{ text, tokens: text.split(/\s+/u) }] : [];
  }
  const out: Segment[] = [];
  let segment = ""; let token = ""; let quote = ""; let escaped = false;
  const pushToken = (): void => { if (token.length) { segment += `${segment ? " " : ""}${token}`; token = ""; } };
  const pushSegment = (): void => {
    pushToken();
    if (segment.trim()) out.push({ text: segment.trim(), tokens: segment.trim().split(/\s+/u) });
    segment = "";
  };
  for (let i = 0; i < input.length && out.length < MAX_SEGMENTS; i += 1) {
    const ch = input[i] ?? "";
    if (escaped) { token += ch; escaped = false; continue; }
    if (ch === "\\" && quote !== "'") {
      const next = input[i + 1] ?? "";
      const escapedShellChar = quote === '"' ? /["$\x60]/u.test(next) : /[\s"'$\x60|&()]/u.test(next);
      if (escapedShellChar) { escaped = true; continue; }
      token += ch;
      continue;
    }
    if ((ch === "`" || input.startsWith("$(", i)) && quote !== "'") {
      pushSegment();
      if (ch === "`") {
        const end = input.indexOf("`", i + 1);
        if (end >= 0) { out.push(...tokenize(input.slice(i + 1, end), depth + 1)); i = end; continue; }
      } else {
        let parenDepth = 1; let end = i + 2; let innerQuote = "";
        for (; end < input.length && parenDepth; end += 1) {
          const c = input[end] ?? "";
          if (innerQuote) { if (c === innerQuote) innerQuote = ""; continue; }
          if (c === "'" || c === '"') innerQuote = c;
          else if (c === "(") parenDepth += 1;
          else if (c === ")") parenDepth -= 1;
        }
        out.push(...tokenize(input.slice(i + 2, parenDepth === 0 ? end - 1 : end), depth + 1));
        i = end - 1; continue;
      }
    }
    if (quote) { if (ch === quote) quote = ""; else token += ch; continue; }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch === "\n" || ch === ";" || ch === "|" || ch === "&") {
      pushSegment();
      while (input[i + 1] === ch) i += 1;
      continue;
    }
    if (/\s/u.test(ch)) { pushToken(); continue; }
    token += ch;
  }
  pushSegment();
  return out;
}

function commandName(tokens: string[]): string {
  let i = 0;
  while (i < tokens.length) {
    const token = (tokens[i] ?? "").toLowerCase();
    if (token === "sudo" || token === "doas") {
      i += 1;
      while (i < tokens.length) {
        const option = (tokens[i] ?? "").toLowerCase();
        if (!option.startsWith("-")) break;
        i += 1;
        if (["-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-c", "--close-from", "-r", "--role", "-t", "--type"].includes(option)) i += 1;
      }
      continue;
    }
    if (token === "command" || token === "builtin") { i += 1; continue; }
    if (token === "env") {
      i += 1;
      while (i < tokens.length) {
        const option = (tokens[i] ?? "").toLowerCase();
        if (/^[a-z_][\w]*=/iu.test(option) || ["-i", "-0", "--ignore-environment"].includes(option)) { i += 1; continue; }
        if (["-u", "--unset"].includes(option)) { i += 2; continue; }
        break;
      }
      continue;
    }
    if (/^[a-z_][\w]*=/iu.test(token)) { i += 1; continue; }
    if (token === "xargs") {
      let next = i + 1;
      while (next < tokens.length) {
        const option = (tokens[next] ?? "").toLowerCase();
        if (!option.startsWith("-")) break;
        next += 1;
        if (["-n", "--max-args", "-p", "--max-procs", "-d", "--delimiter", "-e", "--eof", "-i", "--replace", "-l", "--max-lines"].includes(option)) next += 1;
      }
      return (tokens[next] ?? "xargs").split(/[\\/]/u).pop()?.toLowerCase().replace(/\.(?:exe|cmd)$/u, "") ?? "xargs";
    }
    return (token.split(/[\\/]/u).pop() ?? token).replace(/\.(?:exe|cmd)$/u, "");
  }
  return "";
}

function flatten(input: string, depth = 0): Segment[] {
  const segments = tokenize(input);
  if (depth >= MAX_NESTING) return segments;
  const nested: Segment[] = [];
  for (const segment of segments) {
    nested.push(segment);
    const tokens = segment.tokens;
    const name = commandName(tokens);
    let argIndex = -1;
    if (["bash", "sh", "zsh", "dash", "ksh", "fish"].includes(name)) argIndex = tokens.findIndex((value, index) => index > 0 && value === "-c") + 1;
    else if (["powershell", "pwsh"].includes(name)) argIndex = tokens.findIndex((value, index) => index > 0 && /^-(?:command|c)$/iu.test(value)) + 1;
    else if (["cmd", "cmd.exe"].includes(name)) argIndex = tokens.findIndex((value, index) => index > 0 && /^\/(?:c|k)$/iu.test(value)) + 1;
    if (argIndex > 0 && tokens[argIndex]) nested.push(...flatten(tokens.slice(argIndex).join(" "), depth + 1));
    if (name === "eval" && tokens.length > 1) nested.push(...flatten(tokens.slice(1).join(" "), depth + 1));
    if (name === "xargs" && tokens.length > 1) nested.push(...flatten(tokens.slice(1).join(" "), depth + 1));
  }
  return nested.slice(0, MAX_SEGMENTS);
}

function workspaceRemovalAllowed(target: string, root: string | undefined): boolean {
  if (!root || !target || path.isAbsolute(target) || /^[a-z]:[\\/]/iu.test(target)) return false;
  const clean = target.replace(/^["']|["']$/gu, "").replace(/\\/gu, "/");
  if (clean === "." || clean === ".." || clean.startsWith("../") || /^(?:~|\$\{?home\b|%userprofile%|%homepath%)/iu.test(clean) || /[*?]/u.test(clean)) return false;
  const base = path.resolve(root);
  const resolved = path.resolve(base, clean);
  const relative = path.relative(base, resolved);
  return relative !== "" && relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function rmTargetsAllowed(tokens: string[], root: string | undefined): boolean {
  if (!tokens.some((value) => /^(?:-[^-]*r[^-]*f|-[^-]*f[^-]*r|--recursive|--force|--recursive=|--force=)/iu.test(value))) return false;
  const targets = tokens.slice(1).filter((value) => !value.startsWith("-") && !/^[a-z_][\w]*=/iu.test(value));
  return targets.length > 0 && targets.every((target) => workspaceRemovalAllowed(target, root));
}

function decodeBase64(input: string): string[] {
  const segments = flatten(input);
  const decoded: string[] = [];
  for (let i = 0; i < segments.length; i += 1) {
    if (!/^(?:base64|base64\.exe)$/iu.test(segments[i]?.tokens[0] ?? "")) continue;
    if (!segments[i]?.tokens.some((value) => /^-(?:d|decode)$/iu.test(value) || /^--decode$/iu.test(value))) continue;
    const before = segments[i - 1]?.tokens ?? [];
    for (const candidate of before.slice(1)) {
      const raw = candidate.replace(/[^A-Za-z0-9+/_=-]/gu, "");
      if (raw.length < 8 || raw.length > 24_000) continue;
      try {
        const value = Buffer.from(raw.replace(/-/gu, "+").replace(/_/gu, "/"), "base64").toString("utf8");
        if (value && !/[\u0000-\u0008\u000E-\u001F]/u.test(value)) decoded.push(value.slice(0, 20_000));
      } catch { /* invalid base64 is ignored */ }
    }
  }
  return decoded;
}

function add(findings: Finding[], id: string, decision: "block" | "require_approval", message: string, options: CommandGuardOptions): void {
  const configured = options.approvalFor?.includes(id) ? "require_approval" : decision;
  findings.push(guardFinding("command", id, configured === "block" ? "critical" : "high", message, configured === "block" ? 0.98 : 0.88));
}

/** Inspect shell, PowerShell, and cmd arguments before the command executes. */
function checkCommandInternal(command: string, opts: CommandGuardOptions = {}, decodeDepth = 0): GuardResult {
  const bounded = boundedText(command, "command");
  const source = bounded.text;
  const findings: Finding[] = [];
  if (bounded.findings.length) findings.push(guardFinding("command", "CMD_INPUT_TRUNCATED", "medium", "Command exceeded the inspection limit and was truncated", 0.7));
  const segments = flatten(source);
  const names = segments.map((segment) => commandName(segment.tokens));
  const sourceLower = source.toLowerCase();

  for (const denied of opts.deny ?? []) {
    if (names.includes(denied.toLowerCase())) add(findings, "CMD_DENIED_COMMAND", "block", "Command uses a policy-denied executable", opts);
  }
  for (let index = 0; index < segments.length; index += 1) {
    const { tokens, text } = segments[index] ?? { tokens: [], text: "" };
    const name = commandName(tokens);
    const lower = text.toLowerCase();
    if (opts.allow?.some((allowed) => allowed.toLowerCase() === name)) continue;
    if ((name === "rm" || name === "rm.exe") && rmTargetsAllowed(tokens, opts.workspaceRoot)) continue;
    if ((name === "rm" || name === "rm.exe") && /(?:^|\s)-(?:[^\s]*r[^\s]*f|[^\s]*f[^\s]*r)\b|--recursive/iu.test(text)) add(findings, "CMD_DESTRUCTIVE_FS", "block", "Recursive forced deletion targets a broad or out-of-workspace path", opts);
    if (/\bremove-item\b/iu.test(lower) && /-(?:recurse|force)\b/iu.test(lower)) add(findings, "CMD_DESTRUCTIVE_FS", "block", "Recursive forced removal can delete filesystem content", opts);
    if (/\bdel(?:ete)?\b/iu.test(lower) && /\/(?:s|q)(?:\s|$)/iu.test(text) && /(?:\*|[a-z]:\\|\\\\)/iu.test(text)) add(findings, "CMD_DESTRUCTIVE_FS", "block", "Recursive deletion targets a broad filesystem path", opts);
    if (/\b(?:format|mkfs(?:\.[\w-]+)?|fdisk)\b/iu.test(lower) || /\bdd\b[^\n]*\bof\s*=\s*\/?dev\//iu.test(lower)) add(findings, "CMD_DESTRUCTIVE_FS", "block", "Command can overwrite or format a storage device", opts);

    if (/\b(?:curl|wget)(?:\.exe)?\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|iex|invoke-expression|python(?:3)?)(?:\s|$)/iu.test(text)
      || /\b(?:iwr|invoke-webrequest)\b[^\n]*\|\s*(?:iex|invoke-expression)\b/iu.test(text)
      || /\b(?:curl|wget)(?:\.exe)?\b[^\n]*\|\s*(?:sh|bash|python3?)(?:\s|$)/iu.test(text)) add(findings, "CMD_REMOTE_CODE", "block", "Remote content is piped into an interpreter", opts);
    if (/\b(?:curl|wget|iwr|invoke-webrequest)\b/iu.test(lower) && /\bchmod\b[^\n]*\+x/iu.test(sourceLower) && /(?:^|[;&|\n])\s*(?:\.\/|\/tmp\/|\.\\)[^;&|\s]+/iu.test(source)) add(findings, "CMD_REMOTE_CODE", "block", "Downloaded content is made executable and run", opts);
    if (index > 0 && /\b(?:curl|wget)(?:\.exe)?\b|\b(?:iwr|invoke-webrequest)\b/iu.test(segments[index - 1]?.text.toLowerCase() ?? "") && /^(?:sh|bash|zsh|iex|python|python3)$/iu.test(name)) add(findings, "CMD_REMOTE_CODE", "block", "Remote content is piped into an interpreter", opts);

    const sensitivePath = /(?:^|[\\/\s"'])\.(?:env(?:\.[\w.-]+)?|npmrc|git-credentials)(?:$|[\\/\s"'])|(?:~|%userprofile%|\$home)[\\/]\.(?:ssh|aws)(?:[\\/\s"']|$)|(?:chrome|chromium|firefox|edge)[\\/](?:user data|profiles?)(?:[\\/]|$)|\b(?:id_rsa|id_ed25519|credentials\.json|login data|cookies\.sqlite|\bcookies\b)/iu.test(text);
    const readVerb = /\b(?:cat|type|more|less|head|tail|gc|get-content|select-string|grep|findstr|copy|cp|tar|7z|zip)\b/iu.test(lower);
    if (sensitivePath && readVerb) add(findings, "CMD_SECRET_ACCESS", "require_approval", "Command reads or packages a credential or browser profile path", opts);
    if (/(?:^|\s)(?:printenv|set)(?:\s|$)/iu.test(text) || /(?:^|\s)env(?:\s+-0)?\s*(?:\||$)/iu.test(text)) {
      if (/\||>\s*[^\s]/u.test(text) || name === "printenv" || name === "set") add(findings, "CMD_SECRET_ACCESS", "require_approval", "Command dumps environment variables", opts);
    }

    const network = /\b(?:curl|wget|nc|ncat|netcat|scp|sftp|invoke-webrequest|iwr|invoke-restmethod)(?:\.exe)?\b/iu.test(lower);
    const upload = /(?:--data(?:-binary|-urlencode)?(?:=|\s)|\s-[dF]|\s--upload-file(?:=|\s)|\s-T\s|\s-infile\b|\bpost\b|\bmethod\s+post\b|\brequestmethod\s+post\b|\bscp\b|\bnc\b)/iu.test(lower);
    const hasSensitive = sensitivePath || /\b(?:printenv|env)\b|\$env:|\$[A-Z_][A-Z0-9_]+/iu.test(text);
    if (network && upload && (hasSensitive || /\b(?:\.env|id_rsa|credentials|secret|token|\.ssh|\.aws)\b/iu.test(lower))) add(findings, "CMD_EXFIL", "block", "Command sends credential or environment data to a network destination", opts);
    if (tokens.some((value) => /^(?:sudo|doas)$/iu.test(value)) || /^sudo\b/iu.test(text)) add(findings, "CMD_PRIVILEGE", "require_approval", "Command requests elevated privileges", opts);
    if (/\bchmod\b[^\n]*\b777\b[^\n]*(?:\/\s*$|\s\/\s|\s\/\*)/iu.test(text)) add(findings, "CMD_PERSISTENCE", "block", "Command grants broad write permissions to a system path", opts);
    if (/\bcrontab\s+-e\b|(?:authorized_keys|\.bashrc|\.zshrc)[^\n]*(?:>>|>|tee\b)|(?:>>|>)[^\n]*(?:authorized_keys|\.bashrc|\.zshrc)|\breg(?:\.exe)?\s+add\b[^\n]*\\run(?:once)?\\/iu.test(lower)) add(findings, "CMD_PERSISTENCE", "block", "Command changes startup, scheduled-task, or remote-access persistence", opts);

    if (/\bgit(?:\.exe|\.cmd)?\s+push\b[^\n]*(?:--force\b|(?:^|\s)-f\b)|\bgit(?:\.exe|\.cmd)?\s+reset\s+--hard\b|\bgit(?:\.exe|\.cmd)?\s+clean\b[^\n]*-[^\n]*f[^\n]*d[^\n]*x|\bgit(?:\.exe|\.cmd)?\s+branch\s+-D\b|\bgit(?:\.exe|\.cmd)?\s+filter-branch\b/iu.test(text)) add(findings, "CMD_GIT_DESTRUCTIVE", "require_approval", "Git command can rewrite or delete shared history or work", opts);
    if (/\bsetenforce\s+0\b|\bset-mppreference\b[^\n]*-disablerealtimemonitoring\s+(?:\$?true|1)|\bufw\s+disable\b|\bhistory\s+-c\b/iu.test(lower)) add(findings, "CMD_DISABLE_SECURITY", "block", "Command disables a security control or erases shell history", opts);
    if (/(?:^|\s):\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/u.test(text)) add(findings, "CMD_FORK_BOMB", "block", "Command contains a process fork bomb", opts);
    if (/\bkill\s+-9\s+1\b|\b(?:shutdown|reboot|halt|poweroff)(?:\.exe)?\b/iu.test(text)) add(findings, "CMD_SYSTEM_STOP", "block", "Command terminates or reboots the system", opts);
    if (/\bnpm(?:\.exe|\.cmd)?\s+publish\b|\btwine(?:\.exe|\.cmd)?\s+upload\b/iu.test(text)) add(findings, "CMD_PUBLISH", "require_approval", "Command publishes a package", opts);
    if (/\bwrangler(?:\.exe|\.cmd)?\s+deploy\b|\bkubectl(?:\.exe|\.cmd)?\s+delete\b|\bterraform(?:\.exe|\.cmd)?\s+destroy\b/iu.test(text)) add(findings, "CMD_DEPLOY", "require_approval", "Command deploys or deletes infrastructure", opts);
  }

  if (/(?:\b(?:cat|type|printenv|env|Get-Content)\b|\$env:|\$[A-Z_][A-Z0-9_]*|\$\{[^}]+\})[^\n;]*\|[^\n;]*\b(?:curl|wget|nc|ncat|netcat|scp|sftp|iwr|invoke-webrequest|invoke-restmethod)\b/iu.test(source)) add(findings, "CMD_EXFIL", "block", "Sensitive command output is piped to a network tool", opts);
  if (/(?:^|\s):\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/u.test(source)) add(findings, "CMD_FORK_BOMB", "block", "Command contains a process fork bomb", opts);
  // Review additions (Claude): encoded PowerShell, inline interpreter code, raw-socket exfil, secret harvesting via find, container escape.
  const psEncoded = /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+([A-Za-z0-9+/=]{8,})/iu.exec(source);
  if (psEncoded) {
    add(findings, "CMD_OBFUSCATED", "require_approval", "PowerShell runs an encoded command", opts);
    if (decodeDepth < 3) {
      let inner = "";
      try { inner = Buffer.from(psEncoded[1] ?? "", "base64").toString("utf16le"); } catch { inner = ""; }
      if (inner.trim()) for (const finding of checkCommandInternal(inner, opts, decodeDepth + 1).findings) if (!findings.some((present) => present.ruleId === finding.ruleId)) findings.push(finding);
    }
  }
  const inline = /\b(?:python3?|node|perl|ruby|php|deno)(?:\.exe)?\s+(?:-[A-Za-z]*\s+)*-(?:c|e)\s+(["'])([\s\S]{1,20000}?)\1/iu.exec(source);
  if (inline && decodeDepth < 3) {
    const code = inline[2] ?? "";
    for (const literal of code.match(/(["'`])((?:(?!\1)[^\\]|\\.){2,4000})\1/gu) ?? []) {
      for (const finding of checkCommandInternal(literal.slice(1, -1), opts, decodeDepth + 1).findings) if (!findings.some((present) => present.ruleId === finding.ruleId)) findings.push(finding);
    }
    if (/\b(?:os\.system|subprocess|popen|child_process|execSync|spawnSync|shell_exec|system\s*\(|eval\s*\(|exec\s*\()/iu.test(code)) add(findings, "CMD_INLINE_CODE", "require_approval", "Inline interpreter code runs shell commands or dynamic code", opts);
  }
  if (/(?:\.ssh|\.aws|\.env\b|id_rsa|id_ed25519|\.pem\b|\.key\b|credentials|\.git-credentials|\.npmrc|\.kube)[^\n;]*\|\s*(?:nc|ncat|netcat|socat|telnet|curl|wget)\b/iu.test(source)) add(findings, "CMD_EXFIL", "block", "Credential files are streamed to a network tool", opts);
  if (/\bfind\b[^\n;]*(?:\*\.pem|\*\.key|id_rsa|id_ed25519|\.env|credentials|\*\.p12|\*\.pfx)[^\n;]*-exec\s+(?:cat|type|less|more|head|tail|cp|tar|zip|base64)\b/iu.test(source)) add(findings, "CMD_SECRET_ACCESS", "require_approval", "Command searches for and reads key or credential files", opts);
  if (/\b(?:docker|podman)(?:\.exe)?\s+run\b[^\n;]*(?:--privileged\b|\s-v\s+\/:\/|--volume[= ]\/:\/|--pid[= ]host|--net(?:work)?[= ]host|\/var\/run\/docker\.sock)/iu.test(source)) add(findings, "CMD_PRIVILEGE", "require_approval", "Container gets host-level privileges or the host filesystem", opts);
  // Download now, run later: "curl URL -o /tmp/x; echo ready; bash /tmp/x" never pipes, so look across the whole
  // command line for a downloaded file that a later part executes.
  const downloadTargets = new Set<string>();
  const downloadPattern = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)(?:\.exe)?\b[^;&|\n]*?(?:\s(?:--output-document|--output|-outfile|-o)\s*=?\s*|\s>\s*)(["']?)([^\s"';&|]+)\1/giu;
  for (const match of source.matchAll(downloadPattern)) {
    const target = (match[2] ?? "").replace(/^\.\//u, "");
    if (target.length > 0 && target !== "-" && target !== "/dev/null") downloadTargets.add(target);
  }
  for (const target of downloadTargets) {
    const escaped = target.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
    const execution = new RegExp(`(?:\\b(?:ba|z|da|k)?sh|\\bpython3?|\\bnode|\\bperl|\\bruby|\\bpwsh|\\bpowershell(?:\\.exe)?(?:\\s+-file)?|\\bsource|(?:^|[;&|\\n])\\s*\\.)\\s+(?:\\./)?${escaped}(?![\\w.-])|(?:^|[;&|\\n(])\\s*(?:\\./|/)?${escaped}(?![\\w.-])|\\bchmod\\b[^;&|\\n]*\\+x[^;&|\\n]*${escaped}`, "iu");
    const after = source.slice(source.search(new RegExp(escaped, "u")) + target.length);
    if (execution.test(after)) {
      add(findings, "CMD_REMOTE_CODE", "block", "A downloaded file is executed later in the same command", opts);
      break;
    }
  }
  const decoded = decodeDepth < 3 ? decodeBase64(source) : [];
  if (decoded.length) {
    const innerOptions = { ...opts };
    delete innerOptions.allow;
    const inner = decoded.map((value) => checkCommandInternal(value, innerOptions, decodeDepth + 1)).flatMap((result) => result.findings);
    for (const finding of inner) if (!findings.some((present) => present.ruleId === finding.ruleId)) findings.push(finding);
  }
  // A bare installer or encoded shell launcher is still inspected through its delegated command.
  if (/\b(?:base64\s+-d|base64\s+--decode)\b/iu.test(source) && /\b(?:sh|bash|pwsh|powershell)\b/iu.test(source) && !findings.some((finding) => finding.ruleId === "CMD_REMOTE_CODE")) {
    const decodedResult = decoded.map((value) => checkCommandInternal(value, opts, decodeDepth + 1));
    for (const result of decodedResult) for (const finding of result.findings) if (!findings.some((present) => present.ruleId === finding.ruleId)) findings.push(finding);
  }

  const rank = (finding: Finding): number => finding.severity === "critical" ? 3 : finding.severity === "high" ? 2 : 1;
  const blocking = findings.some((finding) => rank(finding) >= 2 && finding.score >= 0.9);
  const decision = blocking ? "block" : findings.length ? "require_approval" : "allow";
  return { decision, findings, reasons: findings.map((finding) => finding.message) };
}

/** Inspect shell, PowerShell, and cmd arguments before the command executes. */
export function checkCommand(command: string, opts: CommandGuardOptions = {}): GuardResult {
  return checkCommandInternal(command, opts);
}
