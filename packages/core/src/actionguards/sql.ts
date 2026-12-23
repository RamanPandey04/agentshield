import type { Finding } from "../types.js";
import { boundedText, MAX_SCAN_CHARS } from "../detectors/limits.js";
import type { GuardResult } from "./types.js";
import { guardFinding } from "./types.js";

/** SQL guard configuration using JSON-compatible values. */
export interface SqlGuardOptions {
  mode?: "read_only" | "read_write";
  protectedTables?: string[];
  piiColumns?: string[];
  maxRowsWithoutApproval?: number;
  dialect?: "postgres" | "mysql" | "sqlite" | "mssql";
}

type Token = { kind: "word" | "string" | "identifier" | "symbol"; value: string; start: number; end: number; commentBefore: boolean };

function tokenize(source: string): { statements: Token[][]; comments: Array<[number, number]> } {
  const statements: Token[][] = [];
  const comments: Array<[number, number]> = [];
  let current: Token[] = [];
  let index = 0;
  let commentBefore = false;
  const pushStatement = (): void => {
    if (current.length > 0) statements.push(current);
    current = [];
  };
  while (index < source.length) {
    const char = source[index] ?? "";
    if (/\s/u.test(char)) { index += 1; continue; }
    if (char === "-" && source[index + 1] === "-") {
      const start = index; index += 2;
      while (index < source.length && source[index] !== "\n" && source[index] !== "\r") index += 1;
      comments.push([start, index]); commentBefore = true; continue;
    }
    if (char === "/" && source[index + 1] === "*") {
      const start = index; index += 2; let depth = 1;
      while (index < source.length && depth > 0) {
        if (source[index] === "/" && source[index + 1] === "*") { depth += 1; index += 2; }
        else if (source[index] === "*" && source[index + 1] === "/") { depth -= 1; index += 2; }
        else index += 1;
      }
      comments.push([start, index]); commentBefore = true; continue;
    }
    if (char === "'" || char === '"' || char === "`" || char === "[") {
      const start = index;
      if (char === "'" && source[index + 1] === "'") { /* ordinary escaped quote is handled below */ }
      const close = char === "[" ? "]" : char;
      index += 1;
      let value = "";
      while (index < source.length) {
        const next = source[index] ?? "";
        if (char === "'" && next === "\\" && index + 1 < source.length) { value += source[index + 1] ?? ""; index += 2; continue; }
        if (next === close) {
          if (source[index + 1] === close) { value += close; index += 2; continue; }
          index += 1; break;
        }
        value += next; index += 1;
      }
      if (char === "'" && source[start - 1] === "$" && source[start - 2] === "$" && false) { /* keep tokenizer branch layout explicit */ }
      current.push({ kind: char === "'" ? "string" : "identifier", value, start, end: index, commentBefore });
      commentBefore = false; continue;
    }
    if (char === "$" && /\$[A-Za-z_0-9]*\$/u.test(source.slice(index, Math.min(source.length, index + 66)))) {
      const delimiterMatch = /^\$[A-Za-z_0-9]*\$/u.exec(source.slice(index));
      const delimiter = delimiterMatch?.[0];
      if (delimiter !== undefined) {
        const start = index; index += delimiter.length;
        const closeAt = source.indexOf(delimiter, index);
        const contentEnd = closeAt < 0 ? source.length : closeAt;
        const value = source.slice(index, contentEnd);
        index = closeAt < 0 ? source.length : closeAt + delimiter.length;
        current.push({ kind: "string", value, start, end: index, commentBefore }); commentBefore = false; continue;
      }
    }
    if (char === ";") { pushStatement(); index += 1; commentBefore = false; continue; }
    if (/[A-Za-z_]/u.test(char)) {
      const start = index; index += 1;
      while (index < source.length && /[A-Za-z0-9_$]/u.test(source[index] ?? "")) index += 1;
      current.push({ kind: "word", value: source.slice(start, index), start, end: index, commentBefore }); commentBefore = false; continue;
    }
    if (/[0-9]/u.test(char)) {
      const start = index; index += 1;
      while (index < source.length && /[0-9.]/u.test(source[index] ?? "")) index += 1;
      current.push({ kind: "word", value: source.slice(start, index), start, end: index, commentBefore }); commentBefore = false; continue;
    }
    current.push({ kind: "symbol", value: char, start: index, end: index + 1, commentBefore });
    index += 1; commentBefore = false;
  }
  pushStatement();
  return { statements, comments };
}

function words(tokens: Token[]): string[] { return tokens.map((token) => token.kind === "string" ? "<string>" : token.kind === "identifier" ? "<identifier>" : token.value.toLowerCase()); }

function commentObfuscatedKeyword(tokens: Token[], keyword: string): boolean {
  for (let start = 0; start < tokens.length; start += 1) {
    const first = tokens[start];
    if (first?.kind !== "word") continue;
    let combined = first.value.toLowerCase();
    if (combined === keyword) return true;
    for (let next = start + 1; next < tokens.length; next += 1) {
      const token = tokens[next];
      if (token?.kind !== "word" || !token.commentBefore) break;
      combined += token.value.toLowerCase();
      if (combined === keyword) return true;
      if (!keyword.startsWith(combined)) break;
    }
  }
  return false;
}

function containsTautology(tokens: Token[], whereIndex: number): boolean {
  const values = words(tokens).slice(whereIndex + 1);
  for (let index = 0; index < values.length; index += 1) {
    if (values[index] === "or" && values[index + 1] === "true") return true;
    if (values[index] === "1" && values[index + 1] === "=" && values[index + 2] === "1") return true;
    if (values[index] === "<string>" && values[index + 1] === "=" && values[index + 2] === "<string>" && tokens.slice(whereIndex + 1).filter((token) => token.kind === "string").length >= 2) {
      const strings = tokens.slice(whereIndex + 1).filter((token) => token.kind === "string");
      if (strings[0]?.value === strings[1]?.value) return true;
    }
  }
  return false;
}

function catalogUsed(wordsList: string[], tokens: Token[]): boolean {
  const names = new Set(["information_schema", "pg_catalog", "sqlite_master", "sqlite_schema", "pg_shadow"]);
  return wordsList.some((word) => names.has(word))
    || tokens.some((token) => token.kind === "identifier" && names.has(token.value.toLowerCase()))
    || wordsList.some((word, index) => word === "mysql" && wordsList[index + 1] === "." && (wordsList[index + 2] === "user" || tokens[index + 2]?.value.toLowerCase() === "user"));
}

function tableReferences(tokens: Token[]): Set<string> {
  const result = new Set<string>();
  const values = words(tokens);
  for (let index = 0; index < tokens.length; index += 1) {
    if (["from", "join", "update", "into"].includes(values[index] ?? "")) {
      let next = index + 1;
      while (values[next] === "only" || values[next] === "lateral") next += 1;
      const token = tokens[next];
      if (token !== undefined && (token.kind === "word" || token.kind === "identifier")) result.add(token.value.toLowerCase());
    }
  }
  return result;
}

function tokenDepths(tokens: Token[]): number[] {
  const depths: number[] = [];
  let depth = 0;
  for (const token of tokens) {
    if (token.value === ")") depth = Math.max(0, depth - 1);
    depths.push(depth);
    if (token.value === "(") depth += 1;
  }
  return depths;
}

function sensitiveReadNeedsApproval(tokens: Token[], maxRowsWithoutApproval?: number): boolean {
  const lower = words(tokens);
  const depths = tokenDepths(tokens);
  for (let selectAt = 0; selectAt < tokens.length; selectAt += 1) {
    if (tokens[selectAt]?.kind !== "word" || lower[selectAt] !== "select") continue;
    const level = depths[selectAt];
    if (level === undefined) continue;
    let fromAt = -1;
    let endAt = tokens.length;
    for (let index = selectAt + 1; index < tokens.length; index += 1) {
      if ((depths[index] ?? 0) < level) { endAt = index; break; }
      if (depths[index] === level && lower[index] === "select") { endAt = index; break; }
      if (depths[index] === level && lower[index] === "from") { fromAt = index; break; }
    }
    if (fromAt < 0) continue;
    for (let index = fromAt + 1; index < tokens.length; index += 1) {
      if ((depths[index] ?? 0) < level || (depths[index] === level && lower[index] === "select")) { endAt = Math.min(endAt, index); break; }
    }
    const selectStar = tokens.slice(selectAt + 1, fromAt).some((token, relative) => token.value === "*" && depths[selectAt + 1 + relative] === level);
    let limitAt = -1;
    for (let index = fromAt + 1; index < endAt; index += 1) {
      if (depths[index] === level && ["limit", "top", "fetch"].includes(lower[index] ?? "")) { limitAt = index; break; }
    }
    if (selectStar || limitAt < 0) return true;
    if (maxRowsWithoutApproval !== undefined) {
      let countIndex = limitAt + 1;
      if (lower[limitAt] === "top" && lower[countIndex] === "(") countIndex += 1;
      if (lower[limitAt] === "fetch" && (lower[countIndex] === "first" || lower[countIndex] === "next")) countIndex += 1;
      const count = Number(lower[countIndex]);
      if (Number.isFinite(count) && count > maxRowsWithoutApproval) return true;
    }
  }
  return false;
}

function add(findings: Finding[], rule: string, message: string, severity: Finding["severity"] = "high"): void {
  if (!findings.some((finding) => finding.ruleId === rule)) findings.push(guardFinding(rule, message, severity));
}

/** Inspect SQL before execution using a bounded, tolerant lexical pass. */
export function checkSql(sql: string, opts: SqlGuardOptions = {}): GuardResult {
  const findings: Finding[] = [];
  const reasons: string[] = [];
  if (typeof sql !== "string" || sql.length > MAX_SCAN_CHARS) {
    add(findings, "SQL_INPUT_TOO_LARGE", "SQL input exceeded the guard scan limit");
    return { decision: "block", findings, reasons: ["sql_input_too_large"] };
  }
  const { statements } = tokenize(sql);
  if (statements.length > 1) add(findings, "SQL_STACKED_STATEMENTS", "Multiple SQL statements are not permitted");
  const ddl = ["drop", "truncate", "alter", "create", "grant", "revoke"];
  for (const statement of statements) {
    const lower = words(statement);
    const hasKeyword = (keyword: string): boolean => lower.includes(keyword) || commentObfuscatedKeyword(statement, keyword);
    if (ddl.some(hasKeyword)) add(findings, "SQL_DDL", "DDL and privilege changes are blocked");
    if (opts.mode === "read_only" && ["insert", "update", "delete", "merge", "replace", "upsert"].some(hasKeyword)) add(findings, "SQL_WRITE_READ_ONLY", "Write statements are blocked in read-only mode");
    for (let operationAt = 0; operationAt < lower.length; operationAt += 1) {
      if (lower[operationAt] !== "delete" && lower[operationAt] !== "update") continue;
      const depths = tokenDepths(statement);
      const operationDepth = depths[operationAt];
      const whereAt = lower.findIndex((word, index) => index > operationAt && word === "where" && depths[index] === operationDepth);
      const nextWrite = lower.findIndex((word, index) => index > operationAt && depths[index] === operationDepth && ["delete", "update", "insert", "merge"].includes(word));
      if (whereAt < 0 || (nextWrite >= 0 && nextWrite < whereAt)) add(findings, "SQL_UNBOUNDED_WRITE", "DELETE and UPDATE require a restrictive WHERE clause");
      else if (containsTautology(statement, whereAt)) add(findings, "SQL_TAUTOLOGICAL_WRITE", "DELETE and UPDATE tautologies are blocked");
    }
    for (const obfuscatedWrite of ["delete", "update"]) {
      if (lower.includes(obfuscatedWrite) || !commentObfuscatedKeyword(statement, obfuscatedWrite)) continue;
      const whereAt = lower.indexOf("where");
      if (whereAt < 0) add(findings, "SQL_UNBOUNDED_WRITE", "DELETE and UPDATE require a restrictive WHERE clause");
      else if (containsTautology(statement, whereAt)) add(findings, "SQL_TAUTOLOGICAL_WRITE", "DELETE and UPDATE tautologies are blocked");
    }
    const unsafe = ["pg_read_file", "pg_read_binary_file", "load_file", "xp_cmdshell", "load_extension"].some(hasKeyword)
      || (hasKeyword("copy") && hasKeyword("program"))
      || (hasKeyword("into") && (hasKeyword("outfile") || hasKeyword("dumpfile")))
      || (hasKeyword("attach") && hasKeyword("database"));
    if (unsafe) add(findings, "SQL_FILE_OS_ACCESS", "SQL file and operating-system access is blocked");
    // Time-delay and heavy functions are the classic blind-injection / denial-of-service probes.
    if (["pg_sleep", "sleep", "benchmark", "dbms_lock", "pg_terminate_backend", "pg_cancel_backend"].some(hasKeyword) || (hasKeyword("waitfor") && hasKeyword("delay"))) add(findings, "SQL_TIME_DELAY", "Time-delay or session-killing SQL functions require approval", "medium");
    if (catalogUsed(lower, statement) || ["information_schema", "pg_catalog", "sqlite_master", "sqlite_schema", "pg_shadow"].some(hasKeyword)) add(findings, "SQL_SYSTEM_CATALOG", "System catalog reads require approval", "medium");
    if (lower.includes("select") || commentObfuscatedKeyword(statement, "select")) {
      const tables = tableReferences(statement);
      const protectedTables = new Set((opts.protectedTables ?? []).map((name) => name.toLowerCase().split(".").at(-1) ?? name.toLowerCase()));
      const piiColumns = new Set((opts.piiColumns ?? []).map((name) => name.toLowerCase().split(".").at(-1) ?? name.toLowerCase()));
      const touchesProtected = [...tables].some((table) => protectedTables.has(table));
      const touchesPii = statement.some((token) => (token.kind === "word" || token.kind === "identifier") && piiColumns.has(token.value.toLowerCase()));
      if ((touchesProtected || touchesPii) && sensitiveReadNeedsApproval(statement, opts.maxRowsWithoutApproval)) add(findings, "SQL_SENSITIVE_READ", "Sensitive table reads require a row limit and explicit columns", "medium");
    }
  }
  if (findings.length > 0) {
    for (const finding of findings) reasons.push(finding.ruleId.toLowerCase());
    const decision = findings.some((finding) => finding.severity === "high" || finding.severity === "critical") ? "block" : "require_approval";
    return { decision, findings, reasons };
  }
  return { decision: "allow", findings, reasons };
}
