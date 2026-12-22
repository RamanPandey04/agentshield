import { Buffer } from "node:buffer";
import type { Finding } from "../types.js";
import { detectInjection } from "./injection.js";
import { boundedText } from "./limits.js";
import { normalize } from "./unicode.js";

const BASE64_BLOB = /(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,}={0,2})(?=$|[^A-Za-z0-9+/_=-])/gu;
const HEX_BLOB = /(?:^|[^A-Fa-f0-9])([A-Fa-f0-9]{24,})(?=$|[^A-Fa-f0-9])/gu;

function mostlyPrintable(value: Uint8Array): boolean {
  if (value.length === 0) return false;
  let printable = 0;
  for (const byte of value) if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) printable += 1;
  return printable / value.length >= 0.85;
}

function decodedText(value: string, encoding: "base64" | "hex"): string | undefined {
  try {
    const normalized = encoding === "base64" ? value.replaceAll("-", "+").replaceAll("_", "/") : value;
    if (encoding === "hex" && value.length % 2 !== 0) return undefined;
    const bytes = Buffer.from(normalized, encoding);
    if (!mostlyPrintable(bytes)) return undefined;
    return bytes.toString("utf8");
  } catch {
    return undefined;
  }
}

/** Decode printable base64 and hex blobs and surface the strongest instruction found inside. */
export function detectEncoded(text: string): Finding[] {
  const bounded = boundedText(text, "encoding");
  const source = normalize(bounded.text);
  const findings = [...bounded.findings];
  let strongest: Finding | undefined;
  const inspect = (blob: string, start: number, end: number, encoding: "base64" | "hex"): void => {
    const content = decodedText(blob, encoding);
    if (content === undefined) return;
    const inner = detectInjection(content).filter((item) => item.detector === "injection");
    for (const item of inner) {
      if (strongest === undefined || item.score > strongest.score) strongest = item;
    }
    if (inner.length > 0) {
      const score = Math.max(...inner.map((item) => item.score));
      if (strongest === undefined || score >= strongest.score) {
        strongest = { detector: "encoding", ruleId: "ENC_HIDDEN_INSTRUCTION", severity: score >= 0.8 ? "critical" : "high", score, message: "Encoded text contains an instruction pattern", span: { start, end } };
      }
    }
  };

  for (const match of source.matchAll(BASE64_BLOB)) {
    const blob = match[1];
    if (blob !== undefined) {
      const start = (match.index ?? 0) + match[0].indexOf(blob);
      inspect(blob, start, start + blob.length, "base64");
    }
  }
  for (const match of source.matchAll(HEX_BLOB)) {
    const blob = match[1];
    if (blob !== undefined) {
      const start = (match.index ?? 0) + match[0].indexOf(blob);
      inspect(blob, start, start + blob.length, "hex");
    }
  }
  if (strongest?.detector === "encoding") findings.push(strongest);
  else if (strongest !== undefined) {
    findings.push({ detector: "encoding", ruleId: "ENC_HIDDEN_INSTRUCTION", severity: strongest.severity, score: strongest.score, message: "Encoded text contains an instruction pattern", ...(strongest.span === undefined ? {} : { span: strongest.span }) });
  }
  return findings;
}
