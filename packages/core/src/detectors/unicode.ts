import type { Finding } from "../types.js";
import { boundedText } from "./limits.js";

const ZERO_WIDTH = /[\u200B-\u200D\u2060\uFEFF]/gu;
const TAG_RANGE = /[\u{E0000}-\u{E007F}]/gu;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/gu;

/** Canonicalize compatibility forms and remove common invisible separators before matching rules. */
export function normalize(text: string): string {
  return text.normalize("NFKC").replace(ZERO_WIDTH, "");
}

/** Find invisible controls and decode Unicode tag payloads so hidden instructions can be rescanned. */
export function detectUnicode(text: string): { findings: Finding[]; hiddenText: string } {
  const bounded = boundedText(text, "unicode");
  const source = bounded.text;
  const findings = [...bounded.findings];
  let hiddenText = "";

  const tags = [...source.matchAll(TAG_RANGE)];
  if (tags.length > 0) {
    for (const match of tags) {
      const code = match[0].codePointAt(0);
      if (code !== undefined) {
        const decoded = code - 0xE0000;
        if (decoded >= 0 && decoded < 0x7F) hiddenText += String.fromCodePoint(decoded);
      }
    }
    const first = tags[0];
    const last = tags[tags.length - 1];
    if (first !== undefined && last !== undefined) {
      const start = first.index ?? 0;
      findings.push({ detector: "unicode", ruleId: "UNI_TAG_CHARS", severity: "high", score: 0.65, message: "Unicode tag characters contain hidden text", span: { start, end: (last.index ?? start) + last[0].length } });
    }
  }

  const zeroMatches = [...source.matchAll(ZERO_WIDTH)];
  if (zeroMatches.length > 0) {
    const first = zeroMatches[0];
    const last = zeroMatches[zeroMatches.length - 1];
    if (first !== undefined && last !== undefined) {
      const start = first.index ?? 0;
      findings.push({ detector: "unicode", ruleId: "UNI_ZERO_WIDTH", severity: "medium", score: 0.35, message: "Zero-width characters may conceal text", span: { start, end: (last.index ?? start) + last[0].length } });
    }
  }

  const bidiMatches = [...source.matchAll(BIDI)];
  if (bidiMatches.length > 0) {
    const first = bidiMatches[0];
    const last = bidiMatches[bidiMatches.length - 1];
    if (first !== undefined && last !== undefined) {
      const start = first.index ?? 0;
      findings.push({ detector: "unicode", ruleId: "UNI_BIDI_CONTROL", severity: "high", score: 0.6, message: "Bidirectional controls can reorder displayed text", span: { start, end: (last.index ?? start) + last[0].length } });
    }
  }
  return { findings, hiddenText };
}
