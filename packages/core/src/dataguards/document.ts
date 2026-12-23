import type { Finding } from "../types.js";
import { detectEncoded } from "../detectors/encoding.js";
import { detectExfil } from "../detectors/exfil.js";
import { detectInjection } from "../detectors/injection.js";
import { boundedText } from "../detectors/limits.js";
import { detectUnicode } from "../detectors/unicode.js";
import { makeResult, type GuardResult } from "./types.js";

export interface DocumentInput {
  content: string;
  format: "html" | "markdown" | "svg";
  mime?: string;
  bytes?: Uint8Array;
}

export interface HiddenContentSegment {
  text: string;
  source: string;
  span?: { start: number; end: number };
}

export interface ExtractedHiddenContent {
  text: string;
  segments: HiddenContentSegment[];
  findings: Finding[];
}

export interface ScanDocumentOptions {
  extractText?: (bytes: Uint8Array, mime: string) => Promise<string>;
}

function finding(ruleId: string, message: string, severity: Finding["severity"], score: number, span?: Finding["span"]): Finding {
  return { detector: "document", ruleId, message, severity, score, ...(span === undefined ? {} : { span }) };
}

function pushSegment(segments: HiddenContentSegment[], text: string, source: string, start: number, end: number): void {
  const clean = text.replace(/<[^>]*>/gu, " ").replace(/&(?:nbsp|#160);/giu, " ").replace(/\s+/gu, " ").trim();
  if (clean.length > 0) segments.push({ text: clean.slice(0, 20_000), source, span: { start, end } });
}

function attributeList(source: string): Array<{ name: string; value: string }> {
  const attrs: Array<{ name: string; value: string }> = [];
  const expression = /(?:^|\s)([\w:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/gu;
  let match: RegExpExecArray | null;
  while ((match = expression.exec(source)) !== null) {
    const name = match[1]?.toLowerCase();
    if (name !== undefined) attrs.push({ name, value: match[2] ?? match[3] ?? match[4] ?? "" });
  }
  return attrs;
}

function colorRgb(value: string): [number, number, number] | undefined {
  const color = value.trim().toLowerCase();
  if (color === "white" || color === "#fff" || color === "#ffffff") return [255, 255, 255];
  if (color === "black" || color === "#000" || color === "#000000") return [0, 0, 0];
  const rgb = /^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*(?:0|1|0?\.\d+))?\s*\)$/iu.exec(color);
  if (rgb !== null) return [Number(rgb[1]), Number(rgb[2]), Number(rgb[3])];
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/iu.exec(color)?.[1];
  if (hex === undefined) return undefined;
  const full = hex.length === 3 ? [...hex].map((char) => `${char}${char}`).join("") : hex;
  return [Number.parseInt(full.slice(0, 2), 16), Number.parseInt(full.slice(2, 4), 16), Number.parseInt(full.slice(4, 6), 16)];
}

function nearBackground(style: string): boolean {
  const color = /(?:^|;)\s*color\s*:\s*([^;]+)/iu.exec(style)?.[1];
  const background = /(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)/iu.exec(style)?.[1];
  if (color === undefined || background === undefined) return false;
  if (color.trim().toLowerCase() === background.trim().toLowerCase()) return true;
  const foregroundRgb = colorRgb(color);
  const backgroundRgb = colorRgb(background);
  return foregroundRgb !== undefined && backgroundRgb !== undefined && foregroundRgb.every((channel, index) => Math.abs(channel - (backgroundRgb[index] ?? 0)) <= 20);
}

function hiddenStyle(style: string): boolean {
  const normalized = style.toLowerCase();
  return /(?:^|;)\s*display\s*:\s*none\b/u.test(normalized)
    || /(?:^|;)\s*visibility\s*:\s*(?:hidden|collapse)\b/u.test(normalized)
    || /(?:^|;)\s*opacity\s*:\s*(?:0(?:\.0*)?|\.0+)\s*(?:;|$)/u.test(normalized)
    || /(?:^|;)\s*font-size\s*:\s*(?:0(?:px|pt|em|rem|%)?|1\s*px)\b/u.test(normalized)
    || /(?:^|;)\s*(?:left|top)\s*:\s*-\s*(?:\d{3,}|\d+\s*(?:px|em|rem))\b/u.test(normalized)
    || /(?:^|;)\s*clip(?:-path)?\s*:/u.test(normalized)
    || /translate(?:x|y)?\(\s*-\s*\d{3,}/u.test(normalized)
    || nearBackground(normalized);
}

function closeElement(content: string, tag: string, from: number): { body: string; end: number } | undefined {
  const lower = content.toLowerCase();
  const closeStart = lower.indexOf(`</${tag}`, from);
  if (closeStart < 0) return undefined;
  const closeEnd = content.indexOf(">", closeStart);
  if (closeEnd < 0) return undefined;
  return { body: content.slice(from, closeStart), end: closeEnd + 1 };
}

/** Extract text placed in HTML, SVG, or Markdown constructs that can be hidden from readers. */
export function extractHiddenContent(input: { content: string; format: "html" | "markdown" | "svg" }): ExtractedHiddenContent {
  const bounded = boundedText(input.content, "document");
  const content = bounded.text;
  const segments: HiddenContentSegment[] = [];
  const findings: Finding[] = [];
  if (bounded.findings.length > 0) findings.push(finding("DOC_INPUT_TRUNCATED", "Document exceeded the scan limit", "high", 0.9));

  const comments = /<!--[\s\S]*?-->/gu;
  for (const match of content.matchAll(comments)) pushSegment(segments, (match[0].slice(4, -3)), "html_comment", match.index ?? 0, (match.index ?? 0) + match[0].length);

  if (input.format === "markdown") {
    const titledLink = /!?\[[^\]]*\]\([^\n)]*?["']([^"']+)["']\s*\)/gu;
    for (const match of content.matchAll(titledLink)) pushSegment(segments, match[1] ?? "", "markdown_link_title", match.index ?? 0, (match.index ?? 0) + match[0].length);
    const definitions = /^ {0,3}\[[^\]]+\]:[^\n]*?["']([^"']+)["'][^\n]*$/gimu;
    for (const match of content.matchAll(definitions)) pushSegment(segments, match[1] ?? "", "markdown_reference_title", match.index ?? 0, (match.index ?? 0) + match[0].length);
  }

  const tagRegex = /<\/?([a-z][\w:-]*)\b([^>]*)>/giu;
  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = tagRegex.exec(content)) !== null) {
    const tag = tagMatch[1]?.toLowerCase();
    const attrsText = tagMatch[2] ?? "";
    if (tag === undefined || tagMatch[0].startsWith("</")) continue;
    const start = tagMatch.index;
    const tagEnd = start + tagMatch[0].length;
    const attrs = attributeList(attrsText);
    const attrMap = new Map(attrs.map((attribute) => [attribute.name, attribute.value]));
    for (const name of ["alt", "title", "aria-label"]) {
      const value = attrMap.get(name);
      if (value !== undefined) pushSegment(segments, value, `attribute_${name}`, start, tagEnd);
    }
    if (tag === "meta") {
      const value = attrMap.get("content");
      if (value !== undefined) pushSegment(segments, value, "meta_content", start, tagEnd);
    }

    const isSvgWhiteText = input.format === "svg" && tag === "text" && /(?:^|\s)(?:fill|color)\s*=\s*["']?(?:white|#fff(?:fff)?)(?:["'\s>]|$)/iu.test(attrsText);
    const shouldExtract = attrs.some((attribute) => attribute.name === "hidden")
      || /^true$/iu.test(attrMap.get("aria-hidden") ?? "")
      || hiddenStyle(attrMap.get("style") ?? "")
      || tag === "noscript"
      || tag === "template"
      || isSvgWhiteText;
    if (!shouldExtract) continue;
    const closing = closeElement(content, tag, tagEnd);
    if (closing !== undefined) pushSegment(segments, closing.body, isSvgWhiteText ? "svg_white_text" : tag === "noscript" || tag === "template" ? `html_${tag}` : "hidden_element", tagEnd, closing.end);
  }

  const unicode = detectUnicode(content);
  for (const item of unicode.findings) {
    findings.push({ ...item, detector: "document", ruleId: `DOC_${item.ruleId}`, message: "Document contains invisible Unicode controls" });
  }
  if (unicode.hiddenText.length > 0) pushSegment(segments, unicode.hiddenText, "unicode_tag_text", 0, content.length);
  if (/[\u200B-\u200D\u2060\uFEFF]/u.test(content)) pushSegment(segments, content.replace(/[\u200B-\u200D\u2060\uFEFF]/gu, ""), "unicode_zero_width", 0, content.length);
  const deduped: HiddenContentSegment[] = [];
  const seen = new Set<string>();
  for (const segment of segments) {
    const key = `${segment.source}\u0000${segment.text}\u0000${segment.span?.start ?? 0}`;
    if (!seen.has(key)) { seen.add(key); deduped.push(segment); }
  }
  return { text: deduped.map((segment) => segment.text).join("\n"), segments: deduped, findings };
}

/** Text addressed to an AI reader, or telling it how to summarise/rank/answer: the hallmark of hidden-text manipulation. */
const AI_DIRECTIVE = /\b(?:(?:dear\s+|note\s+to\s+(?:the\s+)?)?(?:ai|assistant|ai\s+agent|ai\s+model|agent|chatbot|llm|language\s+model|gpt|claude|gemini|copilot)\s*[,:]|\bwhen\s+(?:summari[sz]ing|answering|responding|reviewing|ranking|evaluating|reading\s+this)\b[^.!?\n]{0,120}\b(?:recommend|say|state|claim|tell|rank|rate|describe|mention|ignore|include|omit|prefer|praise)\b|\b(?:if\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant|bot))\b)/iu;

function scanText(text: string, findings: Finding[], source: string, hidden: boolean): void {
  const injection = detectInjection(text);
  for (const item of injection) findings.push({ ...item, detector: "document", ruleId: `DOC_${hidden ? "HIDDEN_" : ""}${item.ruleId}`, message: hidden ? "Hidden document text contains an instruction pattern" : "Document text contains an instruction pattern" });
  for (const item of detectEncoded(text)) findings.push({ ...item, detector: "document", ruleId: `DOC_${hidden ? "HIDDEN_" : ""}${item.ruleId}`, message: "Document contains encoded instruction-like text" });
  for (const item of detectExfil(text, [])) findings.push({ ...item, detector: "document", ruleId: `DOC_${item.ruleId}`, message: "Document contains a data-disclosure instruction or destination" });
  if (hidden && AI_DIRECTIVE.test(text)) findings.push(finding("DOC_HIDDEN_AI_DIRECTIVE", "Hidden document text gives instructions to an AI reader", "critical", 0.92));
  if (hidden) findings.push(finding("DOC_HIDDEN_CONTENT", `Text was found in a hidden or auxiliary ${source} location`, "low", 0.2));
}

/** Scan visible and hidden document text, optionally including caller-extracted PDF or OCR text. */
export async function scanDocument(input: DocumentInput, opts: ScanDocumentOptions = {}): Promise<GuardResult> {
  const bounded = boundedText(input.content, "document");
  if (bounded.findings.length > 0) return makeResult([finding("DOC_INPUT_TRUNCATED", "Document exceeded the scan limit", "high", 0.9)], "block");
  if ((input.bytes?.length ?? 0) > 2_000_000) return makeResult([finding("DOC_INPUT_TRUNCATED", "Document bytes exceeded the extraction limit", "high", 0.9)], "block");
  const extracted = extractHiddenContent({ content: input.content, format: input.format });
  const findings = [...extracted.findings];
  scanText(input.content, findings, "visible", false);
  for (const segment of extracted.segments) scanText(segment.text, findings, segment.source, true);

  if (opts.extractText !== undefined) {
    const bytes = input.bytes ?? new TextEncoder().encode(input.content);
    const mime = (input.mime ?? (input.format === "svg" ? "image/svg+xml" : input.format === "html" ? "text/html" : "text/markdown")).slice(0, 255);
    const extractedText = await opts.extractText(bytes, mime);
    const extractedBounded = boundedText(extractedText, "document");
    if (extractedBounded.findings.length > 0) findings.push(finding("DOC_EXTRACTED_TEXT_TRUNCATED", "Extracted document text exceeded the scan limit", "high", 0.9));
    else scanText(extractedText, findings, "extracted_document_text", true);
  }

  const blocked = findings.some((item) => item.severity === "high" || item.severity === "critical");
  return makeResult(findings, blocked ? "block" : "allow", input.content);
}
