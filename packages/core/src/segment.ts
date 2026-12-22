/** A contiguous piece of source text, with UTF-16 offsets into the original string. */
export interface Segment {
  index: number;
  start: number;
  end: number;
  text: string;
}

const SENTENCE_END = new Set([".", "!", "?", "\u0964", "\u0965", "\uFF0E", "\uFF01", "\uFF1F"]);

function isLineBreak(value: string | undefined): boolean {
  return value === "\n" || value === "\r" || value === "\u2028" || value === "\u2029";
}

function boundaries(text: string): number[] {
  const result = [0];
  let inTag = false;
  let quote: "'" | '"' | undefined;
  for (let index = 0; index < text.length; index += 1) {
    const current = text[index];
    if (current === undefined) continue;
    if (!inTag && current === "<" && /^[\/<!?A-Za-z]$/u.test(text[index + 1] ?? "")) {
      inTag = true;
      continue;
    }
    if (inTag) {
      if (quote !== undefined) {
        if (current === quote) quote = undefined;
      } else if (current === "'" || current === '"') {
        quote = current;
      } else if (current === ">") {
        inTag = false;
      }
      continue;
    }
    if (isLineBreak(current)) {
      const next = text[index + 1];
      if ((current === "\r" && next === "\n") || (current === "\n" && next === "\r")) index += 1;
      result.push(index + 1);
      continue;
    }
    if (!SENTENCE_END.has(current)) continue;
    const next = text[index + 1];
    if (next !== undefined && /\s/u.test(next) && !isLineBreak(next)) {
      let boundary = index + 1;
      while (boundary < text.length && /\s/u.test(text[boundary] ?? "") && !isLineBreak(text[boundary])) boundary += 1;
      result.push(boundary);
    }
  }
  if (result[result.length - 1] !== text.length) result.push(text.length);
  return result;
}

/**
 * Split line-first, then at sentence punctuation followed by whitespace. Boundaries retain all source
 * characters, so every segment maps exactly to the input. The scan and merge passes are linear.
 */
export function segmentText(text: string): Segment[] {
  if (text.length === 0) return [];
  const cuts = boundaries(text);
  const spans: Array<{ start: number; end: number }> = [];
  const available = cuts.length - 1;
  if (available <= 400) {
    for (let index = 0; index < available; index += 1) {
      const start = cuts[index];
      const end = cuts[index + 1];
      if (start !== undefined && end !== undefined && end > start) spans.push({ start, end });
    }
  } else {
    for (let index = 0; index < 399; index += 1) {
      const start = cuts[index];
      const end = cuts[index + 1];
      if (start !== undefined && end !== undefined && end > start) spans.push({ start, end });
    }
    const tailStart = cuts[399];
    if (tailStart !== undefined && tailStart < text.length) spans.push({ start: tailStart, end: text.length });
  }

  const merged: Array<{ start: number; end: number }> = [];
  for (const span of spans) {
    if (span.end - span.start < 3) {
      const previous = merged[merged.length - 1];
      if (previous !== undefined) previous.end = span.end;
      else merged.push({ ...span });
      continue;
    }
    merged.push(span);
  }

  return merged.map((span, index) => ({ index, start: span.start, end: span.end, text: text.slice(span.start, span.end) }));
}
