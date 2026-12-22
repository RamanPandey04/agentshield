import type { RemovedSpan } from './api';

export interface TextSegment {
  kind: 'kept' | 'removed';
  text: string;
  ruleIds: string[];
}

interface NormalizedSpan {
  start: number;
  end: number;
  ruleIds: Set<string>;
}

export function segmentRemovedSpans(original: string, spans: readonly RemovedSpan[]): TextSegment[] {
  const normalized: NormalizedSpan[] = spans
    .map((span) => ({
      start: Math.max(0, Math.min(original.length, Math.trunc(span.start))),
      end: Math.max(0, Math.min(original.length, Math.trunc(span.end))),
      ruleIds: new Set(span.ruleIds.filter((id) => id.length > 0)),
    }))
    .filter((span) => span.end > span.start)
    .sort((left, right) => left.start - right.start || left.end - right.end);

  const merged: NormalizedSpan[] = [];
  for (const span of normalized) {
    const previous = merged.at(-1);
    if (previous !== undefined && span.start <= previous.end) {
      previous.end = Math.max(previous.end, span.end);
      for (const ruleId of span.ruleIds) previous.ruleIds.add(ruleId);
    } else {
      merged.push({ ...span, ruleIds: new Set(span.ruleIds) });
    }
  }

  const segments: TextSegment[] = [];
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      segments.push({ kind: 'kept', text: original.slice(cursor, span.start), ruleIds: [] });
    }
    segments.push({ kind: 'removed', text: original.slice(span.start, span.end), ruleIds: [...span.ruleIds] });
    cursor = span.end;
  }
  if (cursor < original.length) segments.push({ kind: 'kept', text: original.slice(cursor), ruleIds: [] });
  if (segments.length === 0 && original.length > 0) {
    return [{ kind: 'kept', text: original, ruleIds: [] }];
  }
  return segments;
}
