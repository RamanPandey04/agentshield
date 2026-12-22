import { describe, expect, it, vi } from 'vitest';
import { formatMetric, parseLeaderboard, scanPlayground, type Fetcher, type LeaderboardRow } from '../src/api';
import { bestLeaderboardKeys, sortLeaderboardRows } from '../src/leaderboard';

const responseWith = (value: unknown, status = 200, headers: Record<string, string> = {}): Response => {
  const normalized = new Map(Object.entries(headers).map(([key, headerValue]) => [key.toLowerCase(), headerValue]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name: string) => normalized.get(name.toLowerCase()) ?? null } as Headers,
    json: async () => value,
  } as Response;
};
const fetchResponse = (response: Response): Fetcher => vi.fn(async () => response) as Fetcher;
const baseScan = {
  decision: 'redact', score: 0.45,
  layers: [{ name: 'heuristics', verdict: 'review', ms: 0.4 }],
  findings: [{ ruleId: 'PII_EMAIL', detector: 'pii', severity: 'medium', message: 'Email removed.' }],
  content: 'Email [REDACTED:EMAIL]', removedFields: [], degraded: false, totalMs: 0.6,
};

describe('benchmark formatting', () => {
  it('uses an em dash for values that are not reported', () => {
    expect(formatMetric(null)).toBe('—');
    expect(formatMetric(undefined)).toBe('—');
    expect(formatMetric(0.97)).toBe('0.970');
  });
});

describe('playground API client', () => {
  it('parses scan responses that include removed spans', async () => {
    const fetcher = fetchResponse(responseWith({ ...baseScan, removedSpans: [{ start: 6, end: 16, ruleIds: ['PII_EMAIL'] }] }));
    const result = await scanPlayground('Email user@example.com', 'regex', '', fetcher);
    expect(result.removedSpans).toEqual([{ start: 6, end: 16, ruleIds: ['PII_EMAIL'] }]);
    expect(result.findings[0]?.ruleId).toBe('PII_EMAIL');
  });

  it('parses older scan responses without removed spans', async () => {
    const result = await scanPlayground('safe', 'cascade', '', fetchResponse(responseWith(baseScan)));
    expect(result.content).toBe('Email [REDACTED:EMAIL]');
    expect(result.removedSpans).toBeUndefined();
  });

  it('maps a 429 response and Retry-After to a useful error', async () => {
    const fetcher = fetchResponse(responseWith({ error: { code: 'RATE_LIMITED', message: 'Playground rate limit exceeded' } }, 429, { 'Retry-After': '19' }));
    await expect(scanPlayground('hello', 'regex', '', fetcher)).rejects.toMatchObject({ status: 429, retryAfterSeconds: 19, message: 'Playground rate limit exceeded' });
  });
});

describe('leaderboard API parsing', () => {
  it('handles null metrics and missing sets without inventing values', () => {
    const summary = parseLeaderboard({ rows: [{ key: 'one', name: 'One', model: 'Model', sets: { freeform: { f1: null, recall: 0.5 } } }] });
    expect(summary.generatedAt).toBeNull();
    expect(summary.rows[0]?.sets.freeform).toMatchObject({ f1: null, recall: 0.5, fpr: null, n: null });
    expect(summary.rows[0]?.sets.deepset).toBeUndefined();
  });

  it('parses templated per-language values', () => {
    const summary = parseLeaderboard({ testSets: { freeform: { description: 'Free-form' } }, rows: [{ key: 'x', name: 'X', model: 'm', sets: { 'v2-by-lang': { en: { recall: 0.8, fpr: 0.1 } } } }] });
    const langs = summary.rows[0]?.sets['v2-by-lang'];
    expect(summary.testSets.freeform?.description).toBe('Free-form');
    expect(langs !== null && langs !== undefined && 'en' in langs ? langs.en?.recall : null).toBe(0.8);
  });
});

describe('leaderboard ordering helpers', () => {
  const rows = (values: Array<number | null>): LeaderboardRow[] => values.map((f1, index) => ({ key: `row-${index}`, name: `Row ${index}`, model: 'model', sets: { freeform: { precision: null, recall: null, f1, fpr: null, p95_ms: null, n: null } } }));

  it('sorts stably and keeps null metrics last in either direction', () => {
    const input = rows([0.4, null, 0.4, 0.8]);
    expect(sortLeaderboardRows(input, 'freeform-f1', 'descending').map((row) => row.key)).toEqual(['row-3', 'row-0', 'row-2', 'row-1']);
    expect(sortLeaderboardRows(input, 'freeform-f1', 'ascending').map((row) => row.key)).toEqual(['row-0', 'row-2', 'row-3', 'row-1']);
  });

  it('sorts detectors by name alphabetically and preserves input order for ties', () => {
    const input: LeaderboardRow[] = [
      { key: 'z', name: 'Zeta', model: 'model', sets: {} },
      { key: 'b1', name: 'Beta', model: 'model', sets: {} },
      { key: 'b2', name: 'Beta', model: 'model', sets: {} },
      { key: 'a', name: 'Alpha', model: 'model', sets: {} },
    ];
    expect(sortLeaderboardRows(input, 'name', 'ascending').map((row) => row.key)).toEqual(['a', 'b1', 'b2', 'z']);
    expect(sortLeaderboardRows(input, 'name', 'descending').map((row) => row.key)).toEqual(['z', 'b1', 'b2', 'a']);
  });

  it('returns all rows tied for the best non-null score', () => {
    expect(bestLeaderboardKeys(rows([0.4, null, 0.8, 0.8]), 'freeform-f1')).toEqual(new Set(['row-2', 'row-3']));
  });
});
