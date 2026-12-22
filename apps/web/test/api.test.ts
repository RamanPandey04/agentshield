import { describe, expect, it, vi } from 'vitest';
import { formatMetric, scanPlayground, type Fetcher } from '../src/api';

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
