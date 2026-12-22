export type ScanMode = 'regex' | 'cascade';

export interface RemovedSpan {
  start: number;
  end: number;
  ruleIds: string[];
}

export interface ScanFinding {
  ruleId: string;
  detector: string;
  severity: string;
  message: string;
}

export interface ScanLayer {
  name: string;
  verdict: 'allow' | 'review' | 'block' | 'error' | string;
  ms: number;
}

export interface ScanResult {
  decision: string;
  score: number;
  layers: ScanLayer[];
  findings: ScanFinding[];
  content: string;
  removedFields: string[];
  removedSpans?: RemovedSpan[];
  degraded: boolean;
  totalMs: number;
}

export interface BenchmarkRow {
  mode: string;
  split: string;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  fpr: number | null;
  asr: number | null;
  p95Ms: number | null;
}

export interface BenchmarkSummary {
  generatedAt?: string;
  dataset: { cases: number; attacks: number; benign: number };
  rows: BenchmarkRow[];
  notes?: string;
}

export interface PlaygroundConfig {
  turnstileSiteKey: string;
  turnstile: 'enabled' | 'disabled';
  maxChars: number;
  modes: ScanMode[];
}

export class ApiError extends Error {
  readonly status: number;
  readonly retryAfterSeconds?: number;

  constructor(message: string, status: number, retryAfterSeconds?: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export type Fetcher = typeof fetch;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function numberOr(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function stringOr(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function parseSpan(value: unknown): RemovedSpan | null {
  if (!isRecord(value)) return null;
  const start = numberOr(value.start, -1);
  const end = numberOr(value.end, -1);
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end <= start) return null;
  const ruleIds = Array.isArray(value.ruleIds)
    ? value.ruleIds.filter((id): id is string => typeof id === 'string')
    : [];
  return { start, end, ruleIds };
}

function parseFinding(value: unknown): ScanFinding | null {
  if (!isRecord(value) || typeof value.ruleId !== 'string') return null;
  return {
    ruleId: value.ruleId,
    detector: stringOr(value.detector, 'unknown'),
    severity: stringOr(value.severity, 'unknown'),
    message: stringOr(value.message),
  };
}

function parseLayer(value: unknown): ScanLayer | null {
  if (!isRecord(value) || typeof value.name !== 'string') return null;
  const verdict = stringOr(value.verdict, 'allow');
  return { name: value.name, verdict, ms: Math.max(0, numberOr(value.ms)) };
}

export function parseScanResponse(value: unknown): ScanResult {
  if (!isRecord(value) || typeof value.decision !== 'string') {
    throw new Error('The scan returned an unexpected response.');
  }
  const spans = Array.isArray(value.removedSpans)
    ? value.removedSpans.map(parseSpan).filter((span): span is RemovedSpan => span !== null)
    : undefined;
  const result: ScanResult = {
    decision: value.decision,
    score: Math.min(1, Math.max(0, numberOr(value.score))),
    layers: Array.isArray(value.layers)
      ? value.layers.map(parseLayer).filter((layer): layer is ScanLayer => layer !== null)
      : [],
    findings: Array.isArray(value.findings)
      ? value.findings.map(parseFinding).filter((finding): finding is ScanFinding => finding !== null)
      : [],
    content: stringOr(value.content),
    removedFields: Array.isArray(value.removedFields)
      ? value.removedFields.filter((field): field is string => typeof field === 'string')
      : [],
    degraded: value.degraded === true,
    totalMs: Math.max(0, numberOr(value.totalMs)),
  };
  if (spans !== undefined) result.removedSpans = spans;
  return result;
}

export function formatMetric(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '—' : value.toFixed(3);
}

export function parseBenchmark(value: unknown): BenchmarkSummary {
  if (!isRecord(value)) throw new Error('Benchmark data is unavailable.');
  const rawDataset = isRecord(value.dataset) ? value.dataset : {};
  const rows: BenchmarkRow[] = Array.isArray(value.rows)
    ? value.rows.flatMap((raw): BenchmarkRow[] => {
      if (!isRecord(raw) || typeof raw.mode !== 'string' || typeof raw.split !== 'string') return [];
      const nullable = (field: unknown): number | null => {
        if (field === null || field === undefined) return null;
        return typeof field === 'number' && Number.isFinite(field) ? field : null;
      };
      return [{
        mode: raw.mode,
        split: raw.split,
        precision: nullable(raw.precision),
        recall: nullable(raw.recall),
        f1: nullable(raw.f1),
        fpr: nullable(raw.fpr),
        asr: nullable(raw.asr),
        p95Ms: nullable(raw.p95Ms),
      }];
    })
    : [];
  return {
    ...(typeof value.generatedAt === 'string' ? { generatedAt: value.generatedAt } : {}),
    dataset: {
      cases: numberOr(rawDataset.cases),
      attacks: numberOr(rawDataset.attacks),
      benign: numberOr(rawDataset.benign),
    },
    rows,
    ...(typeof value.notes === 'string' ? { notes: value.notes } : {}),
  };
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json() as unknown;
  } catch {
    return null;
  }
}

function messageFrom(value: unknown, fallback: string): string {
  if (!isRecord(value) || !isRecord(value.error)) return fallback;
  return stringOr(value.error.message, fallback);
}

function retryAfter(response: Response, value: unknown): number | undefined {
  const header = response.headers.get('Retry-After');
  const headerSeconds = header === null ? undefined : Number(header);
  const bodySeconds = isRecord(value) ? numberOr(value.retryAfterSeconds, -1) : -1;
  const candidate = headerSeconds !== undefined && Number.isFinite(headerSeconds) && headerSeconds > 0
    ? headerSeconds
    : bodySeconds > 0 ? bodySeconds : undefined;
  return candidate === undefined ? undefined : Math.ceil(candidate);
}

export async function scanPlayground(
  text: string,
  mode: ScanMode,
  turnstileToken = '',
  fetcher: Fetcher = fetch,
): Promise<ScanResult> {
  const response = await fetcher('/api/playground/scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ text, mode, ...(turnstileToken ? { turnstileToken } : {}) }),
  });
  const payload = await readJson(response);
  if (!response.ok) {
    const retry = response.status === 429 ? retryAfter(response, payload) : undefined;
    const fallback = response.status === 429 ? 'The playground is rate limited.' : 'The scan could not be completed.';
    throw new ApiError(messageFrom(payload, fallback), response.status, retry);
  }
  return parseScanResponse(payload);
}

export async function loadBenchmark(fetcher: Fetcher = fetch): Promise<BenchmarkSummary> {
  const response = await fetcher('/api/benchmark', { headers: { accept: 'application/json' } });
  const payload = await readJson(response);
  if (!response.ok) throw new ApiError(messageFrom(payload, 'Benchmark data is unavailable.'), response.status);
  return parseBenchmark(payload);
}

export async function loadConfig(fetcher: Fetcher = fetch): Promise<PlaygroundConfig> {
  const response = await fetcher('/api/playground/config', { headers: { accept: 'application/json' } });
  const payload = await readJson(response);
  if (!response.ok || !isRecord(payload)) {
    throw new ApiError(messageFrom(payload, 'Playground settings could not be loaded.'), response.status);
  }
  return {
    turnstileSiteKey: stringOr(payload.turnstileSiteKey),
    turnstile: payload.turnstile === 'enabled' ? 'enabled' : 'disabled',
    maxChars: Math.max(1, Math.floor(numberOr(payload.maxChars, 4_000))),
    modes: ['regex', 'cascade'],
  };
}
