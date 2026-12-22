export type FetchImpl = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface PostJsonOptions {
  apiKey: string;
  timeoutMs: number;
  fetchImpl?: FetchImpl;
  maxRetries?: number;
  random?: () => number;
}

/** An HTTP failure with only the metadata callers need; provider bodies are never exposed. */
export class HttpError extends Error {
  readonly status: number;
  readonly mentionsResponseFormat: boolean;

  constructor(status: number, mentionsResponseFormat = false) {
    super(`HTTP request failed with status ${status}`);
    this.name = "HttpError";
    this.status = status;
    this.mentionsResponseFormat = mentionsResponseFormat;
  }
}

function retryAfterMs(response: Response): number | undefined {
  const value = response.headers.get("retry-after");
  if (value === null || value.trim() === "") return undefined;
  const seconds = Number(value.trim());
  if (!Number.isFinite(seconds) || seconds < 0) return undefined;
  return Math.min(seconds * 1000, 10_000);
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

/** POST JSON with bounded timeouts and retries. Error messages omit all request data. */
export async function postJson(
  url: string,
  body: unknown,
  options: PostJsonOptions,
): Promise<unknown> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const maxRetries = options.maxRetries ?? 2;
  const random = options.random ?? Math.random;
  if (!Number.isInteger(options.timeoutMs) || options.timeoutMs <= 0) {
    throw new RangeError("timeoutMs must be a positive integer");
  }
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new RangeError("maxRetries must be a non-negative integer");
  }

  let serialized: string;
  try {
    const value = JSON.stringify(body);
    if (value === undefined) throw new TypeError("not JSON");
    serialized = value;
  } catch {
    throw new TypeError("Request body must be JSON serializable");
  }

  for (let attempt = 0; ; attempt += 1) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), options.timeoutMs);
    let retryDelay: number | undefined;
    try {
      const response = await fetchImpl(url, {
        method: "POST",
        headers: {
          authorization: `Bearer ${options.apiKey}`,
          "content-type": "application/json",
        },
        body: serialized,
        signal: controller.signal,
      });

      if (!response.ok) {
        let mentionsResponseFormat = false;
        if (response.status === 400) {
          try {
            const errorText = (await response.text()).toLowerCase();
            mentionsResponseFormat = errorText.includes("response_format") || errorText.includes("json_schema");
          } catch {
            // Provider error bodies are optional and are deliberately not surfaced.
          }
        }
        if (isRetryableStatus(response.status) && attempt < maxRetries) {
          retryDelay = response.status === 429 ? retryAfterMs(response) : undefined;
          if (retryDelay === undefined) {
            const exponential = Math.min(250 * 2 ** attempt, 10_000);
            const sample = Math.min(1, Math.max(0, random()));
            retryDelay = Math.min(10_000, Math.floor(exponential * (0.5 + sample)));
          }
        } else {
          throw new HttpError(response.status, mentionsResponseFormat);
        }
      } else {
        try {
          return await response.json() as unknown;
        } catch {
          throw new Error("HTTP response was not valid JSON");
        }
      }
    } catch (error) {
      if (error instanceof HttpError) throw error;
      if (error instanceof Error && error.message === "HTTP response was not valid JSON") throw error;
      if (attempt >= maxRetries) throw new Error("HTTP request failed after retries");
      const exponential = Math.min(250 * 2 ** attempt, 10_000);
      const sample = Math.min(1, Math.max(0, random()));
      retryDelay = Math.min(10_000, Math.floor(exponential * (0.5 + sample)));
    } finally {
      clearTimeout(timeout);
    }
    await new Promise<void>((resolve) => setTimeout(resolve, retryDelay ?? 0));
  }
}
