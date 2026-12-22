import { describe, expect, it, vi } from "vitest";
import { postJson } from "../src/http.js";

function okJson(value: unknown): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "content-type": "application/json" } });
}

describe("postJson", () => {
  it("aborts a request when its timeout expires", async () => {
    let aborted = false;
    const fetchImpl = (_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => {
        aborted = true;
        reject(new Error("aborted"));
      }, { once: true });
    });
    await expect(postJson("https://example.invalid", { text: "private" }, {
      apiKey: "secret-key", timeoutMs: 5, fetchImpl, maxRetries: 0,
    })).rejects.toThrow("HTTP request failed after retries");
    expect(aborted).toBe(true);
  });

  it("retries 429 and honours a zero Retry-After", async () => {
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      if (calls === 1) return new Response("busy", { status: 429, headers: { "retry-after": "0" } });
      return okJson({ ok: true });
    };
    await expect(postJson("https://example.invalid", {}, {
      apiKey: "key", timeoutMs: 1_000, fetchImpl, maxRetries: 1,
    })).resolves.toEqual({ ok: true });
    expect(calls).toBe(2);
  });

  it("caps Retry-After at ten seconds", async () => {
    vi.useFakeTimers();
    let calls = 0;
    try {
      const fetchImpl = async () => {
        calls += 1;
        return calls === 1
          ? new Response("busy", { status: 429, headers: { "retry-after": "60" } })
          : okJson({ ok: true });
      };
      const request = postJson("https://example.invalid", {}, { apiKey: "key", timeoutMs: 20_000, fetchImpl, maxRetries: 1 });
      await vi.advanceTimersByTimeAsync(9_999);
      expect(calls).toBe(1);
      await vi.advanceTimersByTimeAsync(1);
      await expect(request).resolves.toEqual({ ok: true });
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not retry 401 and keeps the key and request body out of the error", async () => {
    let calls = 0;
    const secret = "api-key-do-not-print";
    const privateBody = "customer-private-payload";
    const fetchImpl = async () => {
      calls += 1;
      return new Response(`${secret} ${privateBody}`, { status: 401 });
    };
    let message = "";
    try {
      await postJson("https://example.invalid", { text: privateBody }, {
        apiKey: secret, timeoutMs: 1_000, fetchImpl, maxRetries: 3,
      });
    } catch (error) {
      message = error instanceof Error ? error.message : String(error);
    }
    expect(calls).toBe(1);
    expect(message).toContain("401");
    expect(message).not.toContain(secret);
    expect(message).not.toContain(privateBody);
  });

  it("uses deterministic exponential backoff when random is injected", async () => {
    let calls = 0;
    const delays: unknown[] = [];
    const originalSetTimeout = globalThis.setTimeout;
    const spy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((handler: TimerHandler, timeout?: number, ...args: unknown[]) => {
      delays.push(timeout);
      return originalSetTimeout(handler, timeout, ...args);
    }) as typeof setTimeout);
    try {
      const fetchImpl = async () => {
        calls += 1;
        return calls === 1 ? new Response("server error", { status: 503 }) : okJson({ ok: true });
      };
      await expect(postJson("https://example.invalid", {}, {
        apiKey: "key", timeoutMs: 1_000, fetchImpl, maxRetries: 1, random: () => 0,
      })).resolves.toEqual({ ok: true });
      expect(delays).toContain(125);
      expect(calls).toBe(2);
    } finally {
      spy.mockRestore();
    }
  });

  it("retries network errors", async () => {
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      if (calls === 1) throw new Error("socket reset");
      return okJson({ ok: true });
    };
    await expect(postJson("https://example.invalid", {}, {
      apiKey: "key", timeoutMs: 1_000, fetchImpl, maxRetries: 1, random: () => 0,
    })).resolves.toEqual({ ok: true });
    expect(calls).toBe(2);
  });

  it("never retries client errors other than 429", async () => {
    for (const status of [400, 403, 404]) {
      let calls = 0;
      const fetchImpl = async () => {
        calls += 1;
        return new Response("client error", { status });
      };
      await expect(postJson("https://example.invalid", {}, {
        apiKey: "key", timeoutMs: 1_000, fetchImpl, maxRetries: 3,
      })).rejects.toThrow(`status ${status}`);
      expect(calls).toBe(1);
    }
  });
});
