import { describe, expect, it } from "vitest";
import { constantTimeStringEqual, createSessionValue, verifySessionValue } from "../src/lib/session";

describe("dashboard session helpers", () => {
  const secret = "test-secret-that-is-long-enough";

  it("signs and verifies a valid session", () => {
    const now = Date.UTC(2026, 11, 22, 12, 0, 0);
    const value = createSessionValue(secret, now);
    expect(verifySessionValue(value, secret, now)).toBe(true);
  });

  it("rejects tampered signatures and expiry values", () => {
    const now = Date.UTC(2026, 11, 22, 12, 0, 0);
    const value = createSessionValue(secret, now);
    expect(verifySessionValue(`${value}x`, secret, now)).toBe(false);
    expect(verifySessionValue(value, secret, now + 12 * 60 * 60 * 1000 + 1)).toBe(false);
  });

  it("compares strings with a fixed-time digest comparison helper", () => {
    expect(constantTimeStringEqual("dashboard-password", "dashboard-password")).toBe(true);
    expect(constantTimeStringEqual("dashboard-password", "different-password")).toBe(false);
    expect(constantTimeStringEqual("short", "shorter")).toBe(false);
  });
});
