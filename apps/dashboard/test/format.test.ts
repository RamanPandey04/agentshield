import { describe, expect, it } from "vitest";
import { scaleBars } from "../src/lib/chart";
import { decisionLabel, formatLatency, relativeTime } from "../src/lib/format";

describe("format helpers", () => {
  it("formats relative time and latency", () => {
    const now = Date.UTC(2026, 11, 22, 12, 0, 0);
    expect(relativeTime(new Date(now + 60_000), now)).toBe("in 1 minute");
    expect(relativeTime(new Date(now - 90 * 60_000), now)).toBe("2 hours ago");
    expect(relativeTime(new Date(now - 3 * 24 * 60 * 60_000), now)).toBe("3 days ago");
    expect(relativeTime(new Date(now - 400 * 24 * 60 * 60_000), now)).toBe("last year");
    expect(relativeTime("not a date", now)).toBe("Unknown time");
    expect(formatLatency(12.36)).toBe("12.4 ms");
    expect(formatLatency(undefined)).toBe("—");
  });

  it("uses readable decision labels", () => {
    expect(decisionLabel("require_approval")).toBe("Needs approval");
    expect(decisionLabel("block")).toBe("Blocked");
  });
});

describe("bar chart scaling", () => {
  it("scales bars relative to the largest value and handles zero values", () => {
    expect(scaleBars([{ label: "A", value: 5 }, { label: "B", value: 10 }], 80)).toEqual([
      { label: "A", value: 5, width: 40 },
      { label: "B", value: 10, width: 80 },
    ]);
    expect(scaleBars([{ label: "none", value: 0 }])).toEqual([{ label: "none", value: 0, width: 0 }]);
  });
});
