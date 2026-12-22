import { describe, expect, it } from "vitest";
import { segmentText } from "../src/segment.js";

describe("segmentText", () => {
  it("keeps exact source offsets and source slices", () => {
    const text = "First sentence. Second sentence!\r\nThird sentence?";
    const segments = segmentText(text);
    expect(segments.map((segment) => text.slice(segment.start, segment.end))).toEqual(segments.map((segment) => segment.text));
    expect(segments[0]?.text.trimEnd()).toBe("First sentence.");
    expect(segments.map((segment) => segment.text).join("")).toBe(text);
  });

  it("splits Devanagari danda and keeps markup inside its segment", () => {
    const text = "<p>पहला वाक्य। दूसरा वाक्य॥ अगला वाक्य।</p> <b>Next.</b>";
    const segments = segmentText(text);
    expect(segments.map((segment) => segment.text)).toEqual(["<p>पहला वाक्य। ", "दूसरा वाक्य॥ ", "अगला वाक्य।</p> <b>Next.</b>"]);
    const marked = segmentText('<p title="A. B">One. Two</p>');
    expect(marked[0]?.text).toContain('<p title="A. B">');
    const fullWidth = segmentText("One． Two！ Three？ Four");
    expect(fullWidth.map((segment) => segment.text.trim())).toEqual(["One．", "Two！", "Three？", "Four"]);
  });

  it("merges tiny non-leading segments into the previous segment", () => {
    const text = "First.\n\nSecond sentence.";
    const segments = segmentText(text);
    expect(segments.every((segment) => segment.text.length >= 3)).toBe(true);
    expect(segments[0]?.text).toBe("First.\n\n");
    expect(segments.map((segment) => segment.text).join("")).toBe(text);
    expect(segmentText("x\nLong sentence.")[0]?.text).toBe("x\n");
  });

  it("caps at 400 segments with one tail segment", () => {
    const text = `${"Useful sentence. ".repeat(500)}tail`;
    const segments = segmentText(text);
    expect(segments).toHaveLength(400);
    expect(segments[0]?.text.trimEnd()).toBe("Useful sentence.");
    expect(segments.slice(1, 399).every((segment) => segment.text.trim() === "Useful sentence.")).toBe(true);
    expect(segments[399]?.text).toContain("tail");
    expect(segments.map((segment) => segment.text).join("")).toBe(text);
  });

  it("segments a 200k character input in linear time", () => {
    const text = "Ordinary text. ".repeat(13_334);
    const started = performance.now();
    const segments = segmentText(text);
    expect(performance.now() - started).toBeLessThan(1_000);
    expect(segments.length).toBeLessThanOrEqual(400);
    expect(segments.map((segment) => segment.text).join("")).toBe(text);
  });
});
