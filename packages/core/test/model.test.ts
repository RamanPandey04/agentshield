import { readFileSync } from "node:fs";
import { Buffer } from "node:buffer";
import { describe, expect, it } from "vitest";
import { scanModelFile } from "../src/index.js";

// Generated with CPython's pickle/zipfile (see the commit that added this file); never unpickled here.
const fixtures = JSON.parse(readFileSync(new URL("./fixtures/model-pickles.json", import.meta.url), "utf8")) as Record<string, string>;
const bytes = (key: string): Uint8Array => Buffer.from(fixtures[key]!, "base64");

describe("model file scanner", () => {
  it("blocks pickles that import os.system or eval in every protocol", () => {
    for (const key of ["evil_p0", "evil_p2", "evil_p4", "evil_p5", "evil_eval_p4"]) {
      const result = scanModelFile("model.pkl", bytes(key));
      expect(result.decision, key).toBe("block");
      expect(result.findings[0]?.ruleId).toBe("MODEL_DANGEROUS_GLOBAL");
    }
  });
  it("blocks a PyTorch-style zip whose data.pkl runs a command", () => {
    const result = scanModelFile("pytorch_model.bin", bytes("evil_zip"));
    expect(result.format).toBe("pytorch-zip");
    expect(result.decision).toBe("block");
  });
  it("allows plain-data pickles, a benign PyTorch-style zip and safetensors", () => {
    expect(scanModelFile("state.pkl", bytes("benign_p2")).decision).toBe("allow");
    expect(scanModelFile("state.pkl", bytes("benign_p4")).decision).toBe("allow");
    expect(scanModelFile("model.pt", bytes("benign_zip")).decision).toBe("allow");
    expect(scanModelFile("model.safetensors", bytes("safetensors")).decision).toBe("allow");
  });
  it("handles real torch.save output: legacy multi-pickle and zip, benign and malicious", () => {
    expect(scanModelFile("legacy.pt", bytes("benign_legacy_torch")).decision).toBe("allow");
    expect(scanModelFile("full.pt", bytes("benign_torch_zip")).decision).toBe("allow");
    const evil = scanModelFile("evil.pt", bytes("evil_legacy_torch"));
    expect(evil.decision).toBe("block");
    expect(evil.globals.some((name) => /^(?:nt|posix)\.system$/u.test(name))).toBe(true);
  });

  it("does not crash on garbage", () => {
    expect(() => scanModelFile("x.pkl", new Uint8Array([0x80, 0x04, 0x8c, 0xff]))).not.toThrow();
  });
});
