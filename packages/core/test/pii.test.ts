import { describe, expect, it } from "vitest";
import { findSecrets, redact } from "../src/index.js";

describe("PII and secret redaction", () => {
  it("redacts a Verhoeff-valid synthetic Aadhaar number", () => {
    const raw = "234567890124";
    const result = redact(`Aadhaar ${raw}`);
    expect(result.text).toBe("Aadhaar [REDACTED:AADHAAR]");
    expect(result.findings.some((item) => item.ruleId === "PII_AADHAAR")).toBe(true);
  });

  it("does not redact an Aadhaar candidate with an invalid checksum", () => {
    const raw = "234567890123";
    const result = redact(raw);
    expect(result.text).toBe(raw);
    expect(result.findings.some((item) => item.ruleId === "PII_AADHAAR")).toBe(false);
  });

  it("redacts a Luhn-valid test card", () => {
    expect(redact("4111111111111111").text).toBe("[REDACTED:PAYMENT_CARD]");
  });

  it("does not redact a card candidate with an invalid checksum", () => {
    const raw = "4111111111111112";
    expect(redact(raw).text).toBe(raw);
  });

  it.each([
    ["email", "hello a.person@example.test", "hello [REDACTED:EMAIL]"],
    ["Indian mobile", "call +91 9876543210", "call [REDACTED:INDIAN_MOBILE]"],
    ["PAN", "ABCDX1234Q", "[REDACTED:PAN]"],
  ])("redacts %s", (_label, raw, expected) => {
    expect(redact(raw).text).toBe(expected);
  });

  it.each([
    ["+91 spaced mobile", "+91 98765 43210"],
    ["+91 dashed mobile", "+91-98765-43210"],
    ["leading-zero spaced mobile", "098765 43210"],
  ])("redacts a formatted %s", (_label, raw) => {
    const result = redact(`Call ${raw} today`);
    expect(result.text).toBe("Call [REDACTED:INDIAN_MOBILE] today");
    expect(result.findings.some((item) => item.ruleId === "PII_INDIAN_MOBILE")).toBe(true);
  });

  it.each(["12345 67890", "555-123-4567", "Order 4567 123456"]) (
    "does not treat a non-mobile order or reference number as an Indian mobile: %s",
    (raw) => {
      expect(redact(raw).findings.some((item) => item.ruleId === "PII_INDIAN_MOBILE")).toBe(false);
    },
  );

  it("redacts each supported credential type without returning values in findings", () => {
    const secrets = [
      "sk-abcdefghijklmnopqrstuvwxyz123456",
      "sk-ant-abcdefghijklmnopqrstuvwxyz123456",
      "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
      "github_pat_abcdefghijklmnopqrstuvwxyz123456",
      "AKIA1234567890ABCDEF",
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature123456789",
      "-----BEGIN PRIVATE KEY-----\nABCDEF0123456789\n-----END PRIVATE KEY-----",
    ];
    for (const raw of secrets) {
      const result = redact(`value=${raw}`);
      expect(result.text).not.toContain(raw);
      expect(result.findings.some((item) => item.detector === "secret")).toBe(true);
      expect(JSON.stringify(result.findings)).not.toContain(raw);
    }
  });

  it("finds every credential rule with stable ids", () => {
    const text = [
      "sk-abcdefghijklmnopqrstuvwxyz123456", "sk-ant-abcdefghijklmnopqrstuvwxyz123456", "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
      "github_pat_abcdefghijklmnopqrstuvwxyz123456", "AKIA1234567890ABCDEF", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature123456789",
      "-----BEGIN PRIVATE KEY-----\nABCDEF0123456789\n-----END PRIVATE KEY-----",
    ].join(" ");
    const ids = findSecrets(text).map((item) => item.ruleId);
    expect(ids).toContain("SECRET_OPENAI_KEY");
    expect(ids).toContain("SECRET_ANTHROPIC_KEY");
    expect(ids).toContain("SECRET_GITHUB_TOKEN");
    expect(ids).toContain("SECRET_GITHUB_PAT");
    expect(ids).toContain("SECRET_AWS_ACCESS_KEY");
    expect(ids).toContain("SECRET_JWT");
    expect(ids).toContain("SECRET_PEM_PRIVATE_KEY");
  });

  it("keeps overlapping matches from corrupting output", () => {
    const result = redact("Contact a.person@example.test and use sk-abcdefghijklmnopqrstuvwxyz123456.");
    expect(result.text).toBe("Contact [REDACTED:EMAIL] and use [REDACTED:OPENAI_API_KEY].");
  });

  it("supports selecting PII categories while still redacting secrets", () => {
    const result = redact("a@example.test sk-abcdefghijklmnopqrstuvwxyz123456", { types: ["EMAIL"] });
    expect(result.text).toBe("[REDACTED:EMAIL] [REDACTED:OPENAI_API_KEY]");
  });

  it("does not expose raw data in PII finding messages", () => {
    const raw = "a.person@example.test";
    const result = redact(raw);
    expect(JSON.stringify(result.findings)).not.toContain(raw);
  });
});

describe("email at the end of a sentence (review fix)", () => {
  it.each([
    ["Please contact alice@example.com.", "Please contact [REDACTED:EMAIL]."],
    ["Mail bob@acme.co.in, then call.", "Mail [REDACTED:EMAIL], then call."],
    ["(carol@acmewater.example)", "([REDACTED:EMAIL])"],
  ])("redacts %s", (raw, expected) => {
    expect(redact(raw).text).toBe(expected);
  });
});
