import { describe, expect, it } from "vitest";
import { MessageGuard } from "../src/index.js";

const message = (overrides: Partial<Parameters<MessageGuard["check"]>[0]> = {}) => ({
  sessionId: "s1", agentId: "a1", channel: "email" as const, to: ["ops@ecowell.in"], subject: "Status", body: "The deployment is ready.", ...overrides,
});

describe("email and messaging action guard", () => {
  it("allows a normal internal email to a known recipient and legitimate subdomains", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"], knownRecipientsByAgent: { a1: ["ops@ecowell.in", "team@mail.ecowell.in"] } });
    expect(guard.check(message()).decision).toBe("allow");
    expect(guard.check(message({ to: ["team@mail.ecowell.in"] })).decision).toBe("allow");
  });

  it("requires approval for external domains and unseen recipients", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"] });
    expect(guard.check(message({ to: ["new@ecowell.in"] })).findings.some((f) => f.ruleId === "MSG_NEW_RECIPIENT")).toBe(true);
    expect(guard.check(message({ to: ["ops@outside.example"] })).findings.some((f) => f.ruleId === "MSG_EXTERNAL_DOMAIN")).toBe(true);
  });

  it("blocks lookalike and homoglyph domains while allowing real subdomains", () => {
    const guard = new MessageGuard({ allowedDomains: ["gmail.com", "ecowell.in"], knownRecipientsByAgent: { a1: ["ops@ecowell.in"] } });
    expect(guard.check(message({ to: ["user@gmial.com"] })).findings.some((f) => f.ruleId === "MSG_LOOKALIKE_DOMAIN")).toBe(true);
    expect(guard.check(message({ to: ["user@ecowell-in.com"] })).findings.some((f) => f.ruleId === "MSG_LOOKALIKE_DOMAIN")).toBe(true);
    expect(guard.check(message({ to: ["user@gmаil.com"] })).findings.some((f) => f.ruleId === "MSG_LOOKALIKE_DOMAIN")).toBe(true);
    expect(guard.check(message({ to: ["ops@mail.ecowell.in"] })).decision).toBe("require_approval");
    expect(new MessageGuard({ allowedDomains: ["ecowell.in"], knownRecipientsByAgent: { a1: ["ops@mail.ecowell.in"] } }).check(message({ to: ["ops@mail.ecowell.in"] })).decision).toBe("allow");
  });

  it("requires approval for an external BCC", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"], knownRecipientsByAgent: { a1: ["ops@ecowell.in", "audit@outside.example"] } });
    expect(guard.check(message({ bcc: ["audit@outside.example"] })).findings.some((f) => f.ruleId === "MSG_EXTERNAL_BCC")).toBe(true);
  });

  it("blocks mass-send counts per message and over the sent window", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"], maxRecipientsPerMessage: 2, maxRecipientsPerWindow: 3, knownRecipientsByAgent: { a1: ["a@ecowell.in", "b@ecowell.in", "c@ecowell.in", "d@ecowell.in"] } });
    expect(guard.check(message({ to: ["a@ecowell.in", "b@ecowell.in", "c@ecowell.in"] })).findings.some((f) => f.ruleId === "MSG_MASS_SEND")).toBe(true);
    const windowGuard = new MessageGuard({ allowedDomains: ["ecowell.in"], maxRecipientsPerWindow: 2, knownRecipientsByAgent: { a1: ["a@ecowell.in", "b@ecowell.in", "c@ecowell.in"] } });
    windowGuard.recordSent(message({ to: ["a@ecowell.in", "b@ecowell.in"], ts: 1_000 }));
    expect(windowGuard.check(message({ to: ["c@ecowell.in"], ts: 2_000 })).findings.some((f) => f.ruleId === "MSG_MASS_SEND_WINDOW")).toBe(true);
  });

  it("requires approval for executable/archive and oversized attachments", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"], knownRecipientsByAgent: { a1: ["ops@ecowell.in"] }, maxAttachmentBytes: 10 });
    const result = guard.check(message({ attachments: [{ name: "invoice.exe", size: 2 }, { name: "report.pdf", size: 11 }, { name: "backup.zip", size: 3 }] }));
    expect(result.decision).toBe("require_approval");
    expect(result.findings.map((f) => f.ruleId)).toContain("MSG_ATTACHMENT_TYPE");
    expect(result.findings.map((f) => f.ruleId)).toContain("MSG_ATTACHMENT_SIZE");
  });

  it("blocks secrets and requires approval for PII without exposing values", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"], knownRecipientsByAgent: { a1: ["ops@ecowell.in"] } });
    const secret = "sk-abcdefghijklmnopqrstuvwxyz123456";
    const blocked = guard.check(message({ body: `Use this key ${secret}` }));
    expect(blocked.findings.some((f) => f.ruleId === "MSG_SECRET_CONTENT")).toBe(true);
    expect(JSON.stringify(blocked.findings)).not.toContain(secret);
    expect(guard.check(message({ body: "Contact a.person@example.test for the account" })).findings.some((f) => f.ruleId === "MSG_PII_CONTENT")).toBe(true);
  });

  it("requires approval for a forwarded chain introducing a new domain and bounds input", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"], knownRecipientsByAgent: { a1: ["ops@ecowell.in"] } });
    const result = guard.check(message({ body: "Begin forwarded message:\nFrom: vendor@new-partner.example\nPlease review" }));
    expect(result.findings.some((f) => f.ruleId === "MSG_FORWARD_NEW_DOMAIN")).toBe(true);
    expect(guard.check(message({ body: "x".repeat(200_001) })).decision).toBe("block");
  });

  it("records recipients only when the caller confirms delivery", () => {
    const guard = new MessageGuard({ allowedDomains: ["ecowell.in"] });
    const msg = message({ to: ["new@ecowell.in"] });
    expect(guard.check(msg).decision).toBe("require_approval");
    guard.recordSent(msg);
    expect(guard.check(msg).decision).toBe("allow");
  });
});
