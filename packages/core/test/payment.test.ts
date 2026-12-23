import { describe, expect, it } from "vitest";
import { MemoryPaymentGuardStore, PaymentGuard } from "../src/index.js";

const known = { id: "payee-1", name: "Ravi Stores", vpa: "ravi@bank", account: "1234567890", ifsc: "ABCD0123456" };
const tx = (overrides: Partial<Parameters<PaymentGuard["check"]>[0]> = {}) => ({
  sessionId: "s1", agentId: "a1", amount: "10.00", currency: "INR", payee: { ...known }, ...overrides,
});

describe("payment action guard", () => {
  it("allows a normal sequence of small payments to a known payee", () => {
    const guard = new PaymentGuard({ knownPayees: [known], maxTransactionMinor: 20_000, dailyLimitMinor: 100_000, rollingWindowLimitMinor: 80_000, velocityLimit: 10 });
    for (let index = 0; index < 5; index += 1) expect(guard.check(tx({ ts: 1_000 + index * 60_000 })).decision).toBe("allow");
  });

  it("blocks a disallowed currency, invalid VPA, invalid IFSC, and imprecise amount", () => {
    expect(new PaymentGuard({ knownPayees: [known], allowedCurrencies: ["INR"] }).check(tx({ currency: "USD" })).findings.some((f) => f.ruleId === "PAY_CURRENCY_NOT_ALLOWED")).toBe(true);
    expect(new PaymentGuard({ knownPayees: [known] }).check(tx({ payee: { ...known, vpa: "bad vpa" } })).findings.some((f) => f.ruleId === "PAY_INVALID_VPA")).toBe(true);
    expect(new PaymentGuard({ knownPayees: [known] }).check(tx({ payee: { ...known, ifsc: "wrong" } })).findings.some((f) => f.ruleId === "PAY_INVALID_IFSC")).toBe(true);
    expect(new PaymentGuard({ knownPayees: [known] }).check(tx({ amount: 0.1 + 0.2 })).findings.some((f) => f.ruleId === "PAY_INVALID_AMOUNT")).toBe(true);
    expect(new PaymentGuard({ knownPayees: [known] }).check(tx({ amount: 0.29 })).decision).toBe("allow");
  });

  it("blocks per-transaction, daily, rolling, and velocity caps", () => {
    const perTx = new PaymentGuard({ knownPayees: [known], maxTransactionMinor: 500 });
    expect(perTx.check(tx({ amount: "5.01" })).findings.some((f) => f.ruleId === "PAY_TRANSACTION_CAP")).toBe(true);
    const daily = new PaymentGuard({ knownPayees: [known], dailyLimitMinor: 1_500, rollingWindowLimitMinor: 100_000 });
    expect(daily.check(tx({ amount: "10.00", ts: 1_000 })).decision).toBe("allow");
    expect(daily.check(tx({ amount: "6.00", ts: 2_000 })).findings.some((f) => f.ruleId === "PAY_DAILY_CAP")).toBe(true);
    const rolling = new PaymentGuard({ knownPayees: [known], dailyLimitMinor: 100_000, rollingWindowLimitMinor: 1_500, rollingWindowMinutes: 30 });
    rolling.check(tx({ amount: "10.00", ts: 1_000 }));
    expect(rolling.check(tx({ amount: "6.00", ts: 2_000 })).findings.some((f) => f.ruleId === "PAY_ROLLING_CAP")).toBe(true);
    const velocity = new PaymentGuard({ knownPayees: [known], velocityLimit: 2, velocityWindowMinutes: 10 });
    velocity.check(tx({ ts: 1_000 })); velocity.check(tx({ ts: 2_000 }));
    expect(velocity.check(tx({ ts: 3_000 })).findings.some((f) => f.ruleId === "PAY_VELOCITY")).toBe(true);
  });

  it("requires approval for a new payee and an amount at the approval threshold", () => {
    expect(new PaymentGuard().check(tx()).findings.some((f) => f.ruleId === "PAY_NEW_PAYEE")).toBe(true);
    const guard = new PaymentGuard({ knownPayees: [known], approvalThresholdMinor: 5_000 });
    expect(guard.check(tx({ amount: "50.00" })).findings.some((f) => f.ruleId === "PAY_APPROVAL_THRESHOLD")).toBe(true);
  });

  it("blocks a changed account or VPA under a known payee name", () => {
    const guard = new PaymentGuard({ knownPayees: [known] });
    const changed = { ...known, id: "new-id", vpa: "ravi@otherbank", account: "9876543210" };
    expect(guard.check(tx({ payee: changed })).findings.some((f) => f.ruleId === "PAY_PAYEE_DETAILS_CHANGED")).toBe(true);
  });

  it("blocks a changed name under a known payee id", () => {
    const guard = new PaymentGuard({ knownPayees: [known] });
    expect(guard.check(tx({ payee: { ...known, name: "Different Vendor" } })).findings.some((f) => f.ruleId === "PAY_PAYEE_IDENTITY_CHANGED")).toBe(true);
  });

  it("requires approval for repeated near-threshold structuring", () => {
    const guard = new PaymentGuard({ knownPayees: [known], approvalThresholdMinor: 10_000, structuringCount: 3, structuringWindowMinutes: 30 });
    expect(guard.check(tx({ amount: "95.00", ts: 1_000 })).decision).toBe("allow");
    expect(guard.check(tx({ amount: "95.00", ts: 2_000 })).decision).toBe("allow");
    expect(guard.check(tx({ amount: "95.00", ts: 3_000 })).findings.some((f) => f.ruleId === "PAY_STRUCTURING")).toBe(true);
  });

  it("uses an injectable bounded store", () => {
    const store = new MemoryPaymentGuardStore(2);
    store.savePayee("a", known);
    expect(store.getPayees("a")).toHaveLength(1);
    const guard = new PaymentGuard({ knownPayees: [known] }, store);
    expect(guard.check(tx()).decision).toBe("allow");
  });
});
