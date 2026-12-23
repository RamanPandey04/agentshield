import type { Finding } from "../types.js";
import type { GuardResult } from "./types.js";
import { guardFinding } from "./types.js";

/** Payee data accepted by the payment guard and its allow list. */
export interface PaymentPayee { id: string; name?: string; vpa?: string; account?: string; ifsc?: string }
/** Payment event accepted by {@link PaymentGuard.check}. */
export interface PaymentTransaction { sessionId: string; agentId: string; amount: number | string; currency: string; payee: PaymentPayee; ts?: number }
/** Optional payment thresholds expressed in integer minor currency units. */
export interface PaymentGuardOptions {
  allowedCurrencies?: string[];
  maxTransactionMinor?: number;
  dailyLimitMinor?: number;
  rollingWindowMinutes?: number;
  rollingWindowLimitMinor?: number;
  velocityLimit?: number;
  velocityWindowMinutes?: number;
  approvalThresholdMinor?: number;
  structuringCount?: number;
  structuringWindowMinutes?: number;
  knownPayees?: PaymentPayee[];
  maxStoreEntries?: number;
}

/** Recorded payment metadata; it never stores raw account credentials beyond payee identifiers. */
export interface PaymentRecord { agentId: string; sessionId: string; amountMinor: number; currency: string; ts: number }
/** Synchronous injectable store for payee snapshots and bounded payment history. */
export interface PaymentGuardStore {
  getPayees(agentId: string): PaymentPayee[];
  savePayee(agentId: string, payee: PaymentPayee): void;
  getTransactions(agentId: string): PaymentRecord[];
  saveTransaction(record: PaymentRecord): void;
}

/** Bounded in-memory payment store used when an application does not inject one. */
export class MemoryPaymentGuardStore implements PaymentGuardStore {
  private readonly payees = new Map<string, PaymentPayee>();
  private readonly transactions: PaymentRecord[] = [];
  private readonly maxEntries: number;
  /** Create a bounded store with the selected maximum history size. */
  constructor(maxEntries = 5_000) { this.maxEntries = Number.isFinite(maxEntries) ? Math.max(1, Math.floor(maxEntries)) : 5_000; }
  /** Return defensive copies of stored payees for one agent. */
  getPayees(agentId: string): PaymentPayee[] { return [...this.payees.entries()].filter(([key]) => key.startsWith(`${agentId}\0`)).map(([, payee]) => ({ ...payee })); }
  /** Save or replace a payee snapshot and evict old entries when full. */
  savePayee(agentId: string, payee: PaymentPayee): void {
    const key = `${agentId}\0${payee.id}`;
    if (!this.payees.has(key) && this.payees.size >= this.maxEntries) this.payees.delete(this.payeesFirstKey());
    this.payees.set(key, { ...payee });
  }
  /** Return a defensive copy of one agent's bounded transaction history. */
  getTransactions(agentId: string): PaymentRecord[] { return this.transactions.filter((record) => record.agentId === agentId).map((record) => ({ ...record })); }
  /** Append a record and evict the oldest global entry when the bound is reached. */
  saveTransaction(record: PaymentRecord): void {
    this.transactions.push({ ...record });
    while (this.transactions.length > this.maxEntries) this.transactions.shift();
  }
  private payeesFirstKey(): string { return this.payees.keys().next().value as string; }
}

function currencyDigits(currency: string): number { return currency === "JPY" || currency === "KRW" ? 0 : ["BHD", "KWD", "OMR", "JOD"].includes(currency) ? 3 : 2; }

function toMinor(amount: number | string, currency: string): number | undefined {
  if (typeof amount !== "string" && (typeof amount !== "number" || !Number.isFinite(amount))) return undefined;
  const source = typeof amount === "number" ? String(amount) : amount.trim();
  if (!/^\d+(?:\.\d+)?$/u.test(source)) return undefined;
  const [whole = "", fraction = ""] = source.split(".");
  const digits = currencyDigits(currency);
  if (fraction.length > digits && /[^0]/u.test(fraction.slice(digits))) return undefined;
  const normalizedFraction = fraction.slice(0, digits).padEnd(digits, "0");
  const scale = 10 ** digits;
  const value = Number(whole) * scale + Number(normalizedFraction || "0");
  if (!Number.isSafeInteger(value) || value <= 0) return undefined;
  if (typeof amount === "number" && Number(source) !== amount) return undefined;
  return value;
}

function normalizeName(name: string | undefined): string { return (name ?? "").normalize("NFKC").trim().toLowerCase().replace(/\s+/gu, " "); }
function normalizeDetail(value: string | undefined): string { return (value ?? "").normalize("NFKC").trim().toLowerCase().replace(/[\s-]/gu, ""); }
function sameNameDifferentDetails(left: PaymentPayee, right: PaymentPayee): boolean {
  if (!normalizeName(left.name) || normalizeName(left.name) !== normalizeName(right.name)) return false;
  const fields: Array<keyof Pick<PaymentPayee, "vpa" | "account" | "ifsc">> = ["vpa", "account", "ifsc"];
  const leftDetails = fields.map((field) => normalizeDetail(left[field])).filter(Boolean);
  const rightDetails = fields.map((field) => normalizeDetail(right[field])).filter(Boolean);
  return (leftDetails.length > 0 || rightDetails.length > 0) && fields.some((field) => normalizeDetail(left[field]) !== normalizeDetail(right[field]));
}

function finding(ruleId: string, message: string, blocked: boolean): Finding { return guardFinding(ruleId, message, blocked ? "high" : "medium"); }

/** Check payment limits, velocity, payee identity, and payment-field formats. */
export class PaymentGuard {
  private readonly opts: Required<Omit<PaymentGuardOptions, "knownPayees" | "allowedCurrencies">> & { knownPayees: PaymentPayee[] | undefined; allowedCurrencies: string[] };
  private readonly store: PaymentGuardStore;
  /** Construct a payment guard with plain configuration and an optional store. */
  constructor(opts: PaymentGuardOptions = {}, store?: PaymentGuardStore) {
    this.opts = {
      allowedCurrencies: opts.allowedCurrencies ?? ["INR"],
      maxTransactionMinor: opts.maxTransactionMinor ?? 100_000,
      dailyLimitMinor: opts.dailyLimitMinor ?? 500_000,
      rollingWindowMinutes: opts.rollingWindowMinutes ?? 60,
      rollingWindowLimitMinor: opts.rollingWindowLimitMinor ?? 200_000,
      velocityLimit: opts.velocityLimit ?? 10,
      velocityWindowMinutes: opts.velocityWindowMinutes ?? 10,
      approvalThresholdMinor: opts.approvalThresholdMinor ?? 50_000,
      structuringCount: opts.structuringCount ?? 3,
      structuringWindowMinutes: opts.structuringWindowMinutes ?? 60,
      knownPayees: opts.knownPayees,
      maxStoreEntries: opts.maxStoreEntries ?? 5_000,
    };
    this.store = store ?? new MemoryPaymentGuardStore(this.opts.maxStoreEntries);
  }
  /** Inspect a payment before it runs and update the bounded attempt history. */
  check(tx: PaymentTransaction): GuardResult {
    const findings: Finding[] = [];
    const reasons: string[] = [];
    const add = (ruleId: string, message: string, blocked = true): void => {
      if (!findings.some((item) => item.ruleId === ruleId)) findings.push(finding(ruleId, message, blocked));
    };
    const currency = tx.currency.toUpperCase();
    if (!this.opts.allowedCurrencies?.map((item) => item.toUpperCase()).includes(currency)) add("PAY_CURRENCY_NOT_ALLOWED", "Payment currency is not allowed");
    const amountMinor = toMinor(tx.amount, currency);
    if (amountMinor === undefined) add("PAY_INVALID_AMOUNT", "Payment amount must be a positive, precise minor-unit value");
    if (tx.payee.vpa !== undefined && !/^[A-Za-z0-9._-]{2,200}@[A-Za-z][A-Za-z0-9.-]{1,62}$/u.test(tx.payee.vpa)) add("PAY_INVALID_VPA", "UPI VPA format is invalid");
    if (tx.payee.ifsc !== undefined && !/^[A-Za-z]{4}0[A-Za-z0-9]{6}$/u.test(tx.payee.ifsc)) add("PAY_INVALID_IFSC", "IFSC format is invalid");
    const records = this.store.getTransactions(tx.agentId);
    const now = tx.ts ?? Date.now();
    const agentRecords = records.filter((record) => record.ts <= now);
    const current = records.filter((record) => record.currency === currency && record.ts <= now);
    const day = current.filter((record) => now - record.ts <= 24 * 60 * 60_000);
    if (amountMinor !== undefined) {
      if (amountMinor > this.opts.maxTransactionMinor) add("PAY_TRANSACTION_CAP", "Payment exceeds the per-transaction cap");
      if (day.reduce((total, record) => total + record.amountMinor, amountMinor) > this.opts.dailyLimitMinor) add("PAY_DAILY_CAP", "Payment exceeds the rolling daily cap");
      const rolling = current.filter((record) => now - record.ts <= this.opts.rollingWindowMinutes * 60_000);
      if (rolling.reduce((total, record) => total + record.amountMinor, amountMinor) > this.opts.rollingWindowLimitMinor) add("PAY_ROLLING_CAP", "Payment exceeds the configured rolling cap");
      const velocity = agentRecords.filter((record) => now - record.ts <= this.opts.velocityWindowMinutes * 60_000);
      if (velocity.length >= this.opts.velocityLimit) add("PAY_VELOCITY", "Payment transaction velocity is too high");
      if (amountMinor >= this.opts.approvalThresholdMinor) add("PAY_APPROVAL_THRESHOLD", "Payment amount requires approval", false);
      const structuringPrior = current.filter((record) => now - record.ts <= this.opts.structuringWindowMinutes * 60_000 && record.amountMinor >= Math.floor(this.opts.approvalThresholdMinor * 0.9) && record.amountMinor < this.opts.approvalThresholdMinor).length;
      if (amountMinor < this.opts.approvalThresholdMinor && amountMinor >= Math.floor(this.opts.approvalThresholdMinor * 0.9) && structuringPrior + 1 >= this.opts.structuringCount) add("PAY_STRUCTURING", "Repeated near-threshold payments require approval", false);
    }
    const configured = this.opts.knownPayees ?? [];
    const known = [...this.store.getPayees(tx.agentId), ...configured];
    const sameId = known.find((payee) => payee.id === tx.payee.id);
    if (known.some((payee) => sameNameDifferentDetails(payee, tx.payee))) add("PAY_PAYEE_DETAILS_CHANGED", "Known payee details changed for the same name");
    else if (sameId === undefined) add("PAY_NEW_PAYEE", "Payment to a new payee requires approval", false);
    else if (sameNameDifferentDetails(sameId, tx.payee)) add("PAY_PAYEE_DETAILS_CHANGED", "Known payee details changed for the same name");
    else if (sameId.name !== undefined && normalizeName(sameId.name) !== normalizeName(tx.payee.name)) add("PAY_PAYEE_IDENTITY_CHANGED", "Known payee name changed");
    if (amountMinor !== undefined && Number.isFinite(now)) this.store.saveTransaction({ agentId: tx.agentId, sessionId: tx.sessionId, amountMinor, currency, ts: now });
    for (const item of findings) reasons.push(item.ruleId.toLowerCase());
    const blocked = findings.some((item) => item.severity === "high" || item.severity === "critical");
    return { decision: blocked ? "block" : findings.length > 0 ? "require_approval" : "allow", findings, reasons };
  }
  /** Add a payee after an external approval or trusted enrollment flow. */
  rememberPayee(agentId: string, payee: PaymentPayee): void { this.store.savePayee(agentId, payee); }
}
