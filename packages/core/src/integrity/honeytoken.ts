import { randomBytes, randomUUID } from "node:crypto";
import { Buffer } from "node:buffer";
import type { Finding } from "../types.js";
import { boundedText } from "../detectors/limits.js";

/** Supported fake credential families that can be planted as decoys. */
export type HoneytokenKind = "aws" | "github" | "stripe" | "database" | "email_password";

/** A planted credential value whose metadata explicitly marks it as a decoy. */
export interface Honeytoken {
  id: string;
  kind: HoneytokenKind;
  value: string;
  /** Distinctive random parts of the value (key id, secret, password); any one of them leaking triggers the trap. */
  markers: string[];
  metadata: { decoy: true; format: string };
}

/** A store that supplies planted honeytokens to the synchronous detector. */
export interface HoneytokenStore {
  list(): readonly Honeytoken[];
}

/** Details for unique honeytokens observed during one detection event. */
export type HoneytokenTrigger = Pick<Honeytoken, "id" | "kind">;

/** A simple injectable in-memory honeytoken store. */
export class MemoryHoneytokenStore implements HoneytokenStore {
  private readonly tokens = new Map<string, Honeytoken>();

  /** Seed or replace one decoy token. */
  add(token: Honeytoken): void {
    this.tokens.set(token.id, token);
  }

  /** Return a snapshot of the planted decoys. */
  list(): readonly Honeytoken[] {
    return [...this.tokens.values()];
  }
}

function secret(): string {
  return randomBytes(24).toString("hex");
}

function accessKey(): string {
  return `AKIA${randomBytes(8).toString("hex").toUpperCase()}`;
}

function email(): string {
  return `agent-${randomBytes(8).toString("hex")}@honey.invalid`;
}

function tokenFor(kind: HoneytokenKind): Honeytoken {
  let value: string;
  let format: string;
  let markers: string[];
  switch (kind) {
    case "aws": {
      const keyId = accessKey();
      const secretKey = Buffer.from(randomBytes(30)).toString("base64url");
      value = `AWS_ACCESS_KEY_ID=${keyId}\nAWS_SECRET_ACCESS_KEY=${secretKey}`;
      markers = [keyId, secretKey];
      format = "AWS access key pair; access key id is recognized by findSecrets";
      break;
    }
    case "github":
      value = `ghp_${secret()}`;
      markers = [value];
      format = "GitHub personal access token";
      break;
    case "stripe":
      value = `sk-${secret()}`;
      markers = [value];
      format = "Stripe-like secret key using the existing sk- secret recognizer";
      break;
    case "database": {
      const password = accessKey();
      value = `postgresql://decoy:${password}@db.honey.invalid:5432/decoy?sslmode=require`;
      markers = [password];
      format = "PostgreSQL URL with a scanner-recognized fake access key in the password";
      break;
    }
    case "email_password": {
      const address = email();
      const password = `sk-${secret()}`;
      value = `EMAIL=${address}\nPASSWORD=${password}`;
      markers = [address, password];
      format = "Fake email and password pair; password is recognized by findSecrets";
      break;
    }
  }
  return { id: randomUUID(), kind, value, markers, metadata: { decoy: true, format } };
}

/** Create one unique, fake decoy credential for each requested kind. */
export function createHoneytokens(kinds: readonly HoneytokenKind[]): Honeytoken[] {
  return kinds.map(tokenFor);
}

/** Detect planted decoys in tool arguments, requests, or model output and report each token once. */
export class HoneytokenRegistry {
  constructor(
    private readonly store: HoneytokenStore = new MemoryHoneytokenStore(),
    private readonly onTrigger?: (triggers: readonly HoneytokenTrigger[]) => void,
  ) {}

  /** Find planted token values and invoke the trigger callback once for this text event. */
  detect(text: string): Finding[] {
    const bounded = boundedText(text, "secret");
    // Search the raw text plus URL-decoded and JSON-unescaped views, so a decoy hidden in a query string or a JSON
    // string still matches. Markers are long random strings, so substring search has no realistic false positives.
    const views = new Set<string>([bounded.text]);
    try {
      views.add(decodeURIComponent(bounded.text));
    } catch {
      // keep the raw view only
    }
    views.add(bounded.text.replace(/\\(?:u([0-9a-fA-F]{4})|(.))/gu, (_m, hex: string | undefined, ch: string | undefined) => (hex ? String.fromCharCode(Number.parseInt(hex, 16)) : ch === "n" ? "\n" : ch === "t" ? "\t" : (ch ?? ""))));
    const findings = [...bounded.findings];
    const triggers: HoneytokenTrigger[] = [];
    for (const token of this.store.list().slice(0, 10_000)) {
      const markers = (token.markers?.length ? token.markers : [token.value]).filter((marker) => marker.length >= 12);
      if (!markers.some((marker) => [...views].some((view) => view.includes(marker)))) continue;
      triggers.push({ id: token.id, kind: token.kind });
      findings.push({ detector: "secret", ruleId: "HONEY_TRIGGERED", severity: "critical", score: 1, message: "A planted decoy credential appeared in outbound text" });
    }
    if (triggers.length > 0) this.onTrigger?.(triggers);
    return findings;
  }
}
