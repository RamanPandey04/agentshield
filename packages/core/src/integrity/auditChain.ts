import {
  createHash,
  createHmac,
  createPublicKey,
  generateKeyPairSync,
  sign as signBytes,
  timingSafeEqual,
  verify as verifySignature,
} from "node:crypto";

const GENESIS_HASH = "0".repeat(64);

/** An audit entry linking a canonical record to the preceding chain head. */
export interface AuditEntry<T = unknown> {
  sequence: number;
  timestamp: string;
  prevHash: string;
  record: T;
  hash: string;
}

/** A store for appending entries and reading the current head or full chain. */
export interface AuditStore {
  head(): Promise<AuditEntry | undefined>;
  append(entry: AuditEntry): Promise<void>;
  records(): Promise<readonly AuditEntry[]>;
}

/** Exportable signed chain head for anchoring outside the audit store. */
export interface AuditCheckpoint {
  sequence: number;
  hash: string;
  timestamp: string;
  algorithm: "hmac-sha256" | "ed25519";
  signature: string;
  publicKey?: string;
}

/** Verification result containing the index of the first invalid or missing link. */
export interface AuditVerification {
  valid: boolean;
  firstBrokenIndex?: number;
  reason?: "sequence" | "previous_hash" | "hash" | "checkpoint";
}

/** Canonicalize JSON values with sorted object keys and reject undefined or non-JSON values. */
export function canonicalJSON(value: unknown): string {
  const ancestors = new Set<object>();
  const encode = (item: unknown): string => {
    if (item === null) return "null";
    if (typeof item === "string" || typeof item === "boolean") return JSON.stringify(item);
    if (typeof item === "number") {
      if (!Number.isFinite(item)) throw new TypeError("Audit records require finite JSON numbers");
      return JSON.stringify(item);
    }
    if (typeof item !== "object" || item === undefined) throw new TypeError("Audit records must contain only JSON values; undefined is not allowed");
    if (ancestors.has(item)) throw new TypeError("Audit records cannot contain cycles");
    ancestors.add(item);
    try {
      if (Array.isArray(item)) {
        const values: string[] = [];
        for (let index = 0; index < item.length; index += 1) values.push(encode(item[index]));
        return `[${values.join(",")}]`;
      }
      const prototype = Object.getPrototypeOf(item) as object | null;
      if (prototype !== Object.prototype && prototype !== null) throw new TypeError("Audit records must use plain JSON objects");
      if (Object.getOwnPropertySymbols(item).length > 0) throw new TypeError("Audit records cannot contain symbol keys");
      const keys = Object.keys(item).sort();
      const fields: string[] = [];
      for (const key of keys) {
        const descriptor = Object.getOwnPropertyDescriptor(item, key);
        if (descriptor === undefined || !("value" in descriptor)) throw new TypeError("Audit records cannot contain accessors");
        fields.push(`${JSON.stringify(key)}:${encode(descriptor.value)}`);
      }
      return `{${fields.join(",")}}`;
    } finally {
      ancestors.delete(item);
    }
  };
  return encode(value);
}

function keyBytes(key: string | Uint8Array): Uint8Array {
  return typeof key === "string" ? Buffer.from(key, "utf8") : key;
}

function digest(previousHash: string, payload: unknown, key?: string | Uint8Array): string {
  const input = `${previousHash}${canonicalJSON(payload)}`;
  return key === undefined
    ? createHash("sha256").update(input, "utf8").digest("hex")
    : createHmac("sha256", keyBytes(key)).update(input, "utf8").digest("hex");
}

function signedHeadPayload(checkpoint: Pick<AuditCheckpoint, "sequence" | "hash" | "timestamp" | "algorithm">): string {
  return canonicalJSON({ sequence: checkpoint.sequence, hash: checkpoint.hash, timestamp: checkpoint.timestamp, algorithm: checkpoint.algorithm });
}

/** Verify an HMAC or Ed25519 audit checkpoint signature. */
export function verifyCheckpoint(checkpoint: AuditCheckpoint, opts?: { key?: string | Uint8Array }): boolean {
  try {
    const payload = signedHeadPayload(checkpoint);
    const signature = Buffer.from(checkpoint.signature, "base64url");
    if (checkpoint.algorithm === "hmac-sha256") {
      if (opts?.key === undefined) return false;
      const expected = createHmac("sha256", keyBytes(opts.key)).update(payload, "utf8").digest();
      return signature.length === expected.length && timingSafeEqual(signature, expected);
    }
    if (checkpoint.publicKey === undefined) return false;
    return verifySignature(null, Buffer.from(payload, "utf8"), createPublicKey(checkpoint.publicKey), signature);
  } catch {
    return false;
  }
}

/** Verify entry order, previous links, content hashes, and an optional externally stored checkpoint. */
export function verifyChain(records: readonly AuditEntry[], opts?: { key?: string | Uint8Array; expectedCheckpoint?: Pick<AuditCheckpoint, "sequence" | "hash"> }): AuditVerification {
  let previousHash = GENESIS_HASH;
  for (let index = 0; index < records.length; index += 1) {
    const entry = records[index];
    if (entry === undefined || entry.sequence !== index + 1) return { valid: false, firstBrokenIndex: index, reason: "sequence" };
    if (entry.prevHash !== previousHash) return { valid: false, firstBrokenIndex: index, reason: "previous_hash" };
    try {
      const expected = digest(entry.prevHash, { sequence: entry.sequence, timestamp: entry.timestamp, record: entry.record }, opts?.key);
      if (entry.hash !== expected) return { valid: false, firstBrokenIndex: index, reason: "hash" };
    } catch {
      return { valid: false, firstBrokenIndex: index, reason: "hash" };
    }
    previousHash = entry.hash;
  }
  const checkpoint = opts?.expectedCheckpoint;
  if (checkpoint !== undefined && (checkpoint.sequence !== records.length || checkpoint.hash !== previousHash)) {
    const index = checkpoint.sequence > records.length ? records.length : Math.max(0, records.length - 1);
    return { valid: false, firstBrokenIndex: index, reason: "checkpoint" };
  }
  return { valid: true };
}

/** An in-memory append-only audit store. */
export class MemoryAuditStore implements AuditStore {
  private readonly entries: AuditEntry[] = [];

  /** Return the current chain head. */
  async head(): Promise<AuditEntry | undefined> {
    return this.entries[this.entries.length - 1];
  }

  /** Append one immutable chain entry. */
  async append(entry: AuditEntry): Promise<void> {
    this.entries.push(entry);
  }

  /** Return a snapshot of the chain records. */
  async records(): Promise<readonly AuditEntry[]> {
    return [...this.entries];
  }
}

/** Append and verify a sequential hash chain with optional HMAC-keyed record hashes. */
export class AuditChain {
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(
    private readonly store: AuditStore = new MemoryAuditStore(),
    private readonly opts: { key?: string | Uint8Array; now?: () => number } = {},
  ) {}

  /** Append one canonical record and return its sequence, timestamp, previous hash, and hash. */
  async append<T>(record: T): Promise<AuditEntry<T>> {
    let result: AuditEntry<T> | undefined;
    const write = this.writeQueue.then(async () => {
      const previous = await this.store.head();
      const sequence = (previous?.sequence ?? 0) + 1;
      const timestamp = new Date((this.opts.now ?? Date.now)()).toISOString();
      const prevHash = previous?.hash ?? GENESIS_HASH;
      const payload = { sequence, timestamp, record };
      const entry: AuditEntry<T> = { sequence, timestamp, prevHash, record, hash: digest(prevHash, payload, this.opts.key) };
      await this.store.append(entry);
      result = entry;
    });
    this.writeQueue = write.then(() => undefined, () => undefined);
    await write;
    if (result === undefined) throw new Error("Audit append did not produce a record");
    return result;
  }

  /** Sign the current chain head for export to an external checkpoint store. */
  async checkpoint(): Promise<AuditCheckpoint> {
    const head = await this.store.head();
    const checkpoint = {
      sequence: head?.sequence ?? 0,
      hash: head?.hash ?? GENESIS_HASH,
      timestamp: head?.timestamp ?? new Date((this.opts.now ?? Date.now)()).toISOString(),
      algorithm: this.opts.key === undefined ? "ed25519" as const : "hmac-sha256" as const,
    };
    const payload = signedHeadPayload(checkpoint);
    if (this.opts.key !== undefined) {
      return { ...checkpoint, signature: createHmac("sha256", keyBytes(this.opts.key)).update(payload, "utf8").digest("base64url") };
    }
    const pair = generateKeyPairSync("ed25519");
    return {
      ...checkpoint,
      signature: signBytes(null, Buffer.from(payload, "utf8"), pair.privateKey).toString("base64url"),
      publicKey: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    };
  }

  /** Return a snapshot of stored entries for export or verification. */
  async records(): Promise<readonly AuditEntry[]> {
    return this.store.records();
  }
}
