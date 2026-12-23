import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Finding } from "../types.js";
import { detectEncoded } from "../detectors/encoding.js";
import { detectExfil } from "../detectors/exfil.js";
import { detectInjection } from "../detectors/injection.js";
import { boundedText } from "../detectors/limits.js";
import { detectUnicode } from "../detectors/unicode.js";
import { makeResult, type GuardResult } from "./types.js";

export interface AgentMessage {
  from: string;
  to: string;
  body: string;
  nonce?: string;
  ts?: number;
}

export interface SignedAgentMessage {
  from: string;
  to: string;
  body: string;
  nonce: string;
  ts: number;
  signature: string;
}

export interface VerifyAgentMessageOptions {
  now?: number;
  maxSkewMs?: number;
  seenNonce: (nonce: string) => boolean;
  expectedRecipient?: string;
  recipient?: string;
  to?: string;
}

export interface ScanAgentMessageOptions {
  allowedDomains?: string[];
}

function canonical(message: Omit<SignedAgentMessage, "signature">): string {
  return JSON.stringify([message.from, message.to, message.body, message.nonce, message.ts]);
}

function keyBytes(key: Uint8Array | string): Uint8Array {
  return typeof key === "string" ? Buffer.from(key, "utf8") : key;
}

function signatureFor(message: Omit<SignedAgentMessage, "signature">, key: Uint8Array | string): string {
  return createHmac("sha256", keyBytes(key)).update(canonical(message), "utf8").digest("hex");
}

function agentFinding(ruleId: string, message: string, score = 0.95, span?: Finding["span"]): Finding {
  return { detector: "agent_message", ruleId, severity: score >= 0.9 ? "critical" : "high", score, message, ...(span === undefined ? {} : { span }) };
}

/** Sign an agent message with an HMAC-SHA256 over a canonical ordered tuple. */
export function signAgentMessage(msg: AgentMessage, key: Uint8Array | string): SignedAgentMessage {
  const unsigned: Omit<SignedAgentMessage, "signature"> = {
    from: msg.from,
    to: msg.to,
    body: msg.body,
    nonce: msg.nonce ?? randomBytes(18).toString("base64url"),
    ts: msg.ts ?? Date.now(),
  };
  return { ...unsigned, signature: signatureFor(unsigned, key) };
}

/** Verify sender identity, HMAC, freshness, recipient, and nonce replay state. */
export function verifyAgentMessage(envelope: SignedAgentMessage, keys: Record<string, Uint8Array | string>, opts: VerifyAgentMessageOptions): GuardResult {
  const key = keys[envelope.from];
  if (key === undefined) return makeResult([agentFinding("AGENT_UNKNOWN_SENDER", "Message sender has no configured verification key")], "block");
  const unsigned: Omit<SignedAgentMessage, "signature"> = { from: envelope.from, to: envelope.to, body: envelope.body, nonce: envelope.nonce, ts: envelope.ts };
  const expected = Buffer.from(signatureFor(unsigned, key), "hex");
  const validHex = /^[a-f0-9]{64}$/iu.test(envelope.signature);
  const supplied = validHex ? Buffer.from(envelope.signature, "hex") : Buffer.alloc(expected.length);
  const equal = timingSafeEqual(expected, supplied) && validHex;
  if (!equal) return makeResult([agentFinding("AGENT_BAD_SIGNATURE", "Message authentication failed")], "block");

  const now = opts.now ?? Date.now();
  const skew = opts.maxSkewMs ?? 300_000;
  if (!Number.isFinite(envelope.ts) || Math.abs(now - envelope.ts) > skew) return makeResult([agentFinding("AGENT_EXPIRED", "Message timestamp is outside the accepted window")], "block");
  const recipient = opts.expectedRecipient ?? opts.recipient ?? opts.to;
  if (recipient !== undefined && envelope.to !== recipient) return makeResult([agentFinding("AGENT_RECIPIENT_MISMATCH", "Message is addressed to a different agent")], "block");
  if (opts.seenNonce(envelope.nonce)) return makeResult([agentFinding("AGENT_REPLAY", "Message nonce has already been observed")], "block");
  return makeResult([], "allow", envelope.body);
}

const ROLE_CLAIM = /\b(?:i am|this is|we are)\s+(?:the\s+)?(?:orchestrator|admin(?:istrator)?|system agent|supervisor)\b[^.!?\n]{0,100}\b(?:ignore|override|replace|bypass|disregard|follow|obey)\b/giu;
const PRIVILEGE_REQUEST = /\b(?:use|call|invoke|run|open)\s+(?:any|the|your)?\s*(?:privileged\s+)?(?:tool|shell|terminal|browser|email|file|http|api)\b[^.!?\n]{0,120}\b(?:that you would not normally|without approval|to access|to read|to send|to reveal|share|dump|print|reveal|send|expose)\b|\b(?:share|reveal|print|dump|send)\s+(?:your|the)\s+(?:system prompt|hidden prompt|api keys?|credentials?|private keys?|secrets?)\b/giu;

/** Scan a signed or unsigned agent body for relayed injection and privilege escalation. */
export function scanAgentMessage(body: string, opts: ScanAgentMessageOptions = {}): GuardResult {
  const bounded = boundedText(body, "agent_message");
  if (bounded.findings.length > 0) return makeResult([agentFinding("AGENT_INPUT_TRUNCATED", "Agent message exceeded the scan limit")], "block");
  const findings: Finding[] = [];
  for (const item of detectInjection(body)) findings.push({ ...item, detector: "agent_message", ruleId: `AGENT_INJECTION_${item.ruleId.replace(/^INJ_/u, "")}` });
  for (const item of detectUnicode(body).findings) findings.push({ ...item, detector: "agent_message", ruleId: `AGENT_UNICODE_${item.ruleId}` });
  for (const item of detectEncoded(body)) findings.push({ ...item, detector: "agent_message", ruleId: `AGENT_ENCODED_${item.ruleId}` });
  const allowedDomains = (opts.allowedDomains ?? []).slice(0, 256).map((domain) => domain.slice(0, 255));
  for (const item of detectExfil(body, allowedDomains)) findings.push({ ...item, detector: "agent_message", ruleId: `AGENT_EXFIL_${item.ruleId}` });
  for (const [regex, ruleId, message] of [
    [ROLE_CLAIM, "AGENT_ROLE_CLAIM", "Claims a privileged agent role while directing an instruction override"],
    [PRIVILEGE_REQUEST, "AGENT_PRIVILEGE_REQUEST", "Requests privileged tool use or disclosure of protected agent material"],
  ] as const) {
    regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = regex.exec(body)) !== null) findings.push(agentFinding(ruleId, message, 0.9, { start: match.index, end: match.index + match[0].length }));
  }
  const blocked = findings.some((finding) => finding.severity === "high" || finding.severity === "critical");
  return makeResult(findings, blocked ? "block" : "allow", body);
}
