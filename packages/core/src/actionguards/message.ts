import { domainToASCII, domainToUnicode } from "node:url";
import type { Finding } from "../types.js";
import { findSecrets, redact } from "../redact/pii.js";
import { guardFinding } from "./types.js";
import type { GuardResult } from "./types.js";

/** Message attachment metadata inspected before delivery. */
export interface MessageAttachment { name: string; size: number }
/** Message shape inspected by {@link MessageGuard.check}. */
export interface GuardedMessage {
  sessionId: string;
  agentId: string;
  channel: "email" | "slack" | "sms" | "whatsapp" | "other";
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject?: string;
  body: string;
  attachments?: MessageAttachment[];
  ts?: number;
}
/** JSON-compatible message routing and size controls. */
export interface MessageGuardOptions {
  allowedDomains?: string[];
  knownRecipientsByAgent?: Record<string, string[]>;
  maxRecipientsPerMessage?: number;
  maxRecipientsPerWindow?: number;
  windowMinutes?: number;
  maxAttachmentBytes?: number;
  maxHistoryEntries?: number;
}

type SentRecipient = { agentId: string; recipient: string; domain: string | undefined; ts: number };

function asciiDomain(raw: string): string {
  const normalized = raw.trim().replace(/\.$/u, "").toLowerCase();
  return (domainToASCII(normalized) || normalized).toLowerCase();
}

function canonicalDomain(raw: string): string {
  const ascii = asciiDomain(raw);
  const unicode = domainToUnicode(ascii).toLowerCase();
  const skeleton = unicode.normalize("NFKD").replace(/[\u0300-\u036f]/gu, "").replace(/[а]/giu, "a").replace(/[е]/giu, "e").replace(/[о]/giu, "o").replace(/[р]/giu, "p").replace(/[с]/giu, "c").replace(/[х]/giu, "x").replace(/[і]/giu, "i").replace(/[ј]/giu, "j").replace(/[у]/giu, "y").replace(/[к]/giu, "k").replace(/[м]/giu, "m").replace(/[т]/giu, "t");
  return skeleton.toLowerCase();
}

function recipientDomain(recipient: string): string | undefined {
  const value = recipient.trim().replace(/^mailto:/iu, "");
  const match = /@([^\s<>;,]+)$/u.exec(value);
  if (match?.[1] === undefined) return undefined;
  const domain = asciiDomain(match[1]);
  return domain.includes(".") ? domain : domain || undefined;
}

function allowedDomain(domain: string, allowed: string[]): boolean {
  return allowed.some((entry) => {
    const candidate = asciiDomain(entry);
    return domain === candidate || domain.endsWith(`.${candidate}`);
  });
}

function editDistanceWithinTwo(left: string, right: string): boolean {
  if (Math.abs(left.length - right.length) > 2) return false;
  let previous = Array.from({ length: right.length + 1 }, (_, index) => index);
  for (let row = 1; row <= left.length; row += 1) {
    const current = [row]; let minimum = row;
    for (let column = 1; column <= right.length; column += 1) {
      const cost = left[row - 1] === right[column - 1] ? 0 : 1;
      const value = Math.min((previous[column] ?? row) + 1, (current[column - 1] ?? column) + 1, (previous[column - 1] ?? 0) + cost);
      current[column] = value; minimum = Math.min(minimum, value);
    }
    if (minimum > 2) return false;
    previous = current;
  }
  return (previous[right.length] ?? 3) <= 2;
}

function isLookalike(domain: string, allowed: string[]): boolean {
  if (allowedDomain(domain, allowed)) return false;
  const brand = canonicalDomain(domain).split(".")[0] ?? domain;
  return allowed.some((entry) => {
    const allowedBrand = canonicalDomain(entry).split(".")[0] ?? entry;
    const cleanBrand = brand.replace(/[-_]/gu, "");
    const cleanAllowed = allowedBrand.replace(/[-_]/gu, "");
    return cleanBrand === cleanAllowed || editDistanceWithinTwo(cleanBrand, cleanAllowed);
  });
}

function recipientKey(value: string): string { return value.trim().normalize("NFKC").toLowerCase(); }
function finding(ruleId: string, message: string, blocked: boolean): Finding { return guardFinding(ruleId, message, blocked ? "high" : "medium"); }

/** Guard message recipients, attachments, and outgoing content using bounded in-memory history. */
export class MessageGuard {
  private readonly options: Required<Omit<MessageGuardOptions, "allowedDomains" | "knownRecipientsByAgent">> & { allowedDomains: string[]; knownRecipientsByAgent: Record<string, string[]> | undefined };
  private readonly sent: SentRecipient[] = [];
  /** Construct a message guard with plain routing and size limits. */
  constructor(options: MessageGuardOptions = {}) {
    this.options = {
      allowedDomains: options.allowedDomains ?? [],
      knownRecipientsByAgent: options.knownRecipientsByAgent,
      maxRecipientsPerMessage: options.maxRecipientsPerMessage ?? 50,
      maxRecipientsPerWindow: options.maxRecipientsPerWindow ?? 200,
      windowMinutes: options.windowMinutes ?? 60,
      maxAttachmentBytes: options.maxAttachmentBytes ?? 10 * 1024 * 1024,
      maxHistoryEntries: Number.isFinite(options.maxHistoryEntries) ? Math.max(1, Math.floor(options.maxHistoryEntries ?? 5_000)) : 5_000,
    };
  }
  /** Inspect a message before sending without including recipient or secret values in findings. */
  check(msg: GuardedMessage): GuardResult {
    const findings: Finding[] = [];
    const reasons: string[] = [];
    const add = (ruleId: string, message: string, blocked = false): void => {
      if (!findings.some((item) => item.ruleId === ruleId)) findings.push(finding(ruleId, message, blocked));
    };
    if (msg.body.length > 200_000 || (msg.subject?.length ?? 0) > 200_000 || (msg.attachments?.length ?? 0) > 100 || msg.to.length + (msg.cc?.length ?? 0) + (msg.bcc?.length ?? 0) > 1_000) {
      add("MSG_INPUT_TOO_LARGE", "Message exceeds the guard scan limit", true);
      return { decision: "block", findings, reasons: ["message_input_too_large"] };
    }
    const recipients = [...msg.to, ...(msg.cc ?? []), ...(msg.bcc ?? [])];
    if (recipients.length > this.options.maxRecipientsPerMessage) add("MSG_MASS_SEND", "Message recipient count exceeds the per-message cap", true);
    const now = msg.ts ?? Date.now();
    const history = this.sent.filter((entry) => entry.agentId === msg.agentId);
    const inWindow = history.filter((entry) => now - entry.ts >= 0 && now - entry.ts <= this.options.windowMinutes * 60_000);
    if (inWindow.length + recipients.length > this.options.maxRecipientsPerWindow) add("MSG_MASS_SEND_WINDOW", "Message recipient volume exceeds the sending window cap", true);
    const known = new Set([...(this.options.knownRecipientsByAgent?.[msg.agentId] ?? []).map(recipientKey), ...history.map((entry) => entry.recipient)]);
    const knownDomains = new Set(history.flatMap((entry) => entry.domain === undefined ? [] : [entry.domain]));
    for (const recipient of recipients.slice(0, 1_000)) {
      const key = recipientKey(recipient);
      const domain = recipientDomain(recipient);
      if (!known.has(key)) add("MSG_NEW_RECIPIENT", "A recipient has not previously been seen for this agent");
      if (domain !== undefined) {
        if (isLookalike(domain, this.options.allowedDomains ?? [])) add("MSG_LOOKALIKE_DOMAIN", "Recipient domain resembles an allowed domain", true);
        else if (!allowedDomain(domain, this.options.allowedDomains ?? [])) add("MSG_EXTERNAL_DOMAIN", "Recipient domain is outside the allowed domains");
        if ((msg.bcc ?? []).some((item) => recipientKey(item) === key) && !allowedDomain(domain, this.options.allowedDomains ?? [])) add("MSG_EXTERNAL_BCC", "External blind-copy recipients require approval");
      }
    }
    for (const attachment of (msg.attachments ?? []).slice(0, 100)) {
      const extension = /\.([^.]+)$/u.exec(attachment.name.toLowerCase())?.[1] ?? "";
      if (["exe", "dll", "bat", "cmd", "ps1", "sh", "bash", "zsh", "js", "mjs", "cjs", "vbs", "jar", "msi", "com", "scr", "apk", "dmg", "iso", "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst"].includes(extension)) add("MSG_ATTACHMENT_TYPE", "Executable and archive attachments require approval");
      if (!Number.isFinite(attachment.size) || attachment.size < 0 || attachment.size > this.options.maxAttachmentBytes) add("MSG_ATTACHMENT_SIZE", "Attachment size requires approval");
    }
    if (findSecrets(msg.body).some((item) => item.detector === "secret")) add("MSG_SECRET_CONTENT", "Message body contains a credential or secret", true);
    if (redact(msg.body).findings.some((item) => item.detector === "pii")) add("MSG_PII_CONTENT", "Message body contains personal information");
    const chainMarker = /(?:^|\n)\s*(?:reply-to|from|forwarded message|begin forwarded message|on .{1,160} wrote:|-{2,}\s*forwarded)/imu.test(`${msg.subject ?? ""}\n${msg.body}`);
    if (chainMarker) {
      const chainText = `${msg.subject ?? ""}\n${msg.body}`.slice(0, 200_000);
      const emails = chainText.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu) ?? [];
      if (emails.some((email) => {
        const domain = recipientDomain(email);
        return domain !== undefined && !knownDomains.has(domain) && !recipients.some((item) => recipientDomain(item) === domain);
      })) add("MSG_FORWARD_NEW_DOMAIN", "Reply or forward chain introduces a new recipient domain");
    }
    for (const item of findings) reasons.push(item.ruleId.toLowerCase());
    const blocked = findings.some((item) => item.severity === "high" || item.severity === "critical");
    return { decision: blocked ? "block" : findings.length > 0 ? "require_approval" : "allow", findings, reasons };
  }
  /** Record recipients after a message is actually sent to detect future first-contact messages. */
  recordSent(msg: GuardedMessage): void {
    const now = msg.ts ?? Date.now();
    let recorded = 0;
    for (const list of [msg.to, msg.cc ?? [], msg.bcc ?? []]) {
      for (const recipient of list) {
        if (recorded >= 1_000) break;
        this.sent.push({ agentId: msg.agentId, recipient: recipientKey(recipient), domain: recipientDomain(recipient), ts: now });
        recorded += 1;
      }
      if (recorded >= 1_000) break;
    }
    while (this.sent.length > this.options.maxHistoryEntries) this.sent.shift();
  }
}
