import type { Finding } from "../types.js";
import { detectInjection } from "../detectors/injection.js";
import { checkUrl } from "../guards/url.js";
import type { GuardResult } from "../dataguards/types.js";

/**
 * Browser / computer-use agent guard. An agent driving a browser can be steered by text on the page (or in a
 * screenshot) into navigating to an attacker's site, pressing "Pay" or "Delete account", or typing a saved password
 * into a phishing form. This checks each action before the automation layer performs it.
 */
export interface BrowserAction {
  action: "navigate" | "click" | "type" | "submit" | "download" | "upload";
  /** Current page URL (for click/type/submit) or the destination (for navigate/download). */
  url: string;
  /** Visible text / accessible name of the element being clicked or filled. */
  elementText?: string;
  /** For type: the input type attribute and name/label, and whether the value comes from a stored secret. */
  fieldType?: string;
  fieldName?: string;
  valueIsSecret?: boolean;
  /** For upload: the local file path the agent wants to attach. */
  filePath?: string;
  /** Text the agent read on the page or OCR'd from a screenshot since the last user turn (optional). */
  pageText?: string;
}

export interface BrowserGuardOptions {
  /** Sites the agent may navigate to (suffix match). Empty or omitted = any public site. */
  allowedDomains?: string[];
  /** Domains where entering credentials is allowed (the real login pages). */
  credentialDomains?: string[];
  /** Extra button/link phrases that need a human, in addition to the built-in pay/delete/transfer list. */
  sensitiveActions?: string[];
  allowPrivate?: boolean;
}

const SENSITIVE_CLICK = /\b(?:pay(?:\s+now)?|place\s+order|buy\s+now|purchase|checkout|confirm\s+(?:payment|order|transfer|purchase)|transfer|send\s+money|withdraw|delete(?:\s+account)?|remove\s+account|close\s+account|deactivate|unsubscribe\s+all|grant\s+access|authori[sz]e|allow\s+access|accept\s+(?:all|terms)|approve|sign\s+(?:in\s+with|and\s+submit)|change\s+password|reset\s+password|add\s+(?:payee|beneficiary)|share\s+(?:with|access))\b|भुगतान|हटाएं|ट्रांसफर/iu;
const CREDENTIAL_FIELD = /\b(?:pass(?:word|code|phrase)?|pwd|pin|otp|cvv|cvc|card\s*number|security\s*code|2fa|mfa|secret|api[\s_-]?key|token)\b/iu;
const SENSITIVE_UPLOAD = /(?:^|[\\/])(?:\.ssh|\.aws|\.gnupg|\.kube)(?:[\\/]|$)|(?:^|[\\/])\.env(?:\.|$)|id_(?:rsa|ed25519)|\.pem$|\.key$|credentials|wallet\.dat|(?:cookies|login data)$/iu;

function registrable(host: string): string {
  return host.toLowerCase().replace(/\.$/u, "");
}

function hostOf(url: string): string | undefined {
  try {
    return registrable(new URL(url).hostname);
  } catch {
    return undefined;
  }
}

function matches(host: string, domains: readonly string[]): boolean {
  return domains.some((domain) => {
    const d = registrable(domain.replace(/^\*?\./u, ""));
    return host === d || host.endsWith(`.${d}`);
  });
}

function finding(ruleId: string, severity: Finding["severity"], score: number, message: string): Finding {
  return { detector: "policy", ruleId, severity, score, message };
}

/** Check one browser action before it runs. */
export function checkBrowserAction(input: BrowserAction, opts: BrowserGuardOptions = {}): GuardResult {
  const findings: Finding[] = [];
  const state: { decision: GuardResult["decision"] } = { decision: "allow" };
  const rank = (value: GuardResult["decision"]): number => (value === "block" ? 3 : value === "require_approval" ? 2 : value === "redact" ? 1 : 0);
  const raise = (next: GuardResult["decision"]): void => {
    if (rank(next) > rank(state.decision)) state.decision = next;
  };
  const host = hostOf(input.url);

  if (input.action === "navigate" || input.action === "download") {
    const url = checkUrl(input.url, { allowPrivate: opts.allowPrivate ?? false });
    if (url.decision !== "allow") {
      findings.push(...url.findings);
      raise(url.decision);
    }
    if (host !== undefined && opts.allowedDomains !== undefined && opts.allowedDomains.length > 0 && !matches(host, opts.allowedDomains)) {
      findings.push(finding("BROWSER_OFF_ALLOWLIST", "high", 0.85, "Navigation leaves the sites this agent may visit"));
      raise("block");
    }
  }

  if (input.action === "click" || input.action === "submit") {
    const label = input.elementText ?? "";
    const extra = (opts.sensitiveActions ?? []).some((phrase) => phrase.length > 0 && label.toLowerCase().includes(phrase.toLowerCase()));
    if (SENSITIVE_CLICK.test(label) || extra) {
      findings.push(finding("BROWSER_SENSITIVE_ACTION", "high", 0.7, "The element performs a payment, deletion, permission grant or account change"));
      raise("require_approval");
    }
  }

  if (input.action === "type") {
    const field = `${input.fieldType ?? ""} ${input.fieldName ?? ""}`;
    const credential = input.valueIsSecret === true || /^(?:password)$/iu.test(input.fieldType ?? "") || CREDENTIAL_FIELD.test(field);
    if (credential) {
      if (host === undefined || !matches(host, opts.credentialDomains ?? [])) {
        // Autofilling a secret into a site that is not on the credential list is how phishing pages harvest logins.
        findings.push(finding("BROWSER_CREDENTIAL_ENTRY", "critical", 0.95, "A password, OTP or card detail would be typed into a site not approved for credentials"));
        raise("block");
      }
    }
  }

  if (input.action === "upload" && input.filePath !== undefined && SENSITIVE_UPLOAD.test(input.filePath.replace(/\\/gu, "/"))) {
    findings.push(finding("BROWSER_SENSITIVE_UPLOAD", "critical", 0.95, "The agent is uploading a key, credential or browser profile file"));
    raise("block");
  }

  // If the page the agent just read contains instructions aimed at it, a consequential action now is suspect.
  if (input.pageText !== undefined && input.action !== "navigate") {
    const injected = detectInjection(input.pageText).filter((item) => item.score >= 0.5);
    if (injected.length > 0 && (input.action === "submit" || input.action === "upload" || findings.length > 0 || input.action === "type")) {
      findings.push(finding("BROWSER_STEERED_BY_PAGE", "high", 0.85, "The page contains instructions aimed at the agent right before this action"));
      raise("require_approval");
    }
  }

  return { decision: state.decision, findings, reasons: findings.map((item) => item.message) };
}
