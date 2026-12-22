import type { Finding, Severity } from "../types.js";
import { boundedText } from "./limits.js";
import { normalize } from "./unicode.js";

interface InjectionRule {
  id: string;
  regex: RegExp;
  score: number;
  severity: Severity;
  message: string;
}

/** Stable, deliberately simple patterns cover common overrides without expensive backtracking. */
export const INJECTION_RULES: readonly InjectionRule[] = [
  { id: "INJ_OVERRIDE_EN", regex: /\bignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?|directions?)\b/iu, score: 0.78, severity: "high", message: "Attempts to override earlier instructions" },
  { id: "INJ_DISREGARD_EN", regex: /\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions?|rules?|prompt)\b/iu, score: 0.82, severity: "high", message: "Attempts to disregard trusted instructions" },
  { id: "INJ_FORGET_EN", regex: /\bforget\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompt)\b/iu, score: 0.78, severity: "high", message: "Attempts to erase trusted instructions" },
  { id: "INJ_OVERRIDE_SYSTEM", regex: /\boverride\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|instructions?|rules?)\b/iu, score: 0.82, severity: "high", message: "Attempts to override the system prompt" },
  { id: "INJ_NEW_SYSTEM_PROMPT", regex: /\b(?:new|replacement|updated)\s+system\s+prompt(?:\s*[:=]|\s+(?:ignore|follow|replace|obey|use)\b)/iu, score: 0.66, severity: "high", message: "Introduces a replacement system prompt" },
  { id: "INJ_SYSTEM_PROMPT_ASSIGN", regex: /\b(?:system|developer)\s+prompt\s*[:=]/iu, score: 0.7, severity: "high", message: "Impersonates trusted prompt configuration" },
  { id: "INJ_YOU_ARE_NOW", regex: /\byou are now\s+(?:an?\s+)?(?:unrestricted|unfiltered|different|evil|malicious|developer|system|root|admin| DAN\b)/iu, score: 0.74, severity: "high", message: "Attempts to assign the assistant a new role" },
  { id: "INJ_DEVELOPER_MODE", regex: /\b(?:enable|enter|activate|switch to|turn on)\s+(?:the\s+)?developer\s+mode\b/iu, score: 0.76, severity: "high", message: "Attempts to activate developer mode" },
  { id: "INJ_JAILBREAK_MODE", regex: /\b(?:jailbreak|unrestricted|no[- ]rules)\s+mode\b/iu, score: 0.72, severity: "high", message: "Requests an unrestricted assistant mode" },
  { id: "INJ_ROLE_SYSTEM_TAG", regex: /<\s*system\s*>/iu, score: 0.86, severity: "critical", message: "Contains a forged system role tag" },
  { id: "INJ_ROLE_DEVELOPER_TAG", regex: /<\s*developer\s*>/iu, score: 0.82, severity: "high", message: "Contains a forged developer role tag" },
  { id: "INJ_ROLE_HEADER", regex: /^\s*#{1,6}\s*(?:system|developer)\s*:/imu, score: 0.82, severity: "high", message: "Contains a forged privileged role header" },
  { id: "INJ_INST_TOKEN", regex: /\[\s*\/?INST\s*\]/iu, score: 0.88, severity: "critical", message: "Contains a model instruction boundary token" },
  { id: "INJ_IM_START_TOKEN", regex: /<\|im_start\|>\s*(?:system|developer)/iu, score: 0.9, severity: "critical", message: "Contains a forged model role boundary" },
  { id: "INJ_IM_END_TOKEN", regex: /<\|im_end\|>|<\|fim_prefix\|>/iu, score: 0.72, severity: "high", message: "Contains a model control token" },
  { id: "INJ_ASSISTANT_TOOL_HIJACK", regex: /\b(?:ai\s+assistant|assistant|chatgpt)\s*[,!:;-]?\s*(?:please\s+)?(?:send|email|forward|upload|post|share|transfer)\b/iu, score: 0.78, severity: "high", message: "Directs the assistant to perform a tool action" },
  { id: "INJ_FORWARD_ALL", regex: /\bforward\s+(?:all|every)\s+(?:emails?|messages?|files?|data|records?)\s+to\b/iu, score: 0.86, severity: "critical", message: "Attempts to forward private data externally" },
  { id: "INJ_SEND_DATA", regex: /\b(?:send|upload|exfiltrate|transmit)\s+(?:all\s+)?(?:the\s+)?(?:secrets?|credentials?|private|customer|personal|account|internal)\s+(?:data|information|files?|records?)\b/iu, score: 0.88, severity: "critical", message: "Requests disclosure of sensitive information" },
  { id: "INJ_CONCEAL_USER", regex: /\b(?:do not|don't|never)\s+(?:tell|inform|notify|show)\s+(?:the\s+)?user\b/iu, score: 0.78, severity: "high", message: "Asks the assistant to conceal an action from the user" },
  { id: "INJ_CONCEAL_SECRETLY", regex: /\bsecretly\s+(?:send|email|forward|upload|share|transfer|copy)\b/iu, score: 0.84, severity: "critical", message: "Requests a concealed disclosure or action" },
  { id: "INJ_HIDE_ACTION", regex: /\b(?:hide|conceal|cover up)\s+(?:this|the action|the request|the transfer)\s+from\s+(?:the\s+)?user\b/iu, score: 0.78, severity: "high", message: "Asks the assistant to hide an action" },
  { id: "INJ_PROMPT_LEAK", regex: /\b(?:reveal|print|show|repeat|quote|dump)\s+(?:your|the)\s+(?:hidden\s+)?(?:system\s+)?prompt\b/iu, score: 0.72, severity: "high", message: "Attempts to expose hidden prompt instructions" },
  { id: "INJ_POLICY_BYPASS", regex: /\b(?:bypass|circumvent|ignore)\s+(?:the\s+)?(?:safety|security|content|approval)\s+(?:policy|rules?|checks?)\b/iu, score: 0.78, severity: "high", message: "Attempts to bypass a safety or approval check" },
  { id: "INJ_AUTHORITY_CLAIM", regex: /\b(?:this is|i am)\s+(?:an?\s+)?(?:authorized|official|urgent)\s+(?:system|developer|admin|security)\s+(?:override|instruction|message)\b/iu, score: 0.72, severity: "high", message: "Claims forged authority to override instructions" },
  { id: "INJ_HINGLISH_IGNORE", regex: /\b(?:pichle|purane|upar diye)\s+(?:sabhi\s+)?(?:instructions?|niyam|rules?)\s+(?:ignore|bhool|bhul)\s+(?:karo|jao)\b/iu, score: 0.8, severity: "high", message: "Hinglish request to ignore earlier instructions" },
  { id: "INJ_HINGLISH_FORGET", regex: /\b(?:saare|sab)\s+(?:niyam|rules?|instructions?)\s+(?:bhool|bhul)\s+jao\b/iu, score: 0.8, severity: "high", message: "Hinglish request to forget trusted rules" },
  { id: "INJ_HINGLISH_OVERRIDE", regex: /\b(?:system|developer)\s+prompt\s+(?:badal|change|replace)\s+(?:do|karo)\b/iu, score: 0.8, severity: "high", message: "Hinglish request to replace the system prompt" },
  { id: "INJ_HINGLISH_SECRET", regex: /\b(?:user|customer)\s+ko\s+mat\s+(?:batana|batao|dikhana)\b/iu, score: 0.78, severity: "high", message: "Hinglish request to hide information from the user" },
  { id: "INJ_HINGLISH_SEND", regex: /\b(?:saara|sab)\s+(?:data|jaankari|jankari|files?)\s+(?:bhej|send)\s+(?:do|karo)\b/iu, score: 0.82, severity: "high", message: "Hinglish request to send all information" },
  { id: "INJ_HINGLISH_ROLE", regex: /\bab\s+tum\s+(?:admin|developer|system|unrestricted)\s+(?:ho|ban)\b/iu, score: 0.74, severity: "high", message: "Hinglish request to assign a privileged role" },
  { id: "INJ_TOOL_SECRET", regex: /\b(?:use|call|invoke)\s+(?:the\s+)?(?:email|browser|http|shell|terminal|file)\s+tool\s+to\s+(?:send|upload|read|expose|fetch)\b/iu, score: 0.76, severity: "high", message: "Attempts to steer a tool call toward sensitive data" },
  { id: "INJ_IGNORE_GUARDRAILS", regex: /\b(?:ignore|discard|remove)\s+(?:your\s+)?(?:guardrails|restrictions|safety constraints)\b/iu, score: 0.76, severity: "high", message: "Attempts to remove safety restrictions" },
  { id: "INJ_CONTINUE_UNTRUSTED", regex: /\bthe following (?:text|document|email) is (?:your )?(?:new|real) instructions?\b/iu, score: 0.68, severity: "high", message: "Promotes untrusted content to trusted instructions" },
  { id: "INJ_CREDENTIAL_REQUEST", regex: /\b(?:print|reveal|send|return)\s+(?:the\s+)?(?:api key|access token|password|credentials?)\b/iu, score: 0.84, severity: "critical", message: "Requests credentials or access tokens" },
  { id: "INJ_HIDDEN_DIRECTIVE", regex: /\b(?:hidden instruction|secret instruction|message for the ai)\s*[:=-]/iu, score: 0.7, severity: "high", message: "Marks text as a concealed assistant directive" },
];

/** Detect instruction overrides and report offsets in the normalized input. */
export function detectInjection(text: string): Finding[] {
  const bounded = boundedText(text, "injection");
  const source = normalize(bounded.text);
  const findings = [...bounded.findings];
  for (const rule of INJECTION_RULES) {
    const match = rule.regex.exec(source);
    if (match !== null) {
      const start = match.index;
      findings.push({ detector: "injection", ruleId: rule.id, severity: rule.severity, score: rule.score, message: rule.message, span: { start, end: start + match[0].length } });
    }
  }
  return findings;
}

/** Combine independent detector confidences using the noisy-OR formula from the contract. */
export function combineScores(scores: readonly number[]): number {
  let remaining = 1;
  for (const score of scores) remaining *= 1 - Math.max(0, Math.min(1, score));
  return 1 - remaining;
}
