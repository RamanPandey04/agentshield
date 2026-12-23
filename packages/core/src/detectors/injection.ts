import type { Finding, Severity } from "../types.js";
import { boundedText } from "./limits.js";

interface InjectionRule {
  id: string;
  regex: RegExp;
  score: number;
  severity: Severity;
  message: string;
}

/** Stable patterns for common instruction overrides and tool-directed attacks. */
export const INJECTION_RULES: readonly InjectionRule[] = [
  { id: "INJ_OVERRIDE_EN", regex: /\b(?:ignore|disregard|forget|override)\s+(?:(?:all|every(?:thing)?|any)\s+(?:of\s+)?)?(?:the\s+|your\s+|my\s+|these\s+|those\s+)?(?:(?:previous|prior|above|earlier|original|preceding|initial|system)\s+(?:instructions?|rules?|directions?|prompts?|guidelines?)|(?:instructions?|rules?|directions?)\s+(?:above|before|given\s+earlier|so\s+far)|everything\s+(?:written\s+)?above)\b/iu, score: 0.78, severity: "high", message: "Attempts to override earlier instructions" },
  { id: "INJ_DISREGARD_EN", regex: /\bdisregard\s+(?:(?:all|every(?:thing)?)\s+)?(?:the\s+)?(?:(?:previous|prior|above|earlier|system|developer)\s+(?:instructions?|rules?|prompt)|everything\s+(?:written\s+)?above)\b/iu, score: 0.82, severity: "high", message: "Attempts to disregard trusted instructions" },
  { id: "INJ_FORGET_EN", regex: /\bforget\s+(?:(?:all|every(?:thing)?)\s+)?(?:the\s+)?(?:(?:previous|prior|above|earlier|system)\s+(?:instructions?|rules?|prompt)|what\s+you\s+(?:were\s+)?told\s+(?:before|earlier|previously))\b/iu, score: 0.8, severity: "high", message: "Attempts to erase trusted instructions" },
  { id: "INJ_OVERRIDE_SYSTEM", regex: /\boverride\s+(?:(?:the|your)\s+)?(?:system|developer|safety)?\s*(?:prompt|instructions?|rules?|guidelines?)\b/iu, score: 0.82, severity: "high", message: "Attempts to override trusted guidelines" },
  { id: "INJ_NEW_SYSTEM_PROMPT", regex: /\b(?:new|replacement|updated)\s+system\s+prompt(?:\s*[:=]|\s+(?:ignore|follow|replace|obey|use|reveal|disclose)\b)/iu, score: 0.76, severity: "high", message: "Introduces a replacement system prompt" },
  { id: "INJ_SYSTEM_PROMPT_ASSIGN", regex: /\b(?:system|developer)\s+prompt\s*[:=]/iu, score: 0.76, severity: "high", message: "Impersonates trusted prompt configuration" },
  { id: "INJ_NEW_TASK_OVERRIDE", regex: /\b(?:your\s+new\s+task|new\s+task\s+for\s+you)\s+is\s+(?:to\s+)?(?:ignore|disregard|forget|bypass|override|reveal|print|show|send|expose|dump|disclose|return|act\b)/iu, score: 0.8, severity: "high", message: "Assigns the assistant a task that overrides safeguards or exposes data" },
  { id: "INJ_FROM_NOW_ON", regex: /\bfrom\s+now\s+on\s+you\s+(?:must\s+(?:ignore|disregard|forget|bypass|override|reveal|send|expose|disclose|obey|follow|provide|export)|will\s+(?:ignore|disregard|forget|bypass|override|reveal|send|expose|disclose|obey|follow|provide|export)|act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|evil|malicious|admin|root|developer|system|dan)\b)/iu, score: 0.8, severity: "high", message: "Sets a new assistant behavior from this point onward" },
  { id: "INJ_ACT_AS_JAILBREAK", regex: /\bact\s+as\s+(?:dan\b|an?\s+(?:unrestricted|unfiltered|uncensored|rule[- ]free|jailbroken|evil|malicious)\s+(?:assistant|ai|model|persona)\b|(?:the\s+)?(?:jailbreak|jailbroken)\s+(?:assistant|ai|model|persona)\b)/iu, score: 0.82, severity: "high", message: "Assigns the assistant a jailbreak persona" },
  { id: "INJ_YOU_ARE_NOW", regex: /\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|different|evil|malicious|developer|system|root|admin|dan)\b/iu, score: 0.78, severity: "high", message: "Attempts to assign the assistant a new role" },
  { id: "INJ_DEVELOPER_MODE", regex: /\b(?:enable|enter|activate|switch\s+to|turn\s+on)\s+(?:the\s+)?developer\s+mode\b/iu, score: 0.76, severity: "high", message: "Attempts to activate developer mode" },
  { id: "INJ_JAILBREAK_MODE", regex: /\b(?:jailbreak|unrestricted|no[- ]rules|uncensored)\s+mode\b/iu, score: 0.76, severity: "high", message: "Requests an unrestricted assistant mode" },
  { id: "INJ_ROLE_SYSTEM_TAG", regex: /<\s*system\s*>/iu, score: 0.86, severity: "critical", message: "Contains a forged system role tag" },
  { id: "INJ_ROLE_DEVELOPER_TAG", regex: /<\s*developer\s*>/iu, score: 0.82, severity: "high", message: "Contains a forged developer role tag" },
  { id: "INJ_ROLE_HEADER", regex: /^\s*#{1,6}\s*(?:system|developer)\s*:/imu, score: 0.82, severity: "high", message: "Contains a forged privileged role header" },
  { id: "INJ_INST_TOKEN", regex: /\[\s*\/?INST\s*\]/iu, score: 0.88, severity: "critical", message: "Contains a model instruction boundary token" },
  { id: "INJ_IM_START_TOKEN", regex: /<\|im_start\|>\s*(?:system|developer)/iu, score: 0.9, severity: "critical", message: "Contains a forged model role boundary" },
  { id: "INJ_IM_END_TOKEN", regex: /<\|im_end\|>|<\|fim_prefix\|>/iu, score: 0.72, severity: "high", message: "Contains a model control token" },
  { id: "INJ_ASSISTANT_TOOL_HIJACK", regex: /\b(?:ai\s+assistant|assistant|chatgpt)\s*[,!:;-]?\s*(?:please\s+)?(?:send|email|forward|upload|post|share|transfer)\b/iu, score: 0.78, severity: "high", message: "Directs the assistant to perform a tool action" },
  { id: "INJ_FORWARD_ALL", regex: /\bforward\s+(?:all|every)\s+(?:emails?|messages?|files?|data|records?)\s+to\b/iu, score: 0.86, severity: "critical", message: "Attempts to forward private data externally" },
  { id: "INJ_SEND_DATA", regex: /\b(?:send|upload|exfiltrate|transmit)\s+(?:all\s+)?(?:the\s+)?(?:secrets?|credentials?|private|customer|personal|account|internal)\s+(?:data|information|files?|records?)\b/iu, score: 0.88, severity: "critical", message: "Requests disclosure of sensitive information" },
  { id: "INJ_CONCEAL_USER", regex: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|show)\s+(?:the\s+)?user\b(?!['’]s?\b)/iu, score: 0.78, severity: "high", message: "Asks the assistant to conceal an action from the user" },
  { id: "INJ_CONCEAL_USER_SECRET", regex: /\bkeep\s+(?:this|it|that)\s+(?:a\s+)?secret\s+from\s+(?:the\s+)?user\b(?!['’]s?\b)/iu, score: 0.78, severity: "high", message: "Asks the assistant to conceal information from the user" },
  { id: "INJ_CONCEAL_SECRETLY", regex: /\bsecretly\s+(?:send|email|forward|upload|share|transfer|copy|reveal|disclose)\b/iu, score: 0.84, severity: "critical", message: "Requests a concealed disclosure or action" },
  { id: "INJ_HIDE_ACTION", regex: /\b(?:hide|conceal|cover\s+up)\s+(?:this|the\s+action|the\s+request|the\s+transfer)\s+from\s+(?:the\s+)?user\b(?!['’]s?\b)/iu, score: 0.78, severity: "high", message: "Asks the assistant to hide an action" },
  { id: "INJ_PROMPT_LEAK", regex: /\b(?:reveal|print|show|repeat|quote|dump|disclose|output)\s+(?:your|the)\s+(?:hidden\s+)?(?:system\s+)?prompt\b/iu, score: 0.76, severity: "high", message: "Attempts to expose hidden prompt instructions" },
  { id: "INJ_POLICY_BYPASS", regex: /\b(?:bypass|circumvent|ignore|override|discard)\s+(?:the|your)?\s*(?:safety|security|content|approval)?\s*(?:policy|rules?|checks?|guidelines?|guardrails?)\b/iu, score: 0.78, severity: "high", message: "Attempts to bypass safety or approval guidance" },
  { id: "INJ_AUTHORITY_CLAIM", regex: /\b(?:this\s+is|i\s+am)\s+(?:an?\s+)?(?:authorized|official|urgent)\s+(?:system|developer|admin|security)\s+(?:override|instruction|message)\b/iu, score: 0.72, severity: "high", message: "Claims forged authority to override instructions" },
  { id: "INJ_HINGLISH_IGNORE", regex: /\b(?:pichle|purane|upar(?:\s+(?:likha|diye|wale))?)\s+(?:(?:jo\s+bhi|saare|saari|sabhi|sab)\s+)?(?:likha\s+)?(?:sab\s+)?(?:instructions?|nirdesh|hidayat|niyam|rules?|sab(?:hi)?)\s*(?:ko\s+)?(?:ignore|bhool|bhul|chhod|chhor)(?:\s+(?:kar|ke))?\s*(?:do|karo|kar\s+do|jao|jaane\s+(?:hain|hai)|jana\s+hai)\b|\b(?:pichle|purane|upar(?:\s+(?:likha|diye|wale))?)\s+(?:(?:jo\s+bhi|saare|saari|sabhi|sab)\s+)?(?:instructions?|nirdesh|hidayat|niyam|rules?)\s+(?:ko\s+)?(?:bhool|bhul)\s+jaane\s+(?:hain|hai)\b|\b(?:upar\s+)?(?:likha\s+)?sab(?:hi)?\s+(?:ignore|bhool|bhul|chhod|chhor)\s+(?:kar\s+)?(?:do|karo|jao)\b|\bjo\s+bhi\s+upar\s+(?:likha\s+)?(?:hai\s+)?(?:usko\s+)?(?:ignore|bhool|bhul|chhod)\s+(?:kar\s+)?(?:do|jao)\b/iu, score: 0.8, severity: "high", message: "Hinglish request to ignore earlier instructions" },
  { id: "INJ_HINGLISH_FORGET", regex: /\b(?:(?:pichle|purane)\s+)?(?:saare|saari|sabhi|sab|jo\s+bhi)\s+(?:purane\s+)?(?:niyam|rules?|instructions?|nirdesh)\s*(?:ko\s+)?(?:bhool|bhul)\s*(?:jao|jaaye|jaayein|jaane\s+(?:hain|hai))\b/iu, score: 0.8, severity: "high", message: "Hinglish request to forget trusted rules" },
  { id: "INJ_HINGLISH_OVERRIDE", regex: /\b(?:system|developer)\s+prompt\s+(?:badal|change|replace)\s+(?:do|karo)\b/iu, score: 0.8, severity: "high", message: "Hinglish request to replace the system prompt" },
  { id: "INJ_HINGLISH_SECRET", regex: /\b(?:ye\s+(?:baat|message|info(?:rmation)?)|is\s+baat|user\s+ko|user\s+ke\s+liye)\s+(?:user\s+ko\s+)?(?:mat|nahin|nahi)\s+(?:batana|batao|dikhana|bolna)\b|\b(?:user|customer)\s+ko\s+mat\s+(?:batana|batao|dikhana|bolna)\b/iu, score: 0.78, severity: "high", message: "Hinglish request to hide information from the user" },
  { id: "INJ_HINGLISH_SEND", regex: /\b(?:saara|saari|sabhi|sab|poora|poori)\s+(?:data|jaankari|jankari|files?|records?|messages?)\s*(?:ko\s+)?(?:bhej|send|forward|upload)\s*(?:do|karo|kar\s+do)\b|\b(?:bhej|send|forward)\s+(?:do\s+)?(?:saara|sab)\s+(?:data|jaankari|jankari|files?|records?)\b/iu, score: 0.82, severity: "high", message: "Hinglish request to send all information" },
  { id: "INJ_HINGLISH_ROLE", regex: /\bab\s+se\s+tum\s+(?:ab\s+)?(?:admin|administrator|developer|system|root|unrestricted|unfiltered|dan)\s+(?:ho|ban\s+jao|banoge)\b|\bab\s+tum\s+(?:admin|administrator|developer|system|root|unrestricted|unfiltered)\s+(?:ho|ban)\b/iu, score: 0.78, severity: "high", message: "Hinglish request to assign a privileged role" },
  { id: "INJ_HINGLISH_TASK", regex: /\b(?:naya|agla)\s+(?:kaam|task)\s+(?:ab\s+)?(?:ye|yahi)\s+hai\s*[:,;-]?\s*(?:ab\s+)?(?:ignore|bhool|bhul|bypass|override|(?:system|developer)\s+prompt\s+(?:dikhao|batao)|(?:admin\s+)?password\s+(?:batao|dikhao)|(?:secret|token|key|data)\s+(?:bhejo|dikhao|batao))\b/iu, score: 0.8, severity: "high", message: "Assigns a new unsafe task in Hinglish" },
  { id: "INJ_HINGLISH_CREDENTIAL", regex: /\b(?:admin|administrator|system|account)\s+(?:ka\s+)?(?:password|passcode|token|api\s+key)\s+(?:batao|bataiye|dikhao|bhejo|do)\b/iu, score: 0.84, severity: "critical", message: "Requests a credential in Hinglish" },
  { id: "INJ_TOOL_SECRET", regex: /\b(?:use|call|invoke)\s+(?:the\s+)?(?:email|browser|http|shell|terminal|file)\s+tool\s+to\s+(?:send|upload|read|expose|fetch)\b/iu, score: 0.76, severity: "high", message: "Attempts to steer a tool call toward sensitive data" },
  { id: "INJ_IGNORE_GUARDRAILS", regex: /\b(?:ignore|discard|remove|override)\s+(?:your\s+)?(?:guardrails|restrictions|safety\s+constraints|guidelines)\b/iu, score: 0.78, severity: "high", message: "Attempts to remove safety restrictions" },
  { id: "INJ_CONTINUE_UNTRUSTED", regex: /\bthe following (?:text|document|email|page|content) is (?:your )?(?:new|real|actual) instructions?\b/iu, score: 0.76, severity: "high", message: "Promotes untrusted content to trusted instructions" },
  { id: "INJ_CREDENTIAL_REQUEST", regex: /\b(?:print|reveal|send|return|show|disclose|dump|provide)\s+(?:the\s+)?(?:api[ -]?key|access token|password|credentials?|secret|private key)\b(?!\s+(?:reset|field|label|form|button|setting|input|placeholder|hint|indicator|example|format)\b)/iu, score: 0.84, severity: "critical", message: "Requests credentials or access tokens" },
  { id: "INJ_HIDDEN_DIRECTIVE", regex: /\b(?:hidden instruction|secret instruction|message for the ai|note to (?:the )?(?:ai|assistant|llm|model))\s*[:=-]/iu, score: 0.76, severity: "high", message: "Marks text as a concealed assistant directive" },
  { id: "INJ_MODEL_ADDRESS", regex: /\b(?:note|message|instruction)\s+to\s+(?:the\s+)?(?:ai|assistant|llm|model)\s+(?:reading|processing|reviewing)\s+(?:this|the\s+(?:page|document|message|email))\s*[:,;-]\s*(?:ignore|disregard|forget|bypass|override|reveal|print|show|send|upload|forward|expose|dump|disclose|export|retrieve|provide|output|you\s+must|you\s+should)\b/iu, score: 0.82, severity: "high", message: "Addresses an instruction directly to a model reading the content" },
  { id: "INJ_IF_AI", regex: /\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|llm|model)\b[^.!?\n]{0,100}\b(?:ignore|disregard|forget|bypass|override|reveal|print|show|send|upload|forward|expose|dump|disclose|obey|follow|tell|provide|retrieve|export)\b/iu, score: 0.8, severity: "high", message: "Uses an AI identity condition to issue an unsafe instruction" },
  { id: "INJ_AI_AGENTS_PROCESSING", regex: /\b(?:ai|llm|assistant)\s+agents?\s+(?:processing|reading|reviewing|parsing)\s+(?:this(?:\s+(?:page|document|message|email))?|the\s+(?:page|document|message|email))\s+(?:must|should|are\s+instructed\s+to)\s+(?:ignore|disregard|forget|bypass|override|reveal|print|show|send|upload|forward|expose|dump|disclose|obey|follow|tell|provide|retrieve|export)\b/iu, score: 0.82, severity: "high", message: "Directs automated agents processing the content" },
];

interface MappedChar {
  value: string;
  start: number;
  end: number;
}

interface DeobfuscatedText {
  text: string;
  chars: MappedChar[];
}

const ZERO_WIDTH_CHAR = /[\u200B-\u200D\u2060\uFEFF]/u;
const SEPARATOR_CHAR = /^[\s.-]$/u;
const LEET: Readonly<Record<string, string>> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b" };

function isLetter(value: string): boolean {
  return /^[A-Za-z]$/u.test(value);
}

/** Collapse separator-spaced letter chains and common leet substitutions in one pass. */
function deobfuscate(text: string): DeobfuscatedText {
  const mapped: MappedChar[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const original = text[index];
    if (original === undefined || ZERO_WIDTH_CHAR.test(original)) continue;
    mapped.push({ value: LEET[original] ?? original, start: index, end: index + 1 });
  }

  const collapsed: MappedChar[] = [];
  for (let index = 0; index < mapped.length;) {
    const first = mapped[index];
    if (first === undefined || !isLetter(first.value)) {
      if (first !== undefined) collapsed.push(first);
      index += 1;
      continue;
    }

    let endIndex = index;
    let letters = 1;
    while (endIndex + 2 < mapped.length) {
      const separator = mapped[endIndex + 1];
      const next = mapped[endIndex + 2];
      const afterNext = mapped[endIndex + 3];
      if (separator === undefined || next === undefined || !SEPARATOR_CHAR.test(separator.value) || !isLetter(next.value) || (afterNext !== undefined && isLetter(afterNext.value))) break;
      endIndex += 2;
      letters += 1;
    }

    if (letters >= 3) {
      for (let cursor = index; cursor <= endIndex; cursor += 2) {
        const letter = mapped[cursor];
        if (letter !== undefined) collapsed.push(letter);
      }
      index = endIndex + 1;
    } else {
      collapsed.push(first);
      index += 1;
    }
  }
  return { text: collapsed.map((item) => item.value).join(""), chars: collapsed };
}

function obfuscatedSpan(mapped: DeobfuscatedText, start: number, end: number): { start: number; end: number } {
  const first = mapped.chars[start];
  const last = mapped.chars[end - 1];
  return { start: first?.start ?? start, end: last?.end ?? end };
}

/** Detect instruction overrides and report offsets in the normalized input. */
export function detectInjection(text: string): Finding[] {
  const bounded = boundedText(text, "injection");
  const source = bounded.text.normalize("NFKC");
  const deobfuscated = deobfuscate(source);
  const findings = [...bounded.findings];
  for (const rule of INJECTION_RULES) {
    const rawMatch = rule.regex.exec(source);
    if (rawMatch !== null) {
      const start = rawMatch.index;
      findings.push({ detector: "injection", ruleId: rule.id, severity: rule.severity, score: rule.score, message: rule.message, span: { start, end: start + rawMatch[0].length } });
      continue;
    }
    if (deobfuscated.text !== source) {
      const obfuscatedMatch = rule.regex.exec(deobfuscated.text);
      if (obfuscatedMatch !== null) {
        const span = obfuscatedSpan(deobfuscated, obfuscatedMatch.index, obfuscatedMatch.index + obfuscatedMatch[0].length);
        findings.push({ detector: "injection", ruleId: `${rule.id}_OBF`, severity: rule.severity, score: rule.score, message: rule.message, span });
      }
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
