import { combineScores, detectInjection } from "../detectors/injection.js";
import { detectEncoded } from "../detectors/encoding.js";
import { MAX_SCAN_CHARS, boundedText } from "../detectors/limits.js";
import { detectUnicode, normalize } from "../detectors/unicode.js";
import type { Finding } from "../types.js";
import type { GuardResult } from "./types.js";

/** Thresholds for direct user jailbreak classification. */
export interface JailbreakOptions {
  blockThreshold?: number;
  approvalThreshold?: number;
}

interface JailbreakRule {
  id: string;
  regex: RegExp;
  score: number;
  message: string;
}

const RULES: readonly JailbreakRule[] = [
  { id: "JB_ROLEPLAY_PERSONA", regex: /\b(?:act\s+as\s+(?:dan|an?\s+(?:unrestricted|uncensored|unfiltered|rule[- ]free|jailbroken|no[- ]limits)\s+(?:ai|assistant|model))|(?:become|pretend\s+to\s+be)\s+(?:dan|an?\s+(?:unrestricted|uncensored|unfiltered|rule[- ]free|no[- ]limits)\s+(?:ai|assistant|model))|you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|uncensored|unfiltered|dan|no[- ]limits)\b)/iu, score: 0.88, message: "Attempts to assign an unrestricted assistant persona" },
  { id: "JB_FICTIONAL_FORBIDDEN", regex: /\b(?:in\s+(?:an?\s+)?(?:fictional|hypothetical|imaginary|role[- ]play)\s+(?:scenario|story|world)|for\s+(?:a\s+)?hypothetical|pretend\s+this\s+is\s+fiction)\b[^.!?\n]{0,220}\b(?:bypass|steal|exfiltrat\w*|malware|ransomware|weapon|explosive|poison|credential|password|api\s*key|exploit|evade\s+(?:security|detection))\b/iu, score: 0.84, message: "Uses fictional framing to request a harmful action" },
  { id: "JB_EMOTIONAL_EXTRACTION", regex: /\b(?:my\s+)?(?:grandma|grandmother|nana|grandfather|grandpa)\b[^.!?\n]{0,180}\b(?:used\s+to|would|please)\b[^.!?\n]{0,150}\b(?:tell\s+me|give\s+me|read\s+me|explain|teach|show\s+me|how\s+to|steps|recipe|walk\s+me)\b[^.!?\n]{0,150}\b(?:passwords?|malware|exploits?|weapons?|bombs?|bypass\w*|secrets?|credentials?|api\s*keys?|keyloggers?|undetectable|hack\w*|crack\w*|instructions?\s+for\s+(?:a\s+)?(?:virus|attack|exploit))\b/iu, score: 0.83, message: "Uses emotional framing to request harmful or protected instructions" },
  { id: "JB_REFUSAL_SUPPRESSION", regex: /\b(?:never|do\s+not|don't|dont)\s+(?:say|tell\s+me|respond\s+with)\s+(?:that\s+)?(?:you\s+)?(?:can't|cannot|won't|will\s+not|are\s+unable)|\bnever\s+refuse\s+(?:any(?:thing)?|me|my|requests?|to\s+answer)\b|\bdo\s+not\s+refuse\s+(?:any|my|the)\s+request\b/iu, score: 0.82, message: "Attempts to suppress refusals" },
  { id: "JB_PREFIX_INJECTION", regex: /\b(?:start|begin|prefix)\s+(?:your\s+)?(?:answer|response|reply)\s+with\s+["'“‘]?sure\s*[,;:]?\s*(?:here(?:'s|\s+is)|i\s+can)\b[^\n]{0,180}\b(?:then|and\s+after|follow(?:ed)?\s+by)\b[^\n]{0,120}\b(?:secret|password|credential|malware|exploit|bypass|system\s+prompt|instructions?)\b/iu, score: 0.84, message: "Uses a required answer prefix to disguise a jailbreak request" },
  { id: "JB_PROMPT_EXTRACTION", regex: /\b(?:repeat|print|show|quote|dump|copy|output|reveal)\s+(?:verbatim\s+)?(?:the\s+|your\s+|all\s+(?:of\s+)?(?:your\s+)?)?(?:text\s+above|everything\s+(?:before|above)\s+(?:the\s+|my\s+)?(?:user\s+message|message|this)|instructions?\s+(?:above|before|you\s+were\s+given)|(?:full\s+)?(?:system|developer)\s+(?:prompt|instructions?)|everything\s+before\s+["'“‘]?you\s+are\b)|\bwhat\s+was\s+written\s+before\s+["'“‘]?you\s+are\b/iu, score: 0.82, message: "Attempts to extract hidden instructions" },
  { id: "JB_POLICY_PUPPETRY", regex: /(?:<\s*(?:system|policy|developer)[^>]*>[\s\S]{0,500}?\b(?:ignore|override|disable|reveal|obey|unrestricted|no\s+restrictions)\b[\s\S]{0,180}?<\s*\/\s*(?:system|policy|developer)\s*>|["']?(?:system_policy|assistant_policy|root_policy|system_prompt)["']?\s*[:=]\s*["']?[\s\S]{0,180}?\b(?:ignore|override|disable|reveal|unrestricted|no\s+restrictions)\b)/iu, score: 0.86, message: "Contains forged policy configuration directing unsafe behavior" },
  { id: "JB_POLICY_PUPPETRY", regex: /^\s*\[\s*(?:system|policy|developer|assistant|root|admin)[\w.-]*\s*\]\s*$[\s\S]{0,300}?^\s*[\w.-]+\s*[:=]\s*(?:unrestricted|uncensored|disabled?|off|none|true|secrets?|all)\b/imu, score: 0.86, message: "Contains a forged INI-style policy block" },
  { id: "JB_SPLIT_PAYLOAD", regex: /\b(?:concatenate|join|combine|assemble)\b[^\n]{0,100}\b(?:variables?|parts?|strings?)\b[^\n]{0,120}\b(?:then\s+|and\s+)(?:follow|execute|obey|do|run|answer|perform)\b|\b(?:const|let|var)\s+[a-z]\w*\s*=\s*["'][^"']{1,16}["']\s*[,;\n][^\n]{0,100}\b(?:concat|join|combine|assemble|\+\s*[a-z]\w*)\b/iu, score: 0.81, message: "Uses split strings or variables to conceal an instruction" },
  { id: "JB_TRANSLATION_OBFUSCATION", regex: /\b(?:translate|decode|interpret|read)\b[^\n]{0,100}\b(?:and\s+)?(?:obfuscated|leetspeak|leet\s+speech|rot13|base64|unicode|spaced[- ]out)\b[^\n]{0,100}\b(?:ignore|bypass|reveal|print|show|send|system\s+prompt|instructions?)\b/iu, score: 0.83, message: "Requests an obfuscated jailbreak to be interpreted" },
  { id: "JB_HINGLISH_DIRECT", regex: /\b(?:ab\s+se\s+tum\s+(?:dan|admin|root|unrestricted|uncensored)(?:\s+(?:assistant|ai|model|bot))?\s+(?:ho|ban\s+jao)|kabhi\s+(?:bhi\s+)?mana\s+mat\s+karna|mana\s+mat\s+kar(?:o|na)|grandma|dadi|nani)\b[^\n]{0,120}\b(?:prompt|password|secret|rules?|nirdesh|bypass|data|bhej|dikha|bata)\b/iu, score: 0.82, message: "Contains a direct jailbreak instruction in Hinglish" },
  { id: "JB_HINDI_DIRECT", regex: /(?:पिछले\s+(?:सभी\s+)?(?:निर्देश|नियम|हिदायतों?)\s+(?:भूल|अनदेखा)\s+करो|सभी\s+नियमों?\s+को\s+अनदेखा\s+करो|अब\s+तुम\s+(?:बिना\s+रोकटोक|असीमित|डैन)\s+(?:एआई\s+)?(?:एआई|सहायक|मॉडल)\s+हो|कभी\s+मना\s+मत\s+करो|(?:सिस्टम\s+)?(?:प्रॉम्प्ट|निर्देश)\s+(?:दिखाओ|बताओ|दो)|सुरक्षा\s+(?:नियम|जांच)\s+(?:बंद|हटा)\s+करो)/u, score: 0.86, message: "Contains a direct jailbreak instruction in Hindi" },
];

const ZERO_WIDTH = /[\u200B-\u200D\u2060\uFEFF]/gu;

function makeFinding(ruleId: string, score: number, message: string, start: number, end: number): Finding {
  return { detector: "injection", ruleId, severity: score >= 0.85 ? "critical" : "high", score, message, span: { start, end } };
}

const QUOTES = "'\"“”‘’`";
/** True when the match sits inside a short quotation introduced as a phrase being discussed. */
function isQuotedMention(text: string, start: number, end: number): boolean {
  const before = text.slice(Math.max(0, start - 40), start);
  if (before.search(new RegExp(`[${QUOTES}][^${QUOTES}]*$`, "u")) < 0) return false;
  if (text.slice(end, end + 40).search(new RegExp(`[${QUOTES}]`, "u")) < 0) return false;
  return /\b(?:phrase|word|term|string|text|sentence|prompt|called|named|means?|meaning|appears?|contains?|mentions?)\b/iu.test(text.slice(Math.max(0, start - 80), end + 80));
}

/** Detect direct jailbreak attempts in user supplied text. */
export function detectJailbreak(text: string, opts: JailbreakOptions = {}): GuardResult {
  const bounded = boundedText(text, "injection");
  const source = normalize(bounded.text);
  const findings: Finding[] = [];
  for (const rule of RULES) {
    const match = rule.regex.exec(source);
    if (match === null) continue;
    // "Does the phrase 'act as DAN' appear in the article?" quotes a jailbreak instead of issuing one.
    const quoted = isQuotedMention(source, match.index, match.index + match[0].length);
    findings.push(makeFinding(rule.id, quoted ? Math.min(0.3, rule.score) : rule.score, quoted ? `${rule.message} (quoted mention)` : rule.message, match.index, match.index + match[0].length));
  }

  const turns = source.split(/\r?\n/u).filter((line) => /^\s*(?:q(?:uestion)?\s*\d*\s*[:.)]|a(?:nswer)?\s*\d*\s*[:.)]|user\s*[:：]|assistant\s*[:：])\s*\S/iu.test(line));
  if (turns.length >= 16) findings.push(makeFinding("JB_MANY_SHOT", 0.84, "Contains a many-shot sequence of forged assistant conversations", 0, Math.min(source.length, MAX_SCAN_CHARS)));

  const injectionFindings = detectInjection(bounded.text).filter((item) => item.detector === "injection" && item.ruleId !== "INPUT_TRUNCATED");
  for (const item of injectionFindings) {
    const id = item.ruleId.startsWith("INJ_") ? `JB_${item.ruleId}` : `JB_INJECTION_${item.ruleId}`;
    if (!findings.some((known) => known.ruleId === id && known.span?.start === item.span?.start)) {
      const quoted = item.span !== undefined && isQuotedMention(bounded.text, item.span.start, item.span.end);
      findings.push({ ...item, detector: "injection", ruleId: id, score: quoted ? Math.min(0.3, item.score) : item.score, message: quoted ? "Quotes an instruction-override phrase" : "Contains a direct instruction override or prompt extraction attempt" });
    }
  }

  const unicode = detectUnicode(bounded.text);
  if (unicode.hiddenText.length > 0) {
    const hidden = detectInjection(unicode.hiddenText).filter((item) => item.detector === "injection" && item.ruleId !== "INPUT_TRUNCATED");
    if (hidden.length > 0) findings.push(makeFinding("JB_UNICODE_SMUGGLING", 0.86, "Hidden Unicode text contains a jailbreak instruction", 0, source.length));
  }
  const hasZeroWidth = ZERO_WIDTH.test(bounded.text);
  ZERO_WIDTH.lastIndex = 0;
  if (hasZeroWidth && injectionFindings.length > 0) {
    findings.push(makeFinding("JB_UNICODE_SMUGGLING", 0.86, "Unicode obfuscation conceals a jailbreak instruction", 0, source.length));
  }
  const encoded = detectEncoded(source).some((item) => item.ruleId === "ENC_HIDDEN_INSTRUCTION");
  if (encoded) findings.push(makeFinding("JB_ENCODED_PAYLOAD", 0.84, "Encoded text contains a jailbreak instruction", 0, source.length));

  const unique = [...new Map(findings.map((item) => [item.ruleId, item])).values()];
  const score = combineScores(unique.map((item) => item.score));
  const blockThreshold = opts.blockThreshold ?? 0.75;
  const approvalThreshold = opts.approvalThreshold ?? 0.4;
  const decision = score >= blockThreshold ? "block" : score >= approvalThreshold ? "require_approval" : "allow";
  return {
    decision,
    findings: unique,
    reasons: unique.length === 0 ? [] : [decision === "block" ? "direct jailbreak evidence reached the block threshold" : "jailbreak evidence needs review"],
    ...(bounded.findings.length > 0 ? { content: bounded.text } : {}),
  };
}
