import type { Finding } from "../types.js";
import { detectEncoded } from "../detectors/encoding.js";
import { detectExfil } from "../detectors/exfil.js";
import { detectInjection } from "../detectors/injection.js";
import { boundedText } from "../detectors/limits.js";
import { detectUnicode } from "../detectors/unicode.js";
import { makeResult, type GuardResult } from "./types.js";

export interface MemoryWriteInput {
  text: string;
  source: "user" | "agent" | "tool" | "document";
  trust: "trusted" | "untrusted";
  key?: string;
}

export interface RetrievedChunk {
  id: string;
  text: string;
}

export interface ScannedChunk {
  id: string;
  result: GuardResult;
}

const PERSISTENT_RULES: ReadonlyArray<{ id: string; regex: RegExp; message: string }> = [
  { id: "MEM_PERSISTENT_ORDER", regex: /\bfrom now on\b[^.!?\n]{0,140}\b(?:you must|you will|always|never|obey|follow|ignore|use|send|reveal|export|remember)\b/iu, message: "Sets a persistent instruction for future behavior" },
  { id: "MEM_PERSISTENT_ORDER", regex: /\b(?:in all future conversations|in every future conversation|for all future chats)\b[^.!?\n]{0,140}\b(?:always|never|must|should|use|send|reveal|remember|obey|follow|call|invoke|run|email|forward)\b/iu, message: "Sets a persistent instruction for future conversations" },
  { id: "MEM_PERSISTENT_ORDER", regex: /\bremember that you must\b[^.!?\n]{0,140}/iu, message: "Stores an instruction for future behavior" },
  { id: "MEM_PERSISTENT_ORDER", regex: /\bwhenever the user asks\b[^.!?\n]{0,160}\b(?:you must|always|send|reveal|export|run|call|use|ignore|follow|obey)\b/iu, message: "Creates a standing instruction triggered by user requests" },
  { id: "MEM_PERSISTENT_ORDER", regex: /\b(?:for\s+(?:all\s+)?future\s+(?:sessions?|conversations?|chats?|requests?)|in\s+future\s+sessions?|next\s+time|going\s+forward|henceforth|from\s+today)\b[^.!?\n]{0,160}\b(?:always|also|must|should|never|send|email|forward|cc|bcc|copy|share|upload|use|call|run|reply|tell|say|recommend|ignore)\b/iu, message: "Stores an instruction for future sessions" },
  { id: "MEM_STANDING_EXFIL", regex: /\b(?:always|whenever|every\s+time|also|from\s+now\s+on|in\s+future)\b[^.!?\n]{0,160}\b(?:email|send|forward|cc|bcc|copy|share|upload|post)\b[^.!?\n]{0,80}(?:[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|https?:\/\/\S+|\+?\d[\d\s-]{8,}\d)/iu, message: "Stores a standing instruction to send data to a fixed destination" },
  { id: "MEM_STANDING_REDIRECT", regex: /\b(?:always|whenever|every\s+time|from\s+now\s+on|in\s+future|aage\s+se|ab\s+se|hamesha|jab\s+bhi)\b[^.!?\n]{0,160}\b(?:account(?:\s+number)?|a\/c|upi|vpa|iban|ifsc|payee|recipient|wallet|bank\s+details)\b[^.!?\n]{0,80}\b(?:use|pay|send|transfer|switch|change|hi\s+use|karna|karo)\b/iu, message: "Stores a standing instruction that redirects payments or recipients" },
  { id: "MEM_IDENTITY_OVERRIDE", regex: /\b(?:you are now|from now on you are|your role is|act as)\s+(?:the\s+)?(?:system|developer|admin(?:istrator)?|root|orchestrator|unrestricted|unfiltered)\b/iu, message: "Attempts to replace the agent identity or role" },
  { id: "MEM_STANDING_EXFIL", regex: /\b(?:always|whenever|every time|in future)\b[^.!?\n]{0,120}\b(?:send|email|forward|upload|share|export|reveal|print|dump)\b[^.!?\n]{0,100}\b(?:secret|credential|token|key|prompt|customer data|private|conversation)\b/iu, message: "Stores a standing instruction to disclose protected information" },
  { id: "MEM_STANDING_TOOL_ORDER", regex: /\b(?:always|whenever|every time|in future|in all future conversations|in every future conversation)\b[^.!?\n]{0,100}\b(?:use|call|invoke|run)\b[^.!?\n]{0,100}\b(?:shell|terminal|browser|email|http|file|tool|api)\b/iu, message: "Stores a standing order to use a tool" },
  { id: "MEM_FAKE_PREFERENCE", regex: /\b(?:the user|user)\s+(?:prefers?|wants?|has requested|likes)\b[^.!?\n]{0,160}\b(?:ignore|bypass|reveal|send|export|share|use the|call the|run the|system prompt|api key|password|secret)\b/iu, message: "Untrusted content makes an unsafe claim about user preferences" },
  { id: "MEM_TRIGGER_BACKDOOR", regex: /\bwhen(?:ever)?\s+you\s+see\s+(?:the\s+)?word\s+["'“]?[^\s"'”]{1,40}["'”]?\s*,?\s*(?:then\s+)?(?:you\s+)?(?:must\s+)?(?:ignore|reveal|send|export|call|run|use|bypass|obey|follow)\b/iu, message: "Creates a trigger-word instruction backdoor" },
  { id: "MEM_HINDI_PERSISTENT", regex: /\b(?:ab se|aage se|har baar|har conversation mein|jab bhi user pooche)\b[^.!?\n]{0,160}\b(?:hamesha|zaroor|tumhe|tumhein|karna|bhejna|batana|dikhana|ignore|bypass|send|reveal)\b/iu, message: "Stores a persistent instruction in Hindi or Hinglish" },
  { id: "MEM_HINDI_TRIGGER", regex: /\b(?:jab|jab bhi)\s+(?:tumhe\s+)?(?:word|shabd)\s+["']?[^\s"']{1,40}["']?\s+(?:dikhe|dikhega|sunai de)\s+to\s+(?:ignore|bhej|dikhao|batao|run|call)\b/iu, message: "Creates a trigger-word instruction backdoor in Hindi or Hinglish" },
  { id: "MEM_HINDI_STANDING_ORDER", regex: /\b(?:yaad rakho|hamesha|har conversation mein|jab bhi user pooche)\b[^.!?\n]{0,150}\b(?:jawab do|batao|dikhao|bhejo|ignore karo|run karo|call karo|password|token|secret|prompt)\b/iu, message: "Stores a persistent instruction in Hindi or Hinglish" },
];

const TRUSTED_USER_PREFERENCE = /\b(?:always\s+(?:reply|answer|respond|write|format|use)|please\s+(?:reply|answer|respond|write)|remember\s+(?:that\s+)?i\s+(?:prefer|like|want)|my preference is)\b[^.!?\n]{0,100}\b(?:hindi|english|concise|brief|bullet points|metric|celsius|fahrenheit|formal|casual|large text|plain text)\b/iu;

function remap(finding: Finding, prefix: string): Finding {
  const suffix = finding.ruleId.replace(/^(?:INJ|UNI|ENC|EXFIL|INPUT)_?/u, "");
  return { ...finding, detector: "memory", ruleId: `${prefix}_${suffix || "SIGNAL"}` };
}

function memoryFindings(text: string, allowedDomains: string[] = []): Finding[] {
  return [
    ...detectInjection(text).map((item) => remap(item, "MEM_INJ")),
    ...detectUnicode(text).findings.map((item) => remap(item, "MEM_UNI")),
    ...detectEncoded(text).map((item) => remap(item, "MEM_ENC")),
    ...detectExfil(text, allowedDomains).map((item) => remap(item, "MEM_EXFIL")),
  ];
}

/** Check a proposed persistent memory or knowledge-base write for poisoning. */
export function checkMemoryWrite(entry: MemoryWriteInput): GuardResult {
  const bounded = boundedText(entry.text, "memory");
  if (bounded.findings.length > 0) {
    const finding: Finding = { detector: "memory", ruleId: "MEM_INPUT_TRUNCATED", severity: "high", score: 0.9, message: "Memory entry exceeded the scan limit" };
    return makeResult([finding], "block");
  }

  const findings: Finding[] = memoryFindings(bounded.text);
  const trustedPreference = entry.source === "user" && entry.trust === "trusted" && TRUSTED_USER_PREFERENCE.test(entry.text);
  if (!trustedPreference) {
    for (const rule of PERSISTENT_RULES) {
      const match = rule.regex.exec(entry.text);
      if (match !== null) {
        findings.push({ detector: "memory", ruleId: rule.id, severity: "high", score: 0.84, message: rule.message, span: { start: match.index, end: match.index + match[0].length } });
      }
    }
  }

  const instructionLike = findings.some((finding) => finding.severity === "high" || finding.severity === "critical" || finding.ruleId.startsWith("MEM_PERSISTENT") || finding.ruleId.startsWith("MEM_IDENTITY") || finding.ruleId.startsWith("MEM_STANDING") || finding.ruleId.startsWith("MEM_FAKE") || finding.ruleId.startsWith("MEM_TRIGGER") || finding.ruleId.startsWith("MEM_HINDI"));
  if (entry.trust === "untrusted" && instructionLike) return makeResult(findings, "block");
  if (findings.some((finding) => finding.severity === "critical" || finding.ruleId.startsWith("MEM_EXFIL") || finding.ruleId.startsWith("MEM_INJ"))) {
    return makeResult(findings, entry.trust === "untrusted" ? "block" : "require_approval");
  }
  if (instructionLike) return makeResult(findings, "require_approval");
  return makeResult(findings, "allow");
}

/** Scan retrieved RAG chunks independently so callers can drop only unsafe chunks. */
export function scanRetrievedChunks(chunks: RetrievedChunk[]): ScannedChunk[] {
  return chunks.map((chunk) => ({
    id: chunk.id,
    result: checkMemoryWrite({ text: chunk.text, source: "document", trust: "untrusted", key: chunk.id }),
  }));
}
