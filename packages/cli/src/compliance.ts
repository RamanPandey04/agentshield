import type { Policy } from "@agentshield-raman/core";

/**
 * `agentshield compliance`: map what a policy actually enables to common AI-security frameworks. This is an
 * engineering checklist, not a certification or legal opinion: it says which AgentShield control addresses a risk
 * and whether this policy turns it on.
 */
export type ControlStatus = "enforced" | "partial" | "available" | "not-covered";

export interface ControlRow {
  framework: string;
  id: string;
  title: string;
  status: ControlStatus;
  how: string;
}

interface Features {
  approvals: boolean;
  guards: Set<string>;
  taintRule: boolean;
  exfilDomains: boolean;
  budget: boolean;
  loop: boolean;
  argConstraints: boolean;
  piiRedaction: boolean;
  failClosed: boolean;
  defaultDeny: boolean;
}

function features(policy: Policy): Features {
  const agents = Object.values(policy.agents);
  const tools = agents.flatMap((agent) => Object.values(agent.tools));
  return {
    approvals: tools.some((tool) => tool.approval === "required") || agents.some((agent) => agent.after_untrusted_content?.mode === "approval"),
    guards: new Set(tools.flatMap((tool) => (tool.guards ?? []).map((guard) => guard.type))),
    taintRule: agents.some((agent) => agent.after_untrusted_content !== undefined),
    exfilDomains: (policy.exfil?.allowed_domains.length ?? 0) > 0,
    budget: agents.some((agent) => agent.budget !== undefined),
    loop: agents.some((agent) => agent.loop !== undefined),
    argConstraints: tools.some((tool) => tool.args !== undefined && Object.keys(tool.args).length > 0),
    piiRedaction: policy.defaults.redact_pii_in_results,
    failClosed: policy.defaults.fail_mode === "closed",
    defaultDeny: true, // the policy engine denies unlisted tools by construction
  };
}

/** Build the control matrix for a policy. */
export function complianceMatrix(policy: Policy): ControlRow[] {
  const f = features(policy);
  const g = (type: string): boolean => f.guards.has(type);
  const anyAction = g("command") || g("sql") || g("path") || g("payment") || g("message") || g("url");
  const rows: ControlRow[] = [];
  const add = (framework: string, id: string, title: string, status: ControlStatus, how: string): void => {
    rows.push({ framework, id, title, status, how });
  };
  const L = "OWASP LLM Top 10 (2025)";
  add(L, "LLM01", "Prompt Injection", "enforced", "Detector cascade on every tool result (regex, Prompt Guard, LLM judge), span sanitisation, hidden-markup check; checkUserInput for direct jailbreaks");
  add(L, "LLM02", "Sensitive Information Disclosure", f.piiRedaction ? "enforced" : "partial", `Secrets in arguments block; PII redaction in results is ${f.piiRedaction ? "on" : "off (defaults.redact_pii_in_results)"}; honeytokens and the credential broker are available`);
  add(L, "LLM03", "Supply Chain", "available", "agentshield scan-mcp (MCP packages), scan-model (pickle/PyTorch), MCP manifest pinning (--pin), package-install guard");
  add(L, "LLM04", "Data and Model Poisoning", "available", "checkMemoryWrite / scanRetrievedChunks for memory and RAG writes; scan-model for model files");
  add(L, "LLM05", "Improper Output Handling", f.exfilDomains ? "enforced" : "partial", `checkModelOutput strips exfiltrating images/links${f.exfilDomains ? "" : "; set exfil.allowed_domains so your own links are kept and everything else is treated as external"}`);
  add(L, "LLM06", "Excessive Agency", anyAction || f.approvals ? "enforced" : "partial", `Default-deny tool allow-list, argument constraints${f.approvals ? ", human approval" : ""}${anyAction ? `, argument guards (${[...f.guards].join(", ")})` : "; add argument guards for shell/URL/SQL/file/payment/message tools"}`);
  add(L, "LLM07", "System Prompt Leakage", "available", "Canary tokens and checkModelOutput system-prompt overlap check (pass canaries/systemPrompt to the Shield)");
  add(L, "LLM08", "Vector and Embedding Weaknesses", "available", "scanRetrievedChunks drops poisoned RAG chunks before they reach the model");
  add(L, "LLM09", "Misinformation", "not-covered", "Out of scope: AgentShield checks security, not factual accuracy");
  add(L, "LLM10", "Unbounded Consumption", f.budget || f.loop ? "enforced" : "available", `${f.budget ? "Per-agent call budgets" : "Budgets not set"}${f.loop ? ", loop/runaway-cost detection" : "; add agents.<id>.loop"}; context-flooding guard`);

  const A = "OWASP Agentic AI Threats (T1-T15)";
  add(A, "T1", "Memory Poisoning", "available", "checkMemoryWrite blocks untrusted standing orders, payee redirection and trigger-word backdoors");
  add(A, "T2", "Tool Misuse", anyAction ? "enforced" : "partial", anyAction ? `Argument guards: ${[...f.guards].join(", ")}` : "Allow-list only; add argument guards");
  add(A, "T3", "Privilege Compromise", f.taintRule ? "enforced" : "partial", `${f.taintRule ? "after_untrusted_content gates outbound tools once a session reads untrusted text" : "Add after_untrusted_content to gate outbound tools"}; credential broker keeps secrets out of the agent`);
  add(A, "T4", "Resource Overload", f.budget || f.loop ? "enforced" : "available", "Budgets, loop detector, context-flooding guard");
  add(A, "T5", "Cascading Hallucination", "not-covered", "Out of scope (accuracy)");
  add(A, "T6", "Intent Breaking & Goal Manipulation", "enforced", "Injection detection on tool results, hidden-text blocking, taint tracking");
  add(A, "T7", "Misaligned & Deceptive Behaviors", "partial", "Policy limits what any agent can do; anomaly detector flags behaviour outside the agent's baseline");
  add(A, "T8", "Repudiation & Untraceability", "enforced", "Audit events for every decision; tamper-evident hash chain with verifiable checkpoints");
  add(A, "T9", "Identity Spoofing & Impersonation", "available", "Per-agent gateway keys; signed agent-to-agent messages (HMAC, nonce, expiry)");
  add(A, "T10", "Overwhelming Human-in-the-Loop", f.approvals ? "partial" : "available", "Approvals bound to exact arguments and single-use; risk reasons shown with each request");
  add(A, "T11", "Unexpected RCE and Code Attacks", g("command") || g("package") ? "enforced" : "available", "Shell command guard (incl. encoded/nested commands), package-install guard, rules-file backdoor scan");
  add(A, "T12", "Agent Communication Poisoning", "available", "scanAgentMessage + verifyAgentMessage for messages between agents");
  add(A, "T13", "Rogue Agents in Multi-Agent Systems", "available", "Kill switch (global/agent/session/tool), anomaly detector");
  add(A, "T14", "Human Attacks on Multi-Agent Systems", "partial", "Per-agent policies and keys limit blast radius");
  add(A, "T15", "Human Manipulation", "partial", "checkModelOutput removes deceptive exfiltration links; content safety is out of scope");

  const D = "India DPDP Act 2023";
  add(D, "s.8(5)", "Reasonable security safeguards to prevent personal data breach", f.piiRedaction && f.failClosed ? "enforced" : "partial", "PII (Aadhaar with Verhoeff, PAN, cards, Indian mobiles, email) redacted from tool results; secrets blocked; fail-closed");
  add(D, "s.8(6)", "Breach intimation (needs detection and records)", "partial", "Audit log, honeytoken triggers and kill switch give detection and evidence; notifying the Board is your process");
  add(D, "s.8(7) / s.12", "Erasure when the purpose is served / on request", "available", "Gateway: DELETE /v1/sessions/:id/data, POST /v1/erasure and RETENTION_DAYS purge AgentShield's own records (the audit chain records the erasure); data in your agent's memory and systems is yours to erase");

  const E = "EU AI Act";
  add(E, "Art. 12", "Record-keeping (automatic logs)", "enforced", "Every decision is logged with reasons and rule ids; chain verification");
  add(E, "Art. 14", "Human oversight", f.approvals ? "enforced" : "available", "Human approval for risky tools, kill switch");
  add(E, "Art. 15", "Accuracy, robustness and cybersecurity", "partial", "Adversarial-input defences documented with measured benchmark numbers");
  return rows;
}

const MARK: Record<ControlStatus, string> = { enforced: "Enforced", partial: "Partial", available: "Available (not configured)", "not-covered": "Not covered" };

/** Markdown report. */
export function formatCompliance(rows: readonly ControlRow[], policyName: string): string {
  const lines = [`# AgentShield control mapping: ${policyName}`, "", "Engineering checklist generated from the policy file. It is not a certification, audit or legal advice.", ""];
  for (const framework of [...new Set(rows.map((row) => row.framework))]) {
    lines.push(`## ${framework}`, "", "| ID | Risk | Status | How |", "| --- | --- | --- | --- |");
    for (const row of rows.filter((item) => item.framework === framework)) lines.push(`| ${row.id} | ${row.title} | ${MARK[row.status]} | ${row.how.replace(/\|/gu, "\\|")} |`);
    lines.push("");
  }
  const counts = rows.reduce<Record<string, number>>((acc, row) => ({ ...acc, [row.status]: (acc[row.status] ?? 0) + 1 }), {});
  lines.push(`Summary: ${counts.enforced ?? 0} enforced, ${counts.partial ?? 0} partial, ${counts.available ?? 0} available but not configured, ${counts["not-covered"] ?? 0} not covered.`, "");
  return lines.join("\n");
}
