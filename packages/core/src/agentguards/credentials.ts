import type { Finding } from "../types.js";

/**
 * Credential broker: the agent never holds real secrets. It writes a placeholder such as `{{secret:GITHUB_TOKEN}}`
 * in a tool argument; after the call passes every check, the gateway swaps in the real value, but only for the tools
 * and destination domains that secret is scoped to. Tool results are scrubbed of the real values before the model
 * sees them, so a prompt injection cannot make the agent read a key back out.
 */
export interface BrokeredSecret {
  name: string;
  value: string;
  /** Tools allowed to receive this secret. */
  tools: string[];
  /** If set, the call's destination host must match one of these (suffix match). */
  domains?: string[];
}

export interface SecretSource {
  get(name: string): BrokeredSecret | undefined;
  all(): readonly BrokeredSecret[];
}

export class MemorySecretSource implements SecretSource {
  private readonly secrets = new Map<string, BrokeredSecret>();
  constructor(secrets: readonly BrokeredSecret[] = []) {
    for (const secret of secrets) this.secrets.set(secret.name, secret);
  }
  get(name: string): BrokeredSecret | undefined {
    return this.secrets.get(name);
  }
  all(): readonly BrokeredSecret[] {
    return [...this.secrets.values()];
  }
}

const PLACEHOLDER = /\{\{\s*secret:([A-Za-z0-9_.-]{1,100})\s*\}\}/gu;

export interface InjectResult {
  ok: boolean;
  args?: Record<string, unknown>;
  findings: Finding[];
  /** Names of secrets injected (never values). */
  used: string[];
}

function hostMatches(host: string, domains: readonly string[]): boolean {
  const h = host.toLowerCase();
  return domains.some((domain) => {
    const d = domain.toLowerCase().replace(/^\*?\./u, "");
    return h === d || h.endsWith(`.${d}`);
  });
}

function transform(value: unknown, fn: (text: string) => string, depth = 0): unknown {
  if (depth > 40) return value;
  if (typeof value === "string") return fn(value);
  if (Array.isArray(value)) return value.map((item) => transform(item, fn, depth + 1));
  if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, transform(item, fn, depth + 1)]));
  return value;
}

export class CredentialBroker {
  constructor(private readonly source: SecretSource) {}

  /**
   * Replace placeholders in already-approved arguments. `destination` is the host the tool will contact, when the
   * caller knows it (fetch URL, API base). Any out-of-scope placeholder fails the whole call: nothing is injected.
   */
  inject(toolName: string, args: Record<string, unknown>, destination?: string): InjectResult {
    const findings: Finding[] = [];
    const used = new Set<string>();
    const resolved = new Map<string, string>();
    const scan = (text: string): string => {
      for (const match of text.matchAll(PLACEHOLDER)) {
        const name = match[1] ?? "";
        const secret = this.source.get(name);
        if (secret === undefined) {
          findings.push({ detector: "secret", ruleId: "CRED_UNKNOWN_SECRET", severity: "high", score: 0.9, message: `Unknown secret placeholder ${name}` });
          continue;
        }
        if (!secret.tools.includes(toolName)) {
          findings.push({ detector: "secret", ruleId: "CRED_TOOL_NOT_ALLOWED", severity: "critical", score: 1, message: `Secret ${name} is not scoped to tool ${toolName}` });
          continue;
        }
        if (secret.domains !== undefined && secret.domains.length > 0 && (destination === undefined || !hostMatches(destination, secret.domains))) {
          findings.push({ detector: "secret", ruleId: "CRED_DOMAIN_NOT_ALLOWED", severity: "critical", score: 1, message: `Secret ${name} may only be sent to its scoped domains` });
          continue;
        }
        resolved.set(name, secret.value);
        used.add(name);
      }
      return text;
    };
    transform(args, scan);
    if (findings.length > 0) return { ok: false, findings, used: [] };
    const injected = transform(args, (text) => text.replace(PLACEHOLDER, (whole, name: string) => resolved.get(name) ?? whole)) as Record<string, unknown>;
    return { ok: true, args: injected, findings, used: [...used] };
  }

  /** Remove every brokered secret value from text a tool returned (echoed headers, error pages, debug output). */
  scrub(text: string): { text: string; findings: Finding[] } {
    let out = text;
    const findings: Finding[] = [];
    for (const secret of this.source.all()) {
      // Short secrets (PINs, OTPs) are scrubbed too, but only as whole tokens so "1234" is not cut out of "41234".
      if (secret.value.length === 0) continue;
      if (secret.value.length < 8) {
        const escaped = secret.value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
        const pattern = new RegExp(`(?<![A-Za-z0-9])${escaped}(?![A-Za-z0-9])`, "gu");
        if (!pattern.test(out)) continue;
        out = out.replace(pattern, `{{secret:${secret.name}}}`);
        findings.push({ detector: "secret", ruleId: "CRED_ECHOED", severity: "high", score: 0.8, message: `A tool result echoed secret ${secret.name}; it was replaced by its placeholder` });
        continue;
      }
      if (!out.includes(secret.value)) continue;
      out = out.split(secret.value).join(`{{secret:${secret.name}}}`);
      findings.push({ detector: "secret", ruleId: "CRED_ECHOED", severity: "high", score: 0.8, message: `A tool result echoed secret ${secret.name}; it was replaced by its placeholder` });
    }
    return { text: out, findings };
  }
}
