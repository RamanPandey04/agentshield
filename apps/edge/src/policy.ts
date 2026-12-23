import { loadPolicy } from "@agentshield-raman/core";

/** Bundled copy of the gateway's reviewed demo policy. */
export const POLICY_YAML = `version: 1
defaults:
  redact_pii_in_results: true
  fail_mode: closed
agents:
  support-bot:
    tools:
      lookup_order: { allow: true, risk: low }
      create_payment_link:
        allow: true
        risk: high
        approval: required
        args:
          amount_inr: { type: number, max: 5000, min: 1 }
      send_email:
        allow: true
        risk: high
        args:
          to: { type: string, domain_allowlist: ["acmewater.example"] }
          subject: { type: string, max_length: 200 }
      read_file:
        allow: true
        risk: medium
        args:
          path: { type: string, path_prefix: "/srv/kb/" }
    after_untrusted_content:
      mode: block
      tools: [send_email, create_payment_link]
    budget: { calls_per_minute: 30, calls_per_day: 2000 }
exfil:
  allowed_domains: ["acmewater.example", "docs.acmewater.example"]
`;

export const bundledPolicy = () => loadPolicy(POLICY_YAML);
