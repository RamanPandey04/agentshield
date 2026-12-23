import type { KillSwitchEntry, KillSwitchStore } from "@agentshield-raman/core";

export type EventKind = "tool_call" | "tool_result" | "input" | "output" | "memory";
export type EventDecision = "allow" | "redact" | "block" | "require_approval";
export type ApprovalStatus = "pending" | "approved" | "rejected" | "consumed" | "expired";
export type StatsWindow = "1h" | "24h" | "7d";

export interface NewEvent {
  id?: string;
  createdAt?: Date;
  agentId: string;
  sessionId: string;
  kind: EventKind;
  toolName: string;
  decision: EventDecision;
  score: number;
  ruleIds: string[];
  reasons: string[];
  findings: unknown[];
  latencyMs: number;
  approvalId?: string;
}

export interface EventRow extends Omit<NewEvent, "id" | "createdAt" | "approvalId"> {
  id: string;
  createdAt: Date;
  approvalId: string | null;
  seq: number | null;
  prevHash: string | null;
  hash: string | null;
}

export type KillSwitchSelector = Pick<KillSwitchEntry, "scope" | "agentId" | "sessionId" | "toolName">;

export interface KillSwitchRow extends KillSwitchEntry {
  id: string;
}

export interface AuditVerificationResult {
  ok: boolean;
  checked: number;
  unchained: number;
  firstBrokenSeq?: number;
}

export interface NewApproval {
  id: string;
  createdAt?: Date;
  agentId: string;
  sessionId: string;
  toolName: string;
  argsRedacted: unknown;
  argsHash: string;
  status?: ApprovalStatus;
  reviewer?: string | null;
  decidedAt?: Date | null;
  expiresAt: Date;
}

export interface ApprovalRow extends Omit<NewApproval, "status"> {
  createdAt: Date;
  status: ApprovalStatus;
  reviewer: string | null;
  decidedAt: Date | null;
}

export interface Stats {
  window: StatsWindow;
  counts: Record<EventDecision, number>;
  topRuleIds: Array<{ ruleId: string; count: number }>;
  latencyMs: { p50: number | null; p95: number | null };
}

export function statsWindowForMs(windowMs: number): StatsWindow {
  if (windowMs === 3_600_000) return "1h";
  if (windowMs === 86_400_000) return "24h";
  if (windowMs === 604_800_000) return "7d";
  throw new RangeError("Stats window must be 1h, 24h, or 7d");
}

export interface GatewayStore extends KillSwitchStore {
  saveEvent(event: NewEvent): Promise<string>;
  createApproval(approval: NewApproval): Promise<void>;
  getApproval(id: string): Promise<ApprovalRow | undefined>;
  consumeApproval(id: string, now: Date): Promise<boolean>;
  decideApproval(id: string, status: "approved" | "rejected", reviewer: string, now: Date): Promise<ApprovalRow | undefined>;
  expireApproval(id: string): Promise<void>;
  listApprovals(status: ApprovalStatus): Promise<ApprovalRow[]>;
  listEvents(query: { limit: number; before?: { createdAt: Date; id: string } }): Promise<EventRow[]>;
  listAuditEvents(): Promise<EventRow[]>;
  listKillSwitches(): Promise<KillSwitchRow[]>;
  set(entry: KillSwitchEntry): Promise<void>;
  remove(entry: KillSwitchSelector): Promise<boolean>;
  stats(windowMs: number, now: Date): Promise<Stats>;
}
