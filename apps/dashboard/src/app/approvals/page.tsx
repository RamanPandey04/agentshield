import { requireSession } from "@/lib/require-session";
import Link from "next/link";
import { ApprovalDecisionForm } from "@/components/approval-decision-form";
import { AutoRefresh } from "@/components/auto-refresh";
import { createGatewayClient } from "@/lib/gateway";
import { formatDateTime, relativeTime } from "@/lib/format";

export const dynamic = "force-dynamic";

interface ApprovalsPageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

function first(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export default async function ApprovalsPage({ searchParams }: ApprovalsPageProps) {
  await requireSession();
  const params = await searchParams;
  const requested = first(params.status);
  const status = requested === "approved" || requested === "rejected" ? requested : "pending";
  const result = await createGatewayClient().getApprovals(status);
  const approvals = result.ok ? result.data : [];
  const tabs = [
    { value: "pending", label: "Pending" },
    { value: "approved", label: "Recently approved" },
    { value: "rejected", label: "Recently rejected" },
  ];

  return (
    <main className="page-shell">
      <div className="page-heading"><div><p className="eyebrow">Human review</p><h1>Approvals</h1></div><AutoRefresh /></div>
      <section className="panel">
        <div className="section-heading"><div><h2>{status === "pending" ? "Pending queue" : `Recently ${status}`}</h2><p className="muted">Review redacted arguments before deciding.</p></div></div>
        <nav className="tabs" aria-label="Approval status">
          {tabs.map((tab) => <Link key={tab.value} className={status === tab.value ? "tab active" : "tab"} href={`/approvals?status=${tab.value}`} aria-current={status === tab.value ? "page" : undefined}>{tab.label}</Link>)}
        </nav>
        {result.ok ? approvals.length ? <div className="approval-list">
          {approvals.map((approval) => <article className="approval-card" key={approval.id}>
            <div className="approval-main">
              <div className="approval-title"><div><p className="eyebrow">{approval.agentId} · {approval.sessionId}</p><h3>{approval.toolName}</h3></div><span className={`approval-status status-${approval.status}`}>{approval.status}</span></div>
              <dl className="approval-meta"><div><dt>Created</dt><dd>{formatDateTime(approval.createdAt)}</dd></div><div><dt>Expires</dt><dd>{relativeTime(approval.expiresAt)}</dd></div></dl>
              <details className="redacted-args"><summary>Redacted arguments</summary><pre>{JSON.stringify(approval.argsRedacted, null, 2)}</pre></details>
            </div>
            {status === "pending" ? <ApprovalDecisionForm approvalId={approval.id} /> : null}
          </article>)}
        </div> : <p className="empty-state">{status === "pending" ? "The approval queue is empty." : `No ${status} approvals were returned.`}</p> : (
          <p className="notice notice-error" role="status">Could not load {status} approvals: {result.error.message}{status !== "pending" ? " The gateway may only support the pending status filter." : ""}</p>
        )}
      </section>
    </main>
  );
}
