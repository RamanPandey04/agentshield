import { requireSession } from "@/lib/require-session";
import Link from "next/link";
import { AutoRefresh } from "@/components/auto-refresh";
import { DecisionsChart, RuleChart } from "@/components/bar-charts";
import { createGatewayClient } from "@/lib/gateway";
import { decisionLabel, formatDateTime, formatLatency } from "@/lib/format";

export const dynamic = "force-dynamic";

interface OverviewProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

function one(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export default async function OverviewPage({ searchParams }: OverviewProps) {
  await requireSession();
  const params = await searchParams;
  const candidate = one(params.window);
  const window = candidate === "1h" || candidate === "7d" ? candidate : "24h";
  const gateway = createGatewayClient();
  const [statsResult, approvalsResult, eventsResult] = await Promise.all([
    gateway.getStats(window),
    gateway.getApprovals("pending"),
    gateway.getEvents({ limit: 10 }),
  ]);
  const stats = statsResult.ok ? statsResult.data : null;
  const events = eventsResult.ok ? eventsResult.data.events : [];
  const counts = stats?.byDecision;
  const decisionRows = [
    { label: "Allowed", value: counts?.allow ?? 0 },
    { label: "Redacted", value: counts?.redact ?? 0 },
    { label: "Blocked", value: counts?.block ?? 0 },
    { label: "Needs approval", value: counts?.require_approval ?? 0 },
  ];
  const statCards = [
    { label: "Total events", value: stats ? stats.totalEvents.toLocaleString() : "—" },
    { label: "Blocked", value: stats ? (counts?.block ?? 0).toLocaleString() : "—" },
    { label: "Approvals pending", value: approvalsResult.ok ? approvalsResult.data.length.toLocaleString() : "—" },
    { label: "p95 latency", value: stats ? formatLatency(stats.p95LatencyMs) : "—" },
  ];

  return (
    <main className="page-shell">
      <div className="page-heading">
        <div><p className="eyebrow">Security activity</p><h1>Overview</h1></div>
        <AutoRefresh />
      </div>
      <div className="window-picker" aria-label="Stats time window">
        <span>Window</span>
        {(["1h", "24h", "7d"] as const).map((value) => (
          <Link className={window === value ? "window-link active" : "window-link"} aria-current={window === value ? "page" : undefined} key={value} href={`/?window=${value}`}>{value}</Link>
        ))}
      </div>
      {statsResult.ok ? null : <p className="notice notice-error" role="status">Stats unavailable: {statsResult.error.message}</p>}
      {approvalsResult.ok ? null : <p className="notice notice-error" role="status">Pending approval count unavailable: {approvalsResult.error.message}</p>}
      <section className="stat-grid" aria-label="Summary statistics">
        {statCards.map((card) => <article className="stat-card" key={card.label}><p>{card.label}</p><strong>{card.value}</strong></article>)}
      </section>
      <div className="chart-grid">
        <section className="panel chart-panel">
          <div className="section-heading"><div><p className="eyebrow">Decision mix</p><h2>Events by decision</h2></div></div>
          {stats ? <DecisionsChart values={decisionRows} /> : <p className="muted">Chart unavailable while stats cannot be loaded.</p>}
        </section>
        <section className="panel chart-panel">
          <div className="section-heading"><div><p className="eyebrow">Most frequent findings</p><h2>Top rule ids</h2></div></div>
          {stats ? <RuleChart values={stats.topRuleIds.slice(0, 10).map((rule) => ({ label: rule.ruleId, value: rule.count }))} /> : <p className="muted">Chart unavailable while stats cannot be loaded.</p>}
        </section>
      </div>
      <section className="panel">
        <div className="section-heading"><div><p className="eyebrow">Latest activity</p><h2>Recent events</h2></div><Link className="text-link" href="/events">View all events</Link></div>
        {eventsResult.ok ? (
          events.length ? <div className="table-scroll"><table><thead><tr><th scope="col">Time</th><th scope="col">Agent</th><th scope="col">Tool</th><th scope="col">Decision</th><th scope="col">Score</th></tr></thead>
            <tbody>{events.map((event) => <tr key={event.id}><td>{formatDateTime(event.createdAt)}</td><td>{event.agentId}</td><td>{event.toolName}</td><td><span className={`decision-badge decision-${event.decision}`}>{decisionLabel(event.decision)}</span></td><td>{event.score.toFixed(2)}</td></tr>)}</tbody>
          </table></div> : <p className="empty-state">No events in this window.</p>
        ) : <p className="notice notice-error" role="status">Events unavailable: {eventsResult.error.message}</p>}
      </section>
    </main>
  );
}
