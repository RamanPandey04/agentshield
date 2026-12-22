import { requireSession } from "@/lib/require-session";
import Link from "next/link";
import { createGatewayClient } from "@/lib/gateway";
import { decisionLabel, formatDateTime, formatLatency } from "@/lib/format";

export const dynamic = "force-dynamic";

interface EventsPageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

function first(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export default async function EventsPage({ searchParams }: EventsPageProps) {
  await requireSession();
  const params = await searchParams;
  const before = first(params.before);
  const requestedDecision = first(params.decision) ?? "all";
  const allowedDecisions = ["allow", "redact", "block", "require_approval"];
  const decision = allowedDecisions.includes(requestedDecision) ? requestedDecision : "all";
  const result = await createGatewayClient().getEvents({ limit: 50, ...(before ? { before } : {}) });
  const events = result.ok ? result.data.events.filter((event) => decision === "all" || event.decision === decision) : [];
  const olderHref = result.ok && result.data.before
    ? `/events?${new URLSearchParams({ before: result.data.before, ...(decision === "all" ? {} : { decision }) })}`
    : null;

  return (
    <main className="page-shell">
      <div className="page-heading"><div><p className="eyebrow">Audit log</p><h1>Events</h1></div></div>
      <section className="panel">
        <div className="section-heading filter-heading">
          <div><h2>Audit events</h2><p className="muted">Newest first. Decision filtering applies to this fetched page.</p></div>
          <form className="filter-form" action="/events" method="get">
            <label htmlFor="decision-filter">Decision</label>
            <select id="decision-filter" name="decision" defaultValue={decision}>
              <option value="all">All decisions</option>
              {allowedDecisions.map((value) => <option key={value} value={value}>{decisionLabel(value)}</option>)}
            </select>
            <button className="button button-secondary" type="submit">Filter</button>
          </form>
        </div>
        {result.ok ? (
          <>
            {events.length ? <div className="table-scroll"><table className="events-table"><thead><tr>
              <th scope="col">Time</th><th scope="col">Agent</th><th scope="col">Session</th><th scope="col">Kind</th><th scope="col">Tool</th><th scope="col">Decision</th><th scope="col">Score</th><th scope="col">Rule ids</th><th scope="col">Latency</th>
            </tr></thead><tbody>{events.map((event) => <tr key={event.id}>
              <td>{formatDateTime(event.createdAt)}</td><td>{event.agentId}</td><td className="mono">{event.sessionId}</td><td>{event.kind.replace("_", " ")}</td><td>{event.toolName}</td>
              <td><span className={`decision-badge decision-${event.decision}`}>{decisionLabel(event.decision)}</span></td><td>{event.score.toFixed(2)}</td><td>{event.ruleIds.length ? event.ruleIds.join(", ") : "—"}</td><td>{formatLatency(event.latencyMs)}</td>
            </tr>)}</tbody></table></div> : <p className="empty-state">No events match this page and decision filter.</p>}
            {olderHref ? <div className="pagination"><Link className="button button-secondary" href={olderHref}>Older events</Link></div> : null}
          </>
        ) : <p className="notice notice-error" role="status">Could not load events: {result.error.message}</p>}
      </section>
    </main>
  );
}
