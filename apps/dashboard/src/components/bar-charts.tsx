import { scaleBars, type BarDatum } from "@/lib/chart";

const chartWidth = 620;

export function DecisionsChart({ values }: { values: BarDatum[] }) {
  const bars = scaleBars(values, 100);
  const rowHeight = 38;
  return (
    <svg className="bar-chart" viewBox={`0 0 ${chartWidth} ${Math.max(70, bars.length * rowHeight + 12)}`} role="img" aria-label="Events by decision">
      <title>Events by decision</title>
      {bars.map((bar, index) => {
        const y = index * rowHeight + 8;
        return (
          <g key={bar.label}>
            <text className="chart-label" x="0" y={y + 17}>{bar.label}</text>
            <rect className="chart-track" x="142" y={y} width="380" height="22" rx="5" />
            <rect className={`chart-bar chart-${bar.label.toLowerCase().replaceAll(" ", "-")}`} x="142" y={y} width={(bar.width / 100) * 380} height="22" rx="5" />
            <text className="chart-value" x="534" y={y + 17}>{bar.value.toLocaleString()}</text>
          </g>
        );
      })}
    </svg>
  );
}

export function RuleChart({ values }: { values: BarDatum[] }) {
  const bars = scaleBars(values, 100);
  const rowHeight = 36;
  if (bars.length === 0) return <p className="muted">No rule ids in this window.</p>;
  return (
    <svg className="bar-chart rule-chart" viewBox={`0 0 ${chartWidth} ${Math.max(70, bars.length * rowHeight + 12)}`} role="img" aria-label="Top rule ids by event count">
      <title>Top rule ids by event count</title>
      {bars.map((bar, index) => {
        const y = index * rowHeight + 7;
        return (
          <g key={bar.label}>
            <text className="chart-label rule-label" x="0" y={y + 16}>{bar.label}</text>
            <rect className="chart-track" x="220" y={y} width="302" height="20" rx="5" />
            <rect className="chart-bar chart-rule" x="220" y={y} width={(bar.width / 100) * 302} height="20" rx="5" />
            <text className="chart-value" x="534" y={y + 16}>{bar.value.toLocaleString()}</text>
          </g>
        );
      })}
    </svg>
  );
}
