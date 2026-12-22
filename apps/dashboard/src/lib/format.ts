export type Decision = "allow" | "redact" | "block" | "require_approval";

export function decisionLabel(decision: string): string {
  switch (decision) {
    case "allow": return "Allowed";
    case "redact": return "Redacted";
    case "block": return "Blocked";
    case "require_approval": return "Needs approval";
    default: return decision.replaceAll("_", " ") || "Unknown";
  }
}

export function formatLatency(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  return `${new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(value)} ms`;
}

export function relativeTime(value: string | Date, now = Date.now()): string {
  const timestamp = value instanceof Date ? value.getTime() : Date.parse(value);
  if (!Number.isFinite(timestamp)) return "Unknown time";
  const roundSymmetrically = (amount: number) => Math.sign(amount) * Math.round(Math.abs(amount));
  let amount = roundSymmetrically((timestamp - now) / 1000);
  const parts: [number, Intl.RelativeTimeFormatUnit][] = [
    [60, "second"], [60, "minute"], [24, "hour"], [7, "day"], [4.345, "week"], [12, "month"], [Number.POSITIVE_INFINITY, "year"],
  ];
  for (const [limit, unit] of parts) {
    if (Math.abs(amount) < limit) return new Intl.RelativeTimeFormat("en", { numeric: "auto" }).format(amount, unit);
    amount = roundSymmetrically(amount / limit);
  }
  return "Unknown time";
}

export function formatDateTime(value: string): string {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : "Unknown time";
}
