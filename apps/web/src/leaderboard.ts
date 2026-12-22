import type { LeaderboardMetrics, LeaderboardRow } from './api';

export type LeaderboardColumn = 'name' | 'freeform-f1' | 'freeform-recall' | 'freeform-fpr' | 'v1-f1' | 'v2-f1' | 'deepset-f1' | 'p95-ms';
export type SortDirection = 'ascending' | 'descending';

export function leaderboardValue(row: LeaderboardRow, column: LeaderboardColumn): number | null {
  const key = column === 'freeform-f1' || column === 'freeform-recall' || column === 'freeform-fpr' ? 'freeform'
    : column === 'v1-f1' ? 'v1-test' : column === 'v2-f1' ? 'v2-test' : column === 'deepset-f1' ? 'deepset' : 'freeform';
  const set = row.sets[key];
  if (set === null || set === undefined || 'en' in set) return null;
  const metrics = set as LeaderboardMetrics;
  if (column === 'freeform-recall') return metrics.recall;
  if (column === 'freeform-fpr') return metrics.fpr;
  if (column === 'p95-ms') return metrics.p95_ms;
  return metrics.f1;
}

export function sortLeaderboardRows(rows: LeaderboardRow[], column: LeaderboardColumn, direction: SortDirection): LeaderboardRow[] {
  return rows.map((row, index) => ({ row, index, value: column === 'name' ? null : leaderboardValue(row, column) }))
    .sort((a, b) => {
      if (column === 'name') {
        const order = a.row.name.localeCompare(b.row.name);
        if (order !== 0) return direction === 'ascending' ? order : -order;
        return a.index - b.index;
      }
      if (a.value === null && b.value !== null) return 1;
      if (b.value === null && a.value !== null) return -1;
      if (a.value !== null && b.value !== null && a.value !== b.value) {
        const order = a.value - b.value;
        return direction === 'ascending' ? order : -order;
      }
      return a.index - b.index;
    }).map(({ row }) => row);
}

export function bestLeaderboardKeys(rows: LeaderboardRow[], column: LeaderboardColumn): Set<string> {
  const values = rows.map((row) => leaderboardValue(row, column)).filter((value): value is number => value !== null);
  if (values.length === 0) return new Set();
  const best = column === 'freeform-fpr' ? Math.min(...values) : column === 'p95-ms' ? Math.min(...values) : Math.max(...values);
  return new Set(rows.filter((row) => leaderboardValue(row, column) === best).map((row) => row.key));
}
