export interface BarDatum {
  label: string;
  value: number;
}

export interface ScaledBar extends BarDatum {
  width: number;
}

export function scaleBars(data: readonly BarDatum[], maxWidth = 100): ScaledBar[] {
  const maximum = Math.max(0, ...data.map(({ value }) => (Number.isFinite(value) ? value : 0)));
  return data.map(({ label, value }) => ({
    label,
    value: Number.isFinite(value) ? Math.max(0, value) : 0,
    width: maximum === 0 ? 0 : (Math.max(0, Number.isFinite(value) ? value : 0) / maximum) * maxWidth,
  }));
}
