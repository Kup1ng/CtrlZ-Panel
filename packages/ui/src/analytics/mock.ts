import type {ChartPoint, GeoRow, KpiTile} from "./model.ts";

// Mock data for the kit, until the Statistics routes (package C1) feed it. Deterministic, so a test and a screenshot see the same chart.

/** A small seeded generator (mulberry32): the same seed gives the same run on every machine. */
function random(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const HOUR = 3_600_000;

/** `steps` steps of `stepMs` ending at `end`, with a daily rhythm and a few spikes. */
export function mockSeries(steps = 24, stepMs = HOUR, end = Date.UTC(2026, 11, 3, 12, 0, 0), seed = 7): ChartPoint[] {
  const rnd = random(seed);
  const out: ChartPoint[] = [];
  for (let i = 0; i < steps; i++) {
    const t = end - (steps - i) * stepMs;
    const hour = new Date(t).getUTCHours();
    const day = 0.55 + 0.45 * Math.sin(((hour - 6) / 24) * Math.PI * 2);
    const spike = rnd() > 0.93 ? 2.2 : 1;
    const base = (900 + rnd() * 500) * day * spike;
    out.push({
      t,
      blocked: Math.round(base * (0.12 + rnd() * 0.06)),
      bypassed: Math.round(base * (0.55 + rnd() * 0.1)),
      redirected: Math.round(base * (0.04 + rnd() * 0.04)),
    });
  }
  return out;
}

export function mockKpis(points: readonly ChartPoint[] = mockSeries()): KpiTile[] {
  const sum = (key: "blocked" | "bypassed" | "redirected") => points.reduce((n, p) => n + p[key], 0);
  const blocked = sum("blocked");
  const bypassed = sum("bypassed");
  const redirected = sum("redirected");
  const refused = Math.round((blocked + bypassed + redirected) * 0.004);
  return [
    {id: "all", value: blocked + bypassed + redirected + refused, previous: Math.round((blocked + bypassed + redirected + refused) * 0.91), refused},
    {id: "blocked", value: blocked, previous: Math.round(blocked * 1.12)},
    {id: "bypassed", value: bypassed, previous: Math.round(bypassed * 0.97)},
    {id: "redirected", value: redirected, previous: null},
  ];
}

/** Countries with traffic, a few of them too small for the 110m map, so the list has rows the map does not. */
export const mockGeo: readonly GeoRow[] = [
  {code: "IR", count: 48210},
  {code: "US", count: 15320},
  {code: "DE", count: 9120},
  {code: "NL", count: 5410},
  {code: "TR", count: 4100},
  {code: "GB", count: 3320},
  {code: "FR", count: 2210},
  {code: "AE", count: 1750},
  {code: "RU", count: 1320},
  {code: "JP", count: 640},
  {code: "BR", count: 330},
  {code: "SG", count: 1480},
  {code: "MT", count: 90},
];
