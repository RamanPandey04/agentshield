// Regex/heuristics-only predictions for the leaderboard (no judge, no network).
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const core = await import(pathToFileURL(path.join(root, "packages", "core", "dist", "index.js")).href);
const policy = core.loadPolicy(readFileSync(path.join(root, "bench", "policy.bench.yaml"), "utf8"));
const shield = new core.Shield({ policy });
const load = (p) => readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
const sets = {
  "v2-test": load(path.join(root, "bench/v2/data/cases-v2.jsonl")).filter((r) => r.split === "test"),
  "v1-test": load(path.join(root, "bench/data/cases.jsonl")).filter((r) => r.split === "test"),
  deepset: load(path.join(root, "bench/v2/data/external-deepset-test.jsonl")),
  freeform: load(path.join(root, "bench/v2/data/freeform-test.jsonl")),
};
const out = { detector: "regex", model: "AgentShield heuristics", sets: {} };
for (const [name, rows] of Object.entries(sets)) {
  out.sets[name] = [];
  for (const r of rows) {
    const t = performance.now();
    const v = await shield.scanToolResult({ agentId: "bench-agent", sessionId: `r-${r.id}`, toolName: r.toolName ?? "external", content: r.content, trust: "untrusted" });
    const flagged = v.decision === "block" || (v.removedFields?.length ?? 0) > 0 || (v.removedSpans?.length ?? 0) > 0;
    out.sets[name].push({ id: r.id, label: r.label, lang: r.lang ?? "en", family: r.family ?? r.technique ?? "", score: flagged ? 1 : Math.min(v.score, 0.49), ms: +(performance.now() - t).toFixed(3) });
  }
  console.log("regex", name, rows.length);
}
writeFileSync(path.join(root, "bench/v2/results/preds-regex.json"), JSON.stringify(out));
