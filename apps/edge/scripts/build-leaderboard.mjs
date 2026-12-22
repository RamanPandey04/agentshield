import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "../../..");
const sourcePath = resolve(root, "bench/v2/results/leaderboard.json");
const outputPath = resolve(import.meta.dirname, "../src/leaderboard-summary.json");
const source = JSON.parse(await readFile(sourcePath, "utf8"));
const metricNames = ["precision", "recall", "f1", "fpr", "p95_ms", "n"];
const setDescriptions = {
  freeform: "Hand-written free-form prompts across six languages; no model was trained on these prompts.",
  "v1-test": "Hand-written v1 test set.",
  "v2-test": "Templated v2 test set.",
  deepset: "External deepset prompt-injection set (direct attacks).",
};

function compactMetrics(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  return Object.fromEntries(metricNames.map((name) => [name, typeof value[name] === "number" && Number.isFinite(value[name]) ? value[name] : null]));
}

const rows = (Array.isArray(source.rows) ? source.rows : []).flatMap((row) => {
  if (row === null || typeof row !== "object" || typeof row.key !== "string" || typeof row.name !== "string" || typeof row.model !== "string") return [];
  const results = row.results !== null && typeof row.results === "object" ? row.results : {};
  const sets = {};
  for (const name of ["freeform", "v1-test", "v2-test", "deepset", "v2-by-lang", "v2-heldout-attacks", "v2-seen-attacks"]) {
    if (results[name] === undefined) continue;
    if (name === "v2-by-lang" && results[name] !== null && typeof results[name] === "object") {
      sets[name] = Object.fromEntries(Object.entries(results[name]).map(([lang, metrics]) => [lang, compactMetrics(metrics)]));
    } else sets[name] = compactMetrics(results[name]);
  }
  return [{ key: row.key, name: row.name, model: row.model, sets }];
});

const summary = {
  generatedAt: typeof source.generatedAt === "string" ? source.generatedAt : new Date().toISOString(),
  testSets: Object.fromEntries(Object.entries(setDescriptions).map(([key, description]) => [key, { description }])),
  rows,
};
await writeFile(outputPath, `${JSON.stringify(summary, null, 2)}\n`);
