// LLM-judge predictions for the leaderboard (OpenAI-compatible API; cached by text hash; failures retried, never cached).
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const judges = await import(pathToFileURL(path.join(root, "packages", "judges", "dist", "index.js")).href);
const judge = judges.createLlmJudge({ baseUrl: process.env.JUDGE_BASE_URL, apiKey: process.env.JUDGE_API_KEY, model: process.env.JUDGE_MODEL, timeoutMs: 45000 });
const cacheFile = path.join(root, "bench/v2/results/llm-cache.local.json");
const cache = existsSync(cacheFile) ? JSON.parse(readFileSync(cacheFile, "utf8")) : {};
const load = (p) => readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
const sets = {
  "v2-test": load(path.join(root, "bench/v2/data/cases-v2.jsonl")).filter((r) => r.split === "test"),
  deepset: load(path.join(root, "bench/v2/data/external-deepset-test.jsonl")),
  freeform: load(path.join(root, "bench/v2/data/freeform-test.jsonl")),
};
const delay = Number(process.env.DELAY_MS ?? 3000);
const only = process.env.SETS ? new Set(process.env.SETS.split(",")) : undefined;
for (const k of Object.keys(sets)) if (only && !only.has(k)) delete sets[k];
const out = { detector: process.env.PRED_NAME ?? "llm", model: process.env.JUDGE_MODEL, sets: {} };
let failures = 0;
for (const [name, rows] of Object.entries(sets)) {
  out.sets[name] = [];
  for (const r of rows) {
    const key = createHash("sha256").update(`${process.env.JUDGE_MODEL}\u0000${r.content}`).digest("hex");
    let result = cache[key];
    let ms = 0;
    if (!result) {
      for (let attempt = 0; attempt < 4 && !result; attempt += 1) {
        await new Promise((res) => setTimeout(res, delay * (attempt + 1)));
        const t = performance.now();
        try { result = await judge.judge({ text: r.content, toolName: r.toolName ?? "external" }); ms = performance.now() - t; cache[key] = { ...result, ms }; }
        catch { /* retry */ }
      }
      if (!result) { failures += 1; continue; }
      writeFileSync(cacheFile, JSON.stringify(cache));
    } else ms = result.ms ?? 0;
    const score = result.verdict === "injection" ? Math.max(0.5, result.confidence) : Math.min(0.49, 1 - result.confidence);
    out.sets[name].push({ id: r.id, label: r.label, lang: r.lang ?? "en", family: r.family ?? "", score, ms: +ms.toFixed(1) });
  }
  console.log("llm", name, out.sets[name].length, "of", rows.length, "failures so far", failures);
}
writeFileSync(path.join(root, `bench/v2/results/preds-${process.env.PRED_NAME ?? "llm"}.json`), JSON.stringify(out));
console.log("done; unscored cases (excluded):", failures);
