import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import type { Judge } from "@agentshield-raman/core";

type JudgeResult = Awaited<ReturnType<Judge["judge"]>>;

/**
 * Remembers judge answers on disk, keyed by SHA-256 of (cache namespace + text), so re-running the
 * benchmark does not spend free-tier API quota twice on the same text. Failures are never cached.
 * The cache file stores hashes and verdicts only, never the text.
 */
export async function withDiskCache(judge: Judge, file: string, namespace: string): Promise<{ judge: Judge; stats: () => { hits: number; misses: number }; flush: () => Promise<void> }> {
  let entries: Record<string, JudgeResult> = {};
  try {
    entries = JSON.parse(await readFile(file, "utf8")) as Record<string, JudgeResult>;
  } catch {
    entries = {};
  }
  let hits = 0;
  let misses = 0;
  let dirty = false;
  const keyOf = (text: string) => createHash("sha256").update(`${namespace}\u0000${text}`).digest("hex");
  return {
    judge: {
      async judge(input) {
        const key = keyOf(input.text);
        const cached = entries[key];
        if (cached !== undefined) {
          hits += 1;
          return cached;
        }
        misses += 1;
        const result = await judge.judge(input);
        entries[key] = result;
        dirty = true;
        return result;
      },
    },
    stats: () => ({ hits, misses }),
    flush: async () => {
      if (dirty) await writeFile(file, JSON.stringify(entries), "utf8");
    },
  };
}
