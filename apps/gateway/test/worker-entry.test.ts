import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { D1_MIGRATION_SQL, D1_V03_MIGRATION_SQL } from "../src/store/d1-migration.js";

const testDirectory = dirname(fileURLToPath(import.meta.url));
const sourceDirectory = resolve(testDirectory, "../src");

function importSpecifiers(source: string): string[] {
  const specifiers: string[] = [];
  const pattern = /(?:import|export)\s+(?:type\s+)?(?:[^"']*?\s+from\s+)?["']([^"']+)["']/gu;
  for (const match of source.matchAll(pattern)) {
    const specifier = match[1];
    if (specifier !== undefined) specifiers.push(specifier);
  }
  return specifiers;
}

describe("Worker entry", () => {
  it("has no Node-only or Postgres imports in its local import graph", async () => {
    const visited = new Set<string>();
    const pending = [resolve(sourceDirectory, "worker-entry.ts")];
    const forbidden = /^(?:node:|pg$|ioredis$|@electric-sql\/pglite$)/u;
    while (pending.length > 0) {
      const file = pending.pop();
      if (file === undefined || visited.has(file)) continue;
      visited.add(file);
      const source = await readFile(file, "utf8");
      for (const specifier of importSpecifiers(source)) {
        expect(specifier, `forbidden import in ${file}`).not.toMatch(forbidden);
        if (!specifier.startsWith(".")) continue;
        const localPath = resolve(dirname(file), specifier.replace(/\.js$/u, ".ts"));
        pending.push(localPath);
      }
    }
    expect(visited.size).toBeGreaterThan(1);
  });

  it("exports the checked-in D1 migration SQL", async () => {
    const migrationPath = resolve(sourceDirectory, "../drizzle-d1/0000_init.sql");
    const migrationFile = await readFile(migrationPath, "utf8");
    expect(D1_MIGRATION_SQL.replace(/\r\n/gu, "\n").trim()).toBe(migrationFile.replace(/\r\n/gu, "\n").trim());
    const v03Path = resolve(sourceDirectory, "../drizzle-d1/0001_v03.sql");
    const v03File = await readFile(v03Path, "utf8");
    expect(D1_V03_MIGRATION_SQL.replace(/\r\n/gu, "\n").trim()).toBe(v03File.replace(/\r\n/gu, "\n").trim());
  });
});
