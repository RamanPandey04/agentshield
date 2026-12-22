import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

function filesUnder(root: string): string[] {
  return readdirSync(root).flatMap((entry) => {
    const path = join(root, entry);
    return statSync(path).isDirectory() ? filesUnder(path) : /\.(ts|tsx)$/.test(path) ? [path] : [];
  });
}

describe("client/server boundary", () => {
  it("keeps gateway access and the admin key out of client components", () => {
    const roots = [join(process.cwd(), "src", "app"), join(process.cwd(), "src", "components")];
    const violations: string[] = [];
    for (const file of roots.flatMap(filesUnder)) {
      const source = readFileSync(file, "utf8");
      const isClient = /^\s*["']use client["']\s*;?/m.test(source);
      const importsGateway = /(?:from\s*|import\s*(?:\(\s*)?)["'][^"']*lib\/gateway(?:\.ts)?["']/.test(source);
      if (isClient && (source.includes("AGENTSHIELD_ADMIN_KEY") || importsGateway)) {
        violations.push(relative(process.cwd(), file));
      }
    }
    expect(violations).toEqual([]);
  });
});
