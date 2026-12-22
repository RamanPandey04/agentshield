import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const root = path.resolve(import.meta.dirname, "..");

describe("dashboard auth wiring", () => {
  it("keeps the proxy next to the app directory (src/), where Next.js actually runs it", () => {
    expect(existsSync(path.join(root, "src", "proxy.ts"))).toBe(true);
    expect(existsSync(path.join(root, "proxy.ts"))).toBe(false);
    expect(existsSync(path.join(root, "middleware.ts"))).toBe(false);
  });

  it("checks the session in every data page and server action", () => {
    for (const file of ["src/app/page.tsx", "src/app/events/page.tsx", "src/app/approvals/page.tsx", "src/app/actions.ts"]) {
      expect(readFileSync(path.join(root, file), "utf8"), file).toContain("await requireSession()");
    }
  });
});
