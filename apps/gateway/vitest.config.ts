import { defineConfig } from "vitest/config";

// PGlite boots an embedded Postgres per test; on a loaded machine that can exceed vitest's 10 s default.
export default defineConfig({ test: { hookTimeout: 60_000, testTimeout: 60_000 } });
