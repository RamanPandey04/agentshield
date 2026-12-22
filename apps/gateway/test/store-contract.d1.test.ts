import { convertV4MiniflareOptions, Miniflare, type V4MiniflareOptions } from "miniflare";
import { D1Store } from "../src/store/d1.js";
import { applyD1Migration } from "../src/store/d1-migration.js";
import { runStoreContract } from "./store-contract.js";

runStoreContract("D1Store", async () => {
  const options: V4MiniflareOptions = { modules: true, script: "export default {}", d1Databases: ["DB"] };
  const miniflare = new Miniflare(convertV4MiniflareOptions(options));
  const database = await miniflare.getD1Database("DB");
  await applyD1Migration(database);
  return { store: new D1Store(database, () => new Date("2026-01-02T03:04:05.000Z")), close: () => miniflare.dispose() };
});
