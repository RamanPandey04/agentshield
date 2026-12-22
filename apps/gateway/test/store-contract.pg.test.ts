import { closeDb, createDb } from "../src/db/client.js";
import { migrateDb } from "../src/db/migrate.js";
import { PgStore } from "../src/store/pg.js";
import { runStoreContract } from "./store-contract.js";

runStoreContract("PgStore", async () => {
  const db = createDb({ pgliteDir: "memory://" });
  await migrateDb(db);
  return { store: new PgStore(db), close: () => closeDb(db) };
});
