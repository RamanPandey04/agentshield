import { PGlite } from "@electric-sql/pglite";
import { migrate as migrateNode } from "drizzle-orm/node-postgres/migrator";
import type { NodePgDatabase } from "drizzle-orm/node-postgres";
import { migrate as migratePglite } from "drizzle-orm/pglite/migrator";
import type { PgliteDatabase } from "drizzle-orm/pglite";
import { fileURLToPath } from "node:url";
import type { GatewayDb } from "./client.js";
import { schema } from "./schema.js";

const migrationsFolder = fileURLToPath(new URL("../../drizzle", import.meta.url));

/** Apply checked-in Drizzle SQL migrations on either supported Postgres driver. */
export async function migrateDb(db: GatewayDb): Promise<void> {
  if (db.$client instanceof PGlite) await migratePglite(db as PgliteDatabase<typeof schema>, { migrationsFolder });
  else await migrateNode(db as NodePgDatabase<typeof schema>, { migrationsFolder });
}
