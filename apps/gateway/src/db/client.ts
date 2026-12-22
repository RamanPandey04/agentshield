import { PGlite } from "@electric-sql/pglite";
import { drizzle as drizzleNode } from "drizzle-orm/node-postgres";
import { drizzle as drizzlePglite } from "drizzle-orm/pglite";
import { Pool } from "pg";
import { schema } from "./schema.js";

export type GatewayDb = ReturnType<typeof drizzleNode<typeof schema>> | ReturnType<typeof drizzlePglite<typeof schema>>;

export interface CreateDbOptions {
  databaseUrl?: string;
  pgliteDir?: string;
}

/** Create a Drizzle Postgres connection, falling back to embedded PGlite. */
export function createDb(options: CreateDbOptions = {}): GatewayDb {
  if (options.databaseUrl !== undefined) {
    const pool = new Pool({ connectionString: options.databaseUrl });
    return drizzleNode(pool, { schema });
  }
  const pglite = new PGlite(options.pgliteDir === "memory://" ? undefined : options.pgliteDir);
  return drizzlePglite(pglite, { schema });
}

export async function closeDb(db: GatewayDb): Promise<void> {
  if (db.$client instanceof PGlite) await db.$client.close();
  else await db.$client.end();
}
