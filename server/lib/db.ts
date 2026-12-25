import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { Pool, PoolClient, QueryResult, QueryResultRow } from "pg";
import { newDb } from "pg-mem";

// ---------------------------------------------------------------------------
// Startup validation
// ---------------------------------------------------------------------------

/**
 * Validates that DATABASE_URL is configured and appropriate for the environment.
 * Enforces fail-closed: no silent fallback to in-memory in staging/production.
 */
export function validateDatabaseConfig(): void {
  const databaseUrl = process.env.DATABASE_URL?.trim();
  if (!databaseUrl) {
    console.error("FATAL: DATABASE_URL environment variable is not set. Refusing to start.");
    process.exit(1);
  }

  const isMemory = isMemoryUrl(databaseUrl);
  const env = process.env.NODE_ENV || "development";

  // Reject in-memory DB in any non-development environment
  if (env !== "development" && isMemory) {
    console.error(
      `FATAL: NODE_ENV="${env}" requires a persistent PostgreSQL DATABASE_URL. ` +
        "Ephemeral in-memory database is only permitted in development."
    );
    process.exit(1);
  }

  if (isMemory) {
    console.warn(
      "[SECURITY NOTICE] Running with ephemeral in-memory PostgreSQL (pg-mem). " +
        "Data will not persist across server restarts. Development only."
    );
  }
}

function isMemoryUrl(url: string): boolean {
  return (
    url === "memory" ||
    url === "postgresql://memory" ||
    url === "postgres://memory" ||
    url.includes("://memory")
  );
}

/**
 * Preserve the strict TLS behavior used by current pg releases before the
 * upcoming libpq-compatible sslmode change. This rewrites only the mode name;
 * credentials and every other connection parameter remain untouched.
 */
export function normalizePostgresSslMode(databaseUrl: string): string {
  return databaseUrl.replace(
    /([?&]sslmode=)(prefer|require|verify-ca)(?=(&|#|$))/gi,
    "$1verify-full",
  );
}

// ---------------------------------------------------------------------------
// Pool management
// ---------------------------------------------------------------------------

let activePool: Pool | null = null;
let currentConfiguredUrl: string | null = null;

function getPool(): Pool {
  const rawUrl = process.env.DATABASE_URL?.trim();
  const databaseUrl = !rawUrl || rawUrl === "undefined" ? "memory" : rawUrl;

  if (activePool && currentConfiguredUrl === databaseUrl) {
    return activePool;
  }

  currentConfiguredUrl = databaseUrl;

  if (isMemoryUrl(databaseUrl)) {
    const memDb = newDb();

    // Auto-seed schema into in-memory instance so all tables exist immediately
    try {
      let dirname = "";
      try {
        dirname = path.dirname(fileURLToPath(import.meta.url));
      } catch {
        dirname = process.cwd();
      }
      const possiblePaths = [
        path.resolve(process.cwd(), "server/migrations/schema.sql"),
        path.resolve(dirname, "../migrations/schema.sql"),
        path.resolve(process.cwd(), "dist/server/migrations/schema.sql"),
      ];
      for (const p of possiblePaths) {
        if (fs.existsSync(p)) {
          const sql = fs.readFileSync(p, "utf8");
          memDb.public.none(sql);
          break;
        }
      }
    } catch (err) {
      console.warn("[Argus Database] Note: could not pre-seed schema into pg-mem:", err);
    }

    const { Pool: MemPool } = memDb.adapters.createPg();
    activePool = new MemPool() as unknown as Pool;
    console.info("[Argus Database] Running in-memory PostgreSQL engine (pg-mem) for local development.");
  } else {
    // SSL configuration:
    // - Explicit DATABASE_SSL=false → disable (e.g. localhost docker compose)
    // - Localhost/127.0.0.1 → disable by default unless DATABASE_SSL=true
    // - Remote / managed hosts → verify certificates by default across all environments
    const isLocalhost =
      databaseUrl.includes("localhost") || databaseUrl.includes("127.0.0.1");
    const sslEnv = process.env.DATABASE_SSL?.trim().toLowerCase();
    const rejectUnauthorizedEnv = process.env.DATABASE_SSL_REJECT_UNAUTHORIZED?.trim().toLowerCase();

    let sslOption: boolean | { rejectUnauthorized: boolean };
    if (sslEnv === "false") {
      sslOption = false;
    } else if (isLocalhost && sslEnv !== "true") {
      sslOption = false;
    } else {
      sslOption = { rejectUnauthorized: rejectUnauthorizedEnv !== "false" };
    }

    const rawConnectionTimeout = Number(process.env.DATABASE_CONNECTION_TIMEOUT_MS);
    const connectionTimeoutMillis =
      Number.isInteger(rawConnectionTimeout) && rawConnectionTimeout >= 1000 && rawConnectionTimeout <= 60000
        ? rawConnectionTimeout
        : 15000;

    activePool = new Pool({
      connectionString: normalizePostgresSslMode(databaseUrl),
      ssl: sslOption,
      // Connection pool sizing
      max: parseInt(process.env.DATABASE_POOL_MAX || "10", 10),
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis,
    });

    activePool.on("error", (err) => {
      console.error("[Argus Database] Unexpected pool client error:", err.message);
    });
  }

  return activePool;
}

// Proxy pool — callers can interact without worrying about initialization timing
export const pool: Pool = new Proxy({} as Pool, {
  get(_target, prop) {
    const p = getPool();
    const val = (p as any)[prop];
    return typeof val === "function" ? val.bind(p) : val;
  },
});

/**
 * Stops the active database pool during graceful process shutdown.
 * Resetting the module references also keeps controlled test restarts safe.
 */
export async function closeDatabasePool(): Promise<void> {
  const poolToClose = activePool;
  activePool = null;
  currentConfiguredUrl = null;
  if (poolToClose) {
    await poolToClose.end();
  }
}

// ---------------------------------------------------------------------------
// Query helper
// ---------------------------------------------------------------------------

/**
 * Executes a single parameterised SQL query with centralised error logging.
 */
export async function query<R extends QueryResultRow = any, I extends any[] = any[]>(
  text: string,
  params?: I
): Promise<QueryResult<R>> {
  try {
    return await pool.query<R>(text, params);
  } catch (error: any) {
    console.error("[Argus Database Query Error]", {
      query: text.replace(/\s+/g, " ").trim().substring(0, 150),
      error: error?.message || error,
    });
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Transaction helper
// ---------------------------------------------------------------------------

/**
 * Executes `fn` inside a PostgreSQL transaction.
 * Automatically COMMITs on success or ROLLBACKs on any thrown error.
 *
 * @example
 * await transaction(async (client) => {
 *   await client.query('INSERT INTO alerts ...', [...]);
 *   await client.query('INSERT INTO audit_logs ...', [...]);
 * });
 */
export async function transaction<T>(
  fn: (client: PoolClient) => Promise<T>
): Promise<T> {
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch (rollbackErr) {
      console.error("[Argus Database] ROLLBACK failed:", rollbackErr);
    }
    throw err;
  } finally {
    client.release();
  }
}
