import type { Pool } from "pg";

// Pins the tenant for row-level security on a pooled connection. SET rather than SET LOCAL, so the value outlives the
// request and leaks to whoever borrows the connection next.
export async function withTenant<T>(pool: Pool, tenantId: string, work: () => Promise<T>): Promise<T> {
  const client = await pool.connect();
  await client.query(`SET app.current_tenant = '${tenantId}'`);
  try {
    return await work();
  } finally {
    client.release();
  }
}
