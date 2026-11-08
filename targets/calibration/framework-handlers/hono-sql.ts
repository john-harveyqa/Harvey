import { Hono } from "hono";
declare const db: { query(sql: string): Promise<unknown[]> };

const app = new Hono();

// PLANTED BUG (P-SQLI-HONO-REQ, GitLab #1640): the Hono query-string read reaches a raw SQL string.
// The read itself, `c.req.query("id")`, is a `.query(...)` call too and must not be reported as the
// sink (N-HONO-QUERY-ACCESSOR-NOT-SQL, on hono-cmd.ts).
app.get("/rows", async (c) => {
  const id = c.req.query("id");
  const rows = await db.query(`select * from items where id = ${id}`);
  return c.json(rows);
});

export default app;
