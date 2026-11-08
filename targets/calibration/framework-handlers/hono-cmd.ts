import { Hono } from "hono";
import { exec } from "node:child_process";

const app = new Hono();

// PLANTED BUG (P-CMD-HONO-REQ, GitLab #1640): Hono's context is conventionally `c`, and the query
// string is read through `c.req.query()`, a method call on a nested `req`, not `req.query`.
app.get("/lookup", async (c) => {
  const host = c.req.query("host");
  exec(`nslookup ${host}`);
  return c.text("ok");
});

export default app;
