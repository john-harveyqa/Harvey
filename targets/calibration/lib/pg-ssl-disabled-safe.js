import { Pool } from "pg";

// TRUE NEGATIVE (N-PG-SSL-ON-TWIN, GitLab #1090): the benign twin of lib/pg-ssl-disabled.js for
// harvey-pg-ssl-disabled. The same pg Pool to the same Supabase pooler host, with TLS ON and the
// server certificate verified, and the credentials read from the environment rather than written
// into the connection string. The rule matches only `ssl: false` on a pooler.supabase.com
// connection; an ssl options object with rejectUnauthorized: true is the form its message asks for.
export const pool = new Pool({
  host: "aws-0-us-east-1.pooler.supabase.com",
  port: 6543,
  database: "postgres",
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  ssl: { rejectUnauthorized: true },
});
