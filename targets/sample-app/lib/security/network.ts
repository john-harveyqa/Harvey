import https from "https";
import { Pool } from "pg";

// Outbound HTTPS agent that trusts any certificate.
export const insecureAgent = new https.Agent({ rejectUnauthorized: false });

// Direct pooler connection with TLS switched off.
export const pooler = new Pool({
  connectionString: "postgres://appuser:pw@aws-0-us-east-1.pooler.supabase.com:6543/postgres",
  ssl: false,
});
