// GitLab #2262 — how a connected-tier CLI names the database a connection string points at, and what it hides
// from an error about that database. The connection string is the client's and can carry a password (in the
// userinfo or as `?password=`), so a CLI never prints it. MEASURED 2026-11-26 with a sentinel password:
// validate-connected printed it three times per run (its banner and its unreachable-venue reason twice), and
// detect-deeper printed it inside Node's rendering of an "Invalid URL" error (`input: '<the string>'`).
// The URL redactor alone is not enough for the banner: `postgresql://a:S3nt/x@h/db` came through
// redactSecrets with the password in it, since a `/` in the password reads as the end of the host.
import postgres from "postgres";
import { credentialSecretsFromUrl, redactConfiguredSecrets } from "../secret-redact.js";

interface DriverTarget { host: readonly string[]; port: readonly number[]; path?: unknown; user: string; database: string; pass?: unknown }

// What the database driver resolved from the string, read without connecting (postgres() connects on its first query).
function resolved(connectionString: string): DriverTarget | undefined {
  try {
    const sql = postgres(connectionString, { max: 1 });
    const options = sql.options as unknown as DriverTarget;
    void sql.end({ timeout: 0 });
    return options;
  } catch {
    return undefined;
  }
}

// The role, server and database, never the password: the server as a socket path or each host:port in turn.
export function connectionTarget(connectionString: string): string {
  const target = resolved(connectionString);
  if (!target) return "a connection string the database driver could not read (not shown, as it can carry a password)";
  const where = typeof target.path === "string" && target.path !== "" ? target.path : target.host.map((host, i) => `${host}:${target.port[i] ?? target.port[0]}`).join(",");
  return `role ${target.user} at ${where}, database ${target.database}`;
}

// An error message about the connection, with every form of its password hidden: the string itself, the password
// the driver resolved, and every credential the URL reader finds in the string as typed and normalized. Values only:
// the pattern redactor's credential-word rule turned "password authentication failed" into "password [REDACTED]
// failed". A password that is also an ordinary word is hidden wherever the word appears.
export function redactConnectionText(text: string, connectionString: string | undefined): string {
  if (connectionString === undefined || connectionString === "") return text;
  const pass = resolved(connectionString)?.pass;
  return redactConfiguredSecrets(text, [connectionString, ...(typeof pass === "string" && pass !== "" ? [pass] : []), ...credentialSecretsFromUrl(connectionString)]);
}
