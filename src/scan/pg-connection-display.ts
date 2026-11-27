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

const UNREAD = "a connection string the database driver could not read (not shown, as it can carry a password)";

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

// The string as typed, split the way a reader that takes the LAST `@` as the end of the userinfo splits it.
// 352-R1-1 / 352-S1-1: postgres.js builds its host list from the text after the FIRST `@` and ends the host at the
// first `/`, so a raw `@` or `/` in a password made part of the password its host, port or database, and the
// banner printed it (`postgresql://harvey:ab@<pw>@h1:1,h2:1/db` -> `at <pw>@h1:1,h2:1`).
function typedParts(connectionString: string): { userinfo?: string; authority: string; path: string } | undefined {
  const prefix = /^postgres(?:ql)?:\/\//.exec(connectionString)?.[0];
  if (!prefix) return undefined;
  const rest = connectionString.slice(prefix.length);
  const at = rest.lastIndexOf("@");
  const afterUserinfo = at === -1 ? rest : rest.slice(at + 1);
  const authorityEnd = afterUserinfo.search(/[/?#]/);
  const authority = authorityEnd === -1 ? afterUserinfo : afterUserinfo.slice(0, authorityEnd);
  const path = authorityEnd === -1 || afterUserinfo[authorityEnd] !== "/" ? "" : afterUserinfo.slice(authorityEnd + 1).split(/[?#]/)[0]!;
  return { ...(at === -1 ? {} : { userinfo: rest.slice(0, at) }), authority, path };
}

const decoded = (text: string): string | undefined => {
  try {
    return decodeURIComponent(text);
  } catch {
    return undefined;
  }
};

// The role, server and database, never the password: the server as a socket path or each host:port in turn. Printed
// only when the string reads one way: its userinfo holds no `/`, `?`, `#` or second `@`, and what the driver resolved
// recomposes to the role, hosts, ports and database as typed. Otherwise the fixed sentence: a false "could not read"
// costs the operator a line, a printed fragment of the password is a leak. What is printed is redacted as well.
export function connectionTarget(connectionString: string): string {
  const typed = typedParts(connectionString);
  const target = resolved(connectionString);
  if (!typed || !target || /[/?#@]/.test(typed.userinfo ?? "")) return UNREAD;
  const user = typed.userinfo === undefined ? "" : decoded(typed.userinfo.split(":")[0]!);
  const database = decoded(typed.path);
  if (user === undefined || database === undefined) return UNREAD;
  if (user !== "" && user !== target.user) return UNREAD;
  if (database !== "" && database !== target.database) return UNREAD;
  if (typed.authority !== "") {
    const hosts = typed.authority.split(",");
    if (hosts.length !== target.host.length) return UNREAD;
    for (const [i, item] of hosts.entries()) {
      const port = /:(\d+)$/.exec(item);
      const host = port ? item.slice(0, port.index) : item;
      if (host.includes(":") || host.includes("[") || host.toLowerCase() !== String(target.host[i]).toLowerCase()) return UNREAD;
      if (port && Number(port[1]) !== target.port[i]) return UNREAD;
    }
  }
  const where = typeof target.path === "string" && target.path !== "" ? target.path : target.host.map((host, i) => `${host}:${target.port[i] ?? target.port[0]}`).join(",");
  return redactConnectionText(`role ${target.user} at ${where}, database ${target.database}`, connectionString);
}

// 352-S1-1: the password as typed is the text between the userinfo's first `:` and the LAST `@`; when the driver read
// the string another way, the password it resolved is wrong or empty, so the typed one and its pieces are hidden too.
// A piece (split at `@` and `/`, where the two readings part) is hidden from 4 characters: shorter pieces are the size
// of ordinary words and numbers (`ss`, `w0`, `9`), and hiding them blanked unrelated text in the line; 4 is also the
// bound the generated-password test holds every printed line to (src/cli/connected-cli-password.test.ts).
const MIN_PIECE = 4;
function typedPasswordSecrets(connectionString: string): string[] {
  const userinfo = typedParts(connectionString)?.userinfo;
  const colon = userinfo?.indexOf(":") ?? -1;
  if (userinfo === undefined || colon === -1) return [];
  const password = userinfo.slice(colon + 1);
  const forms = [password, decoded(password)].filter((form): form is string => form !== undefined && form !== "");
  return [...forms, ...forms.flatMap((form) => form.split(/[@/]/)).filter((piece) => piece.length >= MIN_PIECE)];
}

// An error message about the connection, with every form of its password hidden: the string itself, the password
// the driver resolved, the password as typed and its pieces, and every credential the URL reader finds in the string
// as typed and normalized. Values only: the pattern redactor's credential-word rule turned "password authentication
// failed" into "password [REDACTED] failed". A password that is also an ordinary word is hidden wherever the word appears.
export function redactConnectionText(text: string, connectionString: string | undefined): string {
  if (connectionString === undefined || connectionString === "") return text;
  const pass = resolved(connectionString)?.pass;
  return redactConfiguredSecrets(text, [connectionString, ...(typeof pass === "string" && pass !== "" ? [pass] : []), ...typedPasswordSecrets(connectionString), ...credentialSecretsFromUrl(connectionString)]);
}
