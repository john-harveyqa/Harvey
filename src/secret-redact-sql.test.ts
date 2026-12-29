// GitLab #3849: the SQL spellings of a credential the shared step printed, and the SQL it hid that is no credential. The
// quotes a finding makes of SQL pass redactedSqlText, so every hidden value goes through it. What prints as written is read
// with the `sql` option, which redactedSqlText does not set yet (GitLab #3893): without it the shared step hides, beside the
// value, what main hid beside it (`'api_key'[REDACTED] = '[REDACTED]'`). All values are made up.
import { describe, expect, it } from "vitest";
import { redactedSqlText } from "./scan/evidence-label.js";
import { redactSecrets, redactSecretsTail, safeNativeDiagnostic } from "./secret-redact.js";

const V = "Zq9wX7vB3nM5kL2p";
const W = "Hu7tR4eW8yQ1sD6f";
const HIDDEN = "[REDACTED]";

// Each row is written with its hidden parts as <V> and <W>: the text holds the values there and must print the marker.
const sqlRedacted = (text: string): string => redactSecrets(text, [], { sql: true });
const written = (row: string): string => row.replaceAll("<V>", V).replaceAll("<W>", W);
const printed = (row: string): string => row.replaceAll(/<[VW]>/g, HIDDEN);

const LISTED = [
  "api_key text := '<V>'",
  "v_secret constant text := '<V>'",
  "p_api_token character varying(80) default '<V>'",
  "jsonb_build_object('Authorization', 'Basic <V>')",
  "'Bearer ' || '<V>'",
  "headers := jsonb_build_object('Authorization', 'Bearer ' || '<V>')",
  "crypt('<V>', gen_salt('bf'))",
  "extensions.crypt(convert_to('<V>', 'UTF8'), gen_salt('bf'))",
  "hmac(payload, '<V>', 'sha256')",
  "hmac(concat(a, ',', b), '<V>'::bytea, 'sha256')",
  "p_token <> '<V>'",
  "-- api key: <V>",
  "select 1; /* api key is <V> */ select 2;",
];
// As Postgres returned them from pg_policies (src/secret-redact-sql.pg.test.ts reads them back live).
const DEPLOYED = [
  "(((current_setting('request.headers'::text, true))::json ->> 'x-api-key'::text) = '<V>'::text)",
  "(((current_setting('request.headers'::text, true))::json ->> 'x-cron-key'::text) <> '<V>'::text)",
  "((body ->> 'api_key'::text) = '<V>'::text)",
  "((body #>> '{auth,api_key}'::text[]) = '<V>'::text)",
  "(current_setting('app.webhook_secret'::text, true) = '<V>'::text)",
  "(token = ANY (ARRAY['<V>'::text]))",
  "(token <> ALL (ARRAY['<V>'::text, '<W>'::text]))",
  "((token)::text = ANY ((ARRAY['<V>'::character varying, '<W>'::character varying])::text[]))",
  "('<V>'::text = token)",
  "('<V>'::text = (body ->> 'api_key'::text))",
  "('<V>'::text <> current_setting('app.webhook_secret'::text))",
  "(token IS DISTINCT FROM '<V>'::text)",
  "(COALESCE((body ->> 'api_key'::text), ''::text) = '<V>'::text)",
  "(((current_setting('request.headers'::text))::json ->> 'authorization'::text) = ('Bearer '::text || '<V>'::text))",
  "(token = md5('<V>'::text))",
  // Review 471-R1-3: the value on the left of every operator the other side reads, and of a list; a default that is not empty.
  "('<V>'::text IS DISTINCT FROM token)",
  "('<V>'::text IS NOT DISTINCT FROM (body ->> 'api_key'::text))",
  "('<V>'::text = ANY (ARRAY[token, invite_token]))",
  "('<V>'::text = ANY (ARRAY[code, (invite_token)::text]))",
  "(('<V>'::character varying)::text = ANY ((ARRAY[code, short_token])::text[]))",
  "('<V>'::text <> ALL (ARRAY[code, (body ->> 'api_key'::text)]))",
  "('<V>'::text = COALESCE(code, token))",
  "(md5('<V>'::text) = token)",
  "(COALESCE(current_setting('app.webhook_secret'::text, true), 'none'::text) = '<V>'::text)",
  "(COALESCE((body ->> 'api_key'::text), code, 'none'::text) = '<V>'::text)",
  "(NULLIF(token, 'unset'::text) <> '<V>'::text)",
];
const MIGRATION = [
  "(current_setting('request.headers', true)::json->>'x-api-key') = '<V>'",
  "current_setting('app.webhook_secret', true) = '<V>'",
  "token in ('<V>')",
  "token not in ('<V>', '<W>')",
  "body->>'api_key' != '<V>'",
  "'<V>' = p_token and enabled",
  "'<V>' = current_setting('request.headers', true)::json->>'x-api-key'",
  "create role x login password E'<V>'",
  "create role x login password U&'<V>'",
  "alter role x nologin createdb password '<V>'",
  "p_token <> $$<V>$$",
  "'<V>' is distinct from p_token",
  "'<V>' is not distinct from token",
  "'<V>' in (code, token)",
  "'<V>' = some (array[code, token])",
  "token in ('<V>', -- the old one\n '<W>')",
];
const NOTED = [
  "https://hooks.slack.com/services/<V>",
  "vault.create_secret('<V>', 'stripe')",
  "vault.update_secret(v_id, '<V>')",
  "insert into api_keys values (1, '<V>'), (2, '<W>')",
  "insert into private.api_keys (id, name, key) values (1, 'main site', '<V>'), (2, 'other site', '<W>')",
  "insert into users (name, password) values ('ann', '<V>')",
];
// Review 471-R1-2: what stands before the value and holds a comma, a bracket or a quote of its own.
const PLACED = [
  "insert into api_keys (id, scopes, key) values (1, array['read','write'], '<V>')",
  "insert into users (name, roles, password) values ('ann', ARRAY['a','b'], '<V>')",
  "insert into api_keys (id, key) values (1, '<V>'),\n-- second\n(2, '<W>')",
  "insert into api_keys (id, key) values\n-- first, not last\n(1, '<V>')",
  "insert into api_keys values /* it's /* nested */ here */ (1, '<V>') -- one\n, /* two */ (2, '<W>')",
  "insert into api_keys (id, name, key) values (1 /* a, b */, 'n', '<V>')",
  "insert into api_keys (id, -- a, b\n name, key) values (1, 'n', '<V>')",
  "insert into api_keys (id, name, key) values (1, 'main\nsite, it''s', '<V>')",
  "insert into api_keys as k (id, name, key) overriding system value values (1, $$a,\nb$$, '<V>')",
  "insert into users (\"last, first\", password) values (\"a, b\", '<V>')",
  "hmac(payload, -- the body, raw\n '<V>', 'digest')",
  "hmac(payload /* a, b */, '<V>', 'digest')",
  "hmac(array[a,b]::text, '<V>', 'digest')",
  "hmac('two\nlines, it''s', '<V>', 'digest')",
  "hmac(payload, coalesce(current_setting('a.b', true), '<V>'), 'digest')",
];

describe("a credential in the spellings SQL gives it is hidden (GitLab #3849)", () => {
  it.each([...LISTED, ...DEPLOYED, ...MIGRATION, ...NOTED, ...PLACED])("%s", (row) => {
    expect(sqlRedacted(written(row))).toBe(printed(row));
    const quoted = redactedSqlText(written(row));
    expect(quoted).not.toContain(V);
    expect(quoted).not.toContain(W);
  });

  // Where the place of an argument or a value cannot be told, it is hidden (review 471-R1-2).
  it.each([
    ["a row shorter than its columns", "insert into api_keys (id, name, key) values (1, '<V>')"],
    ["a row longer than its columns", "insert into api_keys (id, key, name) values (1, 2, '<V>', 'n')"],
    ["a comment that never closes", "insert into api_keys (id, name, key) values (1 /* a, '<V>', 'n')"],
    ["a literal that closes in no window", `insert into api_keys (id, name, key) values (1, 'open${"\nx".repeat(3_000)}', '<V>')`],
    ["a call's comment that never closes", "hmac(payload /* a, b, '<V>', 'digest')"],
    ["comments nested deeper than are followed", `hmac(payload ${"/*".repeat(40)} ${"*/".repeat(40)}, b, '<V>')`],
    ["arguments given by name", "vault.create_secret(new_name => 'n', new_secret => '<V>')"],
    ["a list longer than is read", `'<V>' = any (array[${"a, ".repeat(80)}token])`],
  ])("hides the value: %s", (_name, row) => {
    expect(sqlRedacted(written(row))).not.toContain(V);
    expect(redactedSqlText(written(row))).not.toContain(V);
  });

  it("hides a role password that holds a doubled quote, whole", () => {
    expect(redactedSqlText(`create role x login password 'ab''${V}' bypassrls`)).toBe(`create role x login password '${HIDDEN}' bypassrls`);
    expect(redactedSqlText(`create role x login password E'ab\\'${V}' bypassrls`)).toBe(`create role x login password E'${HIDDEN}' bypassrls`);
    // Seven letters: too short for the rule that reads any text, but nothing except a password stands there.
    expect(redactedSqlText("alter role x encrypted password 'letmein'")).toBe(`alter role x encrypted password '${HIDDEN}'`);
  });

  it("hides the path of a Slack webhook, not only its last part", () => {
    expect(redactedSqlText(`'https://hooks.slack.com/services/T0AAAAAAA/B0AAAAAAA/${V}'`)).toBe(`'https://hooks.slack.com/services/${HIDDEN}'`);
  });

  // A pass that carries state from one literal, call or line to the next goes wrong only when shapes meet in one text.
  const units = [...LISTED, ...DEPLOYED, ...MIGRATION, ...NOTED, ...PLACED];
  it.each([
    ["in order, a line each", units, "\n"],
    ["in reverse, a line each", [...units].reverse(), "\n"],
    ["every second one first, a line each", [...units.filter((_, i) => i % 2 === 1), ...units.filter((_, i) => i % 2 === 0)], "\n"],
    // A comment ends only at a line break, so on one line the shapes stand without the one written with `--`.
    ["in order, on one line", units.filter((unit) => !unit.includes("--")), "; "],
    ["in reverse, on one line", units.filter((unit) => !unit.includes("--")).reverse(), "; "],
  ])("hides every value when all shapes share one text: %s", (_name, order, between) => {
    const quoted = redactedSqlText(written(order.join(between)));
    expect(quoted).not.toContain(V);
    expect(quoted).not.toContain(W);
    const shown = sqlRedacted(written(order.join(between)));
    expect(shown).not.toContain(V);
    expect(shown).not.toContain(W);
    expect(shown).toBe(printed(order.join(between)));
  });

  it("prints the same when its output is redacted again", () => {
    for (const row of units) expect(sqlRedacted(printed(row)), row).toBe(printed(row));
  });
});

describe("SQL that is compared with no literal, or is no credential, prints as written (GitLab #3849)", () => {
  it.each([
    "token = auth.uid()",
    "(token = auth.uid())",
    "(token = (auth.uid())::text)",
    "i.token = invites.token",
    "i.token=invites.token",
    "(EXISTS ( SELECT 1\n   FROM invites i\n  WHERE ((i.token = t.token) AND (i.code = t.invite_token))))",
    "exists (select 1 from invites i, requests r where i.token = r.code_value)",
    "invite_token = current_setting('app.invite_token')",
    "(invite_token = current_setting('app.invite_token'::text))",
    "(token = (auth.jwt() ->> 'token'::text))",
    "select 1 from invites where token = p_invite_token;",
    "current_setting('app.invite_token') = token",
    "if new.token = old.token and api_key = v_row.code_value then",
    "where password = v_current_hash",
    "headers ->> 'x-api-key' = p_key",
    "v_secret constant text := p_value",
    "set role = 'admin'",
    "((auth.jwt() ->> 'role'::text) = 'service_role'::text)",
    "current_user = 'app_backend_worker'",
    "create role app_worker with login bypassrls",
    "insert into audit_log (actor, action) values ('system', 'rotated_everything')",
    "-- api key: rotated monthly by the platform team",
    "'Basic subscription'",
    "token <> 'expired'",
    "crypt(p_password, password_hash) = password_hash",
    "select 1 from invites where 'expired_invite' = status and 'expired_invite' = any (array[status, code])",
    "insert into users (name, password) values (/* a, b */ 'ann of the hill', p_hash)",
    "hmac(payload, current_setting('app.signing_name'), 'sha256')",
    "hmac(array['not the key', 'nor this'], p_key, 'sha256')",
  ])("%s", (sql) => {
    expect(sqlRedacted(sql)).toBe(sql);
  });

  // What a reviewer judges in the quote as it prints today, without the `sql` option.
  it.each([
    "set role = 'admin'",
    "((auth.jwt() ->> 'role'::text) = 'service_role'::text)",
    "current_user = 'app_backend_worker'",
    "create role app_worker with login bypassrls",
    "alter role app_worker with nologin createdb",
  ])("a finding's quote prints a statement about a role as written: %s", (sql) => {
    expect(redactedSqlText(sql)).toBe(sql);
  });

  it("keeps the closing bracket after hidden text, and only one an open bracket before it pairs with", () => {
    expect(sqlRedacted(`((owner = auth.uid()) and (token = ${V}))`)).toBe(`((owner = auth.uid()) and (token = ${HIDDEN}))`);
    expect(sqlRedacted(`token = ${V})`)).toBe(`token = ${HIDDEN}`);
    expect(sqlRedacted(`(token = ${V}))`)).toBe(`(token = ${HIDDEN})`);
    expect(sqlRedacted(`(a or token = f(${V}))`)).toBe(`(a or token = ${HIDDEN})`);
    expect(sqlRedacted(`(a or token = f(${V})`)).toBe(`(a or token = ${HIDDEN}`);
  });

  // Review 471-S1-1: a log line, a properties file and a config section write a password in the shapes of a SQL reference, so
  // without the caller's word that the text is SQL each stays hidden, through every entry point that reads such text.
  it.each([
    ["login from alice on web1: password = alice.smithfield", `login from alice on web1: password = ${HIDDEN}`],
    ["login from alice on web1: password=alice.smithfield", `login from alice on web1: password=${HIDDEN}`],
    ["spring.datasource.password=mydog.secret", `spring.datasource.password=${HIDDEN}`],
    ["java -Dapp.password=mydog.password -jar app.jar", `java -Dapp.password=${HIDDEN} -jar app.jar`],
    ["client_secret = p_winterfell", `client_secret = ${HIDDEN}`],
    ["aws_secret_access_key = l_winterfell", `aws_secret_access_key = ${HIDDEN}`],
    ["DB_PASSWORD = v_winterfell9", `DB_PASSWORD = ${HIDDEN}`],
    ["[mysqld]\npassword = old.smithy1", `[mysqld]\npassword = ${HIDDEN}`],
    ["(password = winterfell9)", `(password = ${HIDDEN}`],
    ["token = auth.uid()", `token = ${HIDDEN}`],
  ])("still hides %s where the text is not said to be SQL", (text, expected) => {
    // A SQL reading just before must not carry over.
    sqlRedacted("token = p_invite_token");
    expect(redactSecrets(text)).toBe(expected);
    expect(safeNativeDiagnostic(text)).not.toMatch(/smith|mydog|winterfell/);
    expect(redactSecretsTail(text, 5)).not.toMatch(/smith|mydog|winterfell/);
  });

  // Even in SQL, what is not provably a reference stays hidden.
  it.each([
    ["password = alice.smith", `password = ${HIDDEN}`],
    ["login from alice: password = alice.smith", `login from alice: password = ${HIDDEN}`],
    ["PASSWORD=my.own.token.value", `PASSWORD=${HIDDEN}`],
    ["where password = correcthorse", `where password = ${HIDDEN}`],
    [`token = p_token${V}`, `token = ${HIDDEN}`],
    [`token = auth.uid()${V}`, `token = ${HIDDEN}`],
    [`token = current_setting(${V}`, `token = ${HIDDEN}`],
    [`secret constant${V}`, `secret ${HIDDEN}`],
  ])("still hides %s", (text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
    expect(sqlRedacted(text)).toBe(expected);
  });
});

describe("the readers' limits hide, they do not print (GitLab #3849)", () => {
  it("hides a dollar-quoted value whose tag does not close in the window, to its line's end", () => {
    const shown = redactedSqlText(`v_secret text := $k$${V}${"x ".repeat(3_000)}$k$ and ${W}\nselect 1`);
    expect(shown).toBe(`v_secret text := $k$${HIDDEN}\nselect 1`);
  });
  it("hides a value whose quote never closes, to its line's end", () => {
    expect(redactedSqlText(`p_token <> '${V} and more\nselect 1`)).toBe(`p_token <> '${HIDDEN}\nselect 1`);
  });
  it("hides a compared run longer than the look-around, brackets included", () => {
    expect(sqlRedacted(`(token = ${"a.b_".repeat(80)})`)).toBe(`(token = ${HIDDEN}`);
  });
});
