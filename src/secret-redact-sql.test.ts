// GitLab #3849: the SQL spellings of a credential the shared step printed, and the SQL it hid that is no credential. The
// quotes a finding makes of SQL pass redactedSqlText, so every row goes through it. All values are made up.
import { describe, expect, it } from "vitest";
import { redactedSqlText } from "./scan/evidence-label.js";
import { redactSecrets } from "./secret-redact.js";

const V = "Zq9wX7vB3nM5kL2p";
const W = "Hu7tR4eW8yQ1sD6f";
const HIDDEN = "[REDACTED]";

// Each row is written with its hidden parts as <V> and <W>: the text holds the values there and must print the marker.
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
];
const NOTED = [
  "https://hooks.slack.com/services/<V>",
  "vault.create_secret('<V>', 'stripe')",
  "vault.update_secret(v_id, '<V>')",
  "insert into api_keys values (1, '<V>'), (2, '<W>')",
  "insert into private.api_keys (id, name, key) values (1, 'main site', '<V>'), (2, 'other site', '<W>')",
  "insert into users (name, password) values ('ann', '<V>')",
];

describe("a credential in the spellings SQL gives it is hidden (GitLab #3849)", () => {
  it.each([...LISTED, ...DEPLOYED, ...MIGRATION, ...NOTED])("%s", (row) => {
    expect(redactedSqlText(written(row))).toBe(printed(row));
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
  const units = [...LISTED, ...DEPLOYED, ...MIGRATION, ...NOTED];
  it.each([
    ["in order, a line each", units, "\n"],
    ["in reverse, a line each", [...units].reverse(), "\n"],
    ["every second one first, a line each", [...units.filter((_, i) => i % 2 === 1), ...units.filter((_, i) => i % 2 === 0)], "\n"],
    // A comment ends only at a line break, so on one line the shapes stand without the one written with `--`.
    ["in order, on one line", units.filter((unit) => !unit.startsWith("--")), "; "],
    ["in reverse, on one line", units.filter((unit) => !unit.startsWith("--")).reverse(), "; "],
  ])("hides every value when all shapes share one text: %s", (_name, order, between) => {
    const shown = redactedSqlText(written(order.join(between)));
    expect(shown).not.toContain(V);
    expect(shown).not.toContain(W);
    expect(shown).toBe(printed(order.join(between)));
  });

  it("prints the same when its output is redacted again", () => {
    for (const row of units) expect(redactSecrets(printed(row)), row).toBe(printed(row));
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
  ])("%s", (sql) => {
    expect(redactedSqlText(sql)).toBe(sql);
  });

  it("keeps the closing bracket after hidden text, and only one an open bracket before it pairs with", () => {
    expect(redactedSqlText(`((owner = auth.uid()) and (token = ${V}))`)).toBe(`((owner = auth.uid()) and (token = ${HIDDEN}))`);
    expect(redactedSqlText(`token = ${V})`)).toBe(`token = ${HIDDEN}`);
    expect(redactedSqlText(`(token = ${V}))`)).toBe(`(token = ${HIDDEN})`);
    expect(redactedSqlText(`(a or token = f(${V}))`)).toBe(`(a or token = ${HIDDEN})`);
    expect(redactedSqlText(`(a or token = f(${V})`)).toBe(`(a or token = ${HIDDEN}`);
  });

  // The same rules read logs and dumps: what is not provably SQL's stays hidden.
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
    expect(redactedSqlText(`(token = ${"a.b_".repeat(80)})`)).toBe(`(token = ${HIDDEN}`);
  });
});
