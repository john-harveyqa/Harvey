// GitLab #3849: the SQL spellings of a credential the shared step printed, and the SQL it hid that is no credential. The
// quotes a finding makes of SQL pass redactedSqlText, so every row goes through it (GitLab #3893). All values are made up.
import { describe, expect, it } from "vitest";
import { redactedFunctionBody, redactedSqlText } from "./scan/evidence-label.js";
import { redactSecrets, redactSecretsTail, safeNativeDiagnostic, routineBodies } from "./secret-redact.js";

const V = "Zq9wX7vB3nM5kL2p";
const W = "Hu7tR4eW8yQ1sD6f";
const HIDDEN = "[REDACTED]";

// Each row is written with its hidden parts as <V> and <W>: the text holds the values there and must print the marker.
// The caller says what it holds, so each row is read as what it is: statements of a PL/pgSQL body stand in a block, a row that
// opens with a SQL statement is a script, and the others are an expression.
const inBlock = (sql: string): string => redactedFunctionBody(`begin\n${sql}\n; end`, "plpgsql", ["p_raw_value"]).slice("begin\n".length, -"\n; end".length);
const quoted = (sql: string): string => {
  if (/^begin\b/i.test(sql)) return redactedFunctionBody(sql, "plpgsql");
  if (/^(?:if|for|case|perform|raise|execute|v_\w+)\b[^]*(?:;|:=|perform|raise|execute)/i.test(sql)) return inBlock(sql);
  return redactedSqlText(sql, /^(?:--.*\n|\/\*[^]*?\*\/|\s)*(?:select|with|insert|update|delete|merge|create|alter|do|set|comment|grant|vacuum|tune)\b/i.test(sql) ? "statements" : "clause");
};
// Whatever the caller holds, a value stays hidden.
const everyReading = (sql: string): string => [quoted(sql), ...(/^(?:alter|create|grant|vacuum)\b/.test(sql) ? [] : [redactedSqlText(sql, "clause")]), redactedSqlText(sql, "statements"), redactedFunctionBody(sql, "sql"), redactedFunctionBody(sql, "plpgsql"), inBlock(sql)].join("\n@@\n");
const sqlRedacted = quoted;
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

// GitLab #3893: the spellings that issue lists, and those the reviews of GitHub PR 471 found.
const MORE = [
  "select extensions.sign(payload, '<V>')",
  "sign(json_build_object('role', 'anon'), '<V>', 'HS256')",
  "extensions.verify(p_jwt, '<V>', 'HS256')",
  "insert into api_keys select '<V>'",
  "insert into private.api_keys (id, name, key) select id, 'main site', '<V>' from sites where name = 'the main site'",
  "insert into api_keys (id, key) select 1, '<V>' from a union all select 2, '<W>'",
  "insert into users (name, password) select 'ann of the hill', '<V>'",
  "v_key text := '<V>'",
  "where key = '<V>'",
  "where \"key\" in ('theme_color', '<V>')",
  "('<V>'::text = k.key)",
  "'<V>' = (select key from site_settings limit 1)",
  "token like '<V>'",
  "token not ilike '<V>'",
  "(token ~~ '<V>'::text)",
  "(token !~~* '<V>'::text)",
  "'<V>' like p_token",
  "digest('<V>', 'sha256') = token",
  "encode(digest('<V>'::text, 'sha256'::text), 'hex'::text) = token",
  "token /* as sent */ = '<V>'",
  "token = /* as sent */ '<V>'",
  "token -- as sent\n = -- by the client\n '<V>'",
  "(token /* a) */)::text /* b */ = any /* c */ (array[/* d */ '<V>', /* e */ '<W>'])",
  "body->>'api_key' /* as sent */ = '<V>'",
  "'<V>' /* as sent */ = token",
  "'<V>' = /* as sent */ token",
  "('<V>' -- a)\n)::text /* b */ <> -- c\n token",
  "'<V>' = any (array[/* old */ token])",
  "'<V>' = any (array[code /* (one */, -- two\n token])",
  "'<V>' = (select token from invites limit 1)",
  "('<V>'::text = ( SELECT i.token\n   FROM invites i\n LIMIT 1))",
  "'<V>' in (select distinct (i.token)::text from invites i)",
  "'<V>' = any (select /* old */ token from invites)",
  "insert into app.private.api_keys values (1, '<V>')",
  "insert into \"app\".\"private\".\"users\" (name, password) values ('ann', '<V>')",
  "token = any (string_to_array('<V>', ','))",
  "(token = ANY (string_to_array('<V>'::text, ','::text)))",
];

describe("a credential in the spellings SQL gives it is hidden (GitLab #3849)", () => {
  it.each([...LISTED, ...DEPLOYED, ...MIGRATION, ...NOTED, ...PLACED, ...MORE])("%s", (row) => {
    expect(quoted(written(row))).toBe(printed(row));
  });

  // An argument or a value whose place is in doubt is hidden (review 471-R1-2).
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
    expect(everyReading(written(row))).not.toContain(V);
  });

  it("hides a role password that holds a doubled quote, whole", () => {
    expect(quoted(`create role x login password 'ab''${V}' bypassrls`)).toBe(`create role x login password '${HIDDEN}' bypassrls`);
    expect(quoted(`create role x login password E'ab\\'${V}' bypassrls`)).toBe(`create role x login password E'${HIDDEN}' bypassrls`);
    // Seven letters: too short for the rule that reads any text, but nothing except a password stands there.
    expect(quoted("alter role x encrypted password 'letmein'")).toBe(`alter role x encrypted password '${HIDDEN}'`);
  });

  it("hides the path of a Slack webhook, not only its last part", () => {
    expect(quoted(`'https://hooks.slack.com/services/T0AAAAAAA/B0AAAAAAA/${V}'`)).toBe(`'https://hooks.slack.com/services/${HIDDEN}'`);
  });

  // A pass that carries state from one literal, call or line to the next goes wrong only when shapes meet in one text.
  const units = [...LISTED, ...DEPLOYED, ...MIGRATION, ...NOTED, ...PLACED, ...MORE];
  it.each([
    ["in order, a line each", units, "\n;\n"],
    ["in reverse, a line each", [...units].reverse(), "\n;\n"],
    ["every second one first, a line each", [...units.filter((_, i) => i % 2 === 1), ...units.filter((_, i) => i % 2 === 0)], "\n;\n"],
    // A comment ends only at a line break, so on one line the shapes stand without the one written with `--`.
    ["in order, on one line", units.filter((unit) => !unit.includes("--")), "; "],
    ["in reverse, on one line", units.filter((unit) => !unit.includes("--")).reverse(), "; "],
  ])("hides every value when all shapes share one text: %s", (_name, order, between) => {
    const shown = everyReading(written(order.join(between)));
    expect(shown).not.toContain(V);
    expect(shown).not.toContain(W);
  });

  it("prints the same when its output is redacted again", () => {
    for (const row of units) expect(sqlRedacted(printed(row)), row).toBe(printed(row));
  });
});

describe("SQL that is compared with no literal, or is no credential, prints as written (GitLab #3849, #3893)", () => {
  it.each([
    "(token = invite_code)",
    "(token = api_key)",
    "token = inviteCode",
    "token = v1_b2_c3_code",
    "token = \"inviteCode\"",
    "i.\"inviteToken\" = r.\"invite code\"",
    "token = \"invite table\".\"invite code\"",
    "token = p_invite_token",
    "select 1 from t where token=inviteCode;",
    "(token = $1::text)",
    "token = md5(p_raw_value)",
    "token = public.current_invite()",
    "token = gen_random_uuid()",
    "(token = lower(invite_code))",
    "password_hash = crypt(p_password, password_hash)",
    "(token = (select code_value from requests limit 1))",
    "body->>'api_key' = expected_value",
    "v_token := md5(p_raw_value);",
    "update invites set token = invites.new_invite_code where id = 1",
    "insert into t (id) values (1) on conflict (id) do update set token = excluded.invite_code",
    "perform check_it(p_token => invite_code_value)",
    "-- the row's own token\nwhere token = invite_code",
    "coalesce(p_name, '') <> '' and token = invite_code",
    "do $$ begin if token = invite_code then null; end if; end $$",
    "create function f() returns boolean as $b$ select token = invite_code from invites $b$ language sql",
    "where key = 'theme_color' or key in ('maxUploadSize', 'smtp.host', 'MAINTENANCE_MODE')",
    "primary key (id), foreign key (site_id) references sites (id)",
    "insert into api_keys select id, name from sites where name = 'the main site'",
    "token like 'inv_%'",
    "sign(balance), verify(p_code, 'email')",
    "where password = correcthorse",
    "password = alice.smith",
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
    expect(quoted(sql)).toBe(sql);
  });

  it("prints a comparison beside an address whose hidden query took a quote with it, and hides the same word in a string", () => {
    const call = `net.http_get('https://example.com/x?token=${V}')`;
    expect(quoted(`select ${call} from t where token = invite_code`)).toMatch(/ where token = invite_code$/);
    expect(quoted(`select ${call} from t where token = invite_code and f('password=invite_code')`)).not.toMatch(/password=invite/);
  });

  // GitLab #3893, row 3: a string, a comment and a dollar-quoted string hold text of any kind, so a word there is hidden
  // however much it looks like a column. The last word of each row is the made-up value.
  it.each([
    ["a dblink connection string", "perform dblink('host=db1 password=<X>', 'select 1')", "p_winterfell"],
    ["a dblink connection string, spaced", "perform dblink('host = db1 password = <X>', 'select 1')", "invite_code"],
    ["a notice", "raise notice 'token = <X>';", "l_winterfell"],
    ["a notice shaped like a column", "raise notice 'token = <X>';", "invites.token"],
    ["a setting assigned in a string", "execute 'set app.api_token = <X>';", "p_winterfell"],
    ["a dotted setting name assigned in a string", "perform apply_setting('app.api_token = <X>')", "p_winterfell"],
    ["a line comment", "select 1; -- token = <X>", "p_winterfell"],
    ["a line comment before the statement", "-- token = <X>\nselect token = invite_code", "invites.password"],
    ["a block comment", "/* token = /* */ password = <X> */ select 1", "p_winterfell"],
    ["a comment glued to a name", "where token = code/*<X>*/", "winterfell9"],
    ["a dollar-quoted string", "perform dblink($$ password = <X> $$, 'select 1')", "p_winterfell"],
    ["a dollar-quoted string in a function's body", "do $a$ begin execute $b$ token = <X> $b$; end $a$", "p_winterfell"],
    ["a string in a function's body", "create function f() returns void as $$ select dblink('password = <X> ') $$ language sql", "p_winterfell"],
    ["a body in a shell's language", "create function f() returns text as $$ PASSWORD=<X> $$ language plsh", "p_winterfell"],
    ["a shell body alone", "#!/bin/sh\nPASSWORD=<X>", "p_winterfell"],
    ["a dollar-quoted value", "token = $$<X>$$", "p_winterfell"],
    ["a string in a body whose quotes are doubled", "begin perform dblink(''password = <X>''); end", "p_winterfell"],
    ["the same behind a blank", "begin perform dblink('' password = <X> ''); end", "p_winterfell"],
    ["a string with a backslash before its quote", "f('a\\' , ' token = <X> ')", "p_winterfell"],
    ["text whose comment opened before it", "token = <X> */ select 1", "p_winterfell"],
    ["text whose quote never closes", "token = <X> and name = 'open", "p_winterfell"],
    ["a setting, which takes a bare word", "set local app.api_token = <X>", "winterfell"],
    ["a role's setting", "alter role app_worker set app.api_token = <X>", "winterfell"],
    ["a number", "token = <X>", "12345678"],
    ["a number in a call", "token = abs(<X>)", "12345678"],
    ["a cookie header", "Cookie: session=<X>; theme=dark", "winterfell"],
    ["a word no SQL name holds", "token = <X>", "win!ter#fell"],
  ])("hides a word in %s", (_name, row, value) => {
    const shown = everyReading(row.replace("<X>", value));
    expect(shown).not.toContain(value);
    expect(shown).toContain(HIDDEN);
  });

  // SET takes a bare word as its value. Only an UPDATE that opens the same clause makes the words behind it names.
  it.each([
    ["a branch that tests for an update", "if tg_op = 'UPDATE' then set local app.jwt_secret = <X>; end if;"],
    ["a branch that tests for a whole statement", "if v = 'x; update t' then set local app.jwt_secret = <X>; end if;"],
    ["a line comment that names an update", "begin\n  -- update t\n  set local app.jwt_secret = <X>;\nend"],
    ["a block comment that names an update", "begin /* update t */ set app.jwt_secret = <X>; end"],
    ["a loop over rows locked for update", "for r in select id from t for update loop set app.jwt_secret = <X>; end loop;"],
    ["a CASE on the operation", "case tg_op when 'UPDATE' then set app.jwt_secret = <X>; end case;"],
    ["a branch beside an update", "if a then update t set b = 1; else set local app.jwt_secret = <X>; end if;"],
    ["a policy for updates", "create policy p on t for update using (true) set app.jwt_secret = <X>"],
    ["a grant of update", "grant update on t to r set app.jwt_secret = <X>"],
    ["a function named update", "alter function update(int) set app.jwt_secret = <X>"],
    ["a comment before the name", "update t set a = 1; set /* x */ app.jwt_secret = <X>"],
    ["a comment behind LOCAL", "set local -- x\n app.jwt_secret = <X>"],
    ["a comment inside the name", "set session app /* x */ . /* y */ jwt_secret = <X>"],
    ["a name with letters that are not ASCII", "set local приложение.jwt_secret = <X>"],
    ["a quoted name", "set \"app\".\"jwt_secret\" = <X>"],
    ["mixed case", "BEGIN IF tg_op = 'UPDATE' THEN SeT LoCaL app.jwt_secret = <X>; END IF; END"],
    ["a double-quoted value", "if tg_op = 'UPDATE' then set local app.jwt_secret = \"<X>\"; end if;"],
    ["a function's own setting, behind its body", "create function f() returns void language sql as $$ update t set a = 1 $$ set app.jwt_secret = <X>"],
    ["a function's own setting, before its body", "create function f() returns void language sql set app.jwt_secret = <X> as $$ update t set a = 1 $$"],
    ["a table's options", "create table t (a int) with (api_token = <X>)"],
    ["an option of a command", "vacuum (password = <X>)"],
    ["an option of a command it does not know", "tune server password = <X>"],
    ["a SET far behind its statement's start", `select ${"a, ".repeat(700)}1 from t set app.jwt_secret = <X>`],
  ])("hides a setting's bare word: %s", (_name, row) => {
    const shown = everyReading(row.replace("<X>", "winter_fell"));
    expect(shown).not.toContain("winter_fell");
    expect(shown).toContain(HIDDEN);
  });

  // Review 492-S2-1: words that follow each other in no SQL. The value is a bare word, so only the reader stands before it.
  it.each([
    ["a shell line", "PGPASSWORD=<X> psql -h db -c 'select refresh()'"],
    ["a shell line behind an export", "export PGPASSWORD=<X>; psql -c 'select refresh()'"],
    ["a connection string", "host=db user=app password=<X>"],
    ["a connection string that starts with the password", "password=<X> host=db"],
    ["a connection string behind a select", "select refresh() host=db user=app password=<X>"],
    ["a connection string behind a select list", "select refresh(), host=db password=<X>"],
    ["a connection string behind a condition", "select 1 from t where a = b password=<X>"],
    ["a connection string behind a null test", "select 1 from t where a is null password=<X>"],
    ["a connection string behind a table", "select 1 from t password=<X>"],
    ["a connection string behind an alias", "select 1 as a password=<X>"],
    ["a connection string in a call", "select dblink_connect(host=db password=<X>)"],
    ["a connection string behind a literal", "select 'a' password=<X>"],
    ["a connection string behind a CASE", "select case when a then b end password=<X>"],
    ["a hash comment", "select 1; # password = <X>"],
    ["a hash comment first", "# password = <X>\nselect 1"],
    ["a double slash", "// password = <X>\nselect 1"],
    ["an address", "select https://h/refresh()?token=<X>"],
    ["a query string", "select refresh() &password=<X>"],
    ["a note behind a statement", "select 1; notes: password = <X>"],
    ["a comparison behind a statement", "select 1; password = <X>"],
    ["a bracket that does not close", "select (1; select 1 where password = <X>"],
    ["a chain of comparisons", "select a = b = password=<X>"],
    ["a word a command does not end with", "call refresh() password=<X>"],
    ["two statements with nothing between them", "select refresh(password=<X>) select 1 from t"],
    ["a call and a change with nothing between them", "call refresh(password=<X>) delete from t"],
    ["a call and an update with nothing between them", "select refresh(password=<X>)\nupdate t set a = 1"],
    ["a call and a policy with nothing between them", "select refresh(password=<X>) create policy p on t for select using (a)"],
    ["a call and a loop with nothing between them", "select refresh(password=<X>)\nfor r in update t set a = 1 returning a loop"],
    ["quotes that do not pair, as in a shell line", "psql host=db token=<X> -c 'token like 'inv_%'' and coalesce(token, 'none') = '<X>''"],
    ["an update with no SET", "update password=<X>"],
    ["brackets nested past the bound", `select ${"(".repeat(70)}select 1 from t where password=<X>${")".repeat(70)}`],
  ])("hides a word in text that is not SQL: %s", (_name, row) => {
    const text = row.replaceAll("<X>", "winter_fell");
    expect(redactedSqlText(text, "statements")).not.toContain("winter_fell");
    // In PL/pgSQL `password = winter_fell;` is an assignment, and what stands there is a name.
    if (row !== "select 1; password = <X>") expect(redactedFunctionBody(`begin perform 1; ${text}; end`, "plpgsql")).not.toContain("winter_fell");
    if (!row.startsWith("select 1 ")) expect(redactedFunctionBody(text, "plpgsql")).not.toContain("winter_fell");
  });

  // A statement that stands alone has no parameters, so without a table there is no name in it. A function's body has them.
  // A named argument is an assignment, so there the word prints only as one of those parameters.
  it.each(["select refresh(token=<X>)", "select refresh(p_token := <X>)", "select refresh() where token = <X>", "call refresh(token = <X>)"])("hides a word in a statement that reads no table, unless it is a function's body: %s", (row) => {
    const text = row.replace("<X>", "winter_fell");
    expect(redactedSqlText(text, "statements")).not.toContain("winter_fell");
    expect(redactedFunctionBody(text, "sql", ["winter_fell"])).toBe(text);
    const named = text.includes(":=");
    expect(redactedFunctionBody(text, "sql").includes("winter_fell")).toBe(!named);
    const deployed = `create function f(winter_fell text) returns void language sql as $f$ ${text} $f$`;
    expect(redactedSqlText(deployed, "statements").includes(`${text.slice(0, text.indexOf("winter_fell"))}winter_fell`)).toBe(!named);
  });

  // Review 492-R2-1: the order of conditions, and the name of the first column, are the client's.
  it.each(["is_active", "deleted_at is null", "bucket_id in ('a', 'b')", "name like 'a%'", "n between 1 and 2", "status = 'live'", "not hidden", "comment is null", "start = 1", "created > now() - interval '1 day'", "created >= date '2026-01-01'", "tags && array['a']", "meta ? 'a'", "a is distinct from b", "case when a then b else c end", "extract(epoch from created) > 1", "x::timestamp with time zone < now()", "(a, b) in (select a, b from u)", "exists (select 1 from u a join v as b using (id) where a.x = b.x order by a.x desc nulls last limit 1)"])(
    "prints a clause's comparison whichever condition stands first: %s", (condition) => {
      for (const sql of [`${condition} and token = invite_code`, `token = invite_code and ${condition}`, `(${condition}) or (token = invite_code)`]) expect(redactedSqlText(sql, "clause")).toBe(sql);
      const select = `select 1 from t where ${condition} and token = invite_code order by 1`;
      expect(redactedSqlText(select, "statements")).toBe(select);
      expect(redactedFunctionBody(`begin if ${condition} and token = invite_code then null; end if; end`, "plpgsql")).toBe(`begin if ${condition} and token = invite_code then null; end if; end`);
    });

  it.each(["set app.api_token = winter_fell", "(set app.api_token = winter_fell)", "a and (alter system set app.api_token = winter_fell)", "a; select 1 from t where token = winter_fell", "a from t where token = winter_fell"])("hides a word in a clause that holds a statement: %s", (sql) => {
    expect(redactedSqlText(sql, "clause")).not.toContain("winter_fell");
  });

  // State is carried from one condition to the next, so the rows meet in one text, in two orders.
  it("prints several comparisons in one clause, in either order", () => {
    const rows = ["(token = invite_code)", "token = \"invite code\"", "(token = $1::text)", "token = md5(p_raw_value)", "i.token = invites.token", "is_active", "token = (auth.jwt() ->> 'token'::text)", "body->>'api_key' = expected_value", "deleted_at is null", "token = (select code_value from requests limit 1)"];
    for (const order of [rows, [...rows].reverse()]) expect(redactedSqlText(order.join(" and "), "clause")).toBe(order.join(" and "));
  });

  it("prints the comparisons of a whole PL/pgSQL body", () => {
    const body = `#variable_conflict use_column
<<main>>
declare
  v_token text := p_token;
  r record;
begin
  v_token := new.invite_code;
  for r in select id, token from invites as i where i.token = v_token and used_at is null for update of i skip locked loop
    if r.token = new.token then update invites set token = v_token, used_at = now() where id = r.id; else continue; end if;
  end loop;
  case when new.token = v_token then return new; else null; end case;
  select token into strict v_token from invites where token = new.invite_code limit 1;
  begin
    raise notice 'at %', now();
  exception when others then
    if new.token = v_token then raise; end if;
  end;
  return query select case when token = v_token then id else null end from invites where token = v_token;
end main;`;
    expect(redactedFunctionBody(body, "plpgsql")).toBe(body);
  });

  it.each([
    "update t set token = t.invite_code",
    "if tg_op = 'INSERT' then update only public.t as x set token = new.invite_code; end if;",
    "with x as (update \"T\" set token = \"T\".invite_code returning id) select 1",
    "for r in update t set token = new.invite_code returning id loop null; end loop",
    "merge into t using s on t.id = s.id when matched then update set token = s.invite_code",
    `update t set a = 1${", b = 2".repeat(300)}, token = t.invite_code`,
    "set local app.mode = x; select token = invite_code from t",
    "create temp table x as select 1 from t where token = invite_code",
    "create policy p on t for update using (token = invite_code)",
    "do language plpgsql $a$ begin if token = invite_code then null; end if; end $a$; select 1",
    "create function f() returns void as $a$ begin v_token := new.invite_code; end $a$ set search_path = '' language 'plpgsql'",
    "CREATE OR REPLACE FUNCTION f() RETURNS void LANGUAGE sql AS $a$ UPDATE t SET token = t.invite_code $a$",
  ])("prints a name where the statement is known: %s", (sql) => {
    expect(quoted(sql)).toBe(sql);
  });

  // Review 492-S3-1: Postgres stores a PL/pgSQL body without looking up the word an assignment names, so a value typed with
  // double quotes or with none can stand there. It prints only where the body or the function declares that name.
  const ASSIGNMENTS = [
    "v_token := <X>;", "token = <X>;", "v.token := <X>;", "v.token = <X>;", "tokens[1].token = <X>;", "if a then token = <X>; end if;",
    "case a when 1 then token = <X>; else null; end case;", "update t set token = <X>;", "update t set a = 1, token = <X> where id = 1;",
    "update t set a = case when b then 1 end, token = <X>;", "insert into t (a) values (1) on conflict (a) do update set token = <X>;",
    "with x as (update t set token = <X> returning a) select 1 into b from x;", "for r in update t set token = <X> returning a loop null; end loop;",
    "perform f(p_token := <X>);", "perform f(p_token =><X>);", "v_flag := f(p_token =><X>);", "raise exception 'a' using token = <X>;",
  ];
  const assignment = (row: string, word: string): string => `declare v_code text; begin ${row.replace("<X>", word)} end`;
  it.each(ASSIGNMENTS)("hides a word no name is declared for, and prints a declared one: %s", (row) => {
    for (const word of ["winter_fell", "\"winter_fell\"", "\"winter fell again\""]) {
      const shown = redactedFunctionBody(assignment(row, word), "plpgsql", ["p_invite"]);
      expect(shown).not.toMatch(/winter.fell/);
      expect(shown).toContain(HIDDEN);
    }
    expect(redactedFunctionBody(assignment(row, "p_invite"), "plpgsql", ["p_invite"])).toBe(assignment(row, "p_invite"));
  });
  it.each(["(winter_fell)", "winter_fell::text", "winter_fell||p_invite", "p_invite||winter_fell", "crypt(winter_fell, p_invite)", "crypt(p_invite,winter_fell)", "winter_fell[1]"])("hides an assigned expression that holds such a word: %s", (operand) => {
    expect(redactedFunctionBody(assignment("v_token := <X>;", operand), "plpgsql", ["p_invite"])).not.toContain("winter_fell");
  });

  it.each([
    ["a declared variable", "declare v_invite text; begin token = v_invite; end"],
    ["a declared variable, in capitals", "declare v_invite text; begin token = V_INVITE; end"],
    ["a declared variable in double quotes", "declare \"My invite\" text; begin token := \"My invite\"; end"],
    ["a variable of an inner block", "begin declare v_invite text; begin token = v_invite; end; end"],
    ["a parameter", "begin update t set token = p_invite; end"],
    ["a loop's variable", "begin for r_invite in 1..9 loop token = r_invite; end loop; end"],
    ["a qualified name", "begin token := new.invite_code; end"],
    ["a qualified name in double quotes", "begin token := r.\"Invite code\"; end"],
    ["a call", "begin token := md5(p_invite); end"],
    ["a call of a function in a schema", "begin token := public.make_invite (); end"],
    ["a positional parameter", "begin token := $1::text; end"],
    ["a comparison that is assigned", "declare v_ok boolean := token = invite_code; begin v_ok := token = invite_code; update t set ok = (token = invite_code); end"],
    ["a comparison behind an UPDATE's list", "begin update t set a = b from u, v join w on v.a = w.a and token = invite_code where token = invite_code; end"],
  ])("prints %s assigned in a PL/pgSQL body", (_name, body) => {
    expect(redactedFunctionBody(body, "plpgsql", ["p_invite"])).toBe(body);
  });

  it("judges each assignment of one body by itself, in either order, and each body by its own names", () => {
    for (const order of [ASSIGNMENTS, [...ASSIGNMENTS].reverse()]) {
      const body = (word: string): string => `declare v_invite text; begin ${order.map((row, i) => row.replace("<X>", i % 2 ? word : "v_invite")).join(" ")} end`;
      expect(redactedFunctionBody(body("winter_fell"), "plpgsql")).not.toContain("winter_fell");
      expect(redactedFunctionBody(body("new.invite_code"), "plpgsql")).toBe(body("new.invite_code"));
    }
    const first = "do $$ declare winter_fell text; begin token = winter_fell; end $$";
    const second = "do $$ begin token = winter_fell; end $$";
    expect(redactedSqlText(`${first}; ${second}`, "statements").match(/token = winter_fell/g)).toHaveLength(1);
    expect(redactedSqlText(`${second}; ${first}`, "statements").match(/token = winter_fell/g)).toHaveLength(1);
  });

  // Review 492-S4-1: the same words assigned outside a PL/pgSQL body. A cron command declares nothing.
  it.each([
    "update t set token = <X>",
    "update t set a = 1, token = <X> where id = 1",
    "update only public.t as x set token = <X> from u where u.id = x.id",
    "insert into t (a) values (1) on conflict (a) do update set token = <X>",
    "with x as (update t set token = <X> returning a) select 1 from x",
    "merge into t using s on t.id = s.id when matched then update set token = <X>",
    "select f(token := <X>) from t",
    "select f(token =><X>) from t",
    "call p(token := <X>)",
    "do $$ declare winter_fell text; begin null; end $$; update t set token = <X>",
    "create function f() returns void language sql as $f$ update t set token = <X> $f$",
  ])("hides an assigned word in a cron command and an SQL function: %s", (row) => {
    for (const word of ["winter_fell", "\"winter_fell\"", "\"winter fell again\""]) {
      const text = row.replace("<X>", word).replace("declare \"winter_fell\" text", "declare winter_fell text").replace("declare \"winter fell again\" text", "declare winter_fell text");
      for (const shown of [redactedSqlText(text, "statements"), redactedFunctionBody(text, "sql")]) {
        expect(shown.slice(shown.lastIndexOf("token"))).not.toMatch(/winter.fell/);
        expect(shown).toContain(HIDDEN);
      }
    }
    const qualified = row.replace("<X>", "new.invite_code");
    // CALL reads no table, so a cron command holds no name in it.
    if (!row.startsWith("call")) expect(redactedSqlText(qualified, "statements")).toBe(qualified);
  });

  it("prints an SQL function's parameter where it is assigned", () => {
    for (const body of ["update t set token = p_invite", "select f(token := p_invite) from t"]) {
      expect(redactedFunctionBody(body, "sql", ["p_invite"])).toBe(body);
      expect(redactedFunctionBody(body, "sql")).toContain(HIDDEN);
    }
  });

  it("hides a named argument of a policy's clause", () => {
    expect(redactedSqlText("allowed(token =>winter_fell)", "clause")).not.toContain("winter_fell");
    expect(redactedSqlText("allowed(token := winter_fell)", "clause")).not.toContain("winter_fell");
  });

  // Path B of the same finding, and every other place where a statement starts that the reader does not see as one: an `=`
  // compares only behind a word that opens a condition or a query.
  it.each([
    "for r in merge into t using s on t.id = s.id when matched then update set a = 1 returning t.id loop token = <X>; end loop;",
    "for r in merge into t using s on t.id = s.id when matched and s.ok then delete returning t.id loop token = <X>; end loop;",
    "for r in merge into t using s on t.id = s.id when not matched then insert (a) values (1) returning t.id loop token = <X>; end loop;",
    "for r in with x as (select 1 from u where ok) select a from x loop token = <X>; end loop;",
    "raise exception 'a' using errcode = 'x', token = <X>;",
    "select a from u where ok into v_row; token = <X>;",
  ])("hides an assigned word behind a condition of another statement: %s", (row) => {
    const shown = redactedFunctionBody(`begin ${row.replace("<X>", "winter_fell")} end`, "plpgsql");
    expect(shown).not.toContain("winter_fell");
    expect(shown).toContain(HIDDEN);
  });

  it.each([
    "select 1 from t where a = 1 and token = invite_code",
    "select token = invite_code, token = used_code from t",
    "update t set ok = true where token = invite_code",
    "select case when token = invite_code then 1 end from t",
    "select 1 from t join u on token = invite_code order by token = invite_code",
    "select f(token = invite_code) from t",
  ])("prints a compared name in a cron command: %s", (sql) => {
    expect(redactedSqlText(sql, "statements")).toBe(sql);
  });

  // A body is read as code only when its language is known to be SQL; where the clause stands, or what stands in it, is no matter.
  it.each([
    ["behind a comment", "do $$ token = <X>; $$ language /* x */ plv8"],
    ["behind a comment with a semicolon", "do $$ token = <X>; $$ -- a; b\n language plv8"],
    ["before the body, behind a comment", "do language /* x */ plpython3u $$ token = <X> $$"],
    ["behind a default with a semicolon", "create function f(a text default ';') returns void language plsh as $$ token = <X> $$"],
    ["in a string", "create function f() returns void as $$ token = <X> $$ language E'plsh'"],
    ["beside a comment that names SQL", "create function f() returns void as $$ token = <X> $$ /* language sql */ language plsh"],
    ["nowhere", "create function f() returns void as $$ token = <X> $$"],
    ["further off than is read", `create function f() returns void as $$ token = <X> $$ ${"cost 1 ".repeat(200)} language sql`],
    ["for a string that is no body", "select 'function' as $$ token = <X> $$ language sql"],
    ["for a tag that is not ASCII", "select $é$ token = <X> $é$"],
  ])("hides a word in a body whose language is stated %s", (_name, row) => {
    const shown = everyReading(row.replace("<X>", "winter_fell"));
    expect(shown).not.toContain("winter_fell");
    expect(shown).toContain(HIDDEN);
  });

  it("leaves a short value with a percent sign only where the operator matches a pattern", () => {
    for (const sql of ["token like 'inv_%'", "token not ilike 'inv_%'", "(token ~~ 'inv_%'::text)", "(token !~~* 'inv_%'::text)", "'inv_%' like token", "token like any (array['inv_%', 'x_%'])"]) expect(quoted(sql)).toBe(sql);
    for (const sql of ["token = 'inv_%'", "p_token <> 'inv_%'", "coalesce(token, 'none') = 'inv_%'", "'inv_%' = token", "token in ('x', 'inv_%')", "token like 'x' and token = 'inv_%'", "v_token text := 'inv_%'", "sign(a, 'inv_%')"]) {
      expect(quoted(sql), sql).toBe(sql.replace("inv_%", HIDDEN));
    }
  });

  it("leaves a split's delimiter, and hides the same characters as a value", () => {
    expect(quoted("(token = ANY (string_to_array(codes, ','::text)))")).toBe("(token = ANY (string_to_array(codes, ','::text)))");
    expect(quoted("token = '||'")).toBe(`token = '${HIDDEN}'`);
  });

  // Counted, not timed: each look-up of a text's reading compares the text whole, so one for each comparison made the pass
  // quadratic. A pass now looks a text up once.
  it("looks up the reading of a text a fixed number of times, however many comparisons it holds", () => {
    const lookups = (comparisons: number): number => {
      const text = `select 1 from t where f ${"(token = invite_code) ".repeat(comparisons)}`;
      const get = Map.prototype.get;
      let count = 0;
      Map.prototype.get = function (this: Map<unknown, unknown>, key: unknown) {
        if (typeof key === "string" && key.length === text.length) count++;
        return get.call(this, key);
      };
      try {
        expect(quoted(text)).toBe(text);
      } finally {
        Map.prototype.get = get;
      }
      return count;
    };
    expect(lookups(10)).toBeGreaterThan(0);
    expect(lookups(400)).toBe(lookups(10));
  });

  it("hides, beside a bare key, what is not made of words", () => {
    for (const value of [V, "3f2a77c1-aaaa", "abcdefghijklmnopqrst", "ab1cd2ef3"]) expect(quoted(`key = '${value}'`)).toBe(`key = '${HIDDEN}'`);
    // The other name in the call is a credential's, so words are no exception.
    expect(quoted("coalesce(key, token) = 'correct_horse'")).toBe(`coalesce(key, token) = '${HIDDEN}'`);
    // Read only in SQL: other code compares a map's `key` with every kind of string.
    expect(redactSecrets(`if (key == '${V}') sign(a, '${V}')`)).toContain(V);
  });

  // What a reviewer judges in the quote.
  it.each([
    "set role = 'admin'",
    "((auth.jwt() ->> 'role'::text) = 'service_role'::text)",
    "current_user = 'app_backend_worker'",
    "create role app_worker with login bypassrls",
    "alter role app_worker with nologin createdb",
  ])("a finding's quote prints a statement about a role as written: %s", (sql) => {
    expect(quoted(sql)).toBe(sql);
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
    ["password = correct_horse", `password = ${HIDDEN}`],
    ["db.password=correct_horse", `db.password=${HIDDEN}`],
    ["login from alice: password = alice.smith", `login from alice: password = ${HIDDEN}`],
    ["PASSWORD=my.own.token.value", `PASSWORD=${HIDDEN}`],
    ["where password = correcthorse", `where password = ${HIDDEN}`],
    ["token = inviteCode", `token = ${HIDDEN}`],
    ["token = \"inviteCode\"", `token = "${HIDDEN}"`],
  ])("still hides %s where the text is not said to be SQL", (text, expected) => {
    // A SQL reading just before must not carry over.
    sqlRedacted("token = p_invite_token");
    expect(redactSecrets(text)).toBe(expected);
    expect(safeNativeDiagnostic(text)).not.toMatch(/smith|mydog|winterfell|horse|own|invite/);
    expect(redactSecretsTail(text, 5)).not.toMatch(/smith|mydog|winterfell|horse|own|invite/);
  });

  // Even in SQL, a name that looks generated stays hidden.
  it.each([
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
    const shown = quoted(`v_secret text := $k$${V}${"x ".repeat(3_000)}$k$ and ${W}\nselect 1`);
    expect(shown).toBe(`v_secret text := $k$${HIDDEN}\nselect 1`);
  });
  it("hides a value whose quote never closes, to its line's end", () => {
    expect(quoted(`p_token <> '${V} and more\nselect 1`)).toBe(`p_token <> '${HIDDEN}\nselect 1`);
  });
  it("hides a compared run longer than the look-around, brackets included", () => {
    expect(sqlRedacted(`(token = ${"a.b_".repeat(80)})`)).toBe(`(token = ${HIDDEN}`);
  });
});

// The language found for each body, in the text's order, by the body's own text.
const read = (sql: string): Record<string, string | undefined> =>
  Object.fromEntries([...routineBodies(sql)].map(([at, language]) => [/^[^$]*/.exec(sql.slice(at))![0].trim(), language]));

describe("routineBodies reads a body's language from its statement's own words (GitLab #3893)", () => {
  it.each<[string, Record<string, string | undefined>]>([
    ["create function f() returns int language SQL as $$ a $$", { a: "sql" }],
    ["create or replace procedure f() as $x$ a $x$ language 'plpgsql';", { a: "plpgsql" }],
    ["create function f() returns void language \"plv8\" as $$ a $$", { a: "plv8" }],
    ["do $$ a $$; do language plpgsql $$ b $$; do $$ c $$ language plv8", { a: "plpgsql", b: "plpgsql", c: "plv8" }],
    ["create function f() as $$ a $$", { a: undefined }],
    ["create function f() language plv8 as $$ a $$ language sql", { a: undefined }],
    ["create function f(language sql) returns table (language sql) as $$ a $$ language plv8", { a: "plv8" }],
    ["create function f() as $$ a $$ /* ; language sql */ language -- sql\n plv8", { a: "plv8" }],
    ["create function f() as $$ a $$ set x to 'language sql; ' language plv8", { a: "plv8" }],
    ["create function f() as $$ a $$ set x to '/*' language plv8 set y to '*/ language sql '", { a: "plv8" }],
    ["create function f() as $$ language sql $$ language plv8", { "language sql": "plv8" }],
    ["create function f() as $$ a $$ language E'sql'", { a: "e" }],
    ["/* create function g() language sql as $$ b $$; */ create function f() language plv8 as $$ a $$", { a: "plv8" }],
    ["select 'create function g() language sql as $$ b $$'; create function f() language plv8 as $$ a $$", { a: "plv8" }],
    ["select $$ create function g() language sql as $x$ b $x$ $$", {}],
    ["comment on function f() is $$ a $$; select 'function' as $$ b $$ language sql", {}],
    // The rows of a COPY hold quotes of any kind.
    ["copy t from stdin;\n1\tit's\n\\.\ncreate function f() language plv8 as $$ a $$", { a: "plv8" }],
    // The closing mark can start at the dollar sign that ends another.
    ["create function f() language sql as $q$ a $x$q$; create function g() language plv8 as $q$ b $q$", { a: "sql", b: "plv8" }],
    // From where the quotes are in doubt nothing is known.
    ["create function f() language sql as $$ a $$; select 'a\\' language sql ; create function g() language sql as $$ b $$", { a: "sql" }],
    ["create function f() language sql set x to 'open as $$ a $$", {}],
    ["create function f() language sql /* open as $$ a $$", {}],
    ["create function f() language sql as $é$ a $é$", {}],
  ])("%s", (sql, expected) => {
    expect(read(sql)).toEqual(expected);
  });
});
