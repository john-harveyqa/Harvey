// GitLab #3849: the SQL spellings of a credential the shared step printed, and the SQL it hid that is no credential. The
// quotes a finding makes of SQL pass redactedSqlText, so every row goes through it (GitLab #3893). All values are made up.
import { describe, expect, it } from "vitest";
import { redactedSqlText } from "./scan/evidence-label.js";
import { redactSecrets, redactSecretsTail, safeNativeDiagnostic } from "./secret-redact.js";

const V = "Zq9wX7vB3nM5kL2p";
const W = "Hu7tR4eW8yQ1sD6f";
const HIDDEN = "[REDACTED]";

// Each row is written with its hidden parts as <V> and <W>: the text holds the values there and must print the marker.
const sqlRedacted = redactedSqlText;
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
    expect(redactedSqlText(written(row))).toBe(printed(row));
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
  const units = [...LISTED, ...DEPLOYED, ...MIGRATION, ...NOTED, ...PLACED, ...MORE];
  it.each([
    ["in order, a line each", units, "\n;\n"],
    ["in reverse, a line each", [...units].reverse(), "\n;\n"],
    ["every second one first, a line each", [...units.filter((_, i) => i % 2 === 1), ...units.filter((_, i) => i % 2 === 0)], "\n;\n"],
    // A comment ends only at a line break, so on one line the shapes stand without the one written with `--`.
    ["in order, on one line", units.filter((unit) => !unit.includes("--")), "; "],
    ["in reverse, on one line", units.filter((unit) => !unit.includes("--")).reverse(), "; "],
  ])("hides every value when all shapes share one text: %s", (_name, order, between) => {
    const shown = sqlRedacted(written(order.join(between)));
    expect(shown).not.toContain(V);
    expect(shown).not.toContain(W);
    expect(shown).toBe(printed(order.join(between)));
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
    "token=inviteCode;",
    "(token = $1::text)",
    "token = md5(p_raw_value)",
    "token = public.current_invite()",
    "token = gen_random_uuid()",
    "(token = lower(invite_code))",
    "password_hash = crypt(p_password, password_hash)",
    "(token = (select code_value from requests limit 1))",
    "body->>'api_key' = expected_value",
    "v_token := md5(p_raw_value);",
    "update invites set token = new_invite_code where id = 1",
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
    expect(redactedSqlText(sql)).toBe(sql);
  });

  it("prints a comparison beside an address whose hidden query took a quote with it, and hides the same word in a string", () => {
    const call = `net.http_get('https://example.com/x?token=${V}')`;
    expect(redactedSqlText(`select ${call} where token = invite_code`)).toMatch(/ where token = invite_code$/);
    expect(redactedSqlText(`select ${call} where token = invite_code and f('password=invite_code')`)).not.toMatch(/password=invite/);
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
    const shown = redactedSqlText(row.replace("<X>", value));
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
    const shown = redactedSqlText(row.replace("<X>", "winter_fell"));
    expect(shown).not.toContain("winter_fell");
    expect(shown).toContain(HIDDEN);
  });

  it.each([
    "update t set token = invite_code",
    "if tg_op = 'INSERT' then update only public.t as x set token = invite_code; end if;",
    "with x as (update \"T\" set token = invite_code returning id) select 1",
    "for r in update t set token = invite_code returning id loop null; end loop",
    "merge into t using s on t.id = s.id when matched then update set token = invite_code",
    `update t set a = 1${", b = 2".repeat(300)}, token = invite_code`,
    "set local app.mode = x; select token = invite_code",
    "create temp table x as select 1 from t where token = invite_code",
    "create policy p on t for update using (token = invite_code)",
    "do language plpgsql $a$ begin if token = invite_code then null; end if; end $a$; select 1",
    "create function f() returns void as $a$ begin v_token := invite_code; end $a$ set search_path = '' language 'plpgsql'",
    "CREATE OR REPLACE FUNCTION f() RETURNS void LANGUAGE sql AS $a$ UPDATE t SET token = invite_code $a$",
  ])("prints a name where the statement is known: %s", (sql) => {
    expect(redactedSqlText(sql)).toBe(sql);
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
    const shown = redactedSqlText(row.replace("<X>", "winter_fell"));
    expect(shown).not.toContain("winter_fell");
    expect(shown).toContain(HIDDEN);
  });

  it("leaves a short value with a percent sign only where the operator matches a pattern", () => {
    for (const sql of ["token like 'inv_%'", "token not ilike 'inv_%'", "(token ~~ 'inv_%'::text)", "(token !~~* 'inv_%'::text)", "'inv_%' like token", "token like any (array['inv_%', 'x_%'])"]) expect(redactedSqlText(sql)).toBe(sql);
    for (const sql of ["token = 'inv_%'", "p_token <> 'inv_%'", "coalesce(token, 'none') = 'inv_%'", "'inv_%' = token", "token in ('x', 'inv_%')", "token like 'x' and token = 'inv_%'", "v_token text := 'inv_%'", "sign(a, 'inv_%')"]) {
      expect(redactedSqlText(sql), sql).toBe(sql.replace("inv_%", HIDDEN));
    }
  });

  it("leaves a split's delimiter, and hides the same characters as a value", () => {
    expect(redactedSqlText("(token = ANY (string_to_array(codes, ','::text)))")).toBe("(token = ANY (string_to_array(codes, ','::text)))");
    expect(redactedSqlText("token = '||'")).toBe(`token = '${HIDDEN}'`);
  });

  // Counted, not timed: each look-up of a text's reading compares the text whole, so one for each comparison made the pass
  // quadratic. A pass now looks a text up once.
  it("looks up the reading of a text a fixed number of times, however many comparisons it holds", () => {
    const lookups = (comparisons: number): number => {
      const text = `select 1 ${"(token = invite_code) ".repeat(comparisons)}`;
      const get = Map.prototype.get;
      let count = 0;
      Map.prototype.get = function (this: Map<unknown, unknown>, key: unknown) {
        if (typeof key === "string" && key.length === text.length) count++;
        return get.call(this, key);
      };
      try {
        expect(redactedSqlText(text)).toBe(text);
      } finally {
        Map.prototype.get = get;
      }
      return count;
    };
    expect(lookups(10)).toBeGreaterThan(0);
    expect(lookups(400)).toBe(lookups(10));
  });

  it("hides, beside a bare key, what is not made of words", () => {
    for (const value of [V, "3f2a77c1-aaaa", "abcdefghijklmnopqrst", "ab1cd2ef3"]) expect(redactedSqlText(`key = '${value}'`)).toBe(`key = '${HIDDEN}'`);
    // The other name in the call is a credential's, so words are no exception.
    expect(redactedSqlText("coalesce(key, token) = 'correct_horse'")).toBe(`coalesce(key, token) = '${HIDDEN}'`);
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
