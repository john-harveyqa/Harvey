// GitLab #3849: a live-database review quotes a policy as Postgres returns it from pg_policies, with casts and brackets of its
// own, so a rule read against the migration's spelling proves nothing about it. These policies are created in PGlite
// (PostgreSQL compiled to WASM, in the pg-controls lane like the other *.pg.test.ts files), read back, and put through the
// policy review that quotes them. All values are made up.
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runDetectDeeper } from "./cli/detect-deeper.js";
import { policyReviewFindings } from "./rls-policy-review.js";

const V = "Zq9wX7vB3nM5kL2p";
const W = "Hu7tR4eW8yQ1sD6f";
let db: PGlite;
beforeAll(async () => {
  db = new PGlite();
  await db.exec(`
    create role anon; create role authenticated; create role service_role;
    create schema auth;
    create function auth.uid() returns uuid language sql as 'select null::uuid';
    create function auth.jwt() returns jsonb language sql as 'select null::jsonb';
    create table public.invites (token text, short_token varchar(80), body json, key text, invite_code text, "inviteCode" text, invite_token text, created_by uuid);
    create table public.requests (token text);
  `);
});
afterAll(() => db.close());

let made = 0;
// The evidence the live policy review prints for a policy with this USING clause (beside a check on a column that is not the
// tenant key, which is what the review reports), and the clause as Postgres returned it.
async function reviewed(using: string): Promise<{ qual: string; evidence: string }> {
  const name = `p${made++}`;
  await db.exec(`create policy ${name} on public.invites for select using (created_by = auth.uid() and (${using}))`);
  const { rows } = await db.query<{ qual: string }>("select qual from pg_policies where policyname = $1", [name]);
  const qual = rows[0]!.qual;
  const findings = policyReviewFindings(
    [{ schema: "public", table: "invites", name, cmd: "SELECT", qual, withCheck: null }],
    { tenantKey: "org_id" },
  );
  expect(findings, `the review reports ${qual}`).toHaveLength(1);
  return { qual, evidence: findings[0]!.evidence };
}

describe("a deployed policy's credential is hidden in the spelling Postgres returns (GitLab #3849)", () => {
  it.each([
    `current_setting('request.headers', true)::json->>'x-api-key' = '${V}'`,
    `(current_setting('request.headers', true)::json->>'x-cron-key') <> '${V}'`,
    `body->>'api_key' = '${V}'`,
    `body#>>'{auth,api_key}' = '${V}'`,
    `current_setting('app.webhook_secret', true) = '${V}'`,
    `token in ('${V}')`,
    `token = any (array['${V}'])`,
    `token not in ('${V}', '${W}')`,
    `short_token in ('${V}', '${W}')`,
    `token <> '${V}'`,
    `body->>'api_key' != '${V}'`,
    `short_token = '${V}'`,
    `'${V}' = token`,
    `'${V}' = (body->>'api_key')`,
    `token is distinct from '${V}'`,
    `coalesce(body->>'api_key', '') = '${V}'`,
    `current_setting('request.headers')::json->>'authorization' = 'Bearer ' || '${V}'`,
    `'${V}' is distinct from token`,
    `'${V}' is not distinct from body->>'api_key'`,
    `'${V}' = any (array[token, invite_token])`,
    `'${V}' in (invite_token, short_token)`,
    `coalesce(current_setting('app.webhook_secret', true), 'none') = '${V}'`,
    `'${V}' = coalesce(token, 'none')`,
    `nullif(token, 'unset') <> '${V}'`,
    `token like '${V}'`,
    `encode(convert_to('${V}', 'UTF8'), 'hex') = token`,
    `'${V}' = (select r.token from public.requests r limit 1)`,
    `'${V}' in (select r.token from public.requests r)`,
    `token = any (string_to_array('${V}', ','))`,
    `key = '${V}'`,
  ])("%s", async (using) => {
    const { qual, evidence } = await reviewed(using);
    expect(qual).toContain(V);
    // The rest of the clause prints as Postgres returned it, the cast after a header's name included (GitLab #3893).
    expect(evidence).toContain(qual.replaceAll(V, "[REDACTED]").replaceAll(W, "[REDACTED]"));
    expect(evidence).not.toContain(V);
    expect(evidence).not.toContain(W);
  });

  it.each([
    "token = auth.uid()::text",
    "exists (select 1 from public.requests r where r.token = invites.token)",
    "invite_token = current_setting('app.invite_token')",
    "token = (auth.jwt()->>'token')",
    "auth.jwt()->>'role' = 'service_role'",
    "token = invite_code",
    "token = \"inviteCode\"",
    "token = md5(invite_code)",
    "current_setting('request.headers', true)::json->>'x-api-key' = invite_code",
    "key = 'theme_color'",
  ])("prints a comparison with no credential as Postgres returned it: %s", async (using) => {
    const { qual, evidence } = await reviewed(using);
    expect(evidence).toContain(qual);
  });
});

// GitLab #3893: SET takes a bare word as the setting's value. Each function is created and fired, the setting read back, and
// the definition Postgres returns put through the definer review.
describe("a deployed function's setting is hidden, whatever stands around it (GitLab #3893)", () => {
  it.each([
    "if tg_op = 'UPDATE' then set local app.jwt_secret = winter_fell; end if;",
    "-- update the caller's row\n set local app.jwt_secret = winter_fell;",
    "/* update t */ set local app.jwt_secret = winter_fell;",
    "set local /* x */ app.jwt_secret = winter_fell;",
    "for r in select 1 from public.requests for update loop null; end loop; set local app.jwt_secret = winter_fell;",
    "case tg_op when 'UPDATE' then set local app.jwt_secret = winter_fell; end case;",
  ])("%s", async (statement) => {
    const name = `fired${made++}`;
    await db.exec(`
      create table public.${name}_t (a int, token text, invite_code text);
      insert into public.${name}_t values (1);
      create function public.${name}() returns trigger language plpgsql security definer as $b$
      declare r record;
      begin ${statement} update public.requests set token = null where token = new.invite_code; return new; end $b$;
      grant execute on function public.${name}() to anon;
      create trigger g before update on public.${name}_t for each row execute function public.${name}();
      begin;
      update public.${name}_t set a = 2;
    `);
    const { rows } = await db.query<{ value: string }>("select current_setting('app.jwt_secret', true) as value");
    await db.exec("commit");
    expect(rows[0]!.value).toBe("winter_fell");
    // The live review's own query, which reads the language from the catalog.
    const { findings } = await runDetectDeeper({ unsafe: async (text: string, params?: unknown[]) => (await db.query(text, params)).rows } as never);
    const evidence = findings.find((finding) => finding.id.startsWith("M1-DEF-AUTHZ-") && finding.location === `public.${name}`)!.evidence;
    expect(evidence).not.toContain("winter_fell");
    expect(evidence).toContain("where token = new.invite_code");
  });
});
