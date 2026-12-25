import { describe, expect, it } from "vitest";
import { detectAppRouterFindings } from "./app-router.js";
import type { SourceInput } from "./common.js";
import { supabaseSessionReads } from "./unverified-session.js";

// GitLab #2355: the ruling on GitLab #2283 (Supabase `auth.getSession()` returns what the request's cookie
// holds without asking Supabase Auth, so it checks no one) held to the Server Action write check, the cache-purge check and
// the render-only check. Every getSession row has a twin that differs only in the method.
const SSR = `import { createServerClient } from "@supabase/ssr";`;
const CLIENT = `const supabase = createServerClient("u", "k", { cookies: {} });`;
const FACTORY = { "lib/supabase.ts": `${SSR}\nexport async function createClient() { return createServerClient("u", "k", { cookies: {} }); }` };
const FIMP = `import { createClient } from "../lib/supabase";`;
type Method = "getSession" | "getUser" | "getClaims";
const read = (m: Method, on = "supabase.auth") =>
  m === "getClaims" ? `const { data } = await ${on}.getClaims();\n  if (!data) throw new Error("no");` : `const { data: { ${m === "getUser" ? "user" : "session"}: who } } = await ${on}.${m}();\n  if (!who) throw new Error("no");`;
const helperRead = (m: Method, on = "supabase.auth") => `const { data } = await ${on}.${m}();\n  if (!data) throw new Error("no");\n  return data;`;

const WRITE = `await db.from("rows").delete().eq("id", id);`;
const PURGE = "revalidateTag(id);";
const action = (body: string, effect: string, imports = SSR) => ({ "app/actions.ts": `"use server";\n${imports}\nimport { revalidateTag } from "next/cache";\nimport { db } from "../lib/db";\nexport async function act(id: string) {\n  ${body}\n  ${effect}\n}` });
const files = (f: Record<string, string>): SourceInput[] => Object.entries(f).map(([path, text]) => ({ path, text }));
const authz = (f: Record<string, string>) => detectAppRouterFindings(files(f)).filter((x) => /missing authorization check/.test(x.taxonomy));

// Each shape the call takes, given the method: the files, with the action's effect.
const SHAPES: Record<string, (m: Method, effect: string) => Record<string, string>> = {
  "a client built in the action": (m, e) => action(`${CLIENT}\n  ${read(m)}`, e),
  "a client from an application factory": (m, e) => ({ ...FACTORY, ...action(`const supabase = await createClient();\n  ${read(m)}`, e, FIMP) }),
  "an alias of .auth": (m, e) => action(`${CLIENT}\n  const auth = supabase.auth;\n  ${read(m, "auth")}`, e),
  "a helper with a house name": (m, e) => ({ "lib/guard.ts": `${SSR}\nexport async function mustBeSignedIn() {\n  ${CLIENT}\n  ${helperRead(m)}\n}`, ...action("await mustBeSignedIn();", e, `import { mustBeSignedIn } from "../lib/guard";`) }),
  "a helper named like a check": (m, e) => ({ "lib/guard.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  ${helperRead(m)}\n}`, ...action("await requireUser();", e, `import { requireUser } from "../lib/guard";`) }),
  "a check-named helper over a second helper": (m, e) => ({ "lib/session.ts": `${SSR}\nexport async function load() {\n  ${CLIENT}\n  ${helperRead(m)}\n}`, "lib/guard.ts": `import { load } from "./session";\nexport async function getCurrentUser() { return load(); }`, ...action(`const me = await getCurrentUser();\n  if (!me) throw new Error("no");`, e, `import { getCurrentUser } from "../lib/guard";`) }),
  "a helper every caller passes the client": (m, e) => ({ "lib/guard.ts": `export async function requireUser(sb) {\n  ${helperRead(m, "sb.auth")}\n}`, ...action(`${CLIENT}\n  await requireUser(supabase);`, e, `${SSR}\nimport { requireUser } from "../lib/guard";`) }),
  "a helper whose parameter is typed SupabaseClient": (m, e) => ({ "lib/guard.ts": `import type { SupabaseClient } from "@supabase/supabase-js";\nexport async function requireUser(sb: SupabaseClient) {\n  ${helperRead(m, "sb.auth")}\n}`, ...action("await requireUser(client);", e, `import { client } from "elsewhere";\nimport { requireUser } from "../lib/guard";`) }),
};

describe("Supabase auth.getSession() is no caller check in a Server Action (GitLab #2355)", () => {
  for (const [effect, title] of [[WRITE, "mutates data with no visible auth check"], [PURGE, "purges a cache tag the client supplies, with no caller check"]] as const) {
    it(`reports a getSession-only action that ${effect === WRITE ? "writes" : "purges"}, and clears its getUser and getClaims twins`, () => {
      for (const [name, shape] of Object.entries(SHAPES)) {
        const found = authz(shape("getSession", effect));
        expect.soft(found.map((f) => f.title), name).toEqual([expect.stringContaining(title)]);
        expect.soft(found[0]?.evidence, name).toMatch(/reads the session with Supabase `[\w.]+\(\)` at \S+:\d+, which this pass does not count as a check: .*forged or stale cookie passes/);
        for (const m of ["getUser", "getClaims"] as const) expect.soft(authz(shape(m, effect)), `${name}, ${m}`).toEqual([]);
      }
    });
  }

  it("judges each action on its own when several share a scan, in either file order", () => {
    // One scan: a getSession helper, a getUser helper, and a helper given a client by both.
    const tree = {
      "lib/a.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  ${helperRead("getSession")}\n}`,
      "lib/b.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  ${helperRead("getUser")}\n}`,
      "app/one.ts": `"use server";\nimport { requireUser } from "../lib/a";\nimport { db } from "../lib/db";\nexport async function one(id: string) {\n  await requireUser();\n  ${WRITE}\n}`,
      "app/two.ts": `"use server";\nimport { requireUser } from "../lib/b";\nimport { db } from "../lib/db";\nexport async function two(id: string) {\n  await requireUser();\n  ${WRITE}\n}\nexport async function three(id: string) {\n  ${WRITE}\n}`,
    };
    const verdict = (f: SourceInput[]) => detectAppRouterFindings(f).filter((x) => /missing authorization check/.test(x.taxonomy)).map((x) => [/`(\w+)`/.exec(x.title)?.[1], x.evidence.includes("getSession")]).sort();
    expect(verdict(files(tree))).toEqual([["one", true], ["three", false]]);
    expect(verdict(files(tree).reverse())).toEqual([["one", true], ["three", false]]);
  });

  it("answers the same from either end of a pair of helpers that call each other", () => {
    const tree = (m: Method) => ({ "lib/g.ts": `${SSR}\nexport async function requireUser(n) {\n  if (n) return requireSession(0);\n  ${CLIENT}\n  ${helperRead("getSession")}\n}\nexport async function requireSession(n) {\n  if (n) return requireUser(0);\n  ${CLIENT}\n  ${helperRead(m)}\n}` });
    const act = (name: string, helper: string) => `export async function ${name}(id: string) {\n  await ${helper}(0);\n  ${WRITE}\n}`;
    const head = `"use server";\nimport { requireUser, requireSession } from "../lib/g";\nimport { db } from "../lib/db";\n`;
    const names = (m: Method, ...order: string[]) => authz({ ...tree(m), "app/a.ts": head + order.join("\n") }).map((f) => /`(\w+)`/.exec(f.title)?.[1]).sort();
    const [one, two] = [act("one", "requireUser"), act("two", "requireSession")];
    for (const order of [[one, two], [two, one]]) {
      expect(names("getSession", ...order)).toEqual(["one", "two"]);
      expect(names("getUser", ...order)).toEqual([]);
    }
  });

  it("keeps the credit where another check runs, the token is verified, or the client is not traced to Supabase", () => {
    const kept: Record<string, Record<string, string>> = {
      "getSession, then getUser": action(`${CLIENT}\n  const { data: { session } } = await supabase.auth.getSession();\n  ${read("getUser")}`, WRITE),
      "getSession, then a verified token": action(`${CLIENT}\n  const { data: { session } } = await supabase.auth.getSession();\n  if (!session) throw new Error("no");\n  await jwtVerify(session.access_token, key);`, WRITE, `${SSR}\nimport { jwtVerify } from "jose";`),
      "a client from a module the scan does not hold": action(`const supabase = createClient();\n  ${read("getSession")}`, WRITE, `import { createClient } from "../lib/missing";`),
      "an application object with an auth member": action(`const s = await repo.auth.getSession();\n  if (!s.data.session) throw new Error("no");`, WRITE, `import { repo } from "../lib/repo";`),
      "a check-named helper that also calls getUser": { "lib/guard.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  await supabase.auth.getSession();\n  ${helperRead("getUser")}\n}`, ...action("await requireUser();", WRITE, `import { requireUser } from "../lib/guard";`) },
      "a helper one caller hands something else": { "lib/guard.ts": `export async function requireUser(sb) {\n  ${helperRead("getSession", "sb.auth")}\n}`, "lib/other.ts": `import { requireUser } from "./guard";\nexport const x = (repo) => requireUser(repo);`, ...action(`${CLIENT}\n  await requireUser(supabase);`, WRITE, `${SSR}\nimport { requireUser } from "../lib/guard";`) },
    };
    for (const [name, f] of Object.entries(kept)) expect.soft(authz(f).map((x) => x.title), name).toEqual([]);
  });

  it("reads a getClaims result by its data, which is null for a signed-out caller", () => {
    const on = (test: string) => authz(action(`${CLIENT}\n  const r = await supabase.auth.getClaims();\n  if (${test}) throw new Error("no");`, WRITE)).map((f) => f.title);
    expect(on("!r.data")).toEqual([]);
    expect(on("!r.data?.claims")).toEqual([]);
    expect(on("!r")).toEqual([expect.stringContaining("without denying a caller who has no session")]);
  });

  it("says so beside the ordering finding when the only real check runs after the write", () => {
    const [f, ...rest] = authz(action(`${CLIENT}\n  ${read("getSession")}\n  ${WRITE}`, "await requireUser();"));
    expect(rest).toEqual([]);
    expect(f?.title).toContain("writes data before its caller check runs");
    expect(f?.evidence).toContain("reads the session with Supabase `supabase.auth.getSession()` at app/actions.ts:7");
  });

  it("does not let a getSession clear a page whose only other gate is a client-side render", () => {
    const page = (m: Method) => ({
      "app/admin/panel.tsx": `"use client";\nexport function Panel({ rows, isAdmin }) {\n  if (!isAdmin) return null;\n  return <pre>{JSON.stringify(rows)}</pre>;\n}`,
      "app/admin/page.tsx": `${SSR}\nimport { Panel } from "./panel";\nexport default async function Page() {\n  ${CLIENT}\n  ${read(m)}\n  const { data: rows } = await supabase.from("users").select("*");\n  return <Panel rows={rows} isAdmin={false} />;\n}`,
    });
    const rows = (m: Method) => detectAppRouterFindings(files(page(m))).filter((x) => x.taxonomy.includes("client-side conditional render"));
    expect(rows("getSession").map((x) => x.evidence)).toEqual([expect.stringContaining("reads the session with Supabase `supabase.auth.getSession()` at app/admin/page.tsx:5")]);
    expect(rows("getUser")).toEqual([]);
    expect(rows("getClaims")).toEqual([]);
  });

  it("builds no reader for a scan that never mentions getSession", () => {
    expect(supabaseSessionReads(files(action(`${CLIENT}\n  ${read("getUser")}`, WRITE)), [])).toBeUndefined();
  });
});
