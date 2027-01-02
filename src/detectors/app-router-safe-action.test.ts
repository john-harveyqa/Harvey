// GitLab #2361: a next-safe-action action (`export const x = client.….action(cb)` in a `"use server"`
// module) is a public endpoint whose initializer is a call, so no Server Action check examined it. These
// rows hold the population, how the client's middleware is credited, and what is set aside and disclosed.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { appRouterReturnLeakFiles, detectAppRouterFindings } from "./app-router.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const FIXTURES = join(import.meta.dirname, "__fixtures__", "server-action-safe-action");
const AUTH = "M1 — Server Action missing authorization check";
const VALIDATION = "M9 — Server Action missing input validation";
const OWNER = "M1 — Client-supplied owner id trusted by authenticated action";
const RETURNED = "M9 — Server→client data leak";
const SCOPE = "M1 — next-safe-action Server Actions — scope";

const scan = (files: Record<string, string>) => detectAppRouterFindings(Object.entries(files).map(([path, text]) => ({ path, text })), "next");
const judged = (files: Record<string, string>) => scan(files).filter((f) => f.severity !== "Info").map((f) => `${f.taxonomy} @ ${f.location}`);
const scopeOf = (files: Record<string, string>) => scan(files).filter((f) => f.taxonomy === SCOPE);

const NSA = 'import { createSafeActionClient } from "next-safe-action";\nimport { getServerSession } from "next-auth";\n';
const client = (chain: string) => `${NSA}export const c = createSafeActionClient()${chain};\n`;
const HEAD = '"use server";\nimport { c } from "@/lib/c";\n';
const WRITE = "async ({ parsedInput: { id } }) => { await db.post.delete({ where: { id } }); }";
const act = (cb: string, chain = ".inputSchema(S)") => `${HEAD}export const go = c${chain}.action(${cb});\n`;
const app = (lib: string, action = act(WRITE)) => ({ "lib/c.ts": client(lib), "app/a.ts": action });
const DENIES = ".use(async ({ next }) => { const s = await getServerSession(); if (!s) throw new Error('no'); return next({ ctx: { user: s.user } }); })";

describe("next-safe-action actions are Server Actions (GitLab #2361)", () => {
  const fixture = (side: string) => Object.fromEntries(["app/actions.ts", "lib/safe-action.ts"].map((p) => [p, readFileSync(join(FIXTURES, side, `${p}.txt`), "utf8")]));

  it("reports the write no check guards, and names the middleware that stops nobody", () => {
    const rows = scan(fixture("positive")).filter((f) => f.severity !== "Info");
    expect(rows.map((f) => [f.taxonomy, f.location])).toEqual([[AUTH, "app/actions.ts:9"]]);
    expect(rows[0]!.evidence).toContain("none of the 1 middleware function on its client can stop a caller");
  });

  it("stays silent, with nothing set aside, where the middleware denies or the callback denies on a derived value", () => {
    expect(scan(fixture("negative"))).toEqual([]);
    // The same callback without its denial is reported, so the silence above is a judgement.
    const undenied = fixture("negative");
    undenied["app/actions.ts"] = undenied["app/actions.ts"]!.replace('    if (!userId) throw new Error("Unauthorized");\n', "");
    expect(judged(undenied)).toEqual([`${AUTH} @ app/actions.ts:19`]);
  });

  it.each([
    ["built in the module itself", { "app/a.ts": `"use server";\n${NSA}export const go = createSafeActionClient().action(${WRITE});\n` }],
    ["an aliased import of the factory", { "app/a.ts": `"use server";\nimport { createSafeActionClient as mk } from "next-safe-action";\nconst k = mk();\nexport const go = k.action(${WRITE});\n` }],
    ["a client re-exported through a barrel", { "lib/c.ts": client(""), "lib/index.ts": 'export { c as pub } from "./c";\n', "app/a.ts": `"use server";\nimport { pub } from "@/lib";\nexport const go = pub.action(${WRITE});\n` }],
    ["a client behind `export *`", { "lib/c.ts": client(""), "lib/index.ts": 'export * from "./c";\n', "app/a.ts": `"use server";\nimport { c } from "@/lib";\nexport const go = c.action(${WRITE});\n` }],
    ["a namespace import", { "lib/c.ts": client(""), "app/a.ts": `"use server";\nimport * as k from "@/lib/c";\nexport const go = k.c.action(${WRITE});\n` }],
    ["`.stateAction`", app("", `${HEAD}export const go = c.stateAction(${WRITE});\n`)],
    ["a callback named elsewhere in the module", app("", `${HEAD}const cb = ${WRITE};\nexport const go = c.action(cb);\n`)],
    ["an `export { go }` clause", app("", `${HEAD}const go = c.action(${WRITE});\nexport { go };\n`)],
    ["a default export", app("", `${HEAD}export default c.action(${WRITE});\n`)],
    ["an inline `\"use server\"` callback", app("", `import { c } from "@/lib/c";\nconst go = c.action(async () => { "use server"; await db.post.deleteMany(); });\n`)],
  ])("examines %s", (_name, files) => {
    expect(judged(files as Record<string, string>).map((r) => r.split(" @ ")[0])).toEqual([AUTH]);
  });

  it("does not take an action that is not exported from a `\"use server\"` module, nor another class's `.action`", () => {
    expect(scan(app("", `${HEAD}const go = c.action(${WRITE});\n`))).toEqual([]);
    expect(scan(app("", act(WRITE).replace('"use server";\n', "")))).toEqual([]);
    expect(scan({ "app/a.ts": `"use server";\nimport { Command } from "commander";\nexport const go = new Command().action(${WRITE});\n` })).toEqual([]);
  });

  it("orders the callback's own check against its write as in any action", () => {
    const late = act("async ({ parsedInput: { id } }) => { await db.post.delete({ where: { id } }); await requireUser(); }");
    expect(scan(app("", late)).map((f) => f.title)).toEqual(["Server Action `go` writes data before its caller check runs"]);
    expect(scan(app(DENIES, late))).toEqual([]);
  });
});

describe("how the client's middleware is credited (GitLab #2361)", () => {
  it.each([
    ["a denial on the session", DENIES],
    ["a call that denies on its own", ".use(async ({ next }) => { await requireUser(); return next(); })"],
    ["`next` only for a present caller", ".use(async ({ next }) => { const s = await getServerSession(); if (s) { return next(); } throw new Error('no'); })"],
    ["a middleware that takes its argument whole", ".use(async (opts) => { const s = await getServerSession(); if (!s) throw new Error('no'); return opts.next(); })"],
    ["a later middleware", ".use(async ({ next }) => next()).metadata({}).use(async ({ next }) => { await requireUser(); return next(); })"],
  ])("credits %s", (_name, chain) => {
    expect(scan(app(chain))).toEqual([]);
  });

  it("credits middleware written with `createMiddleware().define(...)` in another module", () => {
    const files = {
      "lib/mw.ts": 'import { createMiddleware } from "next-safe-action";\nimport { getServerSession } from "next-auth";\nexport const mw = createMiddleware().define(async ({ next }) => { const s = await getServerSession(); if (!s) throw new Error("no"); return next(); });\n',
      "lib/c.ts": 'import { createSafeActionClient } from "next-safe-action";\nimport { mw } from "./mw";\nexport const c = createSafeActionClient().use(mw);\n',
      "app/a.ts": act(WRITE),
    };
    expect(scan(files)).toEqual([]);
  });

  it.each([
    ["reads the session and passes it on, to an action that ignores it", ".use(async ({ next }) => { const session = await getServerSession(); return next({ ctx: { session } }); })"],
    ["stores the session read in the object it passes on", ".use(async ({ next }) => { const ctx = { s: await getServerSession() }; return next({ ctx }); })"],
    ["only times the action", ".use(async ({ next }) => { const t = Date.now(); const r = await next(); console.log(t); return r; })"],
  ])("reports the write behind a middleware that %s", (_name, chain) => {
    expect(judged(app(chain))).toEqual([`${AUTH} @ app/a.ts:3`]);
    expect(scopeOf(app(chain))).toEqual([]);
  });

  const reads = ".use(async ({ next }) => { const session = await getServerSession(); return next({ ctx: { session } }); })";
  it.each([
    ["denies on a condition it does not recognise", app(".use(async ({ next }) => { if (!(await allowed())) throw new Error('no'); return next(); })")],
    ["denies only for some actions", app(".use(async ({ next, metadata }) => { const s = await getServerSession(); if (metadata.auth && !s) throw new Error('no'); return next(); })")],
    ["denies on what an unread function says about the session", app(".use(async ({ next }) => { const s = await getServerSession(); if (isGuest(s)) throw new Error('no'); return next(); })")],
    ["checks after `next`", app(".use(async ({ next }) => { const r = await next(); await requireUser(); return r; })")],
    ["awaits a function outside the scan", app(".use(async ({ next }) => { const v = await loadViewer(); return next({ ctx: { v } }); })")],
    ["returns without calling `next` on some path", app(".use(async ({ next }) => { const v = seen(); if (v) { return next(); } return {}; })")],
    ["is not in the scanned tree", app(".use(elsewhere)")],
    ["runs through `useValidated`", app(".inputSchema(S).useValidated(async ({ next }) => next())")],
    ["hands `next` to a wrapper", app(".use(async ({ next }) => withAuth(next))")],
    ["reads a session a later middleware tests", app(`${reads}.use(async ({ ctx, next }) => { if (!ctx.session) throw new Error('no'); return next(); })`)],
    ["reads a session the callback tests", app(reads, act("async ({ parsedInput: { id }, ctx }) => { if (!ctx.session) throw new Error('no'); await db.post.delete({ where: { id } }); }"))],
  ])("sets the action aside where the middleware %s", (_name, files) => {
    expect(judged(files)).toEqual([]);
    const [row, ...more] = scopeOf(files);
    expect(more).toEqual([]);
    expect(row).toMatchObject({ severity: "Info", coverageClass: "core-not-run", id: expect.stringMatching(/^M1-SAFEACTION-SCOPE-\d+$/) });
    expect(row!.title).toContain("(1 of 1 set aside");
    expect(row!.evidence).toContain("1 with no deciding caller check in the action itself");
  });

  it("still judges an action whose own body denies when the middleware is not in the tree", () => {
    expect(scan(app(".use(elsewhere)", act("async ({ parsedInput: { id } }) => { await requireUser(); await db.post.delete({ where: { id } }); }")))).toEqual([]);
  });

  it("discloses an exported `.action(cb)` whose client or callback does not resolve, instead of reporting or dropping it", () => {
    for (const files of [{ "app/a.ts": act(WRITE) }, app("", act("importedCallback")), { "lib/c.ts": client("").replace("const c", "let c"), "app/a.ts": act(WRITE) }]) {
      expect(judged(files)).toEqual([]);
      expect(scopeOf(files).map((f) => f.evidence)).toEqual([expect.stringContaining("1 exported as `.action(...)` or `.stateAction(...)` whose client or callback did not resolve")]);
    }
  });

  it("gives each action its own verdict when several share clients in one run, in either order", () => {
    const lib = `${NSA}export const c = createSafeActionClient();\nexport const authed = c${DENIES};\nexport const odd = c.use(elsewhere);\n`;
    const lines = [`export const open1 = c.action(${WRITE});`, `export const shut = authed.action(${WRITE});`, `export const unsure = odd.action(${WRITE});`, `export const open2 = c.metadata({}).action(${WRITE});`];
    for (const order of [lines, [...lines].reverse()]) {
      const files = { "lib/c.ts": lib, "app/a.ts": `"use server";\nimport { c, authed, odd } from "@/lib/c";\n${order.join("\n")}\n`, "app/b.ts": `"use server";\nimport { authed, c } from "@/lib/c";\nexport const b1 = authed.action(${WRITE});\nexport const b2 = c.action(${WRITE});\n` };
      expect(scan(files).filter((f) => f.taxonomy === AUTH).map((f) => /`(\w+)`/.exec(f.title)![1]).sort()).toEqual(["b2", "open1", "open2"]);
      expect(scopeOf(files)[0]!.title).toContain("(1 of 6 set aside");
    }
  });

  it("judges a function that is both an endpoint and a callback once, as the unprotected endpoint", () => {
    const files = app(DENIES, `${HEAD}export async function cb({ parsedInput: { id } }) { await db.post.delete({ where: { id } }); }\nexport const go = c.inputSchema(S).action(cb);\n`);
    expect(scan(files).filter((f) => f.taxonomy === AUTH).map((f) => f.location)).toEqual(["app/a.ts:3"]);
  });
});

// GitLab #2355: the server's `auth.getSession()` checks nobody. The client is a module constant, so the
// middleware is read whole; one that builds its client through a factory is set aside for that call alone.
describe("a middleware's Supabase session read (GitLab #2355)", () => {
  const LIB = `import { createClient } from "@supabase/supabase-js";\n${NSA}const sb = createClient(process.env.URL, process.env.KEY);\n`;
  const HELPER = "async function load() { const { data: { session } } = await sb.auth.getSession(); return session; }\n";
  const use = (body: string) => `.use(async ({ next }) => { ${body} })`;
  const get = { getSession: "const { data: { session: v } } = await sb.auth.getSession(); ", getUser: "const { data: { user: v } } = await sb.auth.getUser(); ", getClaims: "const { data: v } = await sb.auth.getClaims(); " };
  const ACTIONS = `"use server";
import { revalidateTag } from "next/cache";
import { createClient } from "@supabase/supabase-js";
import { getServerSession } from "next-auth";
import { c } from "@/lib/c";
const admin = createClient(process.env.URL, process.env.SUPABASE_SERVICE_ROLE_KEY);
export const write = c.inputSchema(S).action(${WRITE});
export const purge = c.inputSchema(S).action(async ({ parsedInput: { tag } }) => { revalidateTag(tag); });
export const service = c.inputSchema(S).action(async ({ parsedInput }) => { await admin.from("profiles").update({ a: 1 }).eq("user_id", parsedInput.userId); });
export const owner = c.inputSchema(S).action(async ({ parsedInput }) => { const s = await getServerSession(); if (!s) throw new Error("no"); await db.from("profiles").update({ a: 1 }).eq("user_id", parsedInput.userId); });
`;
  const files = (chain: string, action = ACTIONS) => ({ "lib/c.ts": `${LIB}${HELPER}export const c = createSafeActionClient()${chain};\n`, "app/a.ts": action });
  const OWNED = `${OWNER} @ app/a.ts:10`;
  const ALL = [`${AUTH} @ app/a.ts:7`, `${AUTH} @ app/a.ts:8`, "M1 — Client-supplied owner id trusted by unauthenticated service-role action @ app/a.ts:9", OWNED];

  it.each([
    ["passes it on", `${get.getSession}return next({ ctx: { v } });`],
    ["logs it", `${get.getSession}console.log(v); return next();`],
    ["ignores it", "await sb.auth.getSession(); return next();"],
    ["reads it through a local helper", "const v = await load(); return next({ ctx: { v } });"],
    ["reads it after `next`", `const r = await next(); ${get.getSession}console.log(v); return r;`],
    ["passes on a getUser", `${get.getUser}return next({ ctx: { v } });`],
    ["passes on a getClaims", `${get.getClaims}return next({ ctx: { v } });`],
  ])("reports every action behind a middleware that only %s", (_name, body) => {
    expect(judged(files(use(body))).sort()).toEqual([...ALL].sort());
    expect(scopeOf(files(use(body)))).toEqual([]);
  });

  it.each([
    ["itself", `${get.getSession}if (!v) throw new Error('no'); return next();`],
    ["through a helper that throws", "await must(); return next();"],
  ])("counts the actions behind a middleware that denies on getSession %s, and still reports the owner id beside the action's own session", (_name, body) => {
    const f = files(use(body));
    f["lib/c.ts"] = f["lib/c.ts"].replace(HELPER, `${HELPER}async function must() { ${get.getSession}if (!v) throw new Error('no'); return v; }\n`);
    expect(judged(f)).toEqual([OWNED]);
    expect(scopeOf(f).map((r) => r.title)).toEqual([expect.stringContaining("(3 of 4 set aside")]);
    expect(scopeOf(f)[0]!.evidence).toContain("3 with no deciding caller check in the action itself");
  });

  it("keeps the owner id set aside where the middleware may stop a caller on anything else", () => {
    const f = files(use(`${get.getSession}if (!(await allowed(v))) throw new Error('no'); return next();`));
    expect(judged(f)).toEqual([]);
    expect(scopeOf(f)[0]!.title).toContain("(4 of 4 set aside");
  });

  it.each(["getUser", "getClaims"] as const)("clears the actions behind a middleware that denies on %s", (call) => {
    const f = files(use(`${get[call]}if (!v) throw new Error('no'); return next();`));
    expect(judged(f)).toEqual([OWNED]);
    // The service-role update: which row it picks is the owner-id check's to count.
    expect(scopeOf(f).map((r) => r.title)).toEqual([expect.stringContaining("(1 of 4 set aside")]);
  });

  // GitLab #3730, 324-R7-3: main reports the first two, whether the callback takes `ctx` or not.
  it.each([
    ["reads the claims after `next`", `const r = await next(); ${get.getClaims}console.log(v); return r;`],
    ["reads the claims after `next` and uses nothing", `const r = await next(); ${get.getClaims}return r;`],
    ["only logs the claims", `${get.getClaims}console.log(v); return next();`],
  ])("reports a callback that takes ctx behind a middleware that %s", (_name, body) => {
    const f = files(use(body), `"use server";\nimport { c } from "@/lib/c";\nexport const write = c.inputSchema(S).action(${WRITE.replace("{ parsedInput", "{ ctx, parsedInput")});\n`);
    expect(f["app/a.ts"]).toContain("{ ctx, parsedInput");
    expect(judged(f)).toEqual([`${AUTH} @ app/a.ts:3`]);
    expect(scopeOf(f)).toEqual([]);
  });

  it("gives clients that share a run their own verdict, in either order", () => {
    const lines = [`export const a = pass.action(${WRITE});`, `export const b = denies.action(${WRITE});`, `export const d = verified.action(${WRITE});`];
    const lib = `${LIB}export const pass = createSafeActionClient()${use(`${get.getSession}return next({ ctx: { v } });`)};\nexport const denies = createSafeActionClient()${use(`${get.getSession}if (!v) throw new Error('no'); return next();`)};\nexport const verified = createSafeActionClient()${use(`${get.getUser}if (!v) throw new Error('no'); return next();`)};\n`;
    for (const order of [lines, [...lines].reverse()]) {
      const f = { "lib/c.ts": lib, "app/a.ts": `"use server";\nimport { pass, denies, verified } from "@/lib/c";\n${order.join("\n")}\n` };
      expect(scan(f).filter((r) => r.taxonomy === AUTH).map((r) => /`(\w+)`/.exec(r.title)![1])).toEqual(["a"]);
      expect(scopeOf(f)[0]!.title).toContain("(1 of 3 set aside");
    }
  });
});

describe("the other Server Action checks read the callback's keys (GitLab #2361)", () => {
  const purge = (cb: string) => `"use server";\nimport { revalidateTag } from "next/cache";\nimport { c } from "@/lib/c";\nexport const go = c.inputSchema(S).action(${cb});\n`;

  it("reports a purge target from the client's input, not one from `ctx`, and none behind a denying middleware", () => {
    const fromInput = purge("async ({ parsedInput: { tag } }) => { revalidateTag(tag); }");
    expect(judged(app("", fromInput))).toEqual([`${AUTH} @ app/a.ts:4`]);
    expect(scan(app("", purge("async ({ ctx: { tag } }) => { revalidateTag(tag); }")))).toEqual([]);
    expect(scan(app(DENIES, fromInput))).toEqual([]);
    expect(scopeOf(app(".use(elsewhere)", fromInput))).toHaveLength(1);
    expect(scopeOf(app("", purge("async (args) => { revalidateTag(args.ctx.tag); }")))[0]!.evidence).toContain("use their argument whole");
  });

  it("reports only raw input no schema covers as unvalidated", () => {
    const raw = "async ({ clientInput }) => { await db.post.delete({ where: { id: clientInput.id } }); }";
    expect(judged(app(DENIES, act(raw, "")))).toEqual([`${VALIDATION} @ app/a.ts:3`]);
    expect(judged(app(DENIES, act(raw)))).toEqual([]);
    expect(judged(app(DENIES, act(WRITE, "")))).toEqual([]);
    const bound = "async ({ bindArgsClientInputs: [id] }) => { await db.post.delete({ where: { id } }); }";
    expect(judged(app(DENIES, act(bound)))).toEqual([`${VALIDATION} @ app/a.ts:3`]);
    expect(judged(app(DENIES, act(bound, ".bindArgsSchemas([S])")))).toEqual([]);
  });

  const owner = (extra: string, params = "{ parsedInput, ctx }") => act(`async (${params}) => { ${extra}await supabase.from("profiles").update({ a: 1 }).eq("user_id", parsedInput.userId); }`);
  it("reports a client-supplied owner id beside the action's own session, and sets it aside where only the middleware authenticates", () => {
    const own = "const s = await getServerSession(); if (!s) throw new Error('no'); ";
    expect(judged(app("", owner(own)))).toEqual([`${OWNER} @ app/a.ts:3`]);
    const [row] = scopeOf(app(DENIES, owner("")));
    expect(row!.evidence).toContain("1 that pick the row they write by a value the client sent");
    expect(scan(app(DENIES, owner("if (ctx.user.id !== parsedInput.userId) throw new Error('no'); ")))).toEqual([]);
    // Middleware that reads the raw input may have authorized the id, and may have put it in `ctx`.
    const checksInput = ".use(async ({ next, clientInput }) => { const s = await getServerSession(); if (!s) throw new Error('no'); return next({ ctx: { user: clientInput } }); })";
    expect(scopeOf(app(checksInput, owner(`${own}if (ctx.user.id !== parsedInput.userId) throw new Error('no'); `)))).toHaveLength(1);
    expect(scopeOf(app(checksInput, owner(own)))).toHaveLength(1);
    expect(scan(app(checksInput, owner(`${own}if (s.user.id !== parsedInput.userId) throw new Error('no'); `)))).toEqual([]);
  });

  it("reports a whole row the callback returns, sets one behind `outputSchema` aside, and selects the module for the zero-population row", () => {
    const row = "async ({ parsedInput: { id } }) => { const user = await db.user.findUnique({ where: { id } }); return { user }; }";
    expect(judged(app(DENIES, act(row)))).toEqual([`${RETURNED} @ app/a.ts:3`]);
    const shaped = app(DENIES, act(row, ".outputSchema(S)"));
    expect(judged(shaped)).toEqual([]);
    expect(scopeOf(shaped)[0]!.evidence).toContain("1 that return a whole database row");
    expect(appRouterReturnLeakFiles(Object.entries(app("")).map(([path, text]) => ({ path, text }))).map((f) => f.path)).toEqual(["app/a.ts"]);
  });
});

describe("a `ctx` value counts as server-verified only where the middleware took it from the session (GitLab #2361)", () => {
  const SESSION = "const s = await getServerSession(); if (!s) throw new Error('no'); ";
  const COMPARE = "if (ctx.orgId !== parsedInput.orgId) throw new Error('no'); ";
  const byOrg = (body: string, params = "{ parsedInput, ctx }") => act(`async (${params}) => { ${body}await supabase.from("projects").update({ a: 1 }).eq("org_id", parsedInput.orgId); }`);
  const hands = (value: string, before = "") => `.use(async ({ next, ctx }) => { ${SESSION}${before}return next({ ctx: { orgId: ${value} } }); })`;
  const setAside = (files: Record<string, string>) => {
    expect(judged(files)).toEqual([]);
    const rows = scopeOf(files);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("1 that pick the row they write by a value the client sent");
  };

  it.each([
    ["a cookie", hands("(await cookies()).get('org').value"), COMPARE],
    ["a cookie a second middleware reads", `${DENIES}.use(async ({ next }) => { const org = (await cookies()).get('org'); return next({ ctx: { orgId: org.value } }); })`, COMPARE],
    ["a cookie, with the session check in the callback", ".use(async ({ next }) => next({ ctx: { orgId: (await cookies()).get('org').value } }))", SESSION + COMPARE],
    ["a header", hands("(await headers()).get('x-org')"), COMPARE],
    ["a header, with the session check in the callback", ".use(async ({ next }) => next({ ctx: { orgId: (await headers()).get('x-org') } }))", SESSION + COMPARE],
    ["an unresolved middleware", ".use(elsewhere)", SESSION + COMPARE],
    ["the session or else a cookie", hands("s.orgId ?? (await cookies()).get('org').value"), COMPARE],
    ["a default beside the session's value", hands("orgId", "const { orgId = (await cookies()).get('org').value } = s; "), COMPARE],
    ["a session a cookie was written into", hands("s.orgId", "s.orgId = (await cookies()).get('org').value; "), COMPARE],
    ["a row looked up by a cookie", hands("row.id", "const row = await db.org.findUnique({ where: { id: (await cookies()).get('org').value } }); "), COMPARE],
    ["the session, then a cookie in a later middleware", hands("s.orgId") + ".use(async ({ next }) => next({ ctx: { orgId: (await cookies()).get('org').value } }))", COMPARE],
    ["a cookie, then the session in a later middleware", ".use(async ({ next }) => next({ ctx: { orgId: (await cookies()).get('org').value } }))" + hands("s.orgId"), COMPARE],
    ["the unverified Supabase session", ".use(async ({ next }) => { const { data: { session } } = await supabase.auth.getSession(); if (!session) throw new Error('no'); return next({ ctx: { orgId: session.user.id } }); })", COMPARE],
    ["a cookie, copied to a constant first", hands("(await cookies()).get('org').value"), "const mine = ctx.orgId; if (mine !== parsedInput.orgId) throw new Error('no'); "],
    ["a cookie that picks the row the callback compares", hands("(await cookies()).get('org').value"), 'const { data: row } = await supabase.from("orgs").select().eq("id", ctx.orgId).single(); if (row.id !== parsedInput.orgId) throw new Error(\'no\'); '],
    ["a cookie, beside a verified value compared for another id", `${DENIES}${hands("(await cookies()).get('org').value")}`, `if (ctx.user.id !== parsedInput.userId) throw new Error('no'); ${COMPARE}`],
  ])("sets the action aside where the compared value comes from %s", (_name, chain, body) => {
    setAside(app(chain, byOrg(body)));
  });

  it.each([
    ["the session", hands("s.user.orgId"), COMPARE],
    ["a Supabase user", ".use(async ({ next }) => { const { data: { user } } = await supabase.auth.getUser(); if (!user) throw new Error('no'); return next({ ctx: { orgId: user.id, supabase } }); })", COMPARE],
    ["a row looked up by the session's user", hands("row.orgId", "const row = await db.member.findFirst({ where: { userId: s.user.id } }); "), COMPARE],
    ["a row looked up by what an earlier middleware verified", `${DENIES}.use(async ({ next, ctx }) => { const row = await db.member.findFirst({ where: { userId: ctx.user.id } }); return next({ ctx: { ...ctx, orgId: row.orgId } }); })`, COMPARE],
    ["the session, read off a constant", hands("s.user.orgId"), "const mine = ctx.orgId; if (mine !== parsedInput.orgId) throw new Error('no'); "],
  ])("clears the action where the compared value comes from %s", (_name, chain, body) => {
    expect(scan(app(chain, byOrg(body)))).toEqual([]);
  });

  it("reads a session helper in the tree instead of trusting its name", () => {
    const files = (returned: string) => ({
      "lib/session.ts": `import { getServerSession } from "next-auth";\nexport const getCurrentUser = cache(async () => { const s = await getServerSession(); if (!s) return null; return ${returned}; });\n`,
      "lib/c.ts": `${NSA}import { getCurrentUser } from "./session";\nexport const c = createSafeActionClient().use(async ({ next }) => { const u = await getCurrentUser(); if (!u) throw new Error('no'); return next({ ctx: { orgId: u.orgId } }); });\n`,
      "app/a.ts": byOrg(COMPARE),
    });
    expect(scan(files("s.user"))).toEqual([]);
    setAside(files("{ orgId: (await cookies()).get('org').value }"));
  });

  it("gives actions that share clients in one run their own verdict, in either order", () => {
    const lib = `${NSA}export const good = createSafeActionClient()${hands("s.user.orgId")};\nexport const bad = createSafeActionClient()${hands("(await cookies()).get('org').value")};\n`;
    const line = (name: string, on: string) => byOrg(COMPARE).split("\n")[2]!.replace("go = c", `${name} = ${on}`);
    const lines = [line("a1", "good"), line("a2", "bad"), line("a3", "good")];
    for (const order of [lines, [...lines].reverse()]) {
      const files = { "lib/c.ts": lib, "app/a.ts": `"use server";\nimport { good, bad } from "@/lib/c";\n${order.join("\n")}\n` };
      setAside(files);
      expect(scopeOf(files)[0]!.title).toContain("(1 of 3 set aside");
    }
  });
});

describe("a middleware call the scan cannot read may stop a caller, whatever its syntax (GitLab #2361)", () => {
  const two = `${HEAD}export const a1 = c.action(${WRITE});\nexport const a2 = c.action(${WRITE});\n`;
  const before = (stmts: string) => `.use(async ({ next }) => { ${stmts} return next({ ctx: {} }); })`;
  const SERVICE = "async load() { const s = await getServerSession(); if (!s) throw new Error('no'); return s.user; }";

  it.each([
    ["a bound awaited `auth.protect()`", before("const { userId } = await auth.protect();"), ""],
    ["an unawaited `auth().protect()`", before("auth().protect();"), ""],
    ["a bound `auth().protect()`", before("const u = auth().protect();"), ""],
    ["a bound `(await auth()).protect()`", before("const { userId } = (await auth()).protect();"), ""],
    ["a bound method of an in-tree object", before("const u = await svc.load();"), `const svc = { ${SERVICE} };\n`],
    ["a bound method of an in-tree class instance", before("const u = await svc.load();"), `class Svc { ${SERVICE} }\nconst svc = new Svc();\n`],
    ["a bound static method of an in-tree class", before("const u = await Svc.load();"), `class Svc { static ${SERVICE} }\n`],
    ["a bound package method", before("const u = await guard.load();"), 'import { guard } from "some-package";\n'],
    ["an unawaited package call", before("load();"), 'import { load } from "some-package";\n'],
    ["a constructor of a package class", before("const g = new Gate();"), 'import { Gate } from "some-package";\n'],
    ["an in-tree helper that makes such a call", before("const u = await load();"), "const load = async () => { const { userId } = await auth.protect(); return userId; };\n"],
    ["a cached in-tree session reader that throws", before("const u = await getCurrentUser();"), `const getCurrentUser = cache(async () => { const s = await getServerSession(); if (!s) throw new Error('no'); return s.user; });\n`],
    ["a guard handed to an array method", before("roles.map(requireRole);"), 'import { requireRole } from "some-package";\n'],
    ["a value-named method of a package object", before("const ok = policy.includes('x');"), 'import { policy } from "some-package";\n'],
    ["an id made by a function of an unknown package", before("const id = randomUUID();"), 'import { randomUUID } from "some-package";\n'],
    ["a read that throws when it finds nothing", before("const u = await db.user.findUniqueOrThrow({ where: { id: 1 } });"), ""],
  ])("sets every action on the client aside for %s", (_name, chain, decl) => {
    const files = { "lib/c.ts": `${NSA}${decl}export const c = createSafeActionClient()${chain};\n`, "app/a.ts": two };
    expect(judged(files)).toEqual([]);
    expect(scopeOf(files).map((f) => f.title)).toEqual([expect.stringContaining("(2 of 2 set aside")]);
  });

  it.each([
    ["logs through an in-tree object's method", before("audit.log('x');"), "const audit = { log(m) { console.log(m); } };\n"],
    ["logs through an in-tree class's method", before("audit.log('x');"), "class Audit { log(m) { console.log(m); } }\nconst audit = new Audit();\n"],
    ["logs through an in-tree function", before("await log('x');"), "const log = async (m) => { console.log(m); };\n"],
    ["reads a cookie and a header", before("const store = await cookies(); const org = store.get('org'); const h = (await headers()).get('x-org');"), ""],
    ["makes a request id", before("const id = crypto.randomUUID().slice(0, 8).toUpperCase(); const n = Math.floor(Math.random() * 10).toString();"), ""],
    ["makes a request id with an imported generator", before("const id = `${randomUUID()}-${nanoid()}-${uuid()}`;"), 'import { randomUUID } from "node:crypto";\nimport { nanoid } from "nanoid";\nimport { v4 as uuid } from "uuid";\n'],
    ["parses a number and joins strings", before("const n = parseInt('7', 10); const m = Number.parseFloat('1.5'); const tag = ['a', 'b'].map((x) => x.trim()).join('-');"), ""],
    ["reads a row", before("const flags = await db.flag.findMany({ where: { on: true } });"), ""],
    ["reads the session and swallows its failure", before("const s = await getServerSession().catch(() => null);"), ""],
  ])("still reports every action where the middleware only %s", (_name, chain, decl) => {
    const files = { "lib/c.ts": `${NSA}${decl}export const c = createSafeActionClient()${chain};\n`, "app/a.ts": two };
    expect(judged(files)).toEqual([`${AUTH} @ app/a.ts:3`, `${AUTH} @ app/a.ts:4`]);
    expect(scopeOf(files)).toEqual([]);
  });

  it("still credits a bound in-tree function that reads the session and throws", () => {
    const files = { "lib/c.ts": `${NSA}const load = async () => { const s = await getServerSession(); if (!s) throw new Error('no'); return s.user; };\nexport const c = createSafeActionClient()${before("const u = await load();")};\n`, "app/a.ts": two };
    expect(scan(files)).toEqual([]);
  });
});

describe("raw client input is found however the callback takes its argument (GitLab #2361)", () => {
  const raw = (cb: string, chain = "", method = "action") => app(DENIES, `${HEAD}export const go = c${chain}.${method}(${cb});\n`);
  const SAVE = "await db.post.create({ data: v });";

  it.each([
    ["destructured in the body", `async (args) => { const { clientInput: v } = args; ${SAVE} }`],
    ["taken through a cast", `async (args) => { const { clientInput: v } = args as any; ${SAVE} }`],
    ["read off a rest element", "async ({ ctx, ...rest }) => { await db.post.create({ data: rest.clientInput }); }"],
    ["destructured from a rest element", `async ({ ...rest }) => { const { clientInput: v } = rest; ${SAVE} }`],
    ["read off an alias of the argument", "async (args) => { const input = args; await db.post.create({ data: input.clientInput }); }"],
    ["read by a quoted key", 'async (args) => { await db.post.create({ data: args["clientInput"] }); }'],
    ["the bind arguments destructured in the body", `async (args) => { const { bindArgsClientInputs: [v] } = args; ${SAVE} }`, ".inputSchema(S)"],
    ["the previous result of `.stateAction`", "async ({ parsedInput }, { prevResult }) => { await db.post.create({ data: prevResult.data }); }", ".inputSchema(S)", "stateAction"],
    ["the previous result read off the second argument", "async ({ parsedInput }, state) => { await db.post.create({ data: state.prevResult.data }); }", ".inputSchema(S)", "stateAction"],
  ])("reports it where it is %s", (_name, cb, chain?: string, method?: string) => {
    expect(judged(raw(cb, chain, method))).toEqual([`${VALIDATION} @ app/a.ts:3`]);
  });

  it.each([
    ["handed whole to a function", "async (args) => { await db.post.create({ data: shape(args) }); }"],
    ["spread", `async (args) => { const v = { ...args }; ${SAVE} }`],
    ["read by a computed key", "async (args) => { await db.post.create({ data: args[KEY] }); }"],
    ["taken as `arguments`", "async function () { await db.post.create({ data: arguments[0].clientInput }); }"],
    ["taken as a rest parameter", "async (...all) => { await db.post.create({ data: all[0].clientInput }); }"],
  ])("sets the action aside where the argument is %s", (_name, cb) => {
    const files = raw(cb);
    expect(judged(files)).toEqual([]);
    expect(scopeOf(files).map((f) => f.evidence)).toEqual([expect.stringContaining("1 that use their argument whole")]);
    expect(scan(raw(cb, ".inputSchema(S).bindArgsSchemas([S])"))).toEqual([]);
  });

  it("stays silent on parsed input taken the same ways, and on raw input a schema covers", () => {
    for (const cb of ["async (args) => { const { parsedInput: v } = args; await db.post.create({ data: v }); }", "async ({ ctx, ...rest }) => { await db.post.create({ data: rest.parsedInput }); }", "async ({ parsedInput: v }, { prevResult }) => { await db.post.create({ data: v }); }"]) expect(scan(raw(cb))).toEqual([]);
    expect(scan(raw(`async (args) => { const { clientInput: v } = args; ${SAVE} }`, ".inputSchema(S)"))).toEqual([]);
  });

  it("treats the previous result as client input in the owner-id and purge checks too, and `ctx` taken in the body as not", () => {
    const own = "const s = await getServerSession(); if (!s) throw new Error('no'); ";
    expect(judged(app("", act(`async ({ ctx }, { prevResult }) => { ${own}await supabase.from("profiles").update({ a: 1 }).eq("user_id", prevResult.userId); }`)))).toContain(`${OWNER} @ app/a.ts:3`);
    const purge = (cb: string) => app("", `"use server";\nimport { revalidateTag } from "next/cache";\nimport { c } from "@/lib/c";\nexport const go = c.inputSchema(S).stateAction(${cb});\n`);
    expect(judged(purge("async (args, { prevResult }) => { revalidateTag(prevResult.tag); }"))).toEqual([`${AUTH} @ app/a.ts:4`]);
    expect(scan(purge("async (args) => { const { ctx } = args; revalidateTag(ctx.tag); }"))).toEqual([]);
    expect(judged(purge("async (args) => { const { parsedInput } = args; revalidateTag(parsedInput.tag); }"))).toEqual([`${AUTH} @ app/a.ts:4`]);
  });
});

describe("raw client input is reported as unvalidated only where it reaches a write (GitLab #2361)", () => {
  const PARSED = "await db.post.update({ where: { id: parsedInput.id }, data: { name: parsedInput.name } });";
  // Each source of raw input, with the chain that leaves it uncovered: an input schema never covers the
  // previous result or the bind arguments.
  const SOURCES: [string, string, string, string][] = [
    ["the previous result", "{ parsedInput }, { prevResult: v }", ".inputSchema(S)", "stateAction"],
    ["raw client input", "{ parsedInput, clientInput: v }", "", "action"],
    ["raw bind arguments", "{ parsedInput, bindArgsClientInputs: v }", ".inputSchema(S)", "action"],
  ];
  const run = (params: string, chain: string, method: string, body: string, head = "") => app(DENIES, `${HEAD}${head}export const go = c${chain}.${method}(async (${params}) => { ${body} });\n`);
  const IMPORTS = 'import { track } from "some-package";\nimport { redirect } from "next/navigation";\n';

  describe.each(SOURCES)("%s", (_source, params, chain, method) => {
    const scanned = (body: string, head?: string) => run(params, chain, method, body, head);

    it.each([
      ["only returned", `${PARSED} return v;`],
      ["only in the returned object", `${PARSED} return { before: v?.name, after: parsedInput.name };`],
      ["only logged", `console.log("was", v); ${PARSED}`],
      ["only tested", `if (v?.count > 3) return { error: "limit" }; ${PARSED}`],
      ["only in a redirect", `${PARSED} redirect(\`/x/\${v.id}\`);`, IMPORTS],
      ["only logged by a function in the tree", `note(v); ${PARSED}`, "const note = (x) => { console.log(x); };\n"],
    ])("is silent where it is %s", (_name, body, head?: string) => {
      expect(scan(scanned(body, head))).toEqual([]);
    });

    it.each([
      ["written", "await db.post.create({ data: v });"],
      ["written as one field beside parsed ones", "await db.post.create({ data: { name: parsedInput.name, note: v.note } });"],
      ["what picks the row", 'await supabase.from("posts").update({ a: 1 }).eq("id", v.id);'],
      ["written through constants", "const { note } = v; const data = { note: String(note).trim() }; await db.post.create({ data });"],
      ["put in an object that is written", "const data = {}; data.note = v.note; await db.post.create({ data });"],
      ["written item by item", "for (const item of v.items) await db.post.create({ data: item });"],
      ["written in a callback", "await Promise.all(v.items.map((item) => db.post.create({ data: { note: item.note } })));"],
      ["written in a transaction", "await db.$transaction(async (tx) => { await tx.post.create({ data: v }); });"],
      ["written by a function in the module", `await save(v); ${PARSED}`, "const save = async (x) => { await db.post.create({ data: x }); };\n"],
      ["passed to a function of the module named like a built-in", `String(v); ${PARSED}`, "const String = async (x) => { await db.post.create({ data: x }); };\n"],
      ["passed to a method of a module object named console", `console.log(v); ${PARSED}`, "const console = { log: async (x) => { await db.post.create({ data: x }); } };\n"],
      ["passed to a remote procedure", 'await supabase.rpc("save", { note: v.note });'],
      ["the key of a field that is written", "const data = {}; data[v.field] = true; await db.post.update({ where: { id: parsedInput.id }, data });"],
      ["copied key by key into an object that is written", "const data = {}; for (const k of Object.keys(v)) data[k] = true; await db.post.update({ where: { id: parsedInput.id }, data });"],
      ["the name of the model that is written", "await db[v.model].update({ where: { id: parsedInput.id }, data: { a: 1 } });"],
      ["the name of the model that is deleted from", "await db[v.model].delete({ where: { id: parsedInput.id } });"],
    ])("is reported where it is %s", (_name, body, head?: string) => {
      expect(judged(scanned(body, head))).toEqual([`${VALIDATION} @ app/a.ts:${head ? 4 : 3}`]);
    });

    it.each([
      ["passed to an unread call", `track(v); ${PARSED}`, IMPORTS],
      ["used to look up the row that is written", "const row = await db.post.findFirst({ where: { slug: v.slug } }); await db.post.delete({ where: { id: row.id } });"],
      ["turned into the written value by an unread call", "const data = track(v); await db.post.create({ data });", IMPORTS],
      ["a parameter of a raw query", `await db.query('update posts set n = $1', [v.n]); ${PARSED}`],
      ["concatenated into a raw query", `await db.query("update posts set n = " + v.n); ${PARSED}`],
      ["passed to a raw run", `await db.run('update posts set n = ?', v.n); ${PARSED}`],
      ["text of an executed statement", `await db.execute(sql.raw(v.text)); ${PARSED}`],
      ["text of an unsafe raw query", `await prisma.$queryRawUnsafe(v.text); ${PARSED}`],
      ["passed to a prepared statement", `db.prepare('update posts set n = ?').run(v.n); ${PARSED}`],
      ["passed to insertOne", `await db.collection("posts").insertOne(v); ${PARSED}`],
      ["passed to replaceOne", `await db.collection("posts").replaceOne({ a: 1 }, v); ${PARSED}`],
      ["passed to findOneAndUpdate", `await db.collection("posts").findOneAndUpdate({ a: 1 }, { $set: v }); ${PARSED}`],
      ["passed to bulkWrite", `await db.collection("posts").bulkWrite(v.ops); ${PARSED}`],
      ["passed to a save method of the client", `await db.savePost(v); ${PARSED}`],
      ["passed to save on a repository", `await db.getRepository(Post).save(v); ${PARSED}`],
      ["passed to add on a repository", `await db.posts.add(v); ${PARSED}`],
      ["the path of a storage upload", `await supabase.storage.from("files").upload(v.path, "x"); ${PARSED}`],
      ["the path of a storage removal", `await supabase.storage.from("files").remove([v.path]); ${PARSED}`],
      ["passed along an insert chain", `await db.insertInto("posts").values(v).execute(); ${PARSED}`],
      ["the name of a method that is called", `await db.post[v.method]({ a: 1 }); ${PARSED}`],
      ["kept in a variable of the module", `last = v; ${PARSED}`, "let last;\n"],
      ["kept in an object of the module", `state.last = v; ${PARSED}`, "const state = {};\n"],
      ["kept in an imported object", `state.last = v; ${PARSED}`, 'import { state } from "./state";\n'],
      ["a key of an object of the module", `state[v.key] = 1; ${PARSED}`, "const state = {};\n"],
      ["handed by flatMap to a named function", `await Promise.all(v.items.flatMap(save)); ${PARSED}`, "const save = async (x) => { await db.post.create({ data: x }); };\n"],
      ["handed by then to a named function", `await v.then(save); ${PARSED}`, "const save = async (x) => { await db.post.create({ data: x }); };\n"],
      ["read by a function through its arguments object", `await save(v); ${PARSED}`, "async function save() { await db.post.create({ data: arguments[0] }); }\n"],
      ["passed to a function that runs a raw query", `await save(v); ${PARSED}`, "const save = async (x) => { await db.query('update posts set n = $1', [x.n]); };\n"],
      ["passed to a class of the module", `new Saver(v); ${PARSED}`, "class Saver { constructor(x) { db.post.create({ data: x }); } }\n"],
      ["passed to a class of the module named like a built-in", `new Map(v); ${PARSED}`, "class Map { constructor(x) { db.post.create({ data: x }); } }\n"],
      ["the path of a cache purge", `revalidatePath(v.path); ${PARSED}`, 'import { revalidatePath } from "next/cache";\n'],
    ])("sets the action aside where it is %s", (_name, body, head?: string) => {
      const files = scanned(body, head);
      expect(judged(files)).toEqual([]);
      expect(scopeOf(files).map((f) => f.evidence)).toEqual([expect.stringContaining("hand unchecked client input to code this pass did not follow")]);
    });
  });

  it("judges each action of a module on its own, in either order", () => {
    const lines = ["export const a1 = c.inputSchema(S).stateAction(async ({ parsedInput }, { prevResult: v }) => { " + PARSED + " return v; });", "export const a2 = c.inputSchema(S).stateAction(async ({ parsedInput }, { prevResult: v }) => { await db.post.create({ data: v }); });"];
    for (const order of [lines, [...lines].reverse()]) {
      const rows = scan(app(DENIES, `${HEAD}${order.join("\n")}\n`));
      expect(rows.map((f) => f.title)).toEqual(["Server Action `a2` has no input schema validation"]);
    }
  });
});
