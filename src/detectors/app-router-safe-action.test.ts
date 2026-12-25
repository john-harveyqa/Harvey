// GitLab #2361: a next-safe-action action (`export const x = client.….action(cb)` in a `"use server"`
// module) is a public endpoint whose initializer is a call, so no Server Action check examined it. These
// rows hold the population, how the client's middleware is credited, and what is set aside and disclosed.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { appRouterReturnLeakFiles, detectAppRouterFindings } from "./app-router.js";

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
  ])("sets the action aside, by name, where the middleware %s", (_name, files) => {
    expect(judged(files)).toEqual([]);
    const [row, ...more] = scopeOf(files);
    expect(more).toEqual([]);
    expect(row).toMatchObject({ severity: "Info", coverageClass: "core-not-run", id: expect.stringMatching(/^M1-SAFEACTION-SCOPE-\d+$/) });
    expect(row!.title).toContain("(1 of 1 set aside");
    expect(row!.evidence).toContain("1 with no deciding caller check in the action itself");
    expect(row!.evidence).toContain("`app/a.ts:3`");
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

  it("names at most ten actions of a class and counts the rest", () => {
    const many = Array.from({ length: 12 }, (_, i) => `export const a${i} = c.action(${WRITE});`).join("\n");
    const [row] = scopeOf(app(".use(elsewhere)", `${HEAD}${many}\n`));
    expect(row!.title).toContain("(12 of 12 set aside");
    expect(row!.evidence).toContain("`app/a.ts:12` and 2 more)");
  });
});
