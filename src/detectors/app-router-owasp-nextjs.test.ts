// GitLab #1883 to #1888: six Next.js shapes the OWASP Next.js Security Cheat Sheet corpus measured as
// silent. Each describe block holds a positive, the safe twin the corpus names, and the near misses a
// widened rule would trip on. The positives are asserted by TITLE and TAXONOMY, so a finding for a
// different defect on the same file does not stand in for the one under test.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { appRouterResponseFiles, detectAppRouterFindings, GateResolver, type SourceInput } from "./app-router.js";
import type { Finding, ReportMeta } from "../findings.js";
import type { TargetOrm } from "../scan/framework-detect.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const run = (files: SourceInput[], orm?: TargetOrm): Finding[] => detectAppRouterFindings(files, undefined, [], orm);
const titled = (findings: Finding[], fragment: string): Finding[] => findings.filter((f) => f.title.includes(fragment));
const src = (path: string, text: string): SourceInput => ({ path, text });

const PURGE = "purges a cache";
const AUTHZ = "M1 — Server Action missing authorization check";
// GitLab #2281 (369-S1-3): the title of an action that reads the session and denies on it nowhere. The
// ordering tables below build every row that can deny from requireUser() or assertCaller() and every
// other row from a session read alone, so `denying(body)` names the title a row must get.
const WRITE_UNDENIED = "writes data without denying a caller who has no session";
// 369-R2: a read the action uses in a form this pass does not classify keeps main's title; one it can
// classify and that nothing denies on gets the "without denying" title. The ordering tables below pin
// the verdict and either title for a session read; the exact text of each case is pinned by the
// "says what it measured" and "gives the purge check the same texts" tests of the #2281 describe.
const PURGE_REPORT = /before its caller check runs|the client supplies without denying a caller who has no session/;
const WRITE_REPORT = /writes data before its caller check runs|writes data without denying a caller who has no session/;
const denying = (body: string) => /requireUser|assertCaller/.test(body);
// An ordinary NextAuth v5 project's `auth.ts` (next to `app/`), imported as `../auth`.
const NEXTAUTH_MODULE = src("auth.ts", `import NextAuth from "next-auth";\nexport const { auth, handlers, signIn, signOut } = NextAuth({ providers: [] });\n`);

// GitLab #1964's ordering shapes, as purge bodies. The #2201 write check is held to the same shapes
// with the purge replaced by a write (writeVersion, below). Round-3 rows: S is the check,
// `(await getServerSession())`.
const fn3 = (body: string) => `export async function r(tag: string, path: string, force: boolean, n: number) {\n  ${body.replaceAll("S", "(await getServerSession())")}\n}`;

const ORDER_BRANCH_REPORTS: Record<string, string> = {
  "an if branch": `export async function a(tag: string, admin: boolean) {\n  if (admin) await requireUser();\n  revalidateTag(tag);\n}`,
  "an else branch": `export async function b(tag: string, admin: boolean) {\n  if (admin) {} else { await requireUser(); }\n  revalidateTag(tag);\n}`,
  "a short-circuit": `export async function c(tag: string, admin: boolean) {\n  admin && (await requireUser());\n  revalidateTag(tag);\n}`,
  "a loop body": `export async function d(tags: string[]) {\n  for (const t of tags) await requireUser();\n  revalidateTag(tags[0]);\n}`,
  "a callback": `export async function e(tag: string) {\n  setTimeout(async () => { await requireUser(); });\n  revalidateTag(tag);\n}`,
  "an expression-bodied callback": `export async function e2(tag: string) {\n  setTimeout(() => requireUser());\n  revalidateTag(tag);\n}`,
  "a catch clause": `export async function f(tag: string) {\n  try { load(); } catch { await requireUser(); }\n  revalidateTag(tag);\n}`,
  "a try whose catch swallows the denial": `export async function g(tag: string) {\n  try { await requireUser(); } catch (e) { console.warn(e); }\n  revalidateTag(tag);\n}`,
  "a helper that can deny, called after": `export async function h(tag: string) {\n  revalidateTag(tag);\n  await assertCaller();\n}\nasync function assertCaller() { const u = await getCurrentUser(); if (!u) throw new Error("no"); }`,
};

const ORDER_DOMINATES_SAFE: Record<string, string> = {
  "the auth call first": `export async function a(tag: string) {\n  await requireUser();\n  revalidateTag(tag);\n}`,
  "a helper that can deny, called first": `export async function b(tag: string) {\n  await assertCaller();\n  revalidateTag(tag);\n}\nasync function assertCaller() { const u = await getCurrentUser(); if (!u) throw new Error("no"); }`,
  "try/finally": `export async function c(tag: string) {\n  try {\n    await requireUser();\n    revalidateTag(tag);\n  } finally {\n    log();\n  }\n}`,
  "a try whose catch returns": `export async function d(tag: string) {\n  try { await requireUser(); } catch { return; }\n  revalidateTag(tag);\n}`,
  "an early return on the session": `export async function e(tag: string) {\n  const session = await auth();\n  if (!session) return;\n  revalidateTag(tag);\n}`,
  "the check in the if's condition": `export async function f(tag: string) {\n  if (!(await getServerSession())) throw new Error("no");\n  revalidateTag(tag);\n}`,
  "the purge inside a later branch": `export async function g(tag: string, x: boolean) {\n  await requireUser();\n  if (x) { revalidateTag(tag); }\n}`,
  "both in the same branch": `export async function h(tag: string, x: boolean) {\n  if (x) {\n    await requireUser();\n    revalidateTag(tag);\n  }\n}`,
};

const ORDER_SAME_STATEMENT_REPORTS: Record<string, string> = {
  "a purge in finally": `export async function a(tag: string) {\n  try { await requireUser(); } finally { revalidateTag(tag); }\n}`,
  "a purge in catch": `export async function b(tag: string) {\n  try { await requireUser(); } catch (e) { revalidateTag(tag); throw e; }\n}`,
  "a purge in a catch that returns": `export async function c(tag: string) {\n  try { await requireUser(); } catch { revalidateTag(tag); return; }\n}`,
  "a purge in the else of the check": `export async function d(tag: string) {\n  if (await getServerSession()) { load(); } else { revalidateTag(tag); }\n}`,
  "a purge after ||": `export async function e(tag: string) {\n  (await getServerSession()) || revalidateTag(tag);\n}`,
  "a purge after ??": `export async function f(tag: string) {\n  (await getServerSession()) ?? revalidateTag(tag);\n}`,
  "a purge in the false arm": `export async function g(tag: string) {\n  (await getServerSession()) ? load() : revalidateTag(tag);\n}`,
  "a purge under a negated check": `export async function h(tag: string) {\n  if (!(await getServerSession())) { revalidateTag(tag); }\n}`,
  // Conservative, disclosed in MR !327: a callback is a nested function, not followed even when
  // it runs only after the check resolves.
  "a purge in a .then callback of the check": `export async function i(tag: string) {\n  await requireUser().then(() => revalidateTag(tag));\n}`,
  // Fix round 3 (327-R2-3, 327-S2-2): decided at the lowest common ancestor of check and purge.
  "a purge in an else-if of the check": fn3("if (S) { } else if (force) { revalidateTag(tag); }"),
  "a purge under check || tag": fn3("if (S || tag) { revalidateTag(tag); }"),
  "a purge after (check || force) &&": fn3("(S || force) && revalidateTag(tag);"),
  "a purge under check == null": fn3("if (S == null) { revalidateTag(tag); }"),
  "a purge in a loop while the check fails": fn3("while (!S) { revalidateTag(tag); break; }"),
  "a purge in a switch on the check": fn3("switch (S) { case null: revalidateTag(tag); }"),
};

const ORDER_SAME_STATEMENT_SAFE: Record<string, string> = {
  "the then-branch of the check": `export async function a(tag: string) {\n  if (await getServerSession()) { revalidateTag(tag); }\n}`,
  "the right side of && after the check": `export async function b(tag: string) {\n  (await getServerSession()) && revalidateTag(tag);\n}`,
  "the true arm of the check": `export async function c(tag: string) {\n  (await getServerSession()) ? revalidateTag(tag) : load();\n}`,
  // Fix round 3 (327-R2-3, 327-S2-2): nothing below the lowest common ancestor refuses.
  "a nested if in the then-branch": fn3("if (S) { if (force) revalidateTag(tag); }"),
  "a nested else in the then-branch": fn3("if (S) { if (force) load(); else revalidateTag(tag); }"),
  "a for loop in the then-branch": fn3("if (S) { for (let i = 0; i < n; i++) revalidatePath(path); }"),
  "a while loop in the then-branch": fn3("if (S) { while (force) { revalidateTag(tag); break; } }"),
  "a try/finally in the then-branch": fn3("if (S) { try { load(); } finally { revalidateTag(tag); } }"),
  "a try/catch in the then-branch": fn3("if (S) { try { load(); } catch { revalidateTag(tag); } }"),
  "a switch in the then-branch": fn3("if (S) { switch (n) { case 1: revalidateTag(tag); } }"),
  "a callback in the then-branch": fn3("if (S) { [1].forEach(() => revalidateTag(tag)); }"),
  "a nested ?: in the true arm": fn3("S ? (force ? revalidateTag(tag) : null) : null;"),
  "an inner && in the true arm": fn3("S ? (force && revalidateTag(tag)) : null;"),
  "check && tag && purge": fn3("S && tag && revalidateTag(tag);"),
  "if (check && tag)": fn3("if (S && tag) { revalidateTag(tag); }"),
  "a ?: on the right of check &&": fn3("S && (force ? revalidateTag(tag) : load());"),
  "a while loop whose condition is the check": fn3("while (S) { revalidateTag(tag); break; }"),
};

describe("#1883 Server Action purging a cache target the client supplies", () => {
  const action = (body: string, head = `import { revalidateTag, revalidatePath, updateTag } from "next/cache";`) =>
    run([src("app/actions.ts", `"use server";\n${head}\n${body}\n`)]);

  it("reports a purge of a tag taken from the action's own parameter, at review tier, under the authorization taxonomy", () => {
    const hits = titled(action(`export async function refreshTag(tag: string) {\n  updateTag(tag);\n  revalidateTag(tag);\n}`), PURGE);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ taxonomy: AUTHZ, precisionTier: "review", severity: "Medium", location: "app/actions.ts:4" });
    expect(hits[0]?.title).toContain("cache tag");
    expect(hits[0]?.evidence).toContain("`updateTag` with a target built from its own parameter `tag`");
  });

  it("reports a path, an aliased import, a name derived from the parameter, and a FormData read", () => {
    expect(titled(action(`export async function a(path: string) { revalidatePath(path); }`), PURGE)[0]?.title).toContain("cache path");
    expect(titled(action(`export async function b(tag: string) { purge(tag); }`, `import { revalidateTag as purge } from "next/cache";`), PURGE)).toHaveLength(1);
    expect(titled(action(`export async function c(input: { tag: string }) { const { tag } = input; revalidateTag(tag); }`), PURGE)).toHaveLength(1);
    expect(titled(action(`export async function d(formData: FormData) { revalidateTag(String(formData.get("tag"))); }`), PURGE)).toHaveLength(1);
    expect(titled(action("export async function e(id: string) { revalidatePath(`/orders/${id}`); }"), PURGE)).toHaveLength(1);
  });

  it("stays silent when an AUTH_PATTERN gate runs in the action, or in a helper that can deny", () => {
    expect(titled(action(`export async function f(tag: string) {\n  await requireUser();\n  revalidateTag(tag);\n}`), PURGE)).toEqual([]);
    const gated = run([
      src("app/actions.ts", `"use server";\nimport { revalidateTag } from "next/cache";\nimport { assertCaller } from "./guard";\nexport async function g(tag: string) {\n  await assertCaller();\n  revalidateTag(tag);\n}\n`),
      src("app/guard.ts", `export async function assertCaller() {\n  const user = await getCurrentUser();\n  if (!user) throw new Error("nope");\n}\n`),
    ]);
    expect(titled(gated, PURGE)).toEqual([]);
  });

  it("stays silent on a fixed purge target, a purge not bound from next/cache, and a non-action function", () => {
    expect(titled(action(`export async function h() { revalidatePath("/dashboard"); }`), PURGE)).toEqual([]);
    expect(titled(action(`export async function i(tag: string) { revalidateTag(tag); }`, `import { revalidateTag } from "./my-cache";`), PURGE)).toEqual([]);
    const plain = run([src("lib/purge.ts", `import { revalidateTag } from "next/cache";\nexport function purge(tag: string) { revalidateTag(tag); }\n`)]);
    expect(titled(plain, PURGE)).toEqual([]);
  });

  it("draws the generic missing-authorization finding, not a second one, for an action that also writes data", () => {
    const findings = action(`export async function j(tag: string, id: string) {\n  await db.from("posts").update({ id }).eq("id", id);\n  revalidateTag(tag);\n}`);
    expect(titled(findings, PURGE)).toEqual([]);
    expect(findings.filter((f) => f.taxonomy === AUTHZ && f.title.includes("mutates data"))).toHaveLength(1);
  });

  // 255-S1-1: the finding is client-facing and redactSecrets leaves sk_live_ and whsec_ shapes unchanged
  // (GitLab #1848), so the evidence names identifiers and never the purge argument's source text.
  it("fires on a purge argument holding a credential-shaped literal and quotes none of it in any field", () => {
    const LIVE = "sk_live_51HxQ9fAbCdEfGhIjKlMnOpQrStUv";
    const WHSEC = "whsec_9Yz8XwVuTsRqPoNmLkJiHgFeDcBa";
    const cases = [
      `export async function a(p: string) { revalidatePath(sign(p, "${LIVE}")); }`,
      "export async function b(t: string) { revalidateTag(`${t}-${\"" + WHSEC + "\"}`); }",
      `export async function c(p: string) { revalidatePath(p + "${LIVE}"); }`,
    ];
    for (const body of cases) {
      const hits = titled(action(body), PURGE);
      expect(hits, body).toHaveLength(1);
      const serialized = JSON.stringify(hits[0]);
      expect(serialized, body).not.toContain("sk_live_");
      expect(serialized, body).not.toContain("whsec_");
      expect(hits[0]?.evidence, body).toMatch(/`revalidate(Path|Tag)` with a target built from its own parameter `[pt]`/);
    }
  });

  // GitLab #1964: a check counts only where it runs before the purge on every path.
  describe("the caller check must run before the purge (GitLab #1964)", () => {
    const LATE = "before its caller check runs";
    it("reports the issue's probe, an auth call after the purge, at review tier, saying the check runs after it", () => {
      const hits = titled(action(`export async function late(tag: string) {\n  revalidateTag(tag);\n  await requireUser();\n}`), PURGE);
      expect(hits).toHaveLength(1);
      expect(hits[0]).toMatchObject({ taxonomy: AUTHZ, precisionTier: "review", location: "app/actions.ts:4" });
      expect(hits[0]?.title).toContain(LATE);
      expect(hits[0]?.evidence).toContain("The check runs after the purge: `requireUser` is called after `revalidateTag`");
    });

    it("reports a check that runs only in a branch, a loop or a callback the purge does not pass through", () => {
      const shapes = ORDER_BRANCH_REPORTS;
      for (const [name, body] of Object.entries(shapes)) {
        const hits = titled(action(body), PURGE);
        expect(hits, name).toHaveLength(1);
        expect(hits[0]?.title, name).toContain(LATE);
      }
      expect(titled(action(shapes["an if branch"]!), PURGE)[0]?.evidence).toContain("sits in a branch, loop or callback that does not run before every `revalidateTag` call");
    });

    it("stays silent when the check dominates the purge: first, through a denying helper, in a try/finally, behind an early return or a guarding if", () => {
      const safe = ORDER_DOMINATES_SAFE;
      for (const [name, body] of Object.entries(safe)) expect(titled(action(body), PURGE), name).toEqual([]);
    });

    // Fix round 2 (327-R1-2, 327-S1-1): the check and the purge in ONE statement. The purge's own
    // path from that statement decides, not source order.
    it("reports a purge in the same statement as the check but off its passing path (fix round 2)", () => {
      const shapes = ORDER_SAME_STATEMENT_REPORTS;
      for (const [name, body] of Object.entries(shapes)) {
        const hits = titled(action(body), PURGE);
        expect.soft(hits.length, name).toBe(1);
        expect.soft(hits[0]?.title ?? "", name).toMatch(denying(body) ? LATE : PURGE_REPORT);
      }
    });

    it("stays silent when the purge runs only on the check's passing side in the same statement (fix round 2)", () => {
      const safe = ORDER_SAME_STATEMENT_SAFE;
      for (const [name, body] of Object.entries(safe)) expect.soft(titled(action(body), PURGE), name).toEqual([]);
    });

    // GitLab #2212: a check that is an operand of an `&&` chain whose later operand, or whose `if`'s
    // then-branch, holds the purge has passed whenever the purge runs. Each shape runs with a session
    // read and with a check that denies on its own, which runsBefore orders by statement as well.
    const both = (body: string) => [fn3(body), fn3(body).replaceAll("(await getServerSession())", "(await requireUser())")];
    it("stays silent when the check is any operand of an && chain that guards the purge (GitLab #2212)", () => {
      const safe: Record<string, string> = {
        "tag && check && purge": "tag && S && revalidateTag(tag);",
        "if (tag && check)": "if (tag && S) { revalidateTag(tag); }",
        "a longer chain in an if": "if (force && tag && S) { revalidateTag(tag); }",
        "a nested chain": "(tag && (force && S)) && revalidateTag(tag);",
        "the true arm of a chain": "tag && S ? revalidateTag(tag) : load();",
        "a while condition joined by &&": "while (tag && S) { revalidateTag(tag); break; }",
        "a purge in a later statement of the chained if": "if (tag && S) { load();\n revalidateTag(tag); }",
      };
      for (const [name, body] of Object.entries(safe)) for (const [k, text] of both(body).entries()) expect.soft(titled(action(text), PURGE), `${name} #${k}`).toEqual([]);
    });

    // GitLab #2212: runsBefore now decides at the lowest common ancestor of check and purge, so a
    // branch or case that holds BOTH no longer refuses the check that runs first inside it.
    it("stays silent when the check and the purge share an unbraced branch or a switch case (GitLab #2212)", () => {
      const safe: Record<string, string> = {
        "an unbraced if branch": fn3("if (force) S && revalidateTag(tag);"),
        "one switch case": "export async function r(tag: string, n: number) {\n  switch (n) {\n    case 1:\n      await requireUser();\n      revalidateTag(tag);\n  }\n}",
        "a true arm holding both": fn3("force ? (S && revalidateTag(tag)) : null;"),
      };
      for (const [name, body] of Object.entries(safe)) expect.soft(titled(action(body), PURGE), name).toEqual([]);
    });

    it("still reports || and negated checks, and an && chain that does not guard the purge (GitLab #2212)", () => {
      const shapes: Record<string, string> = {
        "if (tag || check)": "if (tag || S) { revalidateTag(tag); }",
        "(tag || check) && purge": "(tag || S) && revalidateTag(tag);",
        "the chain as its own statement": "tag && S;\n  revalidateTag(tag);",
        "the chain as an if condition with an empty branch": "if (tag && S) {}\n  revalidateTag(tag);",
        "the else of a chained if": "if (tag && S) { load(); } else { revalidateTag(tag); }",
        "the false arm of a chain": "tag && S ? load() : revalidateTag(tag);",
        "a sibling declarator": "const ok = tag && S, done = revalidateTag(tag);",
        "a comma after the chain": "(tag && S, revalidateTag(tag));",
      };
      for (const [name, body] of Object.entries(shapes)) {
        for (const [k, text] of both(body).entries()) {
          const hits = titled(action(text), PURGE);
          expect.soft(hits.length, `${name} #${k}`).toBe(1);
          expect.soft(hits[0]?.title ?? "", `${name} #${k}`).toMatch(denying(text) ? LATE : PURGE_REPORT);
        }
      }
      // A negated session READ guards nothing; a negated check that denies on its own has already
      // thrown for an anonymous caller by the time `!` is applied (356-S1-1), so only the read reports.
      const negated: Record<string, string> = { "!check && purge": "!S && revalidateTag(tag);", "tag && !check && purge": "tag && !S && revalidateTag(tag);" };
      for (const [name, body] of Object.entries(negated)) {
        const [read, deny] = both(body);
        expect.soft(titled(action(read!), PURGE).length, `${name} (read)`).toBe(1);
        expect.soft(titled(action(deny!), PURGE), `${name} (denying check)`).toEqual([]);
      }
    });

    // GitLab #2210: a call that only READS the session denies nothing. Its check position is the
    // first denial that acts on its result; an async check that is never awaited has none.
    it("reports a session read whose denial comes after the purge, and an un-awaited check (GitLab #2210)", () => {
      const shapes: Record<string, [string, string]> = {
        "a read, the purge, then the redirect": [`export async function a(tag: string) {\n  const s = await getServerSession();\n  revalidateTag(tag);\n  if (!s) redirect("/login");\n}`, "`getServerSession` only reads the session"],
        "a read started before and awaited after": [`export async function b(tag: string) {\n  const p = getServerSession();\n  revalidateTag(tag);\n  if (!(await p)) throw new Error("no");\n}`, "`getServerSession` only reads the session"],
        "a deny call not awaited": [`export async function c(tag: string) {\n  requireUser();\n  revalidateTag(tag);\n}`, "`requireUser` is called without `await`"],
        "a destructured read denied after": [`export async function e(tag: string) {\n  const { data: { user } } = await supabase.auth.getUser();\n  revalidateTag(tag);\n  if (!user) throw new Error("no");\n}`, "`getUser` only reads the session"],
        "a read acted on by an if that does not deny": [`export async function f(tag: string) {\n  const s = await getServerSession();\n  if (!s) console.warn("anonymous");\n  revalidateTag(tag);\n}`, "It reads the caller's session with `getServerSession` and tests it, but nothing in it stops a caller without one"],
        "a read never awaited, in a condition": [`export async function g(tag: string) {\n  if (!getServerSession()) return;\n  revalidateTag(tag);\n}`, "It reads the caller's session with `getServerSession` and tests it, but nothing in it stops a caller without one"],
        "a void deny call": [`export async function h(tag: string) {\n  void requireUser();\n  revalidateTag(tag);\n}`, "`requireUser` is called without `await`"],
        "an async helper that can deny, not awaited": [`export async function i(tag: string) {\n  assertCaller();\n  revalidateTag(tag);\n}\nasync function assertCaller() { const u = await getCurrentUser(); if (!u) throw new Error("no"); }`, "`assertCaller` is called without `await`"],
        "a purge inside the denying branch": [`export async function j(tag: string) {\n  const s = await auth();\n  if (!s) { revalidateTag(tag); return; }\n}`, "this pass cannot tell whether `auth`"],
        "a property read on the session after the purge": [`export async function k(tag: string) {\n  const s = await auth();\n  revalidateTag(tag);\n  log(s.user.id);\n}`, "this pass cannot tell whether `auth`"],
        // A resolved helper that does not deny is a read too: its result is consumed, so it is a gate.
        "a read helper denied after the purge": [`export async function m(tag: string) {\n  const u = await currentCaller();\n  revalidateTag(tag);\n  if (!u) return;\n}\nasync function currentCaller() { return getCurrentUser(); }`, "`currentCaller` only reads the session"],
        "the purge under a role mismatch": [`export async function n(tag: string) {\n  const s = await auth();\n  if (s?.user.role !== "admin") { revalidateTag(tag); }\n}`, "this pass cannot tell whether `auth`"],
        "the purge under a null comparison": [`export async function o(tag: string) {\n  const s = await auth();\n  if (s === null) { revalidateTag(tag); }\n}`, "this pass cannot tell whether `auth`"],
      };
      // GitLab #2281 (369-S1-3): a row whose read is only tested, never denied on, has no caller check
      // that runs later, and says so.
      for (const [name, [body, why]] of Object.entries(shapes)) {
        const hits = titled(action(body), PURGE);
        expect.soft(hits.length, name).toBe(1);
        expect.soft(hits[0]?.title ?? "", name).toMatch(why.startsWith("It reads") || why === "`auth`" ? PURGE_REPORT : LATE);
        expect.soft(hits[0]?.evidence ?? "", name).toContain(why);
      }
      // GitLab #2281: a read that nothing in the action acts on is no caller check at all, so the
      // finding no longer says one runs later.
      const unacted: Record<string, string> = {
        "a read nothing acts on": "const session = await auth();\n  revalidateTag(tag);",
        "an optional property read in the purge target": "const s = await auth();\n  revalidateTag(`${s?.user?.id}-${tag}`);",
      };
      for (const [name, body] of Object.entries(unacted)) {
        const hits = titled(action(`export async function d(tag: string) {\n  ${body}\n}`), PURGE);
        expect.soft(hits.map((f) => f.title), name).toEqual(["Server Action `d` purges a cache tag the client supplies without denying a caller who has no session"]);
        expect.soft(hits[0]?.evidence ?? "", name).toContain("It reads the caller's session with `auth`, but nothing in it acts on that result: no return, throw or redirect on it, no property read that throws when it is empty, and no condition on it. (GitLab #2210, GitLab #2281.)");
      }
    });

    it("stays silent when a denial that acts on the read runs first, and on an awaited or synchronous check (GitLab #2210)", () => {
      const safe: Record<string, string> = {
        "an early return on the session": `export async function a(tag: string) {\n  const session = await auth();\n  if (!session) return;\n  revalidateTag(tag);\n}`,
        "an awaited requireUser first": `export async function b(tag: string) {\n  await requireUser();\n  revalidateTag(tag);\n}`,
        "a redirect on the read first": `export async function c(tag: string) {\n  const s = await getServerSession();\n  if (!s) redirect("/login");\n  revalidateTag(tag);\n}`,
        "a read started early and denied before": `export async function d(tag: string) {\n  const p = getServerSession();\n  if (!(await p)) throw new Error("no");\n  revalidateTag(tag);\n}`,
        "the purge under the read's truthy branch": `export async function e(tag: string) {\n  const s = await auth();\n  if (s?.user) { revalidateTag(tag); }\n}`,
        "a destructured read denied first": `export async function f(tag: string) {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("no");\n  revalidateTag(tag);\n}`,
        "a role denial on the read": `export async function g(tag: string) {\n  const s = await auth();\n  if (s?.user.role !== "admin") return { error: "forbidden" };\n  revalidateTag(tag);\n}`,
        "a deny call bound, awaited before": `export async function h(tag: string) {\n  const p = requireUser();\n  await p;\n  revalidateTag(tag);\n}`,
        "a synchronous assertion": `export async function i(tag: string) {\n  assertAuthorized();\n  revalidateTag(tag);\n}`,
        "a synchronous helper that can deny": `export async function j(tag: string) {\n  assertCaller();\n  revalidateTag(tag);\n}\nfunction assertCaller() { if (!checkAuth()) throw new Error("no"); }`,
        "a deny call awaited through Promise.all": `export async function k(tag: string) {\n  await Promise.all([requireUser(), load()]);\n  revalidateTag(tag);\n}`,
        "a read in an awaited Promise.all, denied first": `export async function l(tag: string) {\n  const [s] = await Promise.all([auth(), load()]);\n  if (!s) return;\n  revalidateTag(tag);\n}`,
        "a read helper whose result is denied first": `export async function m(tag: string) {\n  const u = await currentCaller();\n  if (!u) return;\n  revalidateTag(tag);\n}\nasync function currentCaller() { return getCurrentUser(); }`,
        "a denial in the else branch, the purge in then": `export async function n(tag: string) {\n  const s = await auth();\n  if (s) { revalidateTag(tag); } else { redirect("/login"); }\n}`,
        // A property read that throws for an absent caller denies it as an explicit throw would.
        "a property read on the session before the purge": `export async function o(tag: string) {\n  const s = await auth();\n  const uid = s.user.id;\n  revalidateTag(tag + uid);\n}`,
        "a property read on the session in the purge target": "export async function p(tag: string) {\n  const user = await getCurrentUser();\n  revalidateTag(`orders-${user.id}-${tag}`);\n}",
        "a non-null property read": `export async function q(tag: string) {\n  const s = await getServerSession();\n  const id = s!.user;\n  revalidateTag(tag);\n}`,
        // A comparison that holds only for a present value guards the branch it opens.
        "the purge under a role comparison": `export async function r(tag: string) {\n  const s = await auth();\n  if (s?.user.role === "admin") { revalidateTag(tag); }\n}`,
        "the purge under a non-null comparison": `export async function s2(tag: string) {\n  const s = await auth();\n  if (s != null) { revalidateTag(tag); }\n}`,
        "a denying check compared inside an && chain": `export async function t(tag: string, owner: string) {\n  if (tag && (await requireUser()).id === owner) revalidateTag(tag);\n}`,
      };
      // `auth()` here is NextAuth v5's, whose result is null for an anonymous caller: the scan sees the
      // module that makes it (356-S3-1 round 6: an `auth` nothing identifies is not taken for NextAuth's).
      const head = `import { revalidateTag } from "next/cache";\nimport { redirect } from "next/navigation";\nimport { auth } from "../auth";`;
      for (const [name, body] of Object.entries(safe)) expect.soft(titled(run([src("app/actions.ts", `"use server";\n${head}\n${body}\n`), NEXTAUTH_MODULE]), PURGE), name).toEqual([]);
    });

    // 356-R1-3: the session value is followed through the forms ordinary code binds it with, and a
    // denial made by a call counts. Each benign row (silent) beside its nearest unsafe sibling (reports).
    it("follows the session through casts, defaults, later assignment and assertion calls (356-R1-3)", () => {
      const NEXT = `import { revalidateTag, revalidatePath } from "next/cache";\nimport { redirect } from "next/navigation";\nimport invariant from "tiny-invariant";\nimport assert from "node:assert";`;
      const ENSURE = `\nfunction ensureUser(s: unknown): asserts s { if (!s) throw new Error("no"); }\nfunction logUser(s: unknown): void { console.log(s); }`;
      const fs = (body: string) => `export async function r(tag: string, id: string) {\n  ${body}\n}${ENSURE}`;
      const pairs: [string, string, string][] = [
        ["a cast without parentheses", 'const session = await auth() as Session | null;\n  if (!session) redirect("/login");\n  revalidateTag(tag);', 'const session = await auth() as Session | null;\n  revalidateTag(tag);\n  if (!session) redirect("/login");'],
        ["a parenthesized cast", 'const session = (await getServerSession(authOptions)) as AppSession | null;\n  if (!session) redirect("/login");\n  revalidateTag(tag);', 'const session = (await getServerSession(authOptions)) as AppSession | null;\n  revalidateTag(tag);\n  if (!session) redirect("/login");'],
        ["satisfies", 'const session = (await auth()) satisfies unknown;\n  if (!session) redirect("/login");\n  revalidateTag(tag);', "const session = (await auth()) satisfies unknown;\n  revalidateTag(tag);"],
        ["a ?? {} default, destructured", 'const { user } = (await auth()) ?? {};\n  if (!user) redirect("/login");\n  revalidateTag(tag);', 'const s = (await auth()) ?? {};\n  if (!s) redirect("/login");\n  revalidateTag(tag);'],
        ["a ?? {} default, member read", 'const s = (await auth()) ?? {};\n  if (!s.user) redirect("/login");\n  revalidateTag(tag);', "const s = (await auth()) ?? {};\n  const u = (s as any).user;\n  revalidateTag(tag);"],
        ["a let assigned later", 'let session;\n  session = await auth();\n  if (!session) redirect("/login");\n  revalidateTag(tag);', 'let s = await getServerSession();\n  s = s || { user: { id: "guest" } };\n  if (!s) redirect("/login");\n  revalidateTag(tag);'],
        [".catch(() => null) on the read", 'const session = await auth().catch(() => null);\n  if (!session) redirect("/login");\n  revalidateTag(tag);', "const session = await auth().catch(() => null);\n  revalidateTag(tag);"],
        ["invariant(session)", 'const session = await auth();\n  invariant(session, "unauthorized");\n  revalidateTag(tag);', 'const session = await auth();\n  invariant(id, "missing id");\n  revalidateTag(tag);'],
        ["assert(session?.user)", "const session = await auth();\n  assert(session?.user);\n  revalidateTag(tag);", "const session = await auth();\n  revalidateTag(tag);\n  assert(session?.user);"],
        ["a local asserts helper", "const session = await auth();\n  ensureUser(session);\n  revalidateTag(tag);", "const session = await auth();\n  logUser(session);\n  revalidateTag(tag);"],
        ["a denial on a name an inner block redeclares", 'const s = await auth();\n  if (!s) return;\n  { const s = { user: 1 }; console.log(s); }\n  revalidateTag(tag);', "const s = await auth();\n  { const s = { user: 1 }; if (!s) return; }\n  revalidateTag(tag);"],
        // GitLab #2281: the unsafe sibling keeps its write after the denial, so the purge is the only
        // thing that runs first; a write before the denial is the data-write check's (below).
        ["a write between the denial and the purge", 'const session = (await getServerSession(authOptions)) as AppSession | null;\n  if (!session) redirect("/login");\n  await db.post.update({ where: { id, authorId: session.user.id }, data: {} });\n  revalidatePath(`/posts/${id}`);', 'const session = (await getServerSession(authOptions)) as AppSession | null;\n  revalidatePath(`/posts/${id}`);\n  if (!session) redirect("/login");\n  await db.post.update({ where: { id, authorId: session.user.id }, data: {} });'],
      ];
      for (const [name, twin, unsafe] of pairs) {
        expect.soft(titled(action(fs(twin), NEXT), PURGE), `${name} (benign)`).toEqual([]);
        const hits = titled(action(fs(unsafe), NEXT), PURGE);
        expect.soft(hits.length, name).toBe(1);
      }
      // A read whose result goes where this does not model keeps main's call-position answer: silent.
      expect(titled(action(fs('const ctx = { session: await auth() };\n  if (!ctx.session) redirect("/login");\n  revalidateTag(tag);'), NEXT), PURGE)).toEqual([]);
      // GitLab #2281: a write that runs before the denial on the read is now the data-write check's
      // finding (on main the read call placed the check before it), and the purge draws none.
      const writeFirst = action(fs('const session = (await getServerSession(authOptions)) as AppSession | null;\n  await db.post.update({ where: { id }, data: {} });\n  revalidatePath(`/posts/${id}`);\n  if (!session) redirect("/login");'), NEXT);
      expect(titled(writeFirst, "caller check").map((f) => f.title)).toEqual(["Server Action `r` writes data before its caller check runs"]);
    });

    // 356-R2-1, 356-S2-1: a call of unknown polarity on the session (`isGuest(s)`, `isAllowed(s)`,
    // `String(s)`) proves nothing either way, so a read it decides gets main's answer for the shape:
    // silent for the stored-session denials (main credited the read call before the purge), reported
    // for the inline forms whose purge sits under the call (main did not read the call as a check).
    // `Boolean(s)` has a known polarity and the known wrong-direction shapes (`if (s) return`) report.
    it("gives a read decided by a predicate of unknown polarity main's answer (356-R2-1, 356-S2-1)", () => {
      const NEXT = `import { revalidateTag } from "next/cache";\nimport { redirect } from "next/navigation";`;
      const fs = (body: string) => `export async function r(tag: string) {\n  ${body}\n}`;
      const silent: Record<string, string> = {
        "a stored session denied when a guest predicate holds": 'const session = await auth();\n  if (isGuest(session)) redirect("/login");\n  revalidateTag(tag);',
        "a stored session denied when an anonymous predicate holds": "const session = await auth();\n  if (isAnonymous(session)) return;\n  revalidateTag(tag);",
        "a stored session denied unless an allowed predicate holds": "const session = await auth();\n  if (!isAllowed(session)) return;\n  revalidateTag(tag);",
        "a stored session with a predicate of the other direction": "const s = await getServerSession();\n  if (isAllowed(s)) return;\n  revalidateTag(tag);",
        "a predicate result bound and denied": "const session = await auth();\n  const ok = await isAllowed(session);\n  if (!ok) return;\n  revalidateTag(tag);",
        "a predicate result bound and denied after the purge": "const session = await auth();\n  const ok = await isAllowed(session);\n  revalidateTag(tag);\n  if (!ok) return;",
        "an inline predicate denial before the purge": 'if (isGuest(await getServerSession())) redirect("/login");\n  revalidateTag(tag);',
        "Boolean() on the inline read": "if (Boolean(await getServerSession())) revalidateTag(tag);",
        "the inline read itself in an && chain": "if (tag && (await getServerSession())) revalidateTag(tag);",
      };
      for (const [name, body] of Object.entries(silent)) expect.soft(titled(action(fs(body), NEXT), PURGE), name).toEqual([]);
      const reports: Record<string, string> = {
        "the purge under an inline guest predicate": "if (isGuest(await getServerSession())) revalidateTag(tag);",
        "the purge in the true arm of an inline predicate": "isGuest(await getServerSession()) ? revalidateTag(tag) : null;",
        "the purge after tag && an inline predicate": "if (tag && isGuest(await auth())) revalidateTag(tag);",
        "the purge under JSON.stringify of the read": "if (JSON.stringify(await getServerSession())) revalidateTag(tag);",
        "the purge under String() of the read": "if (String(await getServerSession())) revalidateTag(tag);",
        "the purge under a negated inline predicate": "if (!isAdmin(await getServerSession())) revalidateTag(tag);",
        "a stored session returning when present (known polarity)": "const s = await getServerSession();\n  if (s) return;\n  revalidateTag(tag);",
        "a stored session throwing only for a signed-in non-admin (known polarity)": 'const s = await getServerSession();\n  if (s && s.user.role !== "admin") throw new Error("Forbidden");\n  revalidateTag(tag);',
      };
      // GitLab #2281 (369-S1-3): none of these denies on the read anywhere, so none is told a check runs later.
      for (const [name, body] of Object.entries(reports)) {
        const hits = titled(action(fs(body), NEXT), PURGE);
        expect.soft(hits.length, name).toBe(1);
        expect.soft(hits[0]?.title ?? "", name).toMatch(PURGE_REPORT);
      }
    });

    // 356-S2-1: Clerk's `auth` re-exported through a scanned local module is still Clerk's.
    it("follows one re-export hop before taking a local auth() for NextAuth's (356-S2-1)", () => {
      const NEXT = `import { revalidateTag } from "next/cache";\nimport { redirect } from "next/navigation";`;
      const scan = (body: string, lib: [string, string]) =>
        run([src("app/actions.ts", `"use server";\n${NEXT}\nimport { auth } from "../lib/auth";\nexport async function r(tag: string) {\n  ${body}\n}\n`), src(lib[0], lib[1])]);
      const CLERK_REEXPORT: [string, string] = ["lib/auth.ts", `export { auth } from "@clerk/nextjs/server";\n`];
      const CLERK_IMPORT_EXPORT: [string, string] = ["lib/auth.ts", `import { auth } from "@clerk/nextjs/server";\nexport { auth };\n`];
      const NEXTAUTH: [string, string] = ["lib/auth.ts", `import NextAuth from "next-auth";\nexport const { auth, handlers } = NextAuth({ providers: [] });\n`];
      expect.soft(titled(scan("if (tag && (await auth())) revalidateTag(tag);", CLERK_REEXPORT), PURGE).length, "Clerk re-export, object truthiness").toBe(1);
      expect.soft(titled(scan("if (tag && (await auth())) revalidateTag(tag);", CLERK_IMPORT_EXPORT), PURGE).length, "Clerk imported then exported, object truthiness").toBe(1);
      expect.soft(titled(scan('const x = await auth();\n  if (!x) redirect("/x");\n  revalidateTag(tag);', CLERK_REEXPORT), PURGE).length, "Clerk re-export, bound object denied").toBe(1);
      expect.soft(titled(scan("if (tag && (await auth()).userId) revalidateTag(tag);", CLERK_REEXPORT), PURGE), "Clerk re-export, userId").toEqual([]);
      expect.soft(titled(scan("if (tag && (await auth())) revalidateTag(tag);", NEXTAUTH), PURGE), "NextAuth v5 through a local module").toEqual([]);
    });

    // 356-S3-1: a local `auth` is NextAuth's (its object proves a caller) only when its module imports
    // next-auth; a module that imports `@clerk/*`, directly, through an alias, a wrapper or one more
    // re-export hop, is Clerk's; anything else is of unknown kind, whose object proves nothing but whose
    // members do.
    it("credits a local auth() object only when its module imports next-auth (356-S3-1)", () => {
      const NEXT = `import { revalidateTag } from "next/cache";\nimport { redirect } from "next/navigation";`;
      const scan = (body: string, ...libs: [string, string][]) =>
        run([src("app/actions.ts", `"use server";\n${NEXT}\nimport { auth } from "../lib/auth";\nexport async function r(tag: string) {\n  ${body}\n}\n`), ...libs.map(([p, t]) => src(p, t))]);
      const INLINE = "if (tag && (await auth())) revalidateTag(tag);";
      const reports: Record<string, [string, string][]> = {
        "a Clerk alias exported as a const": [["lib/auth.ts", `import { auth as clerkAuth } from "@clerk/nextjs/server";\nexport const auth = clerkAuth;\n`]],
        "a Clerk wrapper function": [["lib/auth.ts", `import { auth as a } from "@clerk/nextjs/server";\nexport async function auth() { return a(); }\n`]],
        "a Clerk re-export two hops away": [["lib/auth.ts", `export { auth } from "./clerk2";\n`], ["lib/clerk2.ts", `export { auth } from "@clerk/nextjs/server";\n`]],
        "a Clerk export * two hops away": [["lib/auth.ts", `export * from "./clerk2";\n`], ["lib/clerk2.ts", `export * from "@clerk/nextjs/server";\n`]],
        "a same-named local function in a module importing neither": [["lib/auth.ts", `export async function auth() { return { userId: null as string | null }; }\n`]],
        "a module outside the scan": [],
        "a NextAuth module three hops away (beyond the barrel hop)": [["lib/auth.ts", `export { auth } from "./a2";\n`], ["lib/a2.ts", `export { auth } from "./a3";\n`], ["lib/a3.ts", `import NextAuth from "next-auth";\nexport const { auth } = NextAuth({ providers: [] });\n`]],
      };
      for (const [name, libs] of Object.entries(reports)) expect.soft(titled(scan(INLINE, ...libs), PURGE).length, name).toBe(1);
      const silent: Record<string, [string, [string, string][]]> = {
        "a NextAuth module": [INLINE, [["lib/auth.ts", `import NextAuth from "next-auth";\nexport const { auth } = NextAuth({ providers: [] });\n`]]],
        "a NextAuth module one re-export hop away": [INLINE, [["lib/auth.ts", `export { auth } from "./next";\n`], ["lib/next.ts", `import NextAuth from "next-auth";\nexport const { auth } = NextAuth({ providers: [] });\n`]]],
        "an @auth/* entry point": [INLINE, [["lib/auth.ts", `import { Auth } from "@auth/core";\nexport async function auth() { return null; }\n`]]],
        "Clerk's userId through a wrapper": ["if (tag && (await auth()).userId) revalidateTag(tag);", [["lib/auth.ts", `import { auth as a } from "@clerk/nextjs/server";\nexport async function auth() { return a(); }\n`]]],
        "a member of an unknown-kind object": ["if (tag && (await auth())?.user) revalidateTag(tag);", [["lib/auth.ts", `export async function auth() { return { user: null as string | null }; }\n`]]],
      };
      for (const [name, [body, libs]] of Object.entries(silent)) expect.soft(titled(scan(body, ...libs), PURGE), name).toEqual([]);
      // The stored denial on the object keeps main's answer for a reader of unknown kind (silent); for a
      // known Clerk reader it reports, the object being truthy for a signed-out caller.
      // The same rule for an `auth` the action's own file declares: what it is bound to decides.
      const own = (imports: string, decl: string, body = INLINE) => run([src("app/actions.ts", `"use server";\n${NEXT}\n${imports}\n${decl}\nexport async function r(tag: string) {\n  ${body}\n}\n`)]);
      const CLERK_AS = `import { auth as clerkAuth } from "@clerk/nextjs/server";`;
      const ownReports: Record<string, [string, string]> = {
        "a same-file wrapper function of Clerk": [CLERK_AS, "async function auth() { return clerkAuth(); }"],
        "a same-file wrapper arrow of Clerk": [CLERK_AS, "const auth = async () => clerkAuth();"],
        "a same-file const alias of Clerk": [CLERK_AS, "const auth = clerkAuth;"],
        "a same-file re-binding of an imported Clerk name": [`import * as clerk from "@clerk/nextjs/server";`, "const auth = clerk.auth;"],
        "a same-file wrapper of no auth library": [`import { db } from "../lib/db";`, "async function auth() { return db.session.findFirst(); }"],
        "a same-file wrapper of both libraries": [`${CLERK_AS}\nimport { getServerSession } from "next-auth";`, "async function auth() { return (await getServerSession()) ?? clerkAuth(); }"],
      };
      for (const [name, [imports, decl]] of Object.entries(ownReports)) expect.soft(titled(own(imports, decl), PURGE).length, name).toBe(1);
      const ownSilent: Record<string, [string, string, string?]> = {
        "a same-file wrapper of next-auth": [`import { getServerSession } from "next-auth";`, "async function auth() { return getServerSession(); }"],
        "a same-file destructured NextAuth(...)": [`import NextAuth from "next-auth";`, "const { auth } = NextAuth({ providers: [] });"],
        "a same-file NextAuth wrapper beside a db import": [`import { getServerSession } from "next-auth";\nimport { db } from "../lib/db";`, "async function auth() { await db.log.create({ data: {} }); return getServerSession(); }"],
        "a same-file Clerk wrapper read through userId": [CLERK_AS, "async function auth() { return clerkAuth(); }", "if (tag && (await auth()).userId) revalidateTag(tag);"],
      };
      for (const [name, [imports, decl, body]] of Object.entries(ownSilent)) expect.soft(titled(own(imports, decl, body), PURGE), name).toEqual([]);
      // The kind, not just the verdict: a stored denial on the object reports for Clerk's (truthy when
      // signed out) and keeps main's silence for an unknown kind.
      const OWN_STORED = 'const s = await auth();\n  if (!s) redirect("/login");\n  revalidateTag(tag);';
      expect.soft(titled(own(CLERK_AS, "async function auth() { return clerkAuth(); }", OWN_STORED), PURGE).length, "a stored denial on a same-file Clerk wrapper").toBe(1);
      expect.soft(titled(own(`import * as clerk from "@clerk/nextjs/server";`, "const auth = clerk.auth;", OWN_STORED), PURGE).length, "a stored denial on a same-file re-bound Clerk namespace name").toBe(1);
      expect.soft(titled(own(`import { db } from "../lib/db";`, "async function auth() { return db.session.findFirst(); }", OWN_STORED), PURGE), "a stored denial on a same-file wrapper of no auth library").toEqual([]);
      const STORED = 'const s = await auth();\n  if (!s) redirect("/login");\n  revalidateTag(tag);';
      expect.soft(titled(scan(STORED), PURGE), "a stored denial on an unknown-kind object").toEqual([]);
      expect.soft(titled(scan(STORED, ["lib/auth.ts", `import { auth as a } from "@clerk/nextjs/server";\nexport async function auth() { return a(); }\n`]), PURGE).length, "a stored denial on a Clerk object").toBe(1);
    });

    // 356-S3-1 round 6: NextAuth's reading (the result is null for an anonymous caller, so the object
    // itself proves one) is the exception, taken only on positive identification. Every way an action
    // reaches an `auth` reader, crossed with the library behind it: the object's truthiness reports
    // unless the callee resolves to a NextAuth binding, and a member read (`?.userId`) stays silent
    // for every row, so the rule is not a blanket report.
    it("takes an auth() object for NextAuth's only when the callee is positively identified, on every access path (356-S3-1)", () => {
      const NEXT = `import { revalidateTag } from "next/cache";`;
      const LIBRARY: Record<string, string> = {
        Clerk: `import { auth as lib } from "@clerk/nextjs/server";`,
        NextAuth: `import NextAuth from "next-auth";\nconst { auth: lib } = NextAuth({ providers: [] });`,
        both: `import { auth as c } from "@clerk/nextjs/server";\nimport NextAuth from "next-auth";\nconst { auth: n } = NextAuth({ providers: [] });\nconst lib = process.env.CLERK ? c : n;`,
        neither: `const lib = async () => ({ userId: null as string | null });`,
      };
      const EXPORTS = `export const auth = lib;\nexport const getAuth = lib;\nexport default lib;\nexport const makeAuth = () => lib;\nexport const authSvc = { auth: lib };\nexport class AuthSvc {\n  static auth() { return lib(); }\n  auth() { return lib(); }\n}\n`;
      interface Path { head?: string; top?: string; prefix?: string; params?: string; call: string; resolves: boolean; barrel?: [string, string][] }
      const M = "../lib/authlib";
      const PATHS: Record<string, Path> = {
        "an imported identifier": { head: `import { auth } from "${M}";`, call: "auth()", resolves: true },
        "an imported getAuth": { head: `import { getAuth } from "${M}";`, call: "getAuth()", resolves: true },
        "an import alias": { head: `import { auth as appAuth } from "${M}";`, call: "appAuth()", resolves: true },
        "a namespace member": { head: `import * as A from "${M}";`, call: "A.auth()", resolves: true },
        "a default import": { head: `import appAuth from "${M}";`, call: "appAuth()", resolves: true },
        "an object property": { head: `import { authSvc } from "${M}";`, call: "authSvc.auth()", resolves: true },
        "a class static method": { head: `import { AuthSvc } from "${M}";`, call: "AuthSvc.auth()", resolves: true },
        "a class instance method": { head: `import { AuthSvc } from "${M}";`, top: "const svc = new AuthSvc();", call: "svc.auth()", resolves: true },
        "destructured from an object": { head: `import { authSvc } from "${M}";`, top: "const { auth } = authSvc;", call: "auth()", resolves: true },
        "declared at file top": { head: `import { auth as imported } from "${M}";`, top: "async function auth() { return imported(); }", call: "auth()", resolves: true },
        "declared inside the action": { head: `import { auth as imported } from "${M}";`, prefix: "const auth = imported;", call: "auth()", resolves: true },
        "returned from an imported factory": { head: `import { makeAuth } from "${M}";`, top: "const auth = makeAuth();", call: "auth()", resolves: true },
        "re-exported through a barrel": { head: `import { auth } from "../lib";`, barrel: [["lib/index.ts", `export * from "./authlib";\n`]], call: "auth()", resolves: true },
        "require": { prefix: `const { auth } = require("${M}");`, call: "auth()", resolves: true },
        "a dynamic import": { prefix: `const { auth } = await import("${M}");`, call: "auth()", resolves: true },
        // Not identified, whatever the library: each reads as unknown.
        "passed as a parameter": { params: ", auth: () => Promise<unknown>", call: "auth()", resolves: false },
        "returned from a same-file factory": { head: `import { auth as imported } from "${M}";`, top: "function makeAuth() { return imported; }\nconst auth = makeAuth();", call: "auth()", resolves: false },
        "re-exported through two barrels": { head: `import { auth } from "../lib/outer";`, barrel: [["lib/outer.ts", `export * from "./index";\n`], ["lib/index.ts", `export * from "./authlib";\n`]], call: "auth()", resolves: false },
        "declared nowhere": { call: "auth()", resolves: false },
        "a member of an undeclared object": { call: "globalThis.auth()", resolves: false },
      };
      const scan = (p: Path, library: string, cond: string) =>
        run([
          src("app/actions.ts", `"use server";\n${NEXT}\n${p.head ?? ""}\n${p.top ?? ""}\nexport async function r(tag: string${p.params ?? ""}) {\n  ${p.prefix ?? ""}\n  if (tag && ${cond.replace("CALL", p.call)}) revalidateTag(tag);\n}\n`),
          src("lib/authlib.ts", `${LIBRARY[library]}\n${EXPORTS}`),
          ...(p.barrel ?? []).map(([path, text]) => src(path, text)),
        ]);
      let rows = 0;
      for (const [path, p] of Object.entries(PATHS)) {
        for (const library of Object.keys(LIBRARY)) {
          const positive = p.resolves && library === "NextAuth";
          expect.soft(titled(scan(p, library, "(await CALL)"), PURGE).length, `${path} x ${library}: the object`).toBe(positive ? 0 : 1);
          expect.soft(titled(scan(p, library, "(await CALL)?.userId"), PURGE), `${path} x ${library}: a member`).toEqual([]);
          rows += 2;
        }
      }
      expect(rows).toBe(Object.keys(PATHS).length * 4 * 2);
    });

    // 356-S1-1: values an anonymous caller can also produce are not proof of a caller. A comparison
    // counts only against a literal, and an envelope reader's result (supabase-js `getUser()` /
    // `getSession()`, Clerk's `auth()`: objects even when signed out, per their documented APIs, not run
    // live) proves a caller only through `data.user` / `data.session` / `userId`.
    it("takes neither a comparison with a client value nor an envelope reader's object as proof of a caller (356-S1-1)", () => {
      const NEXT = `import { revalidateTag, revalidatePath, updateTag } from "next/cache";\nimport { redirect } from "next/navigation";`;
      const CLERK = `${NEXT}\nimport { auth } from "@clerk/nextjs/server";`;
      const NEXTAUTH = `${NEXT}\nimport { auth } from "../auth";`;
      const fs = (body: string) => `export async function r(tag: string, ownerId: string) {\n  ${body}\n}`;
      const pairs: [string, string, string, string][] = [
        // [name, head, unsafe body (must report), benign twin (must stay silent)]
        ["an inline comparison with a client value", NEXT, "if ((await getServerSession())?.user?.id === ownerId) revalidateTag(tag);", 'if ((await getServerSession())?.user?.id === "u_1") revalidateTag(tag);'],
        ["a loose comparison with a client value", NEXTAUTH, "if ((await auth())?.user?.id == ownerId) revalidateTag(tag);", 'if ((await auth())?.user?.id == "u_1") revalidateTag(tag);'],
        ["a comparison with a client value inside an && chain", NEXTAUTH, "if (tag && (await auth())?.user?.id === ownerId) revalidateTag(tag);", "if (tag && (await auth()) && (await auth())?.user?.id === ownerId) revalidateTag(tag);"],
        ["a comparison with a client value as a ?: condition", NEXTAUTH, "(await auth())?.user?.id === ownerId ? revalidateTag(tag) : null;", "(await auth())?.user?.role === \"admin\" ? revalidateTag(tag) : null;"],
        ["a bound session compared with a client value", NEXT, "const s = await getServerSession();\n  if (s?.user?.id === ownerId) revalidateTag(tag);", "const s = await getServerSession();\n  if (s && s.user.id === ownerId) revalidateTag(tag);"],
        ["the supabase envelope in an && chain", NEXT, "if (tag && (await supabase.auth.getUser())) revalidateTag(tag);", "if (tag && (await supabase.auth.getUser()).data.user) revalidateTag(tag);"],
        ["the supabase envelope's data, first operand", NEXT, "if ((await supabase.auth.getUser()).data) revalidateTag(tag);", "if ((await supabase.auth.getUser()).data.user) revalidateTag(tag);"],
        ["the supabase envelope, first operand", NEXT, "if (await supabase.auth.getUser()) revalidateTag(tag);", "if ((await supabase.auth.getUser()).data?.user?.id) revalidateTag(tag);"],
        ["a destructured supabase data, truthiness", NEXT, "const { data } = await supabase.auth.getSession();\n  if (data) revalidateTag(tag);", "const { data } = await supabase.auth.getSession();\n  if (data.session) revalidateTag(tag);"],
        ["a supabase response read, no denial", NEXT, "const res = await supabase.auth.getUser();\n  const u = res.data.user;\n  revalidateTag(tag);", "const res = await supabase.auth.getUser();\n  if (!res.data.user) return;\n  revalidateTag(tag);"],
        ["a supabase user denied after the purge", NEXT, 'const { data } = await supabase.auth.getUser();\n  const user = data.user;\n  revalidateTag(tag);\n  if (!user) redirect("/login");', 'const { data } = await supabase.auth.getUser();\n  if (!data.user) redirect("/login");\n  revalidateTag(tag);'],
        ["a supabase user read optionally in the purge target", NEXT, "const { data } = await supabase.auth.getUser();\n  revalidateTag(`${data.user?.id}-${tag}`);", "const { data } = await supabase.auth.getUser();\n  revalidateTag(`${data.user.id}-${tag}`);"],
        ["Clerk's auth() object in an && chain", CLERK, "if (tag && (await auth())) revalidateTag(tag);", "if (tag && (await auth()).userId) revalidateTag(tag);"],
        ["Clerk's userId denied after the purge", CLERK, 'const a = await auth();\n  const uid = a.userId;\n  revalidateTag(tag);\n  if (!uid) redirect("/login");', 'const { userId } = await auth();\n  if (!userId) redirect("/login");\n  revalidateTag(tag);'],
        ["Clerk's userId in the purge target", CLERK, "const a = await auth();\n  revalidateTag(`${a.userId}-${tag}`);", 'const a = await auth();\n  if (!a.userId) return;\n  revalidateTag(`${a.userId}-${tag}`);'],
      ];
      const scan = (body: string, head: string) => run([src("app/actions.ts", `"use server";\n${head}\n${body}\n`), NEXTAUTH_MODULE]);
      // GitLab #2281 (369-S1-3): only the rows with a denial after the purge are told a check runs later;
      // the rest deny on the read nowhere.
      const DENIED_LATER = new Set(["a supabase user denied after the purge", "Clerk's userId denied after the purge"]);
      for (const [name, head, unsafe, twin] of pairs) {
        const hits = titled(scan(fs(unsafe), head), PURGE);
        expect.soft(hits.length, name).toBe(1);
        expect.soft(hits[0]?.title ?? "", name).toMatch(DENIED_LATER.has(name) ? LATE : PURGE_REPORT);
        expect.soft(titled(scan(fs(twin), head), PURGE), `${name} (twin)`).toEqual([]);
      }
      // NextAuth v5's auth() returns null when signed out: there the object IS the proof, once the module
      // it comes from is seen to import next-auth (356-S3-1).
      expect(titled(scan(fs("if (tag && (await auth())) revalidateTag(tag);"), NEXTAUTH), PURGE)).toEqual([]);
    });

    // 356-S1-2: a denial counts only with the right polarity, and only when its branch stops on every
    // path. Each pair is the reviewer's row (an anonymous caller reaches the purge: must report) and its
    // nearest benign twin (must stay silent).
    it("credits a denial only when an absent caller takes the stopping branch, and that branch always stops (356-S1-2)", () => {
      const fs = (body: string) => `export async function r(tag: string, ownerId: string) {\n  const s = await getServerSession();\n  ${body}\n}`;
      const pairs: [string, string, string][] = [
        ["return on the signed-in branch", "if (s) return;\n  revalidateTag(tag);", "if (!s) return;\n  revalidateTag(tag);"],
        ["return when admin, anonymous falls through", 'if (s?.user?.role === "admin") { return; }\n  revalidateTag(tag);', 'if (s?.user?.role !== "admin") { return; }\n  revalidateTag(tag);'],
        ["throw only for a signed-in non-admin", 'if (s && s.user.role !== "admin") throw new Error("Forbidden");\n  revalidateTag(tag);', 'if (!s || s.user.role !== "admin") throw new Error("Forbidden");\n  revalidateTag(tag);'],
        ["throw when the id differs from a client value", 'if (s?.user?.id !== ownerId) throw new Error("no");\n  revalidateTag(tag);', 'if (!s || s.user.id !== ownerId) throw new Error("no");\n  revalidateTag(tag);'],
        ["?: that redirects the signed-in caller", 'const r = s ? redirect("/home") : null;\n  revalidateTag(tag);', 'const r = s ? null : redirect("/login");\n  revalidateTag(tag);'],
        ["&& redirect", 's && redirect("/home");\n  revalidateTag(tag);', 's || redirect("/login");\n  revalidateTag(tag);'],
        ["a redirect swallowed by its own try", 'if (!s) { try { redirect("/login"); } catch {} }\n  revalidateTag(tag);', 'if (!s) { try { log(); } finally { redirect("/login"); } }\n  revalidateTag(tag);'],
        ["a stop under a further condition", 'if (!s) { if (ownerId === "x") throw new Error("no"); }\n  revalidateTag(tag);', 'if (!s) { if (ownerId === "x") throw new Error("a"); else throw new Error("b"); }\n  revalidateTag(tag);'],
        ["a stop in the else of !s", 'if (!s) { console.log("anon"); } else { return; }\n  revalidateTag(tag);', 'if (s) { load(); } else { return; }\n  revalidateTag(tag);'],
        ["the purge after || on a present test", "s != undefined || revalidateTag(tag);", "s == undefined || revalidateTag(tag);"],
        ["the purge in the else of a presence test", "if (s) { load(); } else { revalidateTag(tag); }", "if (!s) { load(); } else { revalidateTag(tag); }"],
      ];
      // GitLab #2281 (369-S1-3): no unsafe row stops an absent caller anywhere (a wrong-way test, or a stop
      // that can be skipped), so each is told nothing denies one rather than that a check runs later.
      for (const [name, unsafe, twin] of pairs) {
        const hits = titled(action(fs(unsafe)), PURGE);
        expect.soft(hits.length, name).toBe(1);
        expect.soft(hits[0]?.title ?? "", name).toMatch(PURGE_REPORT);
        expect.soft(titled(action(fs(twin)), PURGE), `${name} (twin)`).toEqual([]);
      }
    });
  });
});

// GitLab #2201 (inverts the #1964 criterion-1 pin): the data-write authorization check counts a check
// only where it runs before each of the action's writes on every path, by the #1964 rule.
describe("the caller check must run before the action's write (GitLab #2201)", () => {
  const LATE_WRITE = "writes data before its caller check runs";
  const write = (body: string) => run([src("app/actions.ts", `"use server";\n${body}\n`)]);
  const authz = (findings: Finding[]) => findings.filter((f) => f.taxonomy === AUTHZ && !f.title.includes(PURGE));
  const DEL = `await db.from("posts").delete().eq("id", id);`;

  it("reports a write followed by the auth call, High, saying the check runs after the write (the #1964 pin, inverted)", () => {
    const hits = authz(write(`export async function w(id: string) {\n  ${DEL}\n  await requireUser();\n}`));
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ severity: "High", location: "app/actions.ts:3" });
    expect(hits[0]?.title).toContain(LATE_WRITE);
    expect(hits[0]?.evidence).toContain("The check runs after the write: `requireUser` is called after `delete`");
  });

  it("reports a check that does not run before the write on every path", () => {
    const shapes: Record<string, string> = {
      "an if branch": `export async function a(id: string, admin: boolean) {\n  if (admin) await requireUser();\n  ${DEL}\n}`,
      "a try whose catch swallows the denial": `export async function c(id: string) {\n  try { await requireUser(); } catch (e) { console.warn(e); }\n  ${DEL}\n}`,
      "a helper that can deny, called after": `export async function d(id: string) {\n  ${DEL}\n  await assertCaller();\n}\nasync function assertCaller() { const u = await getCurrentUser(); if (!u) throw new Error("no"); }`,
      "the else of the check": `export async function e(id: string) {\n  if (await getServerSession()) { load(); } else { ${DEL} }\n}`,
      "a Prisma write first": `export async function f(id: string) {\n  await prisma.post.delete({ where: { id } });\n  await requireUser();\n}`,
      "a write after ||": `export async function g(id: string) {\n  (await getServerSession()) || db.from("posts").delete().eq("id", id);\n}`,
      "an && chain as its own statement": `export async function h(id: string, force: boolean) {\n  force && (await requireUser());\n  ${DEL}\n}`,
      // Every write is held to the rule, not only the first in source order.
      "a later write in the branch the check does not cover": `export async function i(id: string, x: boolean) {\n  if (x) {\n    await requireUser();\n    ${DEL}\n  } else {\n    await db.from("posts").insert({ id });\n  }\n}`,
      "a second write before a late check": `export async function j(id: string) {\n  await db.from("audit").insert({ id });\n  ${DEL}\n  await requireUser();\n}`,
    };
    for (const [name, body] of Object.entries(shapes)) {
      const hits = authz(write(body));
      expect.soft(hits.length, name).toBe(1);
      expect.soft(hits[0]?.title ?? "", name).toMatch(denying(body) ? LATE_WRITE : WRITE_REPORT);
    }
    expect(authz(write(shapes["an if branch"]!))[0]?.evidence).toContain("`requireUser` sits in a branch, loop, catch clause or short-circuit that does not run before this write (`delete`)");
  });

  it("reports the same shape for a Remix route action and a TanStack server function", () => {
    const remix = detectAppRouterFindings([src("app/routes/posts.tsx", `export async function action({ request }: { request: Request }) {\n  await db.from("posts").delete().eq("id", "1");\n  await requireUser(request);\n  return null;\n}\n`)], "remix");
    expect(remix.filter((f) => f.taxonomy === "M1 — route action missing authorization check" && f.title.includes(LATE_WRITE))).toHaveLength(1);
    const tanstack = detectAppRouterFindings(
      [src("src/server/posts.ts", `import { createServerFn } from "@tanstack/react-start";\nexport const removePost = createServerFn({ method: "POST" }).handler(async ({ data }) => {\n  await db.from("posts").delete().eq("id", data.id);\n  await requireUser();\n});\n`)],
      "tanstack-start",
    );
    expect(tanstack.filter((f) => f.taxonomy === "M1 — server function missing authorization check" && f.title.includes(LATE_WRITE))).toHaveLength(1);
  });

  // #2201 criterion 2, "the purge-style branch shapes of #1964 in reverse": every #1964 ordering shape
  // with its purge replaced by a write, held to the same verdict.
  const writeVersion = (body: string) => body.replace(/revalidate(?:Tag|Path)\(([^()]*)\)/g, 'db.from("posts").delete().eq("id", $1)');
  // 356-R1-1: three shapes differ from the purge check on purpose. A check in a callback handed to an
  // unknown call may or may not have run before the write, so the write check keeps main's silence;
  // a write in a `.then` callback of the check runs only after the check resolved.
  const WRITE_SILENT = new Set(["a callback", "an expression-bodied callback", "a purge in a .then callback of the check"]);
  it("holds the write to every #1964 ordering shape, with the purge replaced by a write", () => {
    const all: Record<string, string> = { ...ORDER_BRANCH_REPORTS, ...ORDER_SAME_STATEMENT_REPORTS };
    for (const name of WRITE_SILENT) expect.soft(authz(write(writeVersion(all[name]!))), name).toEqual([]);
    for (const table of [ORDER_BRANCH_REPORTS, ORDER_SAME_STATEMENT_REPORTS]) {
      for (const [name, body] of Object.entries(table).filter(([n]) => !WRITE_SILENT.has(n))) {
        const hits = authz(write(writeVersion(body)));
        expect.soft(hits.length, name).toBe(1);
        expect.soft(hits[0]?.title ?? "", name).toMatch(denying(body) ? LATE_WRITE : WRITE_REPORT);
      }
    }
    for (const table of [ORDER_DOMINATES_SAFE, ORDER_SAME_STATEMENT_SAFE]) {
      for (const [name, body] of Object.entries(table)) expect.soft(authz(write(writeVersion(body))), name).toEqual([]);
    }
  });

  // Before #2201 the purge check skipped every action that writes, because the write check owned
  // it. With an in-body check that is true only when the write itself runs before the check.
  it("leaves the purge to the purge check when the check guards the write, and draws one finding when it guards neither", () => {
    const purgeAndWrite = (body: string) => run([src("app/actions.ts", `"use server";\nimport { revalidateTag } from "next/cache";\nexport async function pw(tag: string, id: string) {\n  ${body}\n}\n`)]);
    const guardedWrite = purgeAndWrite(`revalidateTag(tag);\n  await requireUser();\n  ${DEL}`);
    expect(titled(guardedWrite, "before its caller check runs").map((f) => f.title)).toEqual(["Server Action `pw` purges a cache tag the client supplies before its caller check runs"]);
    const neither = purgeAndWrite(`${DEL}\n  revalidateTag(tag);\n  await requireUser();`);
    expect(titled(neither, "before its caller check runs").map((f) => f.title)).toEqual(["Server Action `pw` writes data before its caller check runs"]);
    expect(titled(purgeAndWrite(`await requireUser();\n  ${DEL}\n  revalidateTag(tag);`), "caller check")).toEqual([]);
  });

  it("stays silent when the check runs first on every path", () => {
    const S = "(await getServerSession())";
    const safe: Record<string, string> = {
      "the auth call first": `export async function a(id: string) {\n  await requireUser();\n  ${DEL}\n}`,
      "a denying helper called first": `export async function b(id: string) {\n  await assertCaller();\n  ${DEL}\n}\nasync function assertCaller() { const u = await getCurrentUser(); if (!u) throw new Error("no"); }`,
      "a try whose catch returns": `export async function c(id: string) {\n  try { await requireUser(); } catch { return; }\n  ${DEL}\n}`,
      "a try whose catch throws": `export async function d(id: string) {\n  try { await requireUser(); } catch (e) { throw new Error("unauthorized"); }\n  ${DEL}\n}`,
      "the write in the then-branch of the check": `export async function e(id: string) {\n  if (${S}) { ${DEL} }\n}`,
      "the write on the right of check &&": `export async function f(id: string) {\n  ${S} && db.from("posts").delete().eq("id", id);\n}`,
      "the write in the true arm": `export async function g(id: string) {\n  ${S} ? db.from("posts").delete().eq("id", id) : null;\n}`,
      "a nested if in the then-branch": `export async function h(id: string, force: boolean) {\n  if (${S}) { if (force) { ${DEL} } }\n}`,
      "a callback in the then-branch": `export async function i(ids: string[]) {\n  if (${S}) { await Promise.all(ids.map((id) => db.from("posts").delete().eq("id", id))); }\n}`,
      "a while loop whose condition is the check": `export async function j(id: string) {\n  while (${S}) { ${DEL} break; }\n}`,
      "the check as a later && operand (GitLab #2212)": `export async function k(id: string) {\n  id && ${S} && db.from("posts").delete().eq("id", id);\n}`,
      "the write in a transaction callback after the check": `export async function l(id: string) {\n  await requireUser();\n  await db.transaction(async (tx) => { await tx.from("posts").delete().eq("id", id); });\n}`,
      "the write in a local helper declared before the check and called after": `export async function m(id: string) {\n  const drop = () => db.from("posts").delete().eq("id", id);\n  await requireUser();\n  await drop();\n}`,
      "a built-in collection delete before the check": `export async function n(id: string) {\n  const seen = new Map<string, number>();\n  seen.delete(id);\n  await requireUser();\n  ${DEL}\n}`,
      "two writes, both after the check": `export async function o(id: string) {\n  await requireUser();\n  await db.from("audit").insert({ id });\n  ${DEL}\n}`,
      "a write in each branch, each after its own check": `export async function p(id: string, x: boolean) {\n  if (x) {\n    await requireUser();\n    ${DEL}\n  } else {\n    await requireUser();\n    await db.from("posts").insert({ id });\n  }\n}`,
    };
    for (const [name, body] of Object.entries(safe)) expect.soft(authz(write(body)), name).toEqual([]);
  });

  // 356-R1-1: a check counts by when it RUNS, not where its call sits. Each silent row beside the
  // nearest unsafe sibling, which must still report.
  it("places a check by when it runs: wrapper callbacks, the write's own arguments and chain, both arms, a local closure (356-R1-1)", () => {
    const withAuth = `async function withAuth(fn: (u: { id: string }) => Promise<unknown>) { const u = await getCurrentUser(); if (!u) throw new Error("no"); return fn(u); }`;
    const action = (body: string, extra = "") => `export async function a(id: string, x: boolean) {\n  ${body}\n}\n${extra}`;
    const silent: Record<string, string> = {
      "a write in a callback handed to an auth wrapper": action(`return withAuth(async (user) => { await db.post.delete({ where: { id, authorId: user.id } }); });`, withAuth),
      "a write in a .then callback of the check": action(`await requireUser().then((u) => db.post.delete({ where: { id, authorId: u.id } }));`),
      "the check inside the write's arguments": action(`await db.post.update({ where: { id }, data: { editorId: (await requireUser()).id } });`),
      "the check later in the write's builder chain": action(`await db.from("posts").update({ title: "x" }).eq("user_id", (await requireUser()).id);`),
      "a builder bound before the check and awaited after it": action(`const q = db.from("posts").delete().eq("id", id);\n  await requireUser();\n  await q;`),
      "a check on both arms of an if/else": action(`if (x) { await requireAdmin(); } else { await requireUser(); }\n  ${'await db.post.delete({ where: { id } });'}`),
      "a check on both arms of a ?:": action(`const u = x ? await requireAdmin() : await requireUser();\n  await db.post.delete({ where: { id, authorId: u.id } });`),
      "both arms with AUTH_PATTERN checks": action(`if (x) { await requireSession(); } else { await requireUser(); }\n  await db.post.delete({ where: { id } });`),
      // A guard-shaped call the vocabulary does not know may be the real check: it guards what follows.
      "a guard-shaped call first, the known check in a branch": action(`await requireOrgAdmin(id);\n  if (x) await requireUser();\n  await db.post.delete({ where: { id } });`),
      "a check in every arm of an else-if chain": action(`if (x) { await requireAdmin(); } else if (id) { await requireUser(); } else { await requireSession(); }\n  await db.post.delete({ where: { id } });`),
      "a local closure that does the check, awaited first": action(`const ensure = async () => { await requireUser(); };\n  await ensure();\n  await db.post.delete({ where: { id } });`),
      "a session read after the write for a log line, the real gate in a package": action(`await requireOrgAccess(id);\n  await db.post.update({ where: { id }, data: {} });\n  const u = await getCurrentUser();\n  return { by: u?.name };`),
    };
    for (const [name, text] of Object.entries(silent)) {
      const hits = authz(write(`import { requireOrgAccess } from "@acme/authz";\n${text}`));
      expect.soft(hits, name).toEqual([]);
    }
    const unsafe: Record<string, string> = {
      "a write before the auth wrapper is called": action(`await db.post.delete({ where: { id } });\n  return withAuth(async () => null);`, withAuth),
      "a write in a callback handed to a call that is not a check": action(`await withRetry(async () => { await db.post.delete({ where: { id } }); });\n  await requireUser();`),
      "a write inside the check's arguments": action(`await requireUser(await db.post.delete({ where: { id } }));`),
      "a builder given .then before the check": action(`const p = db.from("posts").delete().eq("id", id).then(() => 1);\n  await requireUser();\n  await p;`),
      "a builder awaited before the check": action(`const q = db.from("posts").delete().eq("id", id);\n  await q;\n  await requireUser();`),
      "a check on one arm only": action(`if (x) { await requireUser(); } else { load(); }\n  await db.post.delete({ where: { id } });`),
      "a check on one arm of a ?: only": action(`const u = x ? await requireUser() : null;\n  await db.post.delete({ where: { id } });`),
      "a local closure that does the check, called after the write": action(`const ensure = async () => { await requireUser(); };\n  await db.post.delete({ where: { id } });\n  await ensure();`),
      "a session read after the write with a denial on it": action(`await db.post.update({ where: { id }, data: {} });\n  const s = await auth();\n  if (!s) redirect("/login");`),
    };
    for (const [name, text] of Object.entries(unsafe)) {
      const hits = authz(write(text));
      expect.soft(hits.length, name).toBe(1);
      expect.soft(hits[0]?.title ?? "", name).toContain(LATE_WRITE);
    }
    // The evidence names what was measured.
    expect(authz(write(unsafe["a write inside the check's arguments"]!))[0]?.evidence).toContain("`delete` runs inside the arguments of `requireUser`");
    expect(authz(write(unsafe["a write before the auth wrapper is called"]!))[0]?.evidence).toContain("`withAuth` is called after `delete`");
  });

  // 356-R1-2: a write is a MUTATION_PATTERN call on a database-shaped receiver, not any `.delete()`.
  it("does not read a cookie, cache or HTTP-client delete before the check as a data write (356-R1-2)", () => {
    const real = `const user = await requireUser();\n  await db.member.update({ where: { id: user.id }, data: { orgId: id } });`;
    const notWrites: Record<string, string> = {
      "cookies().delete": `cookies().delete("org");\n  ${real}`,
      "(await cookies()).delete": `(await cookies()).delete("org");\n  ${real}`,
      "a cookie store bound from cookies()": `const cookieStore = await cookies();\n  cookieStore.delete("org");\n  ${real}`,
      "an imported LRU cache": `lru.delete(id);\n  ${real}`,
      "an HTTP client": `await api.delete(\`/orgs/\${id}\`);\n  ${real}`,
    };
    for (const [name, body] of Object.entries(notWrites)) expect.soft(authz(write(`import { cookies } from "next/headers";\nexport async function a(id: string) {\n  ${body}\n}`)), name).toEqual([]);
    // The unsafe neighbours: a database write under each receiver shape still reports.
    const writes: Record<string, string> = {
      "a cookie delete beside a real write before the check": `cookies().delete("org");\n  await db.member.delete({ where: { id } });\n  await requireUser();`,
      "a model under ctx.db": `await ctx.db.member.delete({ where: { id } });\n  await requireUser();`,
      "a client under a Prisma name": `await ctx.prisma.member.delete({ where: { id } });\n  await requireUser();`,
      "a repository": `await membersRepo.delete(id);\n  await requireUser();`,
      "a .from chain on any client": `await client.from("members").delete().eq("id", id);\n  await requireUser();`,
      "a transaction parameter": `await db.$transaction(async (t) => { await t.member.delete({ where: { id } }); });\n  await requireUser();`,
    };
    for (const [name, body] of Object.entries(writes)) expect.soft(authz(write(`import { cookies } from "next/headers";\nexport async function a(id: string, ctx: Ctx) {\n  ${body}\n}`)).length, name).toBe(1);
  });
});

// GitLab #2355 (operator decision 2026-12-26 on GitHub PR 324): an action whose only session read
// comes after its write is judged like one with no caller check.
describe("a session read made only after the write is no caller check (GitLab #2355)", () => {
  const NO_CHECK = "writes data with no caller check before it";
  const LATE = "writes data before its caller check runs";
  const UNDENIED = "writes data without denying a caller who has no session";
  const DEL = 'await db.from("posts").delete().eq("id", id);';
  const PLAIN = (body: string) => [src("app/actions.ts", `"use server";\nimport { sb } from "@/lib/sb";\nimport { requireOrgAccess, gate } from "@acme/authz";\nexport async function w(id: string) {\n  ${body}\n}\n`)];
  const SAFE = (body: string) => [
    src("lib/c.ts", 'import { createSafeActionClient } from "next-safe-action";\nexport const c = createSafeActionClient();\n'),
    src("app/actions.ts", `"use server";\nimport { c } from "@/lib/c";\nimport { sb } from "@/lib/sb";\nimport { requireOrgAccess, gate } from "@acme/authz";\nexport const w = c.inputSchema(S).action(async ({ parsedInput: { id } }) => {\n  ${body}\n});\n`),
  ];
  const titles = (files: SourceInput[]) => run(files).filter((f) => f.taxonomy === AUTHZ).map((f) => [f.severity, f.title.replace("Server Action `w` ", "")]);
  const line = (files: SourceInput[]) => run(files).filter((f) => f.taxonomy === AUTHZ).map((f) => f.location.split(":").at(-1));

  for (const [form, wrap] of [["a plain action", PLAIN], ["a next-safe-action callback", SAFE]] as const) {
    for (const call of ["getUser", "getClaims"] as const) {
      const v = call === "getUser" ? "user" : "claims";
      const READ = `const { data } = await sb.auth.${call}();`;
      it.each([
        ["logged", `${DEL}\n  ${READ}\n  console.log("by", data);`],
        ["handed to a logger outside the scan", `${DEL}\n  ${READ}\n  logger.info(data);`],
        ["returned", `${DEL}\n  ${READ}\n  return { by: data };`],
        ["ignored", `${DEL}\n  await sb.auth.${call}();`],
        ["returned by one field", `await db.from("posts").update({ a: 1 }).eq("id", id);\n  const res = await sb.auth.${call}();\n  return res.data?.${v}?.id;`],
      ])(`reports the write in ${form} whose later ${call} is %s`, (_name, body) => {
        expect(titles(wrap(body))).toEqual([["High", NO_CHECK]]);
      });

      it(`keeps the other answers in ${form} for ${call}`, () => {
        const deny = `if (!data?.${v}) throw new Error("no");`;
        expect.soft(titles(wrap(`${READ}\n  ${deny}\n  ${DEL}`)), "denied first").toEqual([]);
        expect.soft(titles(wrap(`${DEL}\n  ${READ}\n  ${deny}`)), "denied after the write").toEqual([["High", LATE]]);
        expect.soft(titles(wrap(`${READ}\n  console.log(data);\n  ${DEL}`)), "read first, not denied").toEqual([["High", UNDENIED]]);
        const audit = wrap(`${DEL}\n  ${READ}\n  await db.from("audit").insert({ actor: data?.${v}?.id });`);
        expect.soft(titles(audit), "a second write takes the value").toEqual([["High", UNDENIED]]);
        expect.soft(line(audit), "at the second write").toEqual([String(run(audit)[0] && audit.at(-1)!.text.split("\n").findIndex((l) => l.includes('"audit"')) + 1)]);
        const late = `${READ}\n  console.log(data);`;
        expect.soft(titles(wrap(`await requireOrgAccess(id);\n  ${DEL}\n  ${late}`)), "a guard outside the scan first").toEqual([]);
        expect.soft(titles(wrap(`await gate(requireUser);\n  ${DEL}\n  ${late}`)), "a known guard handed along").toEqual([]);
        expect.soft(titles(wrap(`const ensure = async () => { await requireUser(); };\n  await gate(ensure);\n  ${DEL}\n  ${late}`)), "a local guard handed along").toEqual([]);
      });
    }
  }

  // 324-S6-1, 324-R6-1: the same action with the read, the write or a helper that denies nobody written another
  // way. Main reports each with getClaims; a row is [name, body, title].
  const HELPERS = `
function checkFlags() { console.log("flags"); }
function checkDate(x: unknown) { return new Date(String(x)); }
async function checkStock(id: string) { return (await db.stock.findUnique({ where: { id } })) !== null; }
function ensureSlug(id: string) { return id.toLowerCase(); }
async function ensureOrg(id: string) { await requireOrgAccess(id); }
async function ensureRole(id: string) { if (!id) throw new Error("no"); }
`;
  const AFTER = 'import { after } from "next/server";\nimport { revalidateTag } from "next/cache";\n';
  const withHelpers = (files: SourceInput[]) => files.map((f) => (f.path === "app/actions.ts" ? { ...f, text: f.text.replace("import { sb }", `${AFTER}import { sb }`) + HELPERS } : f));
  const ANY_REPORT = /no caller check before it|without denying a caller who has no session|no visible auth check/;
  for (const [form, wrap] of [["a plain action", PLAIN], ["a next-safe-action callback", SAFE]] as const) {
    for (const call of ["getUser", "getClaims"] as const) {
      const v = call === "getUser" ? "user" : "claims";
      const C = `sb.auth.${call}()`;
      const LOG = `const { data } = await ${C};\n  console.log(data);`;
      const scan = (body: string) => titles(withHelpers(wrap(body)));
      const NONE = "mutates data with no visible auth check";
      it.each([
        ["chained with then, after the write", `${DEL}\n  await ${C}.then((r) => console.log(r.data));`, NO_CHECK],
        ["chained with then on a destructured result, not awaited", `${DEL}\n  ${C}.then(({ data }) => track(data));`, NO_CHECK],
        ["chained with then and bound", `${DEL}\n  const u = await ${C}.then((r) => r.data);\n  console.log(u);`, NO_CHECK],
        ["chained with then and returned", `${DEL}\n  return ${C}.then((r) => r.data);`, NO_CHECK],
        ["chained with catch", `${DEL}\n  const r = await ${C}.catch(() => null);\n  console.log(r);`, NO_CHECK],
        ["chained with then and catch", `${DEL}\n  await ${C}.then((r) => console.log(r.data)).catch(() => null);`, NO_CHECK],
        ["chained with then, before the write", `await ${C}.then((r) => console.log(r.data));\n  ${DEL}`, UNDENIED],
        ["chained with then, bound and logged, before the write", `const u = await ${C}.then((r) => r.data);\n  console.log(u);\n  ${DEL}`, UNDENIED],
        ["chained with catch, before the write", `const r = await ${C}.catch(() => null);\n  console.log(r);\n  ${DEL}`, UNDENIED],
        ["inside a chained insert's own arguments", `await db.from("posts").insert({ by: (await ${C}).data?.${v}?.id }).select().single();`, UNDENIED],
        ["in a function never called", `${DEL}\n  const who = async () => { const { data } = await ${C}; return data; };\n  return { ok: true };`, NONE],
        ["in a function called after the write", `${DEL}\n  const who = async () => { const { data } = await ${C}; return data; };\n  console.log(await who());`, NO_CHECK],
        ["in a function defined first and called after the write", `const who = async () => { const { data } = await ${C}; return data; };\n  ${DEL}\n  console.log(await who());`, NO_CHECK],
        ["in a function declaration called after the write", `${DEL}\n  console.log(await who());\n  async function who() { const { data } = await ${C}; return data; }`, NO_CHECK],
        ["in a logging function called before the write", `const who = async () => { ${LOG} };\n  await who();\n  ${DEL}`, UNDENIED],
        ["after a local function that writes is called", `const save = async () => { ${DEL} };\n  await save();\n  ${LOG}`, NO_CHECK],
        ["before a local function that writes is called", `const save = async () => { ${DEL} };\n  ${LOG}\n  await save();`, UNDENIED],
        ["after a function declaration that writes is called", `async function save() { ${DEL} }\n  await save();\n  ${LOG}`, NO_CHECK],
        ["beside a helper that only logs", `checkFlags();\n  ${DEL}\n  ${LOG}`, NO_CHECK],
        ["beside a helper that returns a date", `const d = checkDate(1);\n  ${DEL}\n  ${LOG}\n  console.log(d);`, NO_CHECK],
        ["beside a helper that reads stock, called after the write", `${DEL}\n  await checkStock(id);\n  ${LOG}`, NO_CHECK],
        ["beside a helper that lower-cases, called before the write", `const s = ensureSlug(id);\n  ${DEL}\n  ${LOG}\n  console.log(s);`, NO_CHECK],
        ["first, beside a helper that only logs", `${LOG}\n  checkFlags();\n  ${DEL}`, UNDENIED],
        ["beside a guard outside the scan called after the write", `${DEL}\n  await requireOrgAccess(id);\n  ${LOG}`, NO_CHECK],
        ["in a callback chained on the write", `await db.from("posts").delete().eq("id", id).then(async () => { ${LOG} });`, NO_CHECK],
        ["in an after() callback registered before the write", `after(async () => { const { data } = await ${C}; track(data); });\n  ${DEL}`, NO_CHECK],
        ["in a function called at once, after the write", `${DEL}\n  await (async () => { ${LOG} })();`, NO_CHECK],
        ["chained with then whose callback writes", `await ${C}.then(async ({ data }) => { console.log(data); ${DEL} });`, UNDENIED],
        ["chained with then, its denial caught", `await ${C}.then(({ data }) => { if (!data?.${v}) throw new Error("no"); }).catch(() => null);\n  ${DEL}`, LATE],
        ["in a function never called, beside a later guard outside the scan", `const who = async () => { ${LOG} };\n  ${DEL}\n  await requireOrgAccess(id);`, NONE],
        ["beside a known guard handed along after the write", `${DEL}\n  await ${C}.then((r) => console.log(r));\n  await gate(requireUser);`, NO_CHECK],
        ["beside a write on a client of unknown name", `await store.items.delete({ where: { id } });\n  ${LOG}`, NONE],
        ["awaited through Promise.all, before a local function that writes", `const save = async () => { ${DEL} };\n  const [{ data }] = await Promise.all([${C}, load(id)]);\n  console.log(data);\n  await save();`, UNDENIED],
        ["in a function called at once, before the write", `await (async () => { ${LOG} })();\n  ${DEL}`, UNDENIED],
      ])(`reports the write in ${form} whose ${call} is %s`, (_name, body, title) => {
        expect(scan(body)).toEqual([["High", title]]);
      });

      it(`stays silent in ${form} where ${call} or another call may have stopped the caller`, () => {
        const deny = `if (!data?.${v}) throw new Error("no");`;
        const READ = `const { data } = await ${C};`;
        const silent: [string, string][] = [
          ["denied first, read again after the write", `${READ}\n  ${deny}\n  ${DEL}\n  await ${C}.then((r) => console.log(r));`],
          ["the write inside a branch on the read", `${READ}\n  if (data?.${v}) { ${DEL} }\n  ${C}.then((r) => console.log(r));`],
          ["an early return", `${READ}\n  if (!data?.${v}) return;\n  ${DEL}`],
          ["a local function that denies first", `const must = async () => { ${READ} ${deny} };\n  await must();\n  ${DEL}\n  await ${C}.then((r) => console.log(r));`],
          ["a local function whose result is denied on", `const who = async () => { ${READ} return data?.${v}; };\n  if (!(await who())) throw new Error("no");\n  ${DEL}`],
          ["a write in a local function after a denial", `const save = async () => { ${DEL} };\n  ${READ}\n  ${deny}\n  await save();`],
          ["a local function that denies and then writes", `const save = async () => { ${READ} ${deny} ${DEL} };\n  await save();`],
          ["a denial in the then callback", `await ${C}.then(({ data }) => { ${deny} });\n  ${DEL}`],
          ["a denial on what the chain gives", `const u = await ${C}.then((r) => r.data?.${v});\n  if (!u) throw new Error("no");\n  ${DEL}`],
          ["a denial after a catch", `const { data } = await ${C}.catch(() => ({ data: null }));\n  ${deny}\n  ${DEL}`],
          ["a catch that denies", `await ${C}.catch(() => { throw new Error("no"); });\n  ${DEL}`],
          ["the write in the then callback after the denial", `await ${C}.then(async ({ data }) => { ${deny} ${DEL} });`],
          ["the chain handed to a function outside the scan", `await gate(${C}.then((r) => r.data));\n  ${DEL}`],
          ["a denial in a function called at once", `await (async () => { ${READ} ${deny} })();\n  ${DEL}`],
          ["a denial on what a function called at once gives", `const u = await (async () => { ${READ} return data?.${v}; })();\n  if (!u) return;\n  ${DEL}`],
          ["a function that gives the read, handed along", `await gate(async () => { ${READ} return data; });\n  ${DEL}`],
          ["a named function that denies, handed along", `const must = async () => { ${READ} ${deny} };\n  await gate(must);\n  ${DEL}`],
          ["a guard outside the scan before the write", `await requireOrgAccess(id);\n  ${DEL}\n  ${LOG}`],
          ["a guard outside the scan in a local function", `const g = async () => { await requireOrgAccess(id); };\n  await g();\n  ${DEL}\n  ${LOG}`],
          ["a guard outside the scan before a local write", `const save = async () => { ${DEL} };\n  await requireOrgAccess(id);\n  await save();\n  ${LOG}`],
          ["a scanned helper that calls the guard outside the scan", `await ensureOrg(id);\n  ${DEL}\n  ${LOG}`],
          ["a scanned helper that can deny", `await ensureRole(id);\n  ${DEL}\n  ${LOG}`],
          ["requireUser handed along", `await gate(requireUser);\n  ${DEL}\n  await ${C}.then((r) => console.log(r));`],
          ["requireUser handed along, a chained read before the write", `await gate(requireUser);\n  await ${C}.then((r) => console.log(r));\n  ${DEL}`],
          ["requireUser handed along, the write in a local function", `const save = async () => { ${DEL} };\n  await gate(requireUser);\n  ${LOG}\n  await save();`],
          ["its error thrown after a catch", `const { data, error } = await ${C}.catch(() => ({ data: null, error: new Error("x") }));\n  if (error) throw error;\n  console.log(data?.${v});\n  ${DEL}`],
          ["its error thrown before a write in a local function", `const save = async () => { ${DEL} };\n  const { error } = await ${C};\n  if (error) return;\n  await save();`],
          ["its error thrown in the function that writes", `const save = async () => { const { error } = await ${C}; if (error) throw error; ${DEL} };\n  await save();`],
          ["its error returned on in the function that writes on a client of unknown name", `const act = async () => { const { error } = await ${C}; if (error) return; await store.items.delete({ where: { id } }); };\n  await act();`],
          ["its error thrown after a catch, before a purge", `const { error } = await ${C}.catch(() => ({ error: new Error("x") }));\n  if (error) throw error;\n  revalidateTag(id);`],
          ["its error thrown before a write on a client of unknown name", `const { error } = await ${C};\n  if (error) throw error;\n  await store.items.delete({ where: { id } });`],
          ["requireUser in a function called at once", `await (async () => { await requireUser(); })();\n  ${DEL}\n  ${LOG}`],
          ["requireUser with a chained then", `await requireUser().then((u) => console.log(u));\n  ${DEL}`],
        ];
        // 324-R7-3: main reports every action whose only caller evidence is a getClaims read, and that stands unless a
        // denial on the claims is found. An error alone is none: a signed-out caller gets no error from getClaims.
        const kept = new Set(call === "getUser" ? [] : silent.map(([name]) => name).filter((name) => /^its error|handed along$|handed to a function outside|^a catch that denies/.test(name) && !name.startsWith("requireUser")));
        for (const [name, body] of silent) {
          if (kept.has(name)) expect.soft(scan(body).map(([, title]) => title), name).toEqual([expect.stringMatching(/no visible auth check|purges a cache tag the client supplies/)]);
          else expect.soft(scan(body), name).toEqual([]);
        }
        const late: [string, string][] = [
          ["a denial in a then callback after the write", `${DEL}\n  await ${C}.then(({ data }) => { ${deny} });`],
          ["a denial in a function called at once, after the write", `${DEL}\n  await (async () => { ${READ} ${deny} })();`],
          ["a denial after a local write", `const save = async () => { ${DEL} };\n  await save();\n  ${READ}\n  ${deny}`],
          ["a denial in a then callback, not awaited, before the write", `${C}.then(({ data }) => { ${deny} });\n  ${DEL}`],
          ["a denial in a function called at once and not awaited, before the write", `void (async () => { ${READ} ${deny} })();\n  ${DEL}`],
          ["a denial in after()", `after(async () => { ${READ} ${deny} });\n  ${DEL}`],
        ];
        for (const [name, body] of late) expect.soft(scan(body), name).toEqual([["High", LATE]]);
      });
    }

    it(`reports a getSession read and denied in a function called at once after the write, in ${form}`, () => {
      const cookie = (files: SourceInput[]) => files.map((f) => (f.path === "app/actions.ts" ? { ...f, text: f.text.replace('import { sb } from "@/lib/sb";', 'import { createClient } from "@supabase/supabase-js";\nconst sb = createClient(process.env.U!, process.env.K!);') } : f));
      for (const tail of ["await (async () => { const { data } = await sb.auth.getSession(); if (!data.session) throw new Error(\"no\"); })();", "await sb.auth.getSession().then(({ data }) => { if (!data.session) throw new Error(\"no\"); });"]) {
        const got = titles(cookie(wrap(`await gate(requireUser);\n  ${DEL}\n  ${tail}`)));
        expect.soft(got.map(([s]) => s), tail).toEqual(["High"]);
        expect.soft(got[0]?.[1], tail).toMatch(ANY_REPORT);
      }
    });
  }

  // A reader that may give null: taking the result apart throws for an absent caller, and a `return` in a
  // `then` callback stops the write that callback makes.
  it("stays silent where the result of another reader may stop the caller", () => {
    for (const [name, body] of [
      ["an unknown auth() taken apart in the then callback that writes", `await auth().then(({ user } = {}) => db.post.delete({ where: { id, authorId: user?.id } }));`],
      ["an unknown auth() taken apart before a write in a local function", `const save = async () => { ${DEL} };\n  const s = await auth();\n  const { user } = s;\n  console.log(user);\n  await save();`],
      ["a return in the then callback that writes", `await getServerSession().then(async (s) => { let u = s?.user?.id; if (!u) return; ${DEL} });`],
    ] as const) expect.soft(titles(PLAIN(body)), name).toEqual([]);
    expect(titles(PLAIN(`await getServerSession().then((s) => { let u = s?.user?.id; if (!u) return; });\n  ${DEL}`)), "a return that stops only the callback").toEqual([["High", UNDENIED]]);
  });

  // 324-R7-2: a guard-named helper is ruled out only when its whole body is read and nothing in it can stop a caller.
  it("keeps a guard-named helper that may stop its caller, and rules out one that stops nobody", () => {
    const READS = { getUser: "const { data } = await sb.auth.getUser();\n  console.log(data);", getServerSession: "const s = await getServerSession();\n  console.log(s);" };
    const PKG = 'import { enforce } from "@acme/a";\nimport policy from "@acme/b";\n';
    const mayStop: [string, string][] = [
      ["findFirstOrThrow", "await db.member.findFirstOrThrow({ where: { id } });"],
      ["findUniqueOrThrow", "return db.member.findUniqueOrThrow({ where: { id } });"],
      ["throwOnError", 'await sb.from("members").select().eq("id", id).single().throwOnError();'],
      ["a returned rejection", 'return Promise.reject(new Error("no"));'],
      ["a schema parse", "schema.parse(id);"],
      ["an imported function", "await enforce(id);"],
      ["a method of an imported object", "await policy.enforce(id);"],
      ["a throwing query in a transaction", "await db.$transaction(async (tx) => { await tx.member.findFirstOrThrow({ where: { id } }); });"],
      ["a throwing query one function down", "await inner(id);"],
    ];
    const stopsNobody: [string, string][] = [
      ["a stock query", "return (await db.stock.findUnique({ where: { id } })) !== null;"],
      ["a Supabase query", 'const { data } = await sb.from("stock").select().eq("id", id).maybeSingle();\n  return data;'],
      ["a slug", "return id.toLowerCase();"],
      ["a log line", 'console.log("checked", id);'],
      ["a logger", "logger.info(id);"],
      ["a date", "return new Date(String(id));"],
      ["a mapped list", "return [id].map((x) => x + 1);"],
    ];
    for (const [reader, read] of Object.entries(READS)) for (const [order, body] of [["first", `await checkIt(id);\n  ${read}\n  ${DEL}`], ["last", `${read}\n  await checkIt(id);\n  ${DEL}`]] as const) {
      const scan = (helper: string) => titles(PLAIN(body).map((f) => ({ ...f, text: `${f.text.replace("import { sb }", `${PKG}import { sb }`)}async function checkIt(id: string) {\n  ${helper}\n}\nasync function inner(id: string) { return db.member.findFirstOrThrow({ where: { id } }); }\n` })));
      for (const [name, helper] of mayStop) expect.soft(scan(helper), `${reader}, helper ${order}: ${name}`).toEqual([]);
      for (const [name, helper] of stopsNobody) expect.soft(scan(helper), `${reader}, helper ${order}: ${name}`).toEqual([["High", UNDENIED]]);
    }
  });

  // 324-R7-3, 324-S7-1, 324-S7-2: each row is reported by main. It stays reported unless a denial on the claims is found.
  describe("an action whose only caller evidence is a getClaims read", () => {
    const G = "sb.auth.getClaims()";
    const R = `const { data } = await ${G};`;
    const NO = 'throw new Error("no");';
    const GUEST = '{ claims: { sub: "anon" } }';
    const CLAIMS = `
async function readClaims() { return sb.auth.getClaims(); }
async function claimsOf() { ${R} return data?.claims ?? null; }
async function caller() { const { data, error } = await ${G}; if (error || !data) return { user: null }; return { user: data.claims }; }
async function mustClaims() { ${R} if (!data?.claims) ${NO} return data.claims; }
async function signedIn() { ${R} return !!data?.claims; }
async function wrongWay() { ${R} if (data) ${NO} }
async function inputOnly(id: string) { ${R} if (!id) ${NO} console.log(data); }
async function early(id: string) { if (id) return; ${R} if (!data) ${NO} }
async function soft() { try { ${R} if (!data) ${NO} return data; } catch { return null; } }
async function maybeOther(id: string) { if (id) return { sub: id }; ${R} return data?.claims; }
function must(x: unknown) { if (!x) ${NO} }
function has(x: unknown) { return x != null; }
function ok(x: unknown) { return x != null; }
async function rawClaims() { ${R} return data?.claims; }
async function strictlySignedIn() { ${R} return data?.claims !== null; }
function noop() {}
function stopFalse(x: unknown) { if (!x) throw new Error("no"); }
function stopUnset(x: unknown) { if (x == null) throw new Error("no"); }
async function guestClaims() { ${R} const { claims } = data ?? { claims: { sub: "anon" } }; return claims; }
`;
    const SAVE = `const save = async () => { ${DEL} };`;
    const reported: [string, string][] = [
      ["read by a helper that returns the call", `const { data } = await readClaims();\n  console.log(data);\n  ${DEL}`],
      ["read in an object's method", `const api = { async who() { return ${G}; } };\n  const { data } = await api.who();\n  console.log(data);\n  ${DEL}`],
      ["read in a class's method", `class A { async who() { ${R} return data; } }\n  console.log(await new A().who());\n  ${DEL}`],
      ["chained with two thens", `const u = await ${G}.then((r) => r.data).then((d) => d?.claims);\n  console.log(u);\n  ${DEL}`],
      ["read by member access before a local write", `${SAVE}\n  const c = (await ${G}).data;\n  console.log(c);\n  await save();`],
      ["read in a try before a local write", `${SAVE}\n  try { ${R} console.log(data); } catch (e) { console.log(e); }\n  await save();`],
      ["read in a loop before a local write", `${SAVE}\n  for (const x of [1]) { ${R} console.log(data, x); }\n  await save();`],
      ["read through Promise.allSettled", `${SAVE}\n  const [r] = await Promise.allSettled([${G}]);\n  console.log(r);\n  await save();`],
      ["stringified and tested", `${R}\n  const s = JSON.stringify(data);\n  if (s) console.log(1);\n  ${DEL}`],
      ["read on an auth variable", `const { auth } = sb;\n  const { data } = await auth.getClaims();\n  console.log(data);\n  ${DEL}`],
      ["kept in an object and logged", `${R}\n  const ctx = { claims: data?.claims };\n  console.log(ctx.claims?.sub);\n  ${DEL}`],
      ["handed to a function outside the scan", `${R}\n  track(data);\n  ${DEL}`],
      ["denied on for signed-in callers only", `${R}\n  if (data) ${NO}\n  ${DEL}`],
      ["denied on behind a constant false", `${R}\n  if (false) { if (!data) ${NO} }\n  ${DEL}`],
      ["denied on together with another condition", `${R}\n  if (!data && id) ${NO}\n  ${DEL}`],
      ["denied on in a loop that may not run", `${R}\n  for (const x of id) { if (!data) throw new Error(x); }\n  ${DEL}`],
      ["denied on in a function never called", `${R}\n  const f = () => { if (!data) ${NO} };\n  ${DEL}`],
      ["denied on inside a try that carries on", `${R}\n  try { if (!data) ${NO} } catch (e) { console.log(e); }\n  ${DEL}`],
      ["denied on by its error alone", `const { error } = await ${G};\n  if (error) throw error;\n  ${DEL}`],
      ["denied on in a helper for signed-in callers only", `await wrongWay();\n  ${DEL}`],
      ["read in a helper that denies on its input", `await inputOnly(id);\n  ${DEL}`],
      ["denied on in a helper that may return first", `await early(id);\n  ${DEL}`],
      ["denied on in a helper that swallows it", `await soft();\n  ${DEL}`],
      ["given back by a helper beside another value", `const c = await maybeOther(id);\n  if (!c) return;\n  ${DEL}`],
      ["checked by a helper nobody awaits", `mustClaims();\n  ${DEL}`],
      ["checked by a helper whose failure is swallowed", `await mustClaims().catch(() => null);\n  ${DEL}`],
      ["checked by a helper in one branch", `if (id) await mustClaims();\n  ${DEL}`],
      ["checked by a helper after the write", `${DEL}\n  await mustClaims();`],
      ["handed to a helper whose answer is ignored", `${R}\n  has(data);\n  ${DEL}`],
      ["handed to a function named like an assertion that asserts nothing", `${R}\n  ok(data);\n  ${DEL}`],
      ["kept in an object that is written again", `${R}\n  const ctx = { claims: data?.claims };\n  ctx.claims = id;\n  if (!ctx.claims) return;\n  ${DEL}`],
      ["read by a switch whose default carries on", `${R}\n  switch (data?.claims?.role) { case "x": ${NO} default: console.log(1); }\n  ${DEL}`],
      ["denied on between two writes", `await db.from("log").insert({ id });\n  ${R}\n  if (!data) ${NO}\n  ${DEL}`],
      // 324-R8-1, 324-S8-1: a signed-out caller leaves null in `data` and undefined in a member read through `?.`.
      ["thrown on when a member of it is strictly null", `${R}\n  if (data?.claims === null) ${NO}\n  ${DEL}`],
      ["returned on when its subject is strictly null", `${R}\n  if (data?.claims?.sub === null) return;\n  ${DEL}`],
      ["thrown on when it is strictly undefined", `${R}\n  if (data === undefined) ${NO}\n  ${DEL}`],
      ["returned on when it is strictly undefined, read off the result", `const r = await ${G};\n  if (r.data === undefined) return;\n  ${DEL}`],
      ["tested around the write for a member that is not strictly null", `${R}\n  if (data?.claims !== null) { ${DEL} }`],
      ["tested around the write for not strictly undefined", `${R}\n  if (data !== undefined) { ${DEL} }`],
      ["tested around the write, with a stop in the other arm", `${R}\n  if (data?.claims !== null) { ${DEL} } else { ${NO} }`],
      ["given back by a helper as undefined and tested strictly against null", `const c = await rawClaims();\n  if (c === null) return;\n  ${DEL}`],
      ["given back by a helper as null and tested strictly against undefined", `const c = await claimsOf();\n  if (c === undefined) return;\n  ${DEL}`],
      ["given back by a then callback and tested strictly against null", `const c = await ${G}.then((r) => r.data?.claims);\n  if (c === null) return;\n  ${DEL}`],
      ["kept in an object and tested strictly against null", `${R}\n  const ctx = { claims: data?.claims };\n  if (ctx.claims === null) return;\n  ${DEL}`],
      ["taken out of a fallback object and tested strictly against null", `${R}\n  const { claims } = data ?? {};\n  if (claims === null) return;\n  ${DEL}`],
      ["answered on by a helper that tests strictly against null", `if (!(await strictlySignedIn())) return;\n  ${DEL}`],
      ["asserted to be not strictly null", `${R}\n  invariant(data?.claims !== null, "no");\n  ${DEL}`],
      // 324-S8-2: these run for the very caller the check rejects.
      ["checked by a helper whose finally callback writes", `await mustClaims().finally(async () => { ${DEL} });`],
      ["checked by a then callback whose finally callback writes", `await ${G}.then(({ data }) => { if (!data) ${NO} }).finally(async () => { ${DEL} });`],
      ["checked by a helper whose rejection handler writes", `await mustClaims().then(noop, async () => { ${DEL} });`],
      ["checked by a helper whose finally callback is a local function that writes", `${SAVE}\n  await mustClaims().finally(save);`],
      ["checked by a helper whose finally callback calls a local function that writes", `${SAVE}\n  await mustClaims().finally(() => save());`],
      ["checked by a helper whose rejection handler swallows", `await mustClaims().then(noop, () => null);\n  ${DEL}`],
      ["checked by a helper whose catch callback writes", `await mustClaims().catch(async () => { ${DEL} });`],
      ["checked by a helper in a try whose finally block writes", `try { await mustClaims(); } finally { ${DEL} }`],
      // 324-S9-1: the made-up object is what a signed-out caller gets.
      ["taken from a guest fallback object", `${R}\n  const { claims } = data ?? ${GUEST};\n  if (!claims) return;\n  ${DEL}`],
      ["taken from a guest fallback object and tested for its subject", `${R}\n  const { claims } = data ?? ${GUEST};\n  if (!claims?.sub) return;\n  ${DEL}`],
      ["taken from a guest fallback object after ||", `${R}\n  const { claims } = data || ${GUEST};\n  if (!claims) return;\n  ${DEL}`],
      ["taken from a null fallback member and tested strictly against undefined", `${R}\n  const { claims } = data ?? { claims: null };\n  if (claims === undefined) return;\n  ${DEL}`],
      ["read off a guest fallback object", `${R}\n  if (!(data ?? ${GUEST}).claims) return;\n  ${DEL}`],
      ["read off a variable that holds a guest fallback object", `${R}\n  const d = data ?? ${GUEST};\n  if (!d.claims) return;\n  ${DEL}`],
      ["read off a variable given a guest fallback object later", `${R}\n  let d;\n  d = data ?? ${GUEST};\n  if (!d.claims) return;\n  ${DEL}`],
      ["taken from a guest fallback on the awaited result", `const { claims } = (await ${G}).data ?? ${GUEST};\n  if (!claims) return;\n  ${DEL}`],
      ["taken from a guest fallback for the whole result", `const { data: { claims } } = (await ${G}) ?? { data: ${GUEST} };\n  if (!claims) return;\n  ${DEL}`],
      ["taken from a fallback object with a spread", `${R}\n  const { claims } = data ?? { ...guest };\n  if (!claims) return;\n  ${DEL}`],
      ["taken from a guest fallback object and tested through a boolean", `${R}\n  const { claims } = data ?? ${GUEST};\n  const ok = !!claims;\n  if (!ok) return;\n  ${DEL}`],
      ["given back by a helper with a guest fallback", `const c = await guestClaims();\n  if (!c) return;\n  ${DEL}`],
      ["given a guest by a destructuring default", `${R}\n  const { claims = { sub: "anon" } } = data ?? {};\n  if (!claims) return;\n  ${DEL}`],
      ["left in a rest object", `${R}\n  const { ...rest } = data ?? {};\n  if (!rest) return;\n  ${DEL}`],
      ["given to a variable that starts as a guest, in a branch", `${R}\n  let c = guest;\n  if (id) c = data;\n  if (!c) return;\n  ${DEL}`],
      ["overwritten by a loop", `${R}\n  let c = data;\n  for (c of [1]) load(c);\n  if (!c) return;\n  ${DEL}`],
      ["negated and handed to a function that stops on false", `${R}\n  const signedOut = !data;\n  stopFalse(signedOut);\n  ${DEL}`],
      ["made a boolean and handed to a function that stops on null", `${R}\n  const signedIn = !!data;\n  stopUnset(signedIn);\n  ${DEL}`],
      ["logged before a write on a client of unknown name", `${R}\n  console.log(data);\n  await store.rpc("wipe", { id });`],
    ];
    const cleared: [string, string][] = [
      ["an early return", `${R}\n  if (!data) return;\n  ${DEL}`],
      ["the error or the data", `const { data, error } = await ${G};\n  if (error || !data) ${NO}\n  ${DEL}`],
      ["a strict null test of the data", `${R}\n  if (data === null) ${NO}\n  ${DEL}`],
      ["a strict undefined test of a member", `${R}\n  if (data?.claims === undefined) return;\n  ${DEL}`],
      ["a write under a strict test of the data", `${R}\n  if (data !== null) { ${DEL} }`],
      ["a loose null test of a member", `${R}\n  if (data?.claims == null) return;\n  ${DEL}`],
      ["a strict null test of data read off the result", `const r = await ${G};\n  if (r.data === null) return;\n  ${DEL}`],
      ["a strict null test of data read through Promise.all", `const [{ data }] = await Promise.all([${G}, load(id)]);\n  if (data === null) return;\n  ${DEL}`],
      ["a strict null test of a helper that ends in ?? null", `const c = await claimsOf();\n  if (c === null) return;\n  ${DEL}`],
      ["a strict undefined test of a helper that gives a member", `const c = await rawClaims();\n  if (c === undefined) return;\n  ${DEL}`],
      ["a helper that denies, whose then callback writes", `await mustClaims().then(async () => { ${DEL} }, noop);`],
      ["a helper that denies, with a finally callback before the write", `await mustClaims().finally(noop);\n  ${DEL}`],
      ["a helper that denies, before another promise whose finally callback writes", `await mustClaims();\n  await load(id).finally(async () => { ${DEL} });`],
      ["a member taken from an empty fallback object", `${R}\n  const { claims } = data ?? {};\n  if (!claims) return;\n  ${DEL}`],
      ["a strict undefined test of one", `${R}\n  const { claims } = data ?? {};\n  if (claims === undefined) return;\n  ${DEL}`],
      ["a member taken from a null fallback member", `${R}\n  const { claims } = data ?? { claims: null };\n  if (!claims) return;\n  ${DEL}`],
      ["a strict null test of one", `${R}\n  const { claims } = data || { claims: null };\n  if (claims === null) return;\n  ${DEL}`],
      ["a member read off a variable that holds a null fallback member", `${R}\n  const d = data ?? { claims: null };\n  if (!d.claims?.sub) return;\n  ${DEL}`],
      ["an empty fallback for the whole result", `const { data } = (await ${G}) ?? {};\n  if (data === null) return;\n  ${DEL}`],
      ["a boolean of the data handed to a function that stops on false", `${R}\n  const signedIn = !!data;\n  stopFalse(signedIn);\n  ${DEL}`],
      ["a variable that starts as null, given a helper's answer in a try", `let c = null;\n  try { c = await claimsOf(); } catch { load(id); }\n  if (!c) return;\n  ${DEL}`],
      ["two tests of it kept in one boolean", `${R}\n  const claims = data?.claims;\n  const signedOut = claims === null || claims === undefined;\n  if (signedOut) return;\n  ${DEL}`],
      ["a subject that falls back to an empty string", `${R}\n  const sub = data?.claims?.sub || "";\n  if (!sub) return;\n  ${DEL}`],
      ["a read that throws without them", `${R}\n  const uid = data!.claims.sub;\n  console.log(uid);\n  ${DEL}`],
      ["a write under a test of them", `${R}\n  if (data?.claims) { ${DEL} }`],
      ["a then callback that denies", `await ${G}.then(({ data }) => { if (!data) ${NO} });\n  ${DEL}`],
      ["two thens and a denial", `const u = await ${G}.then((r) => r.data).then((d) => d?.claims);\n  if (!u) return;\n  ${DEL}`],
      ["a function called at once", `await (async () => { ${R} if (!data) ${NO} })();\n  ${DEL}`],
      ["an object member", `${R}\n  const ctx = { claims: data?.claims };\n  if (!ctx.claims) ${NO}\n  ${DEL}`],
      ["an object member read straight from the call", `const ctx = { claims: await ${G}.then((r) => r.data?.claims) };\n  if (!ctx.claims) return;\n  ${DEL}`],
      ["a switch whose default stops", `${R}\n  switch (data?.claims?.role) { case "admin": break; default: ${NO} }\n  ${DEL}`],
      ["a write in a case of a switch", `${R}\n  switch (data?.claims?.role) { case "admin": ${DEL} break; default: return; }`],
      ["a helper that returns the call", `const { data } = await readClaims();\n  if (!data) ${NO}\n  ${DEL}`],
      ["a helper that returns the claims", `const c = await claimsOf();\n  if (!c) return;\n  ${DEL}`],
      ["a helper that returns them in an object", `const { user } = await caller();\n  if (!user) return;\n  ${DEL}`],
      ["a helper that denies", `await mustClaims();\n  ${DEL}`],
      ["a helper that answers a boolean", `if (!(await signedIn())) return;\n  ${DEL}`],
      ["a helper handed them that denies", `${R}\n  must(data);\n  ${DEL}`],
      ["a helper handed them that tests them", `${R}\n  if (!has(data)) return;\n  ${DEL}`],
      ["a helper that denies, in a try that returns", `try { await mustClaims(); } catch { return; }\n  ${DEL}`],
      ["a helper that denies, then two local functions down", `${SAVE}\n  const outer = async () => { await save(); };\n  await mustClaims();\n  await outer();`],
      ["a local function that closes over them", `${R}\n  const check = () => { if (!data) ${NO} };\n  check();\n  ${DEL}`],
      ["an auth variable", `const { auth } = sb;\n  const { data } = await auth.getClaims();\n  if (!data) return;\n  ${DEL}`],
      ["a write on a client of unknown name", `${R}\n  if (!data) ${NO}\n  await store.rpc("wipe", { id });`],
      ["another check", `await requireUser();\n  ${R}\n  console.log(data);\n  ${DEL}`],
    ];
    const withClaims = (files: SourceInput[]) => files.map((f) => (f.path === "app/actions.ts" ? { ...f, text: `${f.text.replace("import { sb }", 'import { revalidateTag } from "next/cache";\nimport { sb }')}${CLAIMS}` } : f));
    const purging = (body: string) => body.replaceAll(DEL, "revalidateTag(id);");

    it.each([["a plain action", PLAIN], ["a next-safe-action callback", SAFE]] as const)("is reported in %s unless a denial on the claims runs before the write or purge", (_form, wrap) => {
      for (const [name, body] of reported) {
        expect.soft(titles(withClaims(wrap(body))), name).toHaveLength(1);
        if (body.includes(DEL) && !body.includes("insert(")) expect.soft(titles(withClaims(wrap(purging(body)))), `${name} (purge)`).toEqual([["Medium", expect.stringContaining("purges a cache tag the client supplies")]]);
      }
      for (const [name, body] of cleared) {
        expect.soft(titles(withClaims(wrap(body))), name).toEqual([]);
        expect.soft(titles(withClaims(wrap(purging(body)))), `${name} (purge)`).toEqual([]);
      }
    });

    it("counts a guard-named call only when it does not resolve or can deny", () => {
      const scan = (call: string, helper = "") => titles(withClaims(PLAIN(`await ${call};\n  ${R}\n  console.log(data);\n  ${DEL}`)).map((f) => ({ ...f, text: f.text + helper })));
      expect(scan("requireOrgAccess(id)")).toEqual([]);
      expect(scan("ensureIt(id)", "async function ensureIt(id: string) { if (!(await db.m.findUnique({ where: { id } }))) throw new Error(\"no\"); }")).toEqual([]);
      expect(scan("ensureIt(id)", "async function ensureIt(id: string) { console.log(id); }")).toEqual([["High", UNDENIED]]);
      expect(scan("ensureIt(id)", "async function ensureIt(id: string) { schema.parse(id); }")).toHaveLength(1);
    });
  });

  // For a caller with no session getUser() returns an error object, so a stop on it is a denial (GitLab #3752);
  // getClaims() and getSession() return `error: null` for the same caller.
  describe("a stop on the error getUser returns", () => {
    const U = "sb.auth.getUser()";
    const R = `const { data, error } = await ${U};`;
    const O = `const r = await ${U};`;
    const OUT = 'redirect("/in")';
    const SAVE = `const save = async () => { ${DEL} };`;
    const denied: [string, string][] = [
      ["thrown", `${R} if (error) throw error; ${DEL}`],
      ["returned on", `${R} if (error) return; ${DEL}`],
      ["the only member read", `const { error } = await ${U}; if (error) return { error: error.message }; ${DEL}`],
      ["thrown from the result", `${O} if (r.error) throw r.error; ${DEL}`],
      ["redirected on", `${R} if (error) ${OUT}; ${DEL}`],
      ["under another name", `const { data: { user }, error: e } = await ${U}; if (e) return; ${DEL}`],
      ["compared with null", `${R} if (error !== null) return; ${DEL}`],
      ["compared loosely", `${R} if (undefined != error) return; ${DEL}`],
      ["as a boolean", `${R} if (!!error) return; ${DEL}`],
      ["through Boolean()", `${R} if (Boolean(error)) return; ${DEL}`],
      ["or a missing id", `${R} if (error || !id) return; ${DEL}`],
      ["in an else arm", `${R} if (error) { return; } else { ${DEL} }`],
      ["around the write", `${R} if (!error) { ${DEL} }`],
      ["around the write, compared", `${R} if (error === null) { ${DEL} }`],
      ["in an and-expression", `${R} error && ${OUT}; ${DEL}`],
      ["in a conditional", `${R} error ? ${OUT} : null; ${DEL}`],
      ["asserted", `${R} invariant(!error, "no"); ${DEL}`],
      ["kept as a test", `${R} const failed = !!error; if (failed) return; ${DEL}`],
      ["kept as the opposite test", `${R} const ok = !error; if (!ok) return; ${DEL}`],
      ["under a second name", `${O} const e = r.error; if (e) return; ${DEL}`],
      ["taken out of the result", `${O} const { error } = r; if (error) return; ${DEL}`],
      ["read in place", `if ((await ${U}).error) return; ${DEL}`],
      ["of a call awaited later", `const p = ${U}; const { error } = await p; if (error) return; ${DEL}`],
      ["in the first slot of Promise.all", `const [{ error }] = await Promise.all([${U}, db.load(id)]); if (error) return; ${DEL}`],
      ["in a later slot of Promise.all", `const [x, r] = await Promise.all([db.load(id), ${U}]); if (r.error) return; ${DEL}`],
      ["with a caught throw that returns", `try { ${R} if (error) throw error; ${DEL} } catch { return; }`],
      ["before two writes", `${R} if (error) return; ${DEL} ${DEL}`],
      ["with the result logged", `${O} console.log(r); if (r.error) return; ${DEL}`],
    ];
    const open: [string, string][] = [
      ["only logged", `${R} if (error) console.log(error); ${DEL}`],
      ["not tested", `${R} console.log(error); ${DEL}`],
      ["tested the wrong way round", `${R} if (!error) return; ${DEL}`],
      ["stopped on for one id only", `${R} if (error && id === "a") return; ${DEL}`],
      ["stopped on in a branch", `${R} if (id) { if (error) return; } ${DEL}`],
      ["stopped on after the write", `${R} ${DEL} if (error) return;`],
      ["stopped on between two writes", `${DEL} ${R} if (error) return; ${DEL}`],
      ["swallowed", `${R} try { if (error) throw error; } catch {} ${DEL}`],
      ["with the write in the catch", `try { ${R} if (error) throw error; } catch { ${DEL} }`],
      ["with the write in a finally", `${R} try { if (error) return; } finally { ${DEL} }`],
      ["tested by a member that may be absent", `${R} if (error?.code === "x") return; ${DEL}`],
      ["compared with true", `${R} if (error === true) return; ${DEL}`],
      ["compared with undefined, returned on", `${R} if (error === undefined) return; ${DEL}`],
      ["behind a default", `const { error = null } = await ${U}; if (error) return; ${DEL}`],
      ["overwritten", `let { error } = await ${U}; error = null; if (error) return; ${DEL}`],
      ["overwritten by a function", `let { error } = await ${U}; const f = () => { error = null; }; f(); if (error) return; ${DEL}`],
      ["overwritten on the result", `${O} r.error = null; if (r.error) return; ${DEL}`],
      ["overwritten under another name", `${O} const q = r; q.error = null; if (r.error) return; ${DEL}`],
      ["on a result handed to a function", `${O} fill(r); if (r.error) return; ${DEL}`],
      ["on a result not awaited", `const p = ${U}; if (p.error) return; ${DEL}`],
      ["of another call", `${R} const { error: e } = await db.load(id); if (e) return; ${DEL}`],
      ["in the wrong slot", `const [x, { error }] = await Promise.all([${U}, db.load(id)]); if (error) return; ${DEL}`],
      ["of the same name in an inner block", `${R} { const { error } = await db.load(id); if (error) return; } ${DEL}`],
      ["of a var tested before its read", `if (error) return; var { error } = await ${U}; ${DEL}`],
      ["of a var read in a branch", `if (id) { var { error } = await ${U}; } if (error) return; ${DEL}`],
      ["with a redirect of its own that stops nobody", `const redirect = () => {}; ${R} if (error) ${OUT}; ${DEL}`],
      ["with a redirect given another function", `const redirect = noop; ${R} if (error) ${OUT}; ${DEL}`],
      ["with a stop that a break may leave", `${R} a: if (error) { if (id) break a; return; } ${DEL}`],
      ["with a throw that a finally breaks out of", `${R} a: try { if (error) throw error; } finally { break a; } ${DEL}`],
      ["in a function whose return stops only itself", `${R} const f = () => { if (error) return; }; f(); ${DEL}`],
      ["after a local function that writes ran", `${SAVE} await save(); ${R} if (error) return; ${DEL}`],
      ["in a loop that may not run", `${R} for (const x of []) { if (error) return; } ${DEL}`],
    ];
    const run3 = (body: string, wrap: (b: string) => SourceInput[]) => {
      const imported = (b: string) => wrap(b).map((f) => (f.path === "app/actions.ts" ? { ...f, text: f.text.replace("import { sb }", 'import { revalidateTag } from "next/cache";\nimport { redirect } from "next/navigation";\nimport { sb }') } : f));
      return [titles(imported(body)), titles(imported(body.replaceAll(DEL, "revalidateTag(id);")))];
    };

    it.each([["a plain action", PLAIN], ["a next-safe-action callback", SAFE]] as const)("is a denial before a write or purge in %s, and nothing less is", (_form, wrap) => {
      for (const [name, body] of denied) expect.soft(run3(body, wrap), name).toEqual([[], []]);
      for (const [name, body] of open) {
        const [write, purge] = run3(body, wrap);
        expect.soft([write!.length, purge!.length], name).toEqual([1, purge!.length > 1 ? 2 : 1]);
      }
    });

    it.each(["getClaims", "getSession"])("is none after %s, whose error is null for a caller with no session", (call) => {
      // Taking `user` out of the null `data` of getClaims() throws, which does stop that caller.
      for (const [name, body] of denied.filter(([n]) => n !== "under another name")) expect.soft(run3(body.replaceAll("getUser", call), PLAIN).map((t) => t.length > 0), `${call} ${name}`).toEqual([true, true]);
    });

    it("judges each action of a file on its own, in either order", () => {
      const all = [...denied.map(([, body], i) => [`d${i}`, body] as const), ...open.map(([, body], i) => [`o${i}`, body] as const)];
      for (const order of [all, [...all].reverse()]) {
        const text = `"use server";\nimport { sb } from "@/lib/sb";\n${order.map(([name, body]) => `export async function ${name}(id: string) { ${body} }`).join("\n")}\n`;
        const found = run([src("app/actions.ts", text)]).filter((f) => f.taxonomy === AUTHZ).map((f) => /`(\w+)`/.exec(f.title)![1]!);
        expect([...new Set(found)].sort()).toEqual(open.map((_, i) => `o${i}`).sort());
      }
    });

    // 402-S1-1, 402-R1-1: one result under many names. The first three limits are per name, so a walk of the chain
    // for every read of it goes over them at both sizes. The last shape was quadratic before this check: its limit is too.
    const chain = (n: number, each: (i: number) => string) => `const r0 = await ${U};\n${Array.from({ length: n }, (_, i) => `const r${i + 1} = ${each(i + 1)}`).join("\n")}\n`;
    it.each([
      ["a chain of names, each tested", (n: number) => chain(n, (i) => `r${i - 1}; if (r${i}.error) console.log(1);`), (n: number) => 460 * n],
      ["a chain of names, each read for its data", (n: number) => chain(n, (i) => `r${i - 1}; if (r${i}.data) console.log(1);`), (n: number) => 460 * n],
      ["a chain of names, the last tested often", (n: number) => chain(n, (i) => `r${i - 1};`) + `if (r${n}.error) console.log(1);\n`.repeat(n), (n: number) => 460 * n],
      ["many names of one result, each tested", (n: number) => chain(n, (i) => `r0; if (r${i}.error) console.log(1);`), (n: number) => 60 * n * n],
    ] as const)("reads %s in no more work than its size allows", (_shape, body, limit) => {
      for (const n of [50, 150]) expect.soft(() => expect(bounded(() => titles(PLAIN(`${body(n)}${DEL}`)), limit(n))).toHaveLength(1), `${n} names`).not.toThrow();
    });

    it("follows a result through 200 names in a row, and reports past that", () => {
      const stop = (n: number) => titles(PLAIN(`${chain(n, (i) => `r${i - 1};`)}if (r${n}.error) return;\n${DEL}`));
      expect(stop(199)).toEqual([]);
      expect(stop(200)).toEqual([["High", UNDENIED]]);
      expect(stop(3000)).toEqual([["High", UNDENIED]]);
    });
  });

  it("knows what getUser returns on a client's auth member held in a variable", () => {
    for (const bind of ["const { auth } = sb;", "const auth = sb.auth;"]) {
      expect(titles(PLAIN(`${bind}\n  const { data } = await auth.getUser();\n  if (!data.user) return;\n  ${DEL}`)), bind).toEqual([]);
      expect(titles(PLAIN(`${bind}\n  const { data } = await auth.getUser();\n  if (!data) return;\n  ${DEL}`)), bind).toEqual([["High", UNDENIED]]);
    }
  });

  // 324-R7-1: runs `ask`, and stops it when it takes more work than a file this small may cost. Work is counted, not
  // timed: calls resolved and names read.
  const bounded = <T>(ask: () => T, limit = 100_000): T => {
    const call = (ts.createSourceFile("x.ts", "f();", ts.ScriptTarget.Latest).statements[0] as ts.ExpressionStatement).expression as ts.CallExpression;
    const names = Object.getPrototypeOf(call.expression) as ts.Identifier;
    const nameOf = Object.getOwnPropertyDescriptor(names, "text")!.get!;
    const { resolveCall } = GateResolver.prototype;
    let work = 0;
    const count = () => { if (++work > limit) throw new Error(`more than ${limit} steps`); };
    const spies = [
      vi.spyOn(names, "text", "get").mockImplementation(function (this: ts.Identifier) { count(); return nameOf.call(this) as string; }),
      vi.spyOn(GateResolver.prototype, "resolveCall").mockImplementation(function (this: GateResolver, ...args) { count(); return resolveCall.apply(this, args); }),
    ];
    try {
      const answer = ask();
      expect(work).toBeGreaterThan(100);
      return answer;
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  };

  describe.each(["getUser", "getClaims"] as const)("reads functions that call each other once each, not once per path (%s)", (call) => {
    const R = `const { data } = await sb.auth.${call}();\n  console.log(data);`;
    const range = (n: number) => Array.from({ length: n }, (_, i) => i);
    const action = (body: string, more = "") => PLAIN(body).map((f) => ({ ...f, text: f.text + more }));
    const layers = `function checkAll() { a0(); b0(); }\n${range(26).map((i) => ["a", "b"].map((x) => `function ${x}${i}() { ${i < 25 ? `a${i + 1}(); b${i + 1}();` : "console.log(1);"} }`).join("\n")).join("\n")}`;
    const each = `function checkAll() { f0(); }\n${range(11).map((i) => `function f${i}() { ${range(11).map((j) => `f${j}();`).join(" ")} }`).join("\n")}`;
    const nested = (first: string, own: string) => `const s0 = async () => { ${first} };\n${range(18).map((i) => `const s${i + 1} = async () => { ${own} await s${i}(); await s${i}(); };`).join("\n")}\nawait s18();`;
    const shapes: [string, SourceInput[]][] = [
      ["a layered graph behind a guard's name", action(`${R}\n  checkAll();\n  ${DEL}`, layers)],
      ["functions that all call each other behind a guard's name", action(`${R}\n  checkAll();\n  ${DEL}`, each)],
      ["nested local writers", action(`${R}\n  ${nested(DEL, "")}`)],
      ["nested local writers that read", action(nested(DEL, R))],
      ["nested local readers", action(`${nested(R, "")}\n  ${DEL}`)],
    ];
    it.each(shapes)("%s", (_name, files) => {
      expect(bounded(() => titles(files))).toEqual([["High", expect.stringMatching(ANY_REPORT)]]);
    });
  });

  it("reports, and says so, when the functions around a write are used in more ways than it follows", () => {
    const unused = Array.from({ length: 26 }, (_, i) => `const s${i + 1} = async () => { ${Array.from({ length: i + 1 }, (_, j) => `await s${j}();`).join(" ")} };`).join("\n");
    const checked = `const { data } = await sb.auth.getUser();\n  if (!data.user) throw new Error("no");\n  await s0();`;
    expect(titles(PLAIN(`const s0 = async () => { ${DEL} };\n${checked}`))).toEqual([]);
    const [f, ...rest] = bounded(() => run(PLAIN(`const s0 = async () => { ${DEL} };\n${unused}\n${checked}`)), 500_000).filter((x) => x.taxonomy === AUTHZ);
    expect(rest).toEqual([]);
    expect(f?.title).toContain("mutates data with no visible auth check");
    expect(f?.evidence).toContain("used in more ways than this pass follows");
  });

  it("says where the read is, and leaves a purge beside the write to the write's finding", () => {
    const body = `${DEL}\n  const { data } = await sb.auth.getUser();\n  console.log(data);`;
    expect(run(PLAIN(body)).find((f) => f.title.includes(NO_CHECK))!.evidence).toContain("The only one found, `getUser`, reads the session after the write");
    const purge = PLAIN(`revalidateTag(id);\n  ${body}`).map((f) => ({ ...f, text: f.text.replace("import { sb }", 'import { revalidateTag } from "next/cache";\nimport { sb }') }));
    expect(titles(purge)).toEqual([["High", NO_CHECK]]);
  });
});

// GitLab #2281 (operator ruling 2026-11-27): the data-write check places a check where the purge
// check does (checkGuards). A session read counts where a denial acting on its value runs, not at its
// call, so a read nothing denies on before the write is no caller check. Each row is [name, unsafe body
// (must report, with this title), benign twin (must stay silent)]. A twin is the real check; an unsafe
// body is the nearest shape that lets a caller with no session reach the write.
describe("the data-write check places a session read at the denial on it (GitLab #2281)", () => {
  const LATE_WRITE = "writes data before its caller check runs";
  const HEAD = `"use server";\nimport { redirect } from "next/navigation";`;
  const fs = (body: string, extra = "") => `${HEAD}\nexport async function w(id: string, userId: string, force: boolean, mode: string) {\n  ${body}\n}\n${extra}`;
  const authz = (findings: Finding[]) => findings.filter((f) => f.taxonomy === AUTHZ && !f.title.includes(PURGE));
  const scan = (text: string, ...more: SourceInput[]) => authz(run([src("app/actions.ts", text), NEXTAUTH_MODULE, ...more]));
  const pin = (rows: [string, string, string, string][], wrap: (body: string) => string, ...more: SourceInput[]) => {
    for (const [name, unsafe, benign, title] of rows) {
      const hits = scan(wrap(unsafe), ...more);
      expect.soft(hits.map((f) => f.title), name).toEqual([`Server Action \`w\` ${title}`]);
      expect.soft(scan(wrap(benign), ...more), `${name} (twin)`).toEqual([]);
    }
  };
  const purges = (body: string, extra = "") => titled(run([src("app/actions.ts", `"use server";\nimport { revalidateTag } from "next/cache";\nimport { redirect } from "next/navigation";\n${extra}\nexport async function p(tag: string, force: boolean) {\n  ${body}\n}\n`), NEXTAUTH_MODULE]), PURGE);

  // Criterion 2: a property read on the read's value inside the write's own awaited statement (its
  // arguments, or its builder chain, which runs only when awaited) denies an absent caller first.
  it("credits a property read on the session inside the write's own arguments or builder chain (criterion 2)", () => {
    const R = "const user = await getCurrentUser();\n  ";
    const rows: [string, string, string, string][] = [
      ["Supabase .eq after .update", `${R}await db.from("profiles").update({ name: "x" }).eq("user_id", userId);`, `${R}await db.from("profiles").update({ name: "x" }).eq("user_id", user.id);`, WRITE_UNDENIED],
      ["Supabase .eq after .delete, optional chaining", `${R}await db.from("profiles").delete().eq("id", id).eq("user_id", user?.id);`, `${R}await db.from("profiles").delete().eq("id", id).eq("user_id", user.id);`, WRITE_UNDENIED],
      ["Prisma where", `${R}await db.post.delete({ where: { id, authorId: user?.id } });`, `${R}await db.post.delete({ where: { id, authorId: user.id } });`, WRITE_UNDENIED],
      ["Prisma data", `${R}await db.post.update({ where: { id }, data: { editorId: userId } });`, `${R}await db.post.update({ where: { id }, data: { editorId: user.id } });`, WRITE_UNDENIED],
      ["a builder bound, awaited later", `${R}const q = db.from("posts").delete().eq("user_id", userId);\n  await q;`, `${R}const q = db.from("posts").delete().eq("user_id", user.id);\n  await q;`, WRITE_UNDENIED],
      ["Drizzle where", `${R}await db.delete(posts).where(eq(posts.userId, userId));`, `${R}await db.delete(posts).where(eq(posts.userId, user.id));`, WRITE_UNDENIED],
      ["the read awaited inline", `await db.post.update({ where: { id, authorId: (await getCurrentUser())?.id }, data: {} });`, `await db.post.update({ where: { id, authorId: (await getCurrentUser()).id }, data: {} });`, WRITE_UNDENIED],
      ["a destructured read", "const u = await getCurrentUser();\n  const uid = u?.id ?? \"anon\";\n  await db.post.delete({ where: { id, authorId: uid } });", "const { id: uid } = await getCurrentUser();\n  await db.post.delete({ where: { id, authorId: uid } });", WRITE_UNDENIED],
      ["a transaction", `${R}await db.$transaction(async (tx) => { await tx.post.delete({ where: { id, authorId: userId } }); });`, `${R}await db.$transaction(async (tx) => { await tx.post.delete({ where: { id, authorId: user.id } }); });`, WRITE_UNDENIED],
      // A read in a `.then` callback of the chain runs after the write; one under a condition in the
      // arguments does not run on every path. Both still stop an absent caller somewhere, later.
      ["a property read on the session after the write", `${R}await db.from("posts").delete().eq("id", id);\n  const uid = user.id;`, `${R}await db.from("posts").delete().eq("id", id).eq("user_id", user.id);`, LATE_WRITE],
      ["a property read under a condition in the arguments", `${R}await db.from("posts").delete().eq("user_id", force ? user.id : userId);`, `${R}await db.from("posts").delete().eq("user_id", user.id).eq("archived", force ? 1 : 0);`, LATE_WRITE],
    ];
    pin(rows, (b) => fs(b));
  });

  // 369-S1-1: destructuring the read throws for an absent caller only where nothing absorbs the empty
  // value: no `?? {}` above it. 369-R3-3: a default absorbs undefined but not null, and which one a
  // reader leaves is not modelled, so a defaulted pattern (`{ user: { id } = {} }`, a defaulted or
  // optional parameter) keeps main's answer: silent for the write, main's title for the purge.
  it("credits destructuring as a denial only where it really throws, and keeps main's answer for a default (369-S1-1, 369-R3-3)", () => {
    const DEFAULTED = [
      "const { user: { id: uid } = {} } = (await getServerSession()) ?? {};",
      "const { user: { id: uid } = {} } = (await getCurrentUser()) ?? {};",
      "const { user: { id: uid } = {} } = await getServerSession();",
      "const { data: { user: { id: uid } = {} } } = await supabase.auth.getUser();",
    ];
    for (const d of DEFAULTED) expect.soft(scan(fs(`${d}\n  await db.post.delete({ where: { id, authorId: uid } });`)), d).toEqual([]);
    const rows: [string, string, string, string][] = [
      ["a top-level pattern under || {}", "const { id: uid } = (await getCurrentUser()) || {};\n  await db.post.delete({ where: { id, authorId: uid } });", "const { id: uid } = await getCurrentUser();\n  await db.post.delete({ where: { id, authorId: uid } });", WRITE_UNDENIED],
    ];
    pin(rows, (b) => fs(b));
    // The cache-purge check, which shares the rule: main reported the defaulted shape, and still does, with main's title.
    expect(purges("const { user: { id } = {} } = (await getServerSession()) ?? {};\n  revalidateTag(tag);").map((f) => f.title)).toEqual(["Server Action `p` purges a cache tag the client supplies before its caller check runs"]);
    expect(purges("const { user: { id } } = (await getServerSession()) ?? {};\n  revalidateTag(tag);")).toEqual([]);
  });

  it("places a session read at the denial on it, for every spelling of the read and the denial (criterion 3)", () => {
    const S = "const s = await getServerSession();\n  ";
    const DEL = "await db.post.delete({ where: { id } });";
    const HELPERS = `async function currentCaller() { return getCurrentUser(); }\nfunction ensureUser(x: unknown): asserts x { if (!x) throw new Error("no"); }\nasync function assertSignedIn(x: unknown) { if (!x) throw new Error("no"); }\nasync function noteVisit(x: unknown) { console.log(x); }`;
    const rows: [string, string, string, string][] = [
      ["the issue's probe: a read, the write, then the redirect", `${S}${DEL}\n  if (!s) redirect("/login");`, `${S}if (!s) redirect("/login");\n  ${DEL}`, LATE_WRITE],
      ["a read nothing acts on", `${S}${DEL}`, `${S}if (!s) return;\n  ${DEL}`, WRITE_UNDENIED],
      ["an alias of the read", `${S}const session = s;\n  ${DEL}\n  if (!session) return;`, `${S}const session = s;\n  if (!session) return;\n  ${DEL}`, LATE_WRITE],
      ["a helper that wraps the read", `const u = await currentCaller();\n  ${DEL}\n  if (!u) return;`, `const u = await currentCaller();\n  if (!u) return;\n  ${DEL}`, LATE_WRITE],
      ["an asserts helper on the read", `${S}noteVisit(s);\n  ${DEL}`, `${S}ensureUser(s);\n  ${DEL}`, WRITE_UNDENIED],
      ["a denial in a callee", `${S}await noteVisit(s);\n  ${DEL}`, `${S}await assertSignedIn(s);\n  ${DEL}`, WRITE_UNDENIED],
      ["v || redirect()", `${S}s && redirect("/home");\n  ${DEL}`, `${S}s || redirect("/login");\n  ${DEL}`, WRITE_UNDENIED],
      ["optional chaining", `${S}const name = s?.user?.name;\n  ${DEL}`, `${S}if (!s?.user) return;\n  ${DEL}`, WRITE_UNDENIED],
      ["an early return in a nested if", `${S}if (force) { if (!s) return; }\n  ${DEL}`, `${S}if (force) return;\n  if (!s) return;\n  ${DEL}`, LATE_WRITE],
      ["a Supabase builder awaited later", `${S}const q = db.from("posts").delete().eq("id", id);\n  await q;\n  if (!s) return;`, `${S}const q = db.from("posts").delete().eq("id", id);\n  if (!s) return;\n  await q;`, LATE_WRITE],
      ["a transaction", `${S}await db.$transaction(async (tx) => { await tx.post.delete({ where: { id } }); if (!s) throw new Error("no"); });`, `${S}await db.$transaction(async (tx) => { if (!s) throw new Error("no"); await tx.post.delete({ where: { id } }); });`, LATE_WRITE],
      ["a read and its denial on one arm of an if/else", `if (force) { const a = await getServerSession(); } else { await requireUser(); }\n  ${DEL}`, `if (force) { const a = await getServerSession(); if (!a) return; } else { await requireUser(); }\n  ${DEL}`, LATE_WRITE],
      ["the supabase envelope's user", `const { data } = await supabase.auth.getUser();\n  await db.from("posts").delete().eq("user_id", data.user?.id);`, `const { data } = await supabase.auth.getUser();\n  await db.from("posts").delete().eq("user_id", data.user.id);`, WRITE_UNDENIED],
      ["the write in the else of a presence test", `${S}if (s) { console.log("in"); } else { ${DEL} }`, `${S}if (s) { ${DEL} } else { console.log("out"); }`, WRITE_UNDENIED],
    ];
    pin(rows, (b) => fs(b, HELPERS));
    // Clerk's auth() is an envelope: destructuring it never throws, its userId is null when signed out.
    const clerk = (body: string) => `"use server";\nimport { auth } from "@clerk/nextjs/server";\nexport async function w(id: string) {\n  ${body}\n}\n`;
    pin([["Clerk's userId in the write", "const { userId } = await auth();\n  await db.post.delete({ where: { id, authorId: userId } });", "const { userId } = await auth();\n  if (!userId) return;\n  await db.post.delete({ where: { id, authorId: userId } });", WRITE_UNDENIED]], clerk);
  });

  // 369-R1-1, 369-S2-1, 369-S2-2, 369-S2-3: a value derived from the session and bound to a `const` is
  // followed, with what an absent caller leaves in it. A shape this pass does not classify (a `let`, a
  // strict null test, a `?? { … }` fallback, a fallback that is not falsy, a call it does not read) keeps
  // main's answer: the write check silent (main placed the read at its call), the purge check reporting
  // (main had no derived values). Rows: [name, body, the write check reports, the purge check reports].
  it("follows a value derived from the session to the denial on it, and keeps main's answer where it cannot classify it (369-R1-1, 369-S2)", () => {
    const NA = `import { auth } from "../auth";`;
    const A = "const session = await auth();\n  ";
    const DEL = "await db.post.update({ where: { id }, data: { title: \"x\" } });";
    const rows: [string, string, boolean, boolean][] = [
      // real checks on a derived value: silent for both checks
      ["a read through the session, denied first", `${A}const uid = session?.user?.id;\n  if (!uid) return { error: "unauthorized" };\n  WRITE`, false, false],
      ["the user object, denied first", `${A}const user = session?.user;\n  if (!user) throw new Error("unauthorized");\n  WRITE`, false, false],
      ["a role flag, denied first", `${A}const isAdmin = session?.user?.role === "admin";\n  if (!isAdmin) throw new Error("forbidden");\n  WRITE`, false, false],
      ["a read through the inline read, denied first", "const uid = (await getServerSession())?.user?.id;\n  if (!uid) return;\n  WRITE", false, false],
      ["a cast, denied first", `${A}const uid = session?.user?.id as string | undefined;\n  if (!uid) return;\n  WRITE`, false, false],
      ["a boolean of the session, denied first", `${A}const signedIn = !!session;\n  if (!signedIn) return;\n  WRITE`, false, false],
      ["a negated test, denied first", `${A}const anon = !session;\n  if (anon) redirect("/login");\n  WRITE`, false, false],
      ["a loose null test, denied first", `${A}const missing = session == null;\n  if (missing) throw new Error("unauthorized");\n  WRITE`, false, false],
      ["a falsy fallback, denied first", `${A}const uid = session?.user?.id ?? "";\n  if (!uid) return;\n  WRITE`, false, false],
      ["a loose null test on a read through it", `${A}const uid = session?.user?.id;\n  if (uid == null) return;\n  WRITE`, false, false],
      ["a role flag compared with false", `${A}const isAdmin = session?.user?.role === "admin";\n  if (isAdmin === false) throw new Error("forbidden");\n  WRITE`, false, false],
      ["a negated test compared with true", `${A}const anon = !session;\n  if (anon === true) redirect("/login");\n  WRITE`, false, false],
      ["a test of no known type, by truthiness", `${A}const user = session && session.user;\n  if (!user) return;\n  WRITE`, false, false],
      ["a chain of two derivations", `${A}const user = session?.user;\n  const uid = user?.id;\n  if (!uid) return;\n  WRITE`, false, false],
      ["a property read on a read through it", `${A}const user = session?.user;\n  const uid = user.id;\n  WRITE`, false, false],
      // classified, and no denial runs first: the ruling's finding, and the purge check's
      ["the denial after the write", `${A}const uid = session?.user?.id;\n  WRITE\n  if (!uid) return { error: "unauthorized" };`, true, true],
      ["the wrong-way test on the user object", `${A}const user = session?.user;\n  if (user) throw new Error("signed in");\n  WRITE`, true, true],
      ["the wrong-way test on a role flag", `${A}const isAdmin = session?.user?.role === "admin";\n  if (isAdmin) throw new Error("admins elsewhere");\n  WRITE`, true, true],
      ["the wrong-way test on a boolean", `${A}const signedIn = !!session;\n  if (signedIn) return;\n  WRITE`, true, true],
      ["the wrong-way test on a negated test", `${A}const anon = !session;\n  if (!anon) redirect("/home");\n  WRITE`, true, true],
      ["a role flag compared with true", `${A}const isAdmin = session?.user?.role === "admin";\n  if (isAdmin === true) throw new Error("admins elsewhere");\n  WRITE`, true, true],
      ["a negated test compared with false", `${A}const anon = !session;\n  if (anon === false) redirect("/home");\n  WRITE`, true, true],
      // not classified: main's answer
      ["a let, reassigned before the test (369-S2-1)", `${A}let uid = session?.user?.id;\n  uid = uid ?? "anon";\n  if (!uid) return;\n  WRITE`, false, true],
      ["a let, reassigned by destructuring (369-S2-1)", `${A}let uid = session?.user?.id;\n  [uid] = ["guest"];\n  if (!uid) return;\n  WRITE`, false, true],
      ["a let, reassigned in a for-of head (369-S2-1)", `${A}let uid = session?.user?.id;\n  for (uid of ["guest"]) {}\n  if (!uid) return;\n  WRITE`, false, true],
      ["a let never reassigned", `${A}let uid = session?.user?.id;\n  if (!uid) return;\n  WRITE`, false, true],
      ["a test copied into a let", `${A}const signedIn = !!session;\n  let ok = signedIn;\n  if (!ok) return;\n  WRITE`, false, true],
      ["a test copied into a let, reassigned by destructuring (369-S2-1)", `${A}const signedIn = !!session;\n  let ok = signedIn;\n  [ok] = [true];\n  if (!ok) return;\n  WRITE`, false, true],
      // An array spread, a for-of and an `in` throw for an empty value; an object spread does not.
      ["an array spread of a read through it", `${A}const roles = [...session?.user?.roles];\n  WRITE`, false, true],
      ["a for-of over a read through it", `${A}for (const r of session?.user?.roles) console.log(r);\n  WRITE`, false, true],
      ["an `in` on a read through it", `${A}const has = "id" in session?.user;\n  WRITE`, false, true],
      ["an object spread of a read through it", `${A}const u = { ...session?.user };\n  WRITE`, true, true],
      ["a strict undefined test on the read (369-S2-2)", "const s = await getServerSession();\n  const ok = s !== undefined;\n  if (!ok) return;\n  WRITE", false, true],
      ["a strict null test on a read through it", `${A}const uid = session?.user?.id;\n  if (uid === null) return;\n  WRITE`, false, true],
      ["a `?? {}` fallback (369-S2-3)", `${A}const { id: uid } = session?.user ?? {};\n  if (!uid) return;\n  WRITE`, false, true],
      ["a `__proto__` fallback (369-S2-3)", `${A}const { id: uid } = session?.user ?? { __proto__: GUEST };\n  if (!uid) return;\n  WRITE`, false, true],
      ["a fallback that is not falsy", `${A}const uid = session?.user?.id ?? "anon";\n  if (!uid) return;\n  WRITE`, false, true],
      ["a comparison on a test of no known type", `${A}const user = session && session.user;\n  if (user === undefined) return;\n  WRITE`, false, true],
      ["a value passed through an unread call", "const s = await getServerSession();\n  const ok = Boolean(String(s));\n  if (!ok) return;\n  WRITE", false, true],
    ];
    for (const [name, body, write, purge] of rows) {
      const w = `"use server";\n${NA}\nimport { redirect } from "next/navigation";\nexport async function w(id: string) {\n  ${body.replace("WRITE", DEL)}\n}\n`;
      expect.soft(scan(w).length, `${name} (write)`).toBe(write ? 1 : 0);
      expect.soft(purges(body.replace("WRITE", "revalidateTag(tag);"), NA).length, `${name} (purge)`).toBe(purge ? 1 : 0);
    }
  });

  // 369-R2-1: a read on some paths only, used in a way this pass does not classify (a result it does not
  // model, a test it does not read), keeps main's title; and as one arm of an if/else whose other arm
  // checks, main's credit. Main gives each row the same answer.
  it("keeps main's title and arm credit for a read it cannot classify on some paths (369-R2-1)", () => {
    const UNMODELLED = 'const ctx = { s: await getServerSession() };\n    if (!ctx.s) throw new Error("no");';
    const UNREAD = 'const s = await getServerSession();\n    if (typeof s?.user?.id !== "string") throw new Error("no");';
    const DEL = "await db.post.update({ where: { id }, data: { title: \"x\" } });";
    for (const [name, read] of [["a result it does not model", UNMODELLED], ["a test it cannot read", UNREAD]]) {
      expect.soft(scan(fs(`if (force) {\n    ${read}\n  }\n  ${DEL}`)).map((f) => f.title), name).toEqual([`Server Action \`w\` ${LATE_WRITE}`]);
      expect.soft(purges(`if (force) {\n    ${read}\n  }\n  revalidateTag(tag);`).map((f) => f.title), `${name} (purge)`).toEqual(["Server Action `p` purges a cache tag the client supplies before its caller check runs"]);
    }
    expect(scan(fs(`if (force) {\n    ${UNREAD}\n  } else {\n    await requireUser();\n  }\n  ${DEL}`))).toEqual([]);
  });

  // GitLab #2370: whether a check inside a try whose catch carries on stops anyone is that issue's
  // question. Until it is answered, a session read whose denial (or throwing property read) sits in such
  // a try keeps main's answer for every shape: the write check is silent (main placed the read at its
  // call) and the purge reports (main's try rule). A catch that stops the action is no such try.
  it("keeps main's answer for a check inside a try whose catch carries on (GitLab #2370)", () => {
    const S = "const session = await getServerSession();\n  ";
    const shapes: [string, string][] = [
      ["a return, a catch that logs", `${S}try { if (!session) return { error: "unauthorized" }; } catch (e) { console.error(e); }\n  SINK`],
      ["a return, an empty catch", `${S}try { if (!session) return; } catch { /* ignore */ }\n  SINK`],
      ["a return on a derived value", `${S}const uid = session?.user?.id;\n  try { if (!uid) return; } catch {}\n  SINK`],
      ["a return in a nested try", `${S}try { try { if (!session) return; } catch {} } catch {}\n  SINK`],
      ["a return, a call first", `${S}try { JSON.parse(id); if (!session) return; } catch {}\n  SINK`],
      ["a return, an await first", `${S}try { await audit(id); if (!session) return; } catch {}\n  SINK`],
      ["a return, a destructure of client input first", `${S}try { const { a } = JSON.parse(id); console.log(a); if (!session) return; } catch {}\n  SINK`],
      ["a return, a labelled finally that breaks out", `${S}L: try { if (!session) return; } catch {} finally { break L; }\n  SINK`],
      ["a throw", `${S}try { if (!session) throw new Error("unauthorized"); } catch (e) { console.error(e); }\n  SINK`],
      ["Next's throwing redirect", `${S}try { if (!session) redirect("/login"); } catch (e) { console.error(e); }\n  SINK`],
      ["a property read that throws", `${S}try { console.log(session.user); } catch {}\n  SINK`],
    ];
    for (const [name, body] of shapes) {
      expect.soft(scan(fs(body.replace("SINK", "await db.post.delete({ where: { id } });"))), `${name} (write)`).toEqual([]);
      expect.soft(purges(body.replace("SINK", "revalidateTag(tag);").replace(/\bid\b/g, "tag")).length, `${name} (purge)`).toBe(1);
    }
    // A reader from a package (unknown kind): a denial on its object in such a try keeps main's answer too.
    const PKG = `import { auth } from "@acme/auth";`;
    const pkg = "const session = await auth();\n  try { if (!session) return; } catch {}\n  ";
    expect.soft(scan(fs(`${pkg}await db.post.delete({ where: { id } });`, PKG)), "package reader (write)").toEqual([]);
    expect.soft(purges(`${pkg}revalidateTag(tag);`, PKG), "package reader (purge)").toHaveLength(1);
    // A catch that rethrows stops the action: the denial is credited, as main credits it.
    expect(scan(fs(`${S}try { if (!session) throw new Error("no"); } catch (e) { throw e; }\n  await db.post.delete({ where: { id } });`))).toEqual([]);
    expect(purges(`${S}try { if (!session) throw new Error("no"); } catch (e) { throw e; }\n  revalidateTag(tag);`)).toEqual([]);
  });

  // 374-S1-1, 374-R2-1: a path that crosses a label a `break` can leave gets main's answer. Main crosses
  // such a label, so a denial on the session read reached only by main's own steps is credited (y01,
  // y02); one reached through a step main refuses (a finally) or on a value main does not follow (a
  // derived `uid`) is not, and main reports those purges. The write keeps main's silence throughout.
  // 374-S1-2: a catch that stops the action some other way than a top-level return or throw
  // (`notFound()`, an if/else) is judged by main's test in both places, so the write keeps main's silence.
  it("gives a path through a label a break can leave main's answer, and judges a catch by main's test (374-S1-1, 374-R2-1, 374-S1-2)", () => {
    const S = "const s = await getServerSession();\n  ";
    const D = "const s = await getServerSession();\n  const uid = s?.user?.id;\n  ";
    const labelled: [string, string][] = [
      ["a denial in the finally after a break out of the labelled try", `${S}L: try { console.log("x"); } finally { if (force) break L; if (!s) return; }\n  SINK`],
      ["a derived throw cancelled by the finally's break", `${D}L: try { if (!uid) throw new Error("no"); } finally { break L; }\n  SINK`],
    ];
    for (const [name, body] of labelled) {
      expect.soft(purges(body.replace("SINK", "revalidateTag(tag);")).length, `${name} (purge)`).toBe(1);
      expect.soft(scan(fs(body.replace("SINK", "await db.post.delete({ where: { id } });"))), `${name} (write)`).toEqual([]);
    }
    // The denial runs before any break can (defect y01, y02, y05, x06, x03): main credits the purge and
    // is silent on the write.
    const before: [string, string][] = [
      ["a labelled try: deny, then break", `${S}L: try { if (!s) return; if (force) break L; } catch { return; }\n  SINK`],
      ["a labelled if: deny, else break", `${S}L: if (!s) { return; } else { if (force) break L; }\n  SINK`],
    ];
    for (const [name, body] of before) {
      expect.soft(purges(body.replace("SINK", "revalidateTag(tag);")), `${name} (purge)`).toEqual([]);
      expect.soft(scan(fs(body.replace("SINK", "await db.post.delete({ where: { id } });"))), `${name} (write)`).toEqual([]);
    }
    expect.soft(scan(fs(`${S}L: { if (!s) return; if (force) break L; console.log(1); }\n  await db.post.delete({ where: { id } });`)), "a labelled block: deny, then break (write)").toEqual([]);
    // 374-S3-1: a denial main's own lookup does not find (a destructuring of the read, a property read
    // through `await`) is refused at the label, so main's report stands; 374-R2-1: one it does find (the
    // read's own awaited binding, `const p = …; const s = await p`) is crossed, as main crosses it.
    const unmains: [string, string][] = [
      ["a destructuring of the read's binding", `${S}L: try { if (force) break L; const { user } = s; console.log(user); } catch { return; }\n  revalidateTag(tag);`],
      ["the same with no catch", `${S}L: try { if (force) break L; const { user } = s; console.log(user); } finally { }\n  revalidateTag(tag);`],
      ["a destructuring of the awaited read", "L: try { if (force) break L; const { user } = await getServerSession(); console.log(user); } catch { return; }\n  revalidateTag(tag);"],
      ["a property read through await", "L: try { if (force) break L; console.log((await getServerSession()).user); } catch { return; }\n  revalidateTag(tag);"],
    ];
    for (const [name, body] of unmains) expect.soft(purges(body).length, `${name} (purge)`).toBe(1);
    expect.soft(purges("const p = getServerSession();\n  const s = await p;\n  L: try { if (!s) return; if (force) break L; } catch { return; }\n  revalidateTag(tag);"), "the read's own awaited binding (purge)").toEqual([]);
    // A breaking label inside a bare block: main refuses the bare block, so the purge reports.
    expect.soft(purges(`${S}{ L: try { if (force) break L; if (!s) return; } catch { return; } }\n  revalidateTag(tag);`).length, "a breaking label inside a bare block (purge)").toBe(1);
    const stopping: [string, string][] = [
      ["a catch that calls notFound()", `${S}try { if (!s) throw new Error("no"); } catch { notFound(); }\n  SINK`],
      ["a catch whose if/else stops on both arms", `${D}try { if (!uid) throw new Error("no"); } catch (e) { if (force) { return; } else { throw e; } }\n  SINK`],
    ];
    for (const [name, body] of stopping) {
      expect.soft(scan(fs(body.replace("SINK", "await db.post.delete({ where: { id } });"))), `${name} (write)`).toEqual([]);
      expect.soft(purges(body.replace("SINK", "revalidateTag(tag);")).length, `${name} (purge)`).toBe(1);
    }
  });

  // 369-S3-1: a value derived into a `const` is read only where that `const` is in scope; a same-named
  // outer variable is not the session. Main reports each purge and is silent on each write; the alias
  // row writes data with nothing acting on the session, the ruling's shape, so the write reports.
  it("follows a derived value only inside its own scope (369-S3-1)", () => {
    const S = "const s = await getServerSession();\n  ";
    const rows: [string, string, number][] = [
      ["an if block, outer let tested", `${S}let ok = true;\n  if (force) { const ok = !!s; console.log(ok); }\n  if (!ok) return;\n  SINK`, 0],
      ["a bare block, outer let tested", `${S}let uid = userId;\n  { const uid = s?.user?.id; console.log(uid); }\n  if (!uid) return;\n  SINK`, 0],
      ["a closure, outer const tested", `${S}const uid = userId;\n  const ownerOf = () => { const uid = s?.user?.id; return uid; };\n  if (!uid) return;\n  SINK`, 0],
      ["a callback, outer const tested", `${S}const uid = userId;\n  [1].map(() => { const uid = s?.user?.id; return uid; });\n  if (!uid) return;\n  SINK`, 0],
      ["a loop body, outer let tested", `${S}let ok = true;\n  for (const x of [1]) { const ok = !!s; console.log(ok, x); }\n  if (!ok) return;\n  SINK`, 0],
      ["a catch binding of the same name", `${S}const uid = s?.user?.id;\n  try { console.log(uid); } catch (uid) { if (!uid) return; }\n  SINK`, 0],
      ["a later var of the same name", `${S}{ const ok = !!s; console.log(ok); }\n  var ok = true;\n  if (!ok) return;\n  SINK`, 0],
      ["an alias in a block, outer let tested", `${S}let session: unknown = userId;\n  { const session = s; console.log(session); }\n  if (!session) return;\n  SINK`, 1],
    ];
    for (const [name, body, write] of rows) {
      expect.soft(scan(fs(body.replace("SINK", "await db.post.delete({ where: { id } });"))).length, `${name} (write)`).toBe(write);
      expect.soft(purges(body.replace("SINK", "revalidateTag(tag);").replace("userId", '"x"')).length, `${name} (purge)`).toBe(1);
    }
    // In scope, the same derivation is still a real check.
    expect(purges(`${S}const uid = s?.user?.id;\n  if (!uid) return;\n  revalidateTag(tag);`)).toEqual([]);
  });

  // 369-R3-2: a throw a catch swallows stops no one, so a property read there is no denial and the read
  // keeps main's answer; a read that runs alongside the write is described as not awaited before it.
  it("tells a swallowed property read and a read run alongside the write apart from a late check (369-R3-2)", () => {
    expect(scan(fs("const user = await getCurrentUser();\n  try { console.log(user.id); } catch {}\n  await db.post.delete({ where: { id } });"))).toEqual([]);
    // A catch that returns stops the caller: a denial, here on some paths only.
    expect(scan(fs("const user = await getCurrentUser();\n  if (force) { try { console.log(user.id); } catch { return; } }\n  await db.post.delete({ where: { id } });")).map((f) => f.title)).toEqual([`Server Action \`w\` ${LATE_WRITE}`]);
    const [alongside] = scan(fs('const [r] = await Promise.allSettled([getCurrentUser(), db.post.delete({ where: { id } })]);\n  if (r.status !== "fulfilled" || !r.value) throw new Error("no");'));
    expect(alongside?.evidence).toBe(
      "`w` is a Server Action that writes data (`delete`) and calls a caller check, but does not wait for it. The check does not settle before the write: `getCurrentUser` is not awaited before `delete` runs, so the write goes ahead before the check has decided and a rejection cannot stop it. (GitLab #2201.)",
    );
  });

  // 369-R1-2: a denial counts where it dominates the write, whatever the statement shape.
  it("credits a denial that dominates the write in every statement shape (369-R1-2)", () => {
    const PKG = `import { auth } from "@acme/auth";`;
    const DEL = "await db.post.delete({ where: { id } });";
    const U = "const user = await getCurrentUser();\n  ";
    const P = "const session = await auth();\n  ";
    const rows: [string, string, string, string][] = [
      // A reader from a package is of unknown kind: its object is classified only by a denial on it, so
      // the unsafe twins read a getCurrentUser() result.
      ["the else of a denial", `${U}if (user) { console.log("in"); } else { ${DEL} }`, `${P}if (!session) { return { ok: false }; } else { ${DEL} }`, WRITE_UNDENIED],
      ["the then of a presence test whose else denies", `${U}if (!user) { ${DEL} } else { throw new Error("signed in"); }`, `${P}if (session) { ${DEL} } else { throw new Error("unauthorized"); }`, WRITE_UNDENIED],
      ["a ?: whose true arm redirects", `${U}!user ? console.warn("anonymous") : null;\n  ${DEL}`, `${U}!user ? redirect("/login") : null;\n  ${DEL}`, WRITE_UNDENIED],
      ["the write in the true arm of a ?: on an absent caller", `${U}const r = !user ? await db.post.delete({ where: { id } }) : null;`, `${U}const r = user ? await db.post.delete({ where: { id } }) : null;`, WRITE_UNDENIED],
      ["a bare block", `${U}{ if (!user) console.warn("anonymous"); }\n  ${DEL}`, `${U}{ if (!user) return; }\n  ${DEL}`, WRITE_UNDENIED],
      ["a finally block", `${U}try { load(); } catch { if (!user) return; }\n  ${DEL}`, `${U}try { load(); } finally { if (!user) return; }\n  ${DEL}`, LATE_WRITE],
      ["a switch case", `${U}switch (mode) { case "a": if (!user) return; }\n  ${DEL}`, `${U}switch (mode) { case "a": if (!user) return; ${DEL} }`, LATE_WRITE],
      ["an else-if chain", `${U}if (force) log(); else if (!user) return;\n  ${DEL}`, `${U}if (!user) return; else if (force) log();\n  ${DEL}`, LATE_WRITE],
    ];
    pin(rows, (b) => `"use server";\n${PKG}\nimport { redirect } from "next/navigation";\nexport async function w(id: string, force: boolean, mode: string) {\n  ${b}\n}\n`);
    // 374-R2-1: a label a break can leave keeps main's answer: the write is silent, the purge reports.
    expect.soft(scan(fs(`${U}outer: { if (force) break outer; if (!user) return; }\n  ${DEL}`)), "a labelled block a break can leave (write)").toEqual([]);
    expect.soft(purges("const user = await getCurrentUser();\n  outer: { if (force) break outer; if (!user) return; }\n  revalidateTag(tag);").length, "a labelled block a break can leave (purge)").toBe(1);
    // The purge check, which shares the placement.
    const pkg = (body: string) => purges(body, PKG);
    expect.soft(pkg('const session = await auth();\n  if (!session) { return; } else { revalidateTag(tag); }'), "purge in the else of a denial").toEqual([]);
    expect.soft(pkg('const session = await auth();\n  if (!session) { console.warn("x"); } else { revalidateTag(tag); }').length, "purge in the else of a warning").toBe(1);
    expect.soft(purges("const user = await getCurrentUser();\n  { if (!user) return; }\n  revalidateTag(tag);"), "purge after a bare block").toEqual([]);
    expect.soft(purges("const user = await getCurrentUser();\n  { if (!user) log(); }\n  revalidateTag(tag);").length, "purge after a bare block that does not deny").toBe(1);
  });

  // 369-S1-2: only Next's denial calls throw. In Remix, React Router and TanStack Start a `redirect()`,
  // `json()` or `notFound()` stops the action only when it is returned or thrown.
  it("credits a framework denial call outside Next only when it is returned or thrown (369-S1-2)", () => {
    const DEL = "await db.post.delete({ where: { id } });";
    const remix = (imp: string, body: string, extra = "") => detectAppRouterFindings([src("app/routes/posts.tsx", `${imp}\nexport async function action({ request }: { request: Request }) {\n  const id = String((await request.formData()).get("id"));\n  const user = await getCurrentUser();\n  ${body}\n  ${DEL}\n  return null;\n}\n${extra}`)], "remix");
    const tanstack = (body: string) =>
      detectAppRouterFindings([src("src/server/posts.ts", `import { createServerFn } from "@tanstack/react-start";\nimport { redirect, notFound } from "@tanstack/react-router";\nexport const removePost = createServerFn({ method: "POST" }).handler(async ({ data }) => {\n  const user = await getCurrentUser();\n  ${body}\n  await db.from("posts").delete().eq("id", data.id);\n});\n`)], "tanstack-start");
    const writes = (f: Finding[]) => f.filter((x) => /missing authorization check/.test(x.taxonomy)).map((x) => x.title);
    const RX = `import { redirect, json } from "@remix-run/node";`;
    const RR7 = `import { redirect } from "react-router";`;
    const REMIX_UNDENIED = ["route action `action` writes data without denying a caller who has no session"];
    const TANSTACK_UNDENIED = ["server function `removePost` writes data without denying a caller who has no session"];
    const pairs: [string, Finding[], Finding[], string[]][] = [
      ["Remix redirect, not returned", remix(RX, 'if (!user) redirect("/login");'), remix(RX, 'if (!user) return redirect("/login");'), REMIX_UNDENIED],
      ["Remix redirect, thrown", remix(RX, 'if (!user) redirect("/login");'), remix(RX, 'if (!user) throw redirect("/login");'), REMIX_UNDENIED],
      ["Remix json 401, not returned", remix(RX, 'if (!user) json({ error: "no" }, { status: 401 });'), remix(RX, 'if (!user) return json({ error: "no" }, { status: 401 });'), REMIX_UNDENIED],
      ["Remix user || redirect()", remix(RX, 'const u = user || redirect("/login");'), remix(RX, 'if (!user) throw redirect("/login");'), REMIX_UNDENIED],
      ["React Router redirect, not returned", remix(RR7, 'if (!user) redirect("/login");'), remix(RR7, 'if (!user) throw redirect("/login");'), REMIX_UNDENIED],
      ["a Remix helper that returns a redirect", remix(RX, "await signedIn(user);", 'async function signedIn(u: unknown) { if (!u) return redirect("/login"); }'), remix(RX, "await signedIn(user);", 'async function signedIn(u: unknown) { if (!u) throw redirect("/login"); }'), REMIX_UNDENIED],
      ["TanStack redirect, not thrown", tanstack('if (!user) redirect({ to: "/login" });'), tanstack('if (!user) throw redirect({ to: "/login" });'), TANSTACK_UNDENIED],
      ["TanStack notFound, not thrown", tanstack("if (!user) notFound();"), tanstack("if (!user) throw notFound();"), TANSTACK_UNDENIED],
    ];
    for (const [name, unsafe, twin, title] of pairs) {
      expect.soft(writes(unsafe), name).toEqual(title);
      expect.soft(writes(twin), `${name} (twin)`).toEqual([]);
    }
    // 369-R3-2: the redirect runs and builds a value; the evidence says it stops no one, not that none runs.
    expect(remix(RX, 'if (!user) redirect("/login");').find((x) => /missing authorization check/.test(x.taxonomy))?.evidence).toBe(
      "`action` is a route action that writes data (`delete`) and reads the caller's session with `getCurrentUser` and tests it, but nothing in it stops a caller without one: no return or throw in it runs for such a caller, no redirect it builds for one is returned or thrown, and no property read on it throws when it is empty. A caller with no session reaches the write. (GitLab #2281.)",
    );
    // GitLab #2370: a redirect returned or thrown inside a try whose catch carries on keeps main's answer.
    expect.soft(writes(remix(RX, 'try { if (!user) return redirect("/login"); } catch (e) { console.error(e); }')), "returned in a try").toEqual([]);
    expect.soft(writes(remix(RX, 'try { if (!user) throw redirect("/login"); } catch (e) { console.error(e); }')), "thrown in a try").toEqual([]);
    // In Next the bare call throws, and stays a denial.
    expect(scan(fs(`const user = await getCurrentUser();\n  if (!user) redirect("/login");\n  ${DEL}`))).toEqual([]);
    expect(scan(fs(`const user = await getCurrentUser();\n  if (!user) notFound();\n  ${DEL}`, `import { notFound } from "next/navigation";`))).toEqual([]);
  });

  // The !356 round-2 review rows on the issue: a check that never settles before the write.
  it("reports a check that can deny but is not awaited before the write, beside the twin that awaits it", () => {
    const DEL = "await db.order.delete({ where: { id } });";
    const rows: [string, string, string, string][] = [
      ["not awaited", `requireUser();\n  ${DEL}`, `await requireUser();\n  ${DEL}`, LATE_WRITE],
      ["void", `void requireUser();\n  ${DEL}`, `void (await requireUser());\n  ${DEL}`, LATE_WRITE],
      ["Promise.all with the write", "await Promise.all([requireUser(), db.order.delete({ where: { id } })]);", `await Promise.all([requireUser()]);\n  ${DEL}`, LATE_WRITE],
      ["bound and awaited after the write", `const p = requireUser();\n  ${DEL}\n  await p;`, `const p = requireUser();\n  await p;\n  ${DEL}`, LATE_WRITE],
    ];
    pin(rows, (b) => fs(b));
    expect(scan(fs(`requireUser();\n  ${DEL}`))[0]?.evidence).toContain("The check does not settle before the write: `requireUser` is not awaited before `delete` runs");
  });

  // 369-R1-3, 369-S1-3, 369-R2-2: each case gets the text true for it: a read nothing acts on; a read
  // only tested; a denial that exists but runs after the write; a check not awaited. A call this pass
  // does not recognise as a session read keeps main's answer (silent for the write check).
  const TEXTS = {
    unacted: {
      body: "const s = await getServerSession();\n  await db.post.delete({ where: { id } });",
      title: "Server Action `w` writes data without denying a caller who has no session",
      evidence: "`w` is a Server Action that writes data (`delete`) and reads the caller's session with `getServerSession`, but nothing in it acts on that result: no return, throw or redirect on it, no property read that throws when it is empty, and no condition on it. A caller with no session reaches the write. (GitLab #2281.)",
      impact: "Server Actions are public POST endpoints, invocable directly with a crafted request. Reading the session does not stop a caller who has none: the write runs for any caller.",
    },
    tested: {
      body: 'const s = await getServerSession();\n  if (!s) console.warn("anonymous");\n  await db.post.delete({ where: { id } });',
      title: "Server Action `w` writes data without denying a caller who has no session",
      evidence: "`w` is a Server Action that writes data (`delete`) and reads the caller's session with `getServerSession` and tests it, but nothing in it stops a caller without one: no return or throw in it runs for such a caller, no redirect it builds for one is returned or thrown, and no property read on it throws when it is empty. A caller with no session reaches the write. (GitLab #2281.)",
      impact: "Server Actions are public POST endpoints, invocable directly with a crafted request. Reading the session does not stop a caller who has none: the write runs for any caller.",
    },
    late: {
      body: 'const s = await getServerSession();\n  await db.post.delete({ where: { id } });\n  if (!s) redirect("/login");',
      title: "Server Action `w` writes data before its caller check runs",
      evidence: "`w` is a Server Action that writes data (`delete`) and reads the caller's session, but does not deny on it first. The check runs after the write or only on some paths: `getServerSession` only reads the session, and nothing that stops a caller it finds absent (a return, throw or redirect on its result, a property read that throws when it is empty, or a condition that lets the write run only for a present caller) runs before this write (`delete`) on every path to it. (GitLab #2201.)",
      impact: "Server Actions are public POST endpoints, invocable directly with a crafted request. The write runs for a caller the check would reject: by the time it denies, the data has already changed.",
    },
    unsettled: {
      body: "requireUser();\n  await db.post.delete({ where: { id } });",
      title: "Server Action `w` writes data before its caller check runs",
      evidence: "`w` is a Server Action that writes data (`delete`) and calls a caller check, but does not wait for it. The check does not settle before the write: `requireUser` is not awaited before `delete` runs, so the write goes ahead before the check has decided and a rejection cannot stop it. (GitLab #2201.)",
      impact: "Server Actions are public POST endpoints, invocable directly with a crafted request. The write runs for a caller the check would reject: by the time it denies, the data has already changed.",
    },
  };
  it("says what it measured: a read nothing acts on, a read only tested, a late denial, an unsettled check (369-R1-3, 369-S1-3, 369-R2-2)", () => {
    for (const [name, t] of Object.entries(TEXTS)) {
      const [hit, ...rest] = scan(fs(t.body));
      expect.soft(rest, name).toEqual([]);
      expect.soft(hit, name).toMatchObject({ severity: "High", precisionTier: "review", title: t.title, evidence: t.evidence, impact: t.impact });
    }
    // 369-R2-2: a call this pass does not recognise as a session read (`createOAuth()`, `basicAuth()`, a
    // package's `serverAuth()`) keeps main's answer: placed at its call, so silent here, and never told it
    // is no session read. An alias of auth() is a session read.
    for (const call of ["createOAuth()", "basicAuth()", "serverAuth()"]) expect.soft(scan(fs(`const x = await ${call};\n  await db.token.delete({ where: { id } });`)), call).toEqual([]);
    const branch = scan(fs('const x = await serverAuth();\n  await db.token.delete({ where: { id } });\n  if (!x) return;'));
    expect(branch).toEqual([]);
    const aliased = `"use server";\nimport { auth as appAuth } from "../auth";\nexport async function w(id: string) {\n  const s = await appAuth();\n  await db.post.delete({ where: { id } });\n}\n`;
    expect(scan(aliased)[0]?.title).toBe(TEXTS.unacted.title);
  });

  const PURGE_TEXTS = {
    unclassified: {
      body: "const client = await createOAuth();\n  revalidateTag(tag);",
      title: "Server Action `p` purges a cache tag the client supplies before its caller check runs",
      evidence: "`p` is a Server Action that calls `revalidateTag` with a target built from its own parameter `tag`. The check runs after the purge or only on some paths: this pass cannot tell whether `createOAuth`, or what the action does with its result, stops a caller who has none before every `revalidateTag` call. (GitLab #1964, GitLab #2210.)",
    },
    "unclassified use": {
      body: 'const s = await getServerSession();\n  if (typeof s?.user?.id !== "string") throw new Error("no");\n  revalidateTag(tag);',
      title: "Server Action `p` purges a cache tag the client supplies before its caller check runs",
      evidence: "`p` is a Server Action that calls `revalidateTag` with a target built from its own parameter `tag`. The check runs after the purge or only on some paths: this pass cannot tell whether `getServerSession`, or what the action does with its result, stops a caller who has none before every `revalidateTag` call. (GitLab #1964, GitLab #2210.)",
    },
    unacted: {
      body: "const s = await getServerSession();\n  revalidateTag(tag);",
      title: "Server Action `p` purges a cache tag the client supplies without denying a caller who has no session",
      evidence: "`p` is a Server Action that calls `revalidateTag` with a target built from its own parameter `tag`. It reads the caller's session with `getServerSession`, but nothing in it acts on that result: no return, throw or redirect on it, no property read that throws when it is empty, and no condition on it. (GitLab #2210, GitLab #2281.)",
    },
    tested: {
      body: 'const s = await getServerSession();\n  if (s) { console.log("in"); } else { revalidateTag(tag); }',
      title: "Server Action `p` purges a cache tag the client supplies without denying a caller who has no session",
      evidence: "`p` is a Server Action that calls `revalidateTag` with a target built from its own parameter `tag`. It reads the caller's session with `getServerSession` and tests it, but nothing in it stops a caller without one: no return or throw in it runs for such a caller, no redirect it builds for one is returned or thrown, and no property read on it throws when it is empty. (GitLab #2210, GitLab #2281.)",
    },
    late: {
      body: "const s = await getServerSession();\n  revalidateTag(tag);\n  if (!s) return;",
      title: "Server Action `p` purges a cache tag the client supplies before its caller check runs",
      evidence: "`p` is a Server Action that calls `revalidateTag` with a target built from its own parameter `tag`. The check runs after the purge or only on some paths: `getServerSession` only reads the session, and nothing that stops a caller it finds absent (a return, throw or redirect on its result, a property read that throws when it is empty, or a condition that lets the purge run only for a present caller) runs before every `revalidateTag` call. (GitLab #1964, GitLab #2210.)",
    },
  };
  it("gives the purge check the same texts, and says what it cannot tell (369-R1-3, 369-S1-3, 369-R2-2)", () => {
    for (const [name, t] of Object.entries(PURGE_TEXTS)) {
      const hits = purges(t.body);
      expect.soft(hits.map((f) => [f.title, f.evidence]), name).toEqual([[t.title, t.evidence]]);
    }
  });

  // The production seam: the findings, assembled into the engagement document and rendered, carry every
  // new and changed text verbatim.
  it("delivers every new data-write and purge text, and the changed client-owner-id text, to the rendered report", () => {
    const plant = (path: string) => src(path, readFileSync(join(import.meta.dirname, "../../targets/calibration", path), "utf8"));
    const action = (path: string, name: string, body: string, head = "") => src(path, `"use server";\nimport { redirect } from "next/navigation";\nimport { revalidateTag } from "next/cache";\n${head}\nexport async function ${name}(id: string, tag: string) {\n  ${body}\n}\n`);
    const files = [
      plant("app/actions-owner.ts"),
      plant("app/actions-delete.ts"),
      plant("app/actions-owner-session.ts"),
      ...Object.entries(TEXTS).map(([k, t]) => action(`app/w-${k}.ts`, "w", t.body)),
      ...Object.entries(PURGE_TEXTS).map(([k, t]) => action(`app/p-${k}.ts`, "p", t.body)),
    ];
    const findings = run(files);
    const META: ReportMeta = {
      client: "write-check control", subtitle: "delivery control", date: "2026-11-28", commit: "test", auditor: "Harvey",
      confidential: true, overallHealth: 100, tenantIsolation: "not relevant", authModel: "not relevant",
      headline: "delivery control", scope: "fixture", methodology: "static detect", outOfScope: "none",
    };
    const doc = assembleEngagementDocument([{ module: "M1", status: "ran" }, { module: "M9", status: "ran" }], { connected: false, dynamic: false, llm: false }, findings, META);
    const html = buildHtml(doc);
    const plants = doc.findings.filter((f) => f.title.includes(WRITE_UNDENIED) && /actions-(owner|delete)\.ts/.test(f.location));
    expect(plants.map((f) => f.location).sort()).toEqual(["app/actions-delete.ts:20", "app/actions-owner.ts:25"]);
    const expected = [...Object.entries(TEXTS).map(([k, t]) => [`app/w-${k}.ts`, t.title, t.evidence]), ...Object.entries(PURGE_TEXTS).map(([k, t]) => [`app/p-${k}.ts`, t.title, t.evidence])];
    for (const [file, title, evidence] of expected) {
      const f = doc.findings.find((x) => x.location.startsWith(`${file!}:`) && x.taxonomy === AUTHZ);
      expect.soft(f?.title, file).toBe(title);
      expect.soft(html, `${file} title`).toContain(esc(title!));
      expect.soft(html, `${file} evidence`).toContain(esc(evidence!));
    }
    for (const f of plants) {
      expect(html, f.location).toContain(esc(f.title));
      expect(html, f.location).toContain(esc(f.evidence));
    }
    const owner = doc.findings.find((f) => f.taxonomy === "M1 — Client-supplied owner id trusted by authenticated action" && f.location.startsWith("app/actions-owner.ts"));
    expect(owner?.evidence).toContain("`updateProfileName` reads the caller's session (binding `currentUser`)");
    expect(html).toContain(esc(owner!.evidence));
    expect(html).not.toContain("authenticates the caller (binding");
    expect(html).not.toContain("without acting on the session it reads");
    expect(doc.findings.filter((f) => f.location.startsWith("app/actions-owner-session.ts") && f.taxonomy === AUTHZ)).toEqual([]);
  });

  // The purge check shares checkGuards, so the readings criterion 2 added hold there too.
  it("credits an inline awaited property read, a destructured read and an alias in the purge check as well", () => {
    expect(purges("revalidateTag(`${(await getCurrentUser()).id}-${tag}`);")).toEqual([]);
    expect(purges("revalidateTag(`${(await getCurrentUser())?.id}-${tag}`);").map((f) => f.title)).toEqual(["Server Action `p` purges a cache tag the client supplies without denying a caller who has no session"]);
    expect(purges("const { id } = await getCurrentUser();\n  revalidateTag(`${id}-${tag}`);")).toEqual([]);
    expect(purges("const u = await getCurrentUser();\n  revalidateTag(`${u?.id}-${tag}`);")).toHaveLength(1);
    expect(purges("const u = await getCurrentUser();\n  const me = u;\n  if (!me) return;\n  revalidateTag(tag);")).toEqual([]);
    expect(purges("const u = await getCurrentUser();\n  const me = u;\n  revalidateTag(tag);\n  if (!me) return;")).toHaveLength(1);
  });
});

describe("#1884 raw cookie or bearer credential as a cache key", () => {
  const RAW = "Raw session credential used as a cache key";
  const cached = (body: string) =>
    run([src("lib/data.ts", `import { unstable_cache } from "next/cache";\nimport { cookies, headers } from "next/headers";\n${body}\n`)]);

  it("reports a key part bound from a credential cookie, at review tier, as a cache-bleed row", () => {
    const hits = titled(
      cached(`export async function getOrders() {\n  const token = (await cookies()).get("session")?.value ?? "";\n  return unstable_cache(async (t: string) => load(t), ["orders", token], { tags: ["orders"] })(token);\n}`),
      RAW,
    );
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ taxonomy: "M9 — Cross-user cache bleed", precisionTier: "review", severity: "Medium" });
    expect(hits[0]?.evidence).toContain(`.get("session")`);
  });

  it("reports the other raw spellings: inline read, Authorization header, a name aliased once, a template, a request cookie", () => {
    const keys = [
      `["orders", (await cookies()).get("session-token")?.value]`,
      `["orders", (await headers()).get("Authorization")]`,
      `["orders", \`orders-\${token}\`]`,
      `["orders", alias]`,
    ];
    for (const key of keys) {
      const body = `export async function f() {\n  const token = (await cookies()).get("auth")?.value;\n  const alias = token;\n  return unstable_cache(async () => load(), ${key}, {})();\n}`;
      expect(titled(cached(body), RAW), key).toHaveLength(1);
    }
    const pages = run([src("lib/p.ts", `import { unstable_cache } from "next/cache";\nexport const f = (req: any) => unstable_cache(async () => load(), ["x", req.cookies.sessionId], {})();\n`)]);
    expect(titled(pages, RAW)).toHaveLength(1);
  });

  it("reports a raw credential passed to a same-file \"use cache\" function, which is keyed on its arguments", () => {
    const hits = titled(
      cached(`async function load(t: string) {\n  "use cache";\n  return fetchOrders(t);\n}\nexport async function page() {\n  const token = (await cookies()).get("session")?.value ?? "";\n  return load(token);\n}`),
      RAW,
    );
    expect(hits).toHaveLength(1);
    expect(hits[0]?.evidence).toContain("`load`");
  });

  it("stays silent on the verified-id key, a locale cookie, and a credential only passed through a call", () => {
    expect(titled(cached(`export async function a() {\n  const s = await getSession();\n  return unstable_cache(async (id: string) => load(id), ["orders", s.user.id, String(s.permissionVersion)], {})(s.user.id);\n}`), RAW)).toEqual([]);
    expect(titled(cached(`export async function b() {\n  const locale = (await cookies()).get("locale")?.value ?? "en";\n  return unstable_cache(async () => load(), ["orders", locale], {})();\n}`), RAW)).toEqual([]);
    expect(titled(cached(`export async function c() {\n  const token = (await cookies()).get("session")?.value ?? "";\n  const userId = verifySession(token).userId;\n  return unstable_cache(async () => load(), ["orders", userId, hash(token)], {})();\n}`), RAW)).toEqual([]);
    expect(titled(cached(`async function load(t: string) {\n  "use cache";\n  return fetchOrders(t);\n}\nexport async function page() {\n  const token = (await cookies()).get("session")?.value ?? "";\n  return load(verifySession(token).userId);\n}`), RAW)).toEqual([]);
  });

  // 255-R1-1: bindings are scoped like the code. A name bound from a cookie in one function must not make a
  // same-named verified value in a sibling function read as a raw credential.
  it("keeps a credential binding inside its own function: a sibling's verified key of the same name is silent", () => {
    const collide = cached(
      `export async function readTheme() {\n  const auth = (await cookies()).get("sid")?.value;\n  return auth ? "dark" : "light";\n}\nexport async function invoices() {\n  const auth = await requireUser();\n  return unstable_cache(async () => load(auth.id), ["invoices", auth.id])();\n}`,
    );
    expect(titled(collide, RAW)).toEqual([]);
    const cachedCall = cached(
      `async function load(t: string) {\n  "use cache";\n  return fetchOrders(t);\n}\nexport async function readTheme() {\n  const token = (await cookies()).get("session")?.value;\n  return token ? "dark" : "light";\n}\nexport async function page() {\n  const token = await getSession();\n  return load(token.userId);\n}`,
    );
    expect(titled(cachedCall, RAW)).toEqual([]);
  });

  it("still reports the raw read when the same function binds and keys on it, beside a verified sibling of the same name", () => {
    const both = cached(
      `export async function invoices() {\n  const auth = await requireUser();\n  return unstable_cache(async () => load(auth.id), ["invoices", auth.id])();\n}\nexport async function orders() {\n  const auth = (await cookies()).get("sid")?.value;\n  return unstable_cache(async () => load(auth), ["orders", auth])();\n}`,
    );
    const hits = titled(both, RAW);
    expect(hits).toHaveLength(1);
    expect(hits[0]?.location).toBe("lib/data.ts:9");
  });

  it("lets a module-level credential read reach a function, and lets a parameter or a verified local of the same name shadow it", () => {
    const head = `const auth = headers().get("authorization");\n`;
    expect(titled(cached(`${head}export async function a() {\n  return unstable_cache(async () => load(), ["x", auth])();\n}`), RAW)).toHaveLength(1);
    expect(titled(cached(`${head}export async function b(auth: string) {\n  return unstable_cache(async () => load(), ["x", auth])();\n}`), RAW)).toEqual([]);
    expect(titled(cached(`${head}export async function c() {\n  const auth = await requireUser();\n  return unstable_cache(async () => load(auth.id), ["x", auth.id])();\n}`), RAW)).toEqual([]);
    const nested = cached(`export async function d() {\n  const token = (await cookies()).get("session")?.value;\n  const inner = () => unstable_cache(async () => load(), ["x", token])();\n  return inner();\n}`);
    expect(titled(nested, RAW)).toHaveLength(1);
  });

  // 255-R2-1: inside one function a name is resolved by block and by position, not by the last declaration in
  // the function body.
  const lineOf = (body: string, needle: string): number => body.split("\n").findIndex((l) => l.includes(needle)) + 3;
  const locations = (findings: Finding[]): string[] => titled(findings, RAW).map((f) => f.location);
  const CACHE_FN = `async function load(t: string) {\n  "use cache";\n  return fetchOrders(t);\n}\n`;

  it("C1/C2: a verified binding in one branch does not decide the other branch, in either order", () => {
    const verifiedFirst = `export async function f(x: boolean) {\n  if (x) {\n    const token = await verifySession();\n    return unstable_cache(async () => load(), ["o", token.userId], {})();\n  } else {\n    const token = (await cookies()).get("session")?.value;\n    return unstable_cache(async () => load(), ["o", token], {})();\n  }\n}`;
    expect(locations(cached(verifiedFirst))).toEqual([`lib/data.ts:${lineOf(verifiedFirst, '["o", token], {}')}`]);
    const rawFirst = `export async function f(x: boolean) {\n  if (x) {\n    const token = (await cookies()).get("session")?.value;\n    return unstable_cache(async () => load(), ["o", token], {})();\n  } else {\n    const token = await verifySession();\n    return unstable_cache(async () => load(), ["o", token.userId], {})();\n  }\n}`;
    expect(locations(cached(rawFirst))).toEqual([`lib/data.ts:${lineOf(rawFirst, '["o", token], {}')}`]);
    // Position alone settles the two orders above; block containment is what keeps a raw read made inside an
    // earlier branch from reaching the verified binding the code after that branch uses.
    const leak = `export async function f(x: boolean) {\n  const token = await verifySession();\n  if (x) {\n    const token = (await cookies()).get("session")?.value;\n    console.log(token);\n  }\n  return unstable_cache(async () => load(), ["o", token.userId], {})();\n}`;
    expect(locations(cached(leak))).toEqual([]);
  });

  it("lets the deeper block win over a shallower declaration of the same name that comes later in the file", () => {
    const body = `export async function f() {\n  {\n    const token = await verifySession();\n    const g = () => unstable_cache(async () => load(), ["o", token.userId], {})();\n    g();\n  }\n  const token = (await cookies()).get("session")?.value;\n  return token;\n}`;
    expect(locations(cached(body))).toEqual([]);
  });

  it("C3: a loop-body binding of the same name does not decide the code before or after the loop", () => {
    const body = `export async function f(xs: string[]) {\n  const token = (await cookies()).get("session")?.value;\n  const out = unstable_cache(async () => load(), ["o", token], {})();\n  for (const x of xs) {\n    const token = String(x);\n  }\n  return out;\n}`;
    expect(locations(cached(body))).toEqual([`lib/data.ts:${lineOf(body, '["o", token], {}')}`]);
    const after = `export async function f(xs: string[]) {\n  const token = (await cookies()).get("session")?.value;\n  for (const x of xs) {\n    const token = String(x);\n  }\n  return unstable_cache(async () => load(), ["o", token], {})();\n}`;
    expect(locations(cached(after))).toEqual([`lib/data.ts:${lineOf(after, '["o", token], {}')}`]);
  });

  it("C4: a destructured verified local in a closure shadows the outer credential", () => {
    const body = `export async function f() {\n  const token = (await cookies()).get("session")?.value;\n  const g = async () => {\n    const { token } = await verifySession();\n    return unstable_cache(async () => load(), ["o", \`k-\${token}\`], {})();\n  };\n  return g();\n}`;
    expect(locations(cached(body))).toEqual([]);
    const arrayPattern = `export async function f() {\n  const token = (await cookies()).get("session")?.value;\n  const g = async () => {\n    const [token] = await verifyAll();\n    return unstable_cache(async () => load(), ["o", token], {})();\n  };\n  return g();\n}`;
    expect(locations(cached(arrayPattern))).toEqual([]);
  });

  it("applies the same block and position rules to a same-file \"use cache\" call (C1, C3)", () => {
    const c1 = `${CACHE_FN}export async function page(x: boolean) {\n  if (x) {\n    const token = await verifySession();\n    return load(token.userId);\n  } else {\n    const token = (await cookies()).get("session")?.value ?? "";\n    return load(token);\n  }\n}`;
    expect(locations(cached(c1))).toEqual([`lib/data.ts:${lineOf(c1, "return load(token);")}`]);
    const c3 = `${CACHE_FN}export async function page(xs: string[]) {\n  const token = (await cookies()).get("session")?.value ?? "";\n  const r = load(token);\n  for (const x of xs) {\n    const token = String(x);\n  }\n  return r;\n}`;
    expect(locations(cached(c3))).toEqual([`lib/data.ts:${lineOf(c3, "const r = load(token);")}`]);
  });

  it("binds every name a destructured credential read introduces, shadows a destructured parameter, and keeps var function-scoped", () => {
    const destructured = `export async function f() {\n  const { value: sid } = (await cookies()).get("session")!;\n  return unstable_cache(async () => load(), ["o", sid], {})();\n}`;
    expect(locations(cached(destructured))).toEqual([`lib/data.ts:${lineOf(destructured, '["o", sid]')}`]);
    const verifiedPattern = `export async function f() {\n  const { value: sid } = await verifySession();\n  return unstable_cache(async () => load(), ["o", sid], {})();\n}`;
    expect(locations(cached(verifiedPattern))).toEqual([]);
    const param = `const auth = headers().get("authorization");\nexport async function g({ auth }: { auth: string }) {\n  return unstable_cache(async () => load(), ["x", auth], {})();\n}`;
    expect(locations(cached(param))).toEqual([]);
    const hoisted = `export async function h(x: boolean) {\n  if (x) {\n    var token = (await cookies()).get("session")?.value;\n  }\n  return unstable_cache(async () => load(), ["o", token], {})();\n}`;
    expect(locations(cached(hoisted))).toEqual([`lib/data.ts:${lineOf(hoisted, '["o", token], {}')}`]);
    const useBefore = `export async function k() {\n  const early = unstable_cache(async () => load(), ["o", token], {})();\n  const token = (await cookies()).get("session")?.value;\n  return early;\n}`;
    expect(locations(cached(useBefore))).toEqual([]);
  });
});

describe("#1885/#1888 whole row returned by getServerSideProps, getStaticProps or a Server Action", () => {
  const PROPS = "returns a whole database row as page props";
  const ACTION_ROW = "returns a whole database row to the client";
  const page = (loader: string, read: string, ret: string, orm?: TargetOrm) =>
    run([src("pages/account.tsx", `import { db } from "../lib/db";\nexport async function ${loader}(ctx: any) {\n  const row = ${read};\n  return ${ret};\n}\nexport default function P() { return null; }\n`)], orm);

  it("reports getServerSideProps returning a whole row in props, as a server-to-client leak at review tier", () => {
    const hits = titled(page("getServerSideProps", `await db.user.findUnique({ where: { id: ctx.id } })`, `{ props: { user: row } }`), PROPS);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ taxonomy: "M9 — Server→client data leak", precisionTier: "review", location: "pages/account.tsx:4" });
    expect(hits[0]?.evidence).toContain("`user` field");
  });

  it("reports the shorthand, spread and bare-props shapes, and keeps reporting on a Prisma target (the data-layer gate does not apply)", () => {
    for (const ret of [`{ props: { row } }`, `{ props: { ...row } }`, `{ props: row }`]) {
      expect(titled(page("getServerSideProps", `await db.user.findUnique({ where: { id: ctx.id } })`, ret), PROPS), ret).toHaveLength(1);
    }
    expect(titled(page("getServerSideProps", `await db.user.findUnique({ where: { id: ctx.id } })`, `{ props: { row } }`, "prisma"), PROPS)).toHaveLength(1);
  });

  it("stays silent on an explicit DTO and on a read narrowed by select or omit", () => {
    expect(titled(page("getServerSideProps", `await db.user.findUnique({ where: { id: ctx.id } })`, `{ props: { account: { name: row.name, plan: row.plan } } }`), PROPS)).toEqual([]);
    expect(titled(page("getServerSideProps", `await db.user.findUnique({ where: { id: ctx.id }, select: { name: true, plan: true } })`, `{ props: { row } }`), PROPS)).toEqual([]);
    expect(titled(page("getServerSideProps", `await db.user.findUnique({ where: { id: ctx.id }, omit: { passwordHash: true } })`, `{ props: { row } }`), PROPS)).toEqual([]);
    expect(titled(page("getServerSideProps", `await db.user.findUnique({ where: { id: ctx.id }, include: { team: true } })`, `{ props: { row } }`), PROPS)).toHaveLength(1);
  });

  it("scopes the raw row to the loader that bound it", () => {
    const files = [src("pages/a.tsx", `import { db } from "../lib/db";\nasync function other() { const row = await db.user.findMany(); return row; }\nexport async function getServerSideProps() {\n  const row = { name: "x" };\n  return { props: { row } };\n}\n`)];
    expect(titled(run(files), PROPS)).toEqual([]);
  });

  it("reports a Server Action returning a whole row, bare, spread or carried, and stays silent on a DTO", () => {
    const action = (ret: string, read = `await db.user.findUnique({ where: { id: session.id } })`) =>
      run([src("app/actions.ts", `"use server";\nimport { db } from "../lib/db";\nexport async function loadAccount(session: any) {\n  const account = ${read};\n  return ${ret};\n}\n`)]);
    for (const ret of [`account`, `{ ...account }`, `{ ok: true, account }`]) {
      const hits = titled(action(ret), ACTION_ROW);
      expect(hits, ret).toHaveLength(1);
      expect(hits[0]).toMatchObject({ taxonomy: "M9 — Server→client data leak", precisionTier: "review" });
    }
    expect(titled(action(`{ displayName: account.displayName, plan: account.plan }`), ACTION_ROW)).toEqual([]);
    expect(titled(action(`account`, `await db.user.findUnique({ where: { id: session.id }, select: { displayName: true } })`), ACTION_ROW)).toEqual([]);
    expect(titled(run([src("app/actions.ts", `"use server";\nimport { db } from "../lib/db";\nexport async function loadAccount(session: any) {\n  const account = await db.user.findUnique({ where: { id: session.id } });\n  return account;\n}\n`)], "prisma"), ACTION_ROW)).toHaveLength(1);
  });

  it("does not read a helper that is not an exported action, or a module marked 'use client'", () => {
    const helper = run([src("app/actions.ts", `"use server";\nimport { db } from "../lib/db";\nasync function internal() { const a = await db.user.findUnique({ where: { id: 1 } }); return a; }\nexport async function go() { await internal(); return { ok: true }; }\n`)]);
    expect(titled(helper, ACTION_ROW)).toEqual([]);
    const client = run([src("pages/c.tsx", `"use client";\nimport { db } from "../lib/db";\nexport async function getServerSideProps() { const row = await db.user.findUnique({ where: { id: 1 } }); return { props: { row } }; }\n`)]);
    expect(titled(client, PROPS)).toEqual([]);
  });
});

describe("#1887 getStaticProps publishing rows of a private model", () => {
  const PUBLISH = "publishes whole";
  const staticPage = (read: string, orm?: TargetOrm) =>
    run([src("pages/list.tsx", `import { db } from "../lib/db";\nexport async function getStaticProps() {\n  const rows = ${read};\n  return { props: { rows }, revalidate: 60 };\n}\n`)], orm);

  it("reports a whole-row read of a sensitive-named model, once, as a cache-audience finding rather than the ordinary row finding", () => {
    const findings = staticPage(`await db.invoice.findMany({ include: { customer: true } })`);
    const hits = titled(findings, PUBLISH);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ taxonomy: "M9 — Cross-user cache bleed", precisionTier: "review" });
    expect(hits[0]?.title).toContain("`invoice`");
    expect(findings.filter((f) => f.taxonomy === "M9 — Server→client data leak")).toEqual([]);
  });

  it("reads the Supabase table name and a plural/underscored model name too", () => {
    expect(titled(staticPage(`await db.from("invoices").select("*")`), PUBLISH)).toHaveLength(1);
    expect(titled(staticPage(`await db.api_keys.findMany()`), PUBLISH)).toHaveLength(1);
    expect(titled(staticPage(`await db.payment.findMany()`, "prisma"), PUBLISH)).toHaveLength(1);
  });

  it("stays silent on a narrowed read of a sensitive model's public projection and on a public model", () => {
    expect(titled(staticPage(`await db.invoice.findMany({ select: { id: true } })`), PUBLISH)).toEqual([]);
    const plans = staticPage(`await db.plan.findMany({ where: { published: true }, select: { name: true, price: true } })`);
    expect(plans.filter((f) => f.location.startsWith("pages/list.tsx"))).toEqual([]);
  });

  it("gives a whole row of a model outside the vocabulary the ordinary props finding, not the audience one", () => {
    const findings = staticPage(`await db.plan.findMany()`);
    expect(titled(findings, PUBLISH)).toEqual([]);
    expect(titled(findings, "`getStaticProps` returns a whole database row as page props")).toHaveLength(1);
  });

  it("does not apply the audience finding to getServerSideProps, which runs per request", () => {
    const findings = run([src("pages/l.tsx", `import { db } from "../lib/db";\nexport async function getServerSideProps() {\n  const rows = await db.invoice.findMany();\n  return { props: { rows } };\n}\n`)]);
    expect(titled(findings, PUBLISH)).toEqual([]);
    expect(titled(findings, "`getServerSideProps` returns a whole database row")).toHaveLength(1);
  });
});

describe("#1886 shared Cache-Control inside a personalized Pages Router response", () => {
  const SHARED = "Authenticated response sent with a shared `Cache-Control`";
  const gssp = (header: string, session = `const session = await getSession(req);`) =>
    run([src("pages/billing.tsx", `import { getSession } from "../lib/session";\nexport async function getServerSideProps({ req, res }: any) {\n  ${session}\n  ${header}\n  return { props: { n: 1 } };\n}\nexport default function B() { return null; }\n`)]);

  it("reports res.setHeader with a shared directive in a getServerSideProps that resolves the session, at review tier", () => {
    const hits = titled(gssp(`res.setHeader("Cache-Control", "public, s-maxage=600, stale-while-revalidate=59");`), SHARED);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ taxonomy: "M9 — Cross-user cache bleed", precisionTier: "review", location: "pages/billing.tsx" });
    expect(titled(gssp(`res.setHeader("cache-control", "s-maxage=60");`), SHARED)).toHaveLength(1);
    expect(titled(gssp(`res.setHeader('Cache-Control', 'public, max-age=300');`), SHARED)).toHaveLength(1);
  });

  it("reports a Pages API handler that resolves the session", () => {
    const api = run([src("pages/api/me.ts", `import { getServerSession } from "next-auth";\nexport default async function handler(req: any, res: any) {\n  const s = await getServerSession(req, res, opts);\n  res.setHeader("Cache-Control", "public, s-maxage=600");\n  res.json({ me: s?.user });\n}\n`)]);
    expect(titled(api, SHARED)).toHaveLength(1);
  });

  it("stays silent on private/no-store, on an anonymous page, and on a page that exports no getServerSideProps", () => {
    expect(titled(gssp(`res.setHeader("Cache-Control", "private, no-store");`), SHARED)).toEqual([]);
    expect(titled(gssp(`res.setHeader("Cache-Control", "public, s-maxage=600");`, `const n = 1;`), SHARED)).toEqual([]);
    const noLoader = run([src("pages/static.tsx", `import { getSession } from "../lib/session";\nconst h = 'res.setHeader("Cache-Control", "public, s-maxage=600")';\nexport default function S() { return getSession() && h; }\n`)]);
    expect(titled(noLoader, SHARED)).toEqual([]);
  });

  it("puts Pages API modules and getServerSideProps pages in the response-building population, and leaves other pages out", () => {
    const files = [
      src("pages/billing.tsx", `export async function getServerSideProps() { return { props: {} }; }\nexport default function B() { return null; }\n`),
      src("pages/api/me.ts", `export default function handler() {}\n`),
      src("pages/plain.tsx", `export default function P() { return null; }\n`),
      src("app/api/x/route.ts", `export async function GET() { return new Response("x"); }\n`),
    ];
    expect(appRouterResponseFiles(files).map((f) => f.path).sort()).toEqual(["app/api/x/route.ts", "pages/api/me.ts", "pages/billing.tsx"]);
  });
});
