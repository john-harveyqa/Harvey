import { describe, expect, it } from "vitest";
import { detectAppRouterFindings } from "./app-router.js";

// GitLab #3833: a write in a function that runs when the promise of a caller check rejects runs exactly for the
// callers the check refuses, so the check is no guard of it. GitLab #3828: a write in a function called where it is
// written is judged as the same write in the enclosing body is.

const AUTH = /missing authorization check/;
const WRITE = "await db.post.update({ where: { id }, data: { done: true } });";
const HEADER = `"use server";
import { db } from "@/lib/db";
import { assertPermission, requireUser } from "@/lib/auth";
import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase";
async function save() { const id = "a"; ${WRITE} }
async function other() { const id = "b"; ${WRITE} }
function logErr(e: unknown) { console.error(e); }
function rethrow(e: unknown) { throw e; }
async function guardLocal() { const s = await auth(); if (!s) throw new Error("no"); }
`;
const NEXTAUTH = { path: "auth.ts", text: 'import NextAuth from "next-auth";\nexport const { auth } = NextAuth({});\n' };
const rows = (body: string) =>
  detectAppRouterFindings([{ path: "app/a.ts", text: `${HEADER}export async function run(id: string) {\n  ${body}\n}\n` }, NEXTAUTH], "next").filter((f) => AUTH.test(f.taxonomy));
const titles = (body: string) => rows(body).map((f) => f.title);
const REFUSED = ["Server Action `run` writes data for a caller its check rejects"];

const HANDLERS = [
  ["inline", `async () => { ${WRITE} }`],
  ["passed by name", "save"],
] as const;

describe.each(HANDLERS)("a write in the rejection handler of a caller check, %s (GitLab #3833)", (form, f) => {
  it.each([
    ["catch", `await requireUser().catch(${f});`],
    ["the second argument of then", `await requireUser().then(logErr, ${f});`],
    ["the second argument of then after undefined", `await requireUser().then(undefined, ${f});`],
    ["finally", `await requireUser().finally(${f});`],
    ["a catch after a then", `await requireUser().then((u) => u).catch(${f});`],
    ["a returned chain", `return requireUser().catch(${f});`],
    ["a check the scan resolves", `await guardLocal().catch(${f});`],
    ["a denial in a then on a session read", `await auth().then((s) => { if (!s) throw new Error("no"); }).catch(${f});`],
    ["a stop on the error getUser returns", `await (await createClient()).auth.getUser().then(({ error }) => { if (error) throw error; }).catch(${f});`],
    ["a check in Promise.all", `await Promise.all([requireUser()]).catch(${f});`],
    ["a check in a function called at once", `await (async () => { await requireUser(); })().catch(${f});`],
    ["a call inside the handler", `await requireUser().catch(async () => { await Promise.all([1].map(${f})); });`],
    ["the same check made again afterwards", `await requireUser().catch(${f});\n  await requireUser();`],
    ["a later step of the chain that checks the caller", `await requireUser().catch(${f}).then(async () => { await requireUser(); });`],
  ])("is reported: %s", (_name, body) => {
    expect(titles(body)).toEqual(REFUSED);
  });

  it("names the check, and does not say the check was not found before the call", () => {
    const [row] = rows(`await requireUser().catch(${f});`);
    expect(row!.evidence).toContain("runs when the caller check `requireUser` rejects");
    expect(row!.evidence).not.toContain("or before that call");
    if (form === "passed by name") expect(row!.evidence).toContain("is reached through `save`");
  });

  it.each([
    ["the first argument of then", `await requireUser().then(${f});`],
    ["the first argument of then beside a rejection handler that writes nothing", `await requireUser().then(${f}, logErr);`],
    ["a check awaited before", `await requireUser();\n  await fetch("/x").catch(${f});`],
    ["a check awaited before the chain on the same check", `await requireUser();\n  await requireUser().catch(${f});`],
    ["a check awaited while the promise is made", `await fetch(await requireUser()).catch(${f});`],
    ["a check around the whole chain", `await requireUser().then(async () => { await fetch("/x").catch(${f}); });`],
    ["a check inside the handler", `await requireUser().catch(async () => { await requireUser(); await Promise.all([1].map(${f})); });`],
  ])("stays silent: %s", (_name, body) => {
    expect(titles(body)).toEqual([]);
  });

  // A session read refuses nobody by rejecting, so it gets no refused verdict and keeps main's answer.
  it("keeps main's answer for a session read nothing denies on", () => {
    expect(titles(`await auth().catch(${f});`)).toEqual(form === "inline" ? ["Server Action `run` writes data without denying a caller who has no session"] : []);
  });
});

// 470-R1-1: a refusal that is caught, or is a plain `return`, does not reject the promise. The handler of a rejection
// then does not run for the refused caller; a `finally` still does.
const STAY = [
  ["caught by a try inside the function", "(async () => { try { await requireUser(); } catch { return; } await fetch(id); })()"],
  ["caught on the check inside the function", "(async () => { const u = await requireUser().catch(() => null); if (!u) return; await fetch(id); })()"],
  ["caught where the promise is awaited", "(async () => { const p = requireUser(); try { await p; } catch { return; } await fetch(id); })()"],
  ["caught earlier on the chain", "requireUser().catch(() => null).then((u) => { if (!u) return; return fetch(id); })"],
  ["caught by a function passed by name", "requireUser().catch(logErr)"],
  ["caught by the second argument of a then", "requireUser().then(() => fetch(id), logErr)"],
  ["dropped with its promise", "(async () => { void requireUser(); await fetch(id); })()"],
  ["settled by Promise.allSettled", "(async () => { await Promise.allSettled([requireUser()]); })()"],
  ["a return in a then on a session read", "auth().then(async (s) => { if (!s) return; await fetch(id); })"],
  ["a return in a then inside Promise.all", "Promise.all([auth().then(async (s) => { if (!s) return; await fetch(id); })])"],
  ["a return before a throw for another reason", 'auth().then(async (s) => { if (!s) return; if (!(await fetch(id))) throw new Error("x"); })'],
  ["a return before a check of the same session", "(async () => { const s = await auth(); if (!s) return; await requireUser(); })()"],
  ["a check passed by name and caught", 'fetch("/x").then(requireUser).catch(logErr)'],
] as const;
const REJECT = [
  ["thrown again by the catch", "(async () => { try { await requireUser(); } catch (e) { console.error(e); throw e; } })()"],
  ["thrown again earlier on the chain", "requireUser().catch((e) => { throw e; })"],
  ["thrown again by a function passed by name", "requireUser().catch(rethrow)"],
  ["turned into a redirect", 'requireUser().catch(() => redirect("/login")).then(() => fetch(id))'],
  ["caught, then thrown on the empty value", '(async () => { const u = await requireUser().catch(() => null); if (!u) throw new Error("no"); })()'],
  ["caught, then thrown by the next step", 'requireUser().catch(() => null).then((u) => { if (!u) throw new Error("no"); })'],
  ["a returned redirect on a session read", '(async () => { const s = await auth(); if (!s) return redirect("/x"); })()'],
  ["a returned rejection on a session read", 'auth().then((s) => { if (!s) return Promise.reject(new Error("no")); })'],
  ["a member read that throws for no session", "(async () => { const s = await auth(); await fetch(s.user.id); })()"],
  ["awaited through a name", "(async () => { const p = requireUser(); await p; })()"],
  ["a check in the step after one that returned", "auth().then((s) => { if (!s) return; }).then(async () => { await requireUser(); })"],
  ["a permission check after a return for no session", '(async () => { const s = await auth(); if (!s) return; await assertPermission("write"); })()'],
  ["a permission check after that return, in a then", 'auth().then(async (s) => { if (!s) return; await assertPermission("write"); })'],
  ["a second check that is caught", "requireUser().then(async () => { await requireUser().catch(logErr); })"],
] as const;

describe.each(HANDLERS)("whether a refusal reaches the handler as a rejection, %s (470-R1-1)", (form, f) => {
  it.each(STAY)("does not say the write runs for a refused caller: %s", (name, promise) => {
    // The one row main gives for these forms, on the order of the read and the write, is kept as it was.
    const kept = form === "inline" && name === "a return in a then on a session read" ? ["Server Action `run` writes data before its caller check runs"] : [];
    expect(titles(`await ${promise}.catch(${f});`)).toEqual(kept);
    expect(titles(`await ${promise}.then(logErr, ${f});`)).toEqual([]);
    expect(titles(`await ${promise}.finally(${f});`)).toEqual(REFUSED);
  });

  // Each name is followed once, so names whose promises await each other end the search.
  it("ends on promises that await each other", () => {
    const loop = "const p = (async () => { await q; })();\n  const q = (async () => { await p; await requireUser().catch(() => null); })();\n  await p; await q;";
    expect(titles(`await (async () => { ${loop} })().catch(${f});`)).toEqual([]);
    expect(titles(`await (async () => { ${loop.replace(".catch(() => null)", "")} })().catch(${f});`)).toEqual(REFUSED);
  });

  it.each(REJECT)("is reported: %s", (_name, promise) => {
    for (const step of [`catch(${f})`, `then(logErr, ${f})`, `finally(${f})`]) expect(titles(`await ${promise}.${step};`)).toEqual(REFUSED);
  });

  // The forms main gave no row for stay without one, in one file and in either order.
  it("stays silent on correct code beside an action that is reported", () => {
    const quiet = [STAY[0], STAY[1], STAY[3], STAY[9]].map(([, p], i) => `export async function quiet${i}(id: string) { await ${p}.catch(${f}); }\n`);
    const all = [...quiet, `export async function run(id: string) { await requireUser().catch(${f}); }\n`];
    for (const order of [all, [...all].reverse()]) {
      const found = detectAppRouterFindings([{ path: "app/a.ts", text: HEADER + order.join("") }, NEXTAUTH], "next").filter((x) => AUTH.test(x.taxonomy));
      expect(found.map((x) => x.title)).toEqual(REFUSED);
    }
  });
});

describe.each(HANDLERS)("a check passed by name to a promise step, %s (470-R1-2)", (_form, f) => {
  it.each([
    ["on a call", 'fetch("/x").then(requireUser)'],
    ["before another step", 'fetch("/x").then(requireUser).then(() => fetch(id))'],
    ["inside Promise.all", 'Promise.all([fetch("/x").then(requireUser)])'],
    ["inside a function called at once", '(async () => { await fetch("/x").then(requireUser); })()'],
  ])("is named as the check that rejects: %s", (_name, promise) => {
    for (const step of [`catch(${f})`, `then(logErr, ${f})`, `finally(${f})`]) {
      const found = rows(`await ${promise}.${step};`);
      expect(found.map((x) => x.title)).toEqual(REFUSED);
      expect(found[0]!.evidence).toContain("runs when the caller check `requireUser` rejects");
    }
  });

  it("still guards the write that follows it, and does not undo a check made before", () => {
    expect(titles(`await fetch("/x").then(requireUser).then(${f});`)).toEqual([]);
    expect(titles(`await requireUser();\n  await fetch("/x").then(requireUser).catch(${f});`)).toEqual([]);
  });
});

describe("a check in the other argument of the then (GitLab #3833)", () => {
  it.each(HANDLERS)("does not guard the write, %s", (_form, f) => {
    expect(titles(`await requireUser().then(async () => { await requireUser(); }, ${f});`)).toEqual(REFUSED);
    // No check rejects the promise here, so main's answer stands.
    expect(titles(`await fetch("/x").then(async () => { await requireUser(); }, ${f});`)).toEqual(_form === "inline" ? [] : ["Server Action `run` writes data before its caller check runs"]);
  });
});

describe("the function that runs on the rejection (GitLab #3833)", () => {
  it("is found under the name of a function the action declares", () => {
    const h = `const h = async () => { ${WRITE} };\n  `;
    expect(titles(`${h}await requireUser().catch(h);`)).toEqual(REFUSED);
    expect(titles(`${h}await requireUser().catch(() => h());`)).toEqual(REFUSED);
    expect(titles(`${h}await requireUser();\n  await h();`)).toEqual([]);
  });

  it("is the one named when both arguments of then write", () => {
    for (const [a, b] of [["save", "other"], ["other", "save"]] as const) {
      const [row, ...more] = rows(`await requireUser().then(${a}, ${b});`);
      expect(more).toEqual([]);
      expect(row!.title).toBe(REFUSED[0]);
      expect(row!.evidence).toContain(`is reached through \`${b}\``);
    }
  });

  // Several actions in one run, in both orders: a verdict on a passed function is kept for the scan.
  it("is judged per action when several hand the same function on", () => {
    const action = (name: string, body: string) => `export async function ${name}(id: string) { ${body} }\n`;
    const all = [action("refused", "await requireUser().catch(save);"), action("checked", "await requireUser().then(save);"), action("both", "await requireUser(); await requireUser().catch(save);")];
    for (const order of [all, [...all].reverse()]) {
      const found = detectAppRouterFindings([{ path: "app/a.ts", text: HEADER + order.join("") }, NEXTAUTH], "next").filter((f) => AUTH.test(f.taxonomy));
      expect(found.map((f) => f.title)).toEqual(["Server Action `refused` writes data for a caller its check rejects"]);
    }
  });
});


describe.each(HANDLERS)("where no refusal reaches the handler, the answer is main's, %s (470-R2-1)", (_form, f) => {
  it.each([
    ["Promise.all, caught on the chain", "Promise.all([requireUser(), fetch(id)]).catch(() => null).then((r) => { if (!r) return; return fetch(id); })"],
    ["Promise.race, caught on the chain", "Promise.race([requireUser(), fetch(id)]).catch(() => null).then((r) => { if (!r) return; return fetch(id); })"],
    ["a check caught inside Promise.all", "Promise.all([requireUser().catch(() => null), fetch(id)])"],
    ["Promise.all, caught by the second argument of a then", "Promise.all([requireUser(), fetch(id)]).then((u) => u, logErr)"],
    ["a session read that returns, before a step named like a check", "(async () => { const s = await auth(); if (!s) return; await ensureCustomer(id); })()"],
    ["a session read that returns, before an unresolved permission check", "(async () => { const s = await auth(); if (!s) return; await requireAdmin(); })()"],
  ])("stays silent: %s", (_name, promise) => {
    expect(titles(`await ${promise}.catch(${f});`)).toEqual([]);
    expect(titles(`await ${promise}.then(logErr, ${f});`)).toEqual([]);
  });

  it.each([
    ["allSettled never rejects", 'await Promise.allSettled([assertPermission("w")]).catch(@);'],
    ["a session read no rejection handler denies on", "await auth().then(logErr).catch((e) => { throw e; }).catch(@);"],
    ["a sign-in check awaited by name before", "await fetch(id).then(requireUser);\n  await requireUser().catch(@);"],
    ["a sign-in check awaited in Promise.race before", "await Promise.race([requireUser()]);\n  await fetch(id).then(requireUser).catch(@);"],
    ["a check by name after one whose refusal skips it", "await requireUser().then(requireUser, () => null).catch(@);"],
    ["a check awaited by name before a finally", "await fetch(id).then(requireUser);\n  await requireUser().finally(@);"],
  ])("gives no refused row where %s", (_name, body) => {
    expect(titles(body.replace("@", f))).not.toContain(REFUSED[0]);
  });
});

describe.each(HANDLERS)("a rejection handler behind a check that does not guard it, %s (470-S2-1)", (_form, f) => {
  it.each([
    ["a conditional check before Promise.all", "if (id) { await requireUser(); }\n  await Promise.all([guardLocal()]).catch(@);"],
    ["a swallowed check before a function called at once", "try { await requireUser(); } catch (e) { logErr(e); }\n  await (async () => { await guardLocal(); })().catch(@);"],
    ["a check named in the other argument of the then, after Promise.race", "await Promise.race([guardLocal()]).then(requireUser, @);"],
    ["a check named in the other argument of the then, after Promise.all", "await Promise.all([guardLocal(), fetch(id)]).then(requireUser, @);"],
    ["a conditional check before the same check", "if (id) { await requireUser(); }\n  await requireUser().catch(@);"],
  ])("is reported: %s", (_name, body) => {
    expect(titles(body.replace("@", f))).toEqual(REFUSED);
  });
});

describe.each(HANDLERS)("a check that stops nobody first, %s (470-S2-2)", (_form, f) => {
  it.each([
    ["an unawaited check before", "void requireUser();\n  await requireUser().catch(@);"],
    ["an unawaited check in the same function", "await (async () => { void requireUser(); await requireUser(); })().catch(@);"],
    ["a check by name on a session read", "await auth().then(requireUser).catch(@);"],
    ["that check before another step", "await auth().then(requireUser).then(logErr).catch(@);"],
    ["that check with the handler as the second argument of then", "await auth().then(requireUser).then(logErr, @);"],
    ["the same check by name in the first argument of then", "await requireUser().then(requireUser, @);"],
    ["a check by name after a caught one", "await requireUser().catch(() => null).then(requireUser).catch(@);"],
    ["a finally on allSettled", "await Promise.allSettled([requireUser()]).finally(@);"],
  ])("is reported: %s", (_name, body) => {
    expect(titles(body.replace("@", f))).toEqual(REFUSED);
  });
});

const SB = "const sb = await createClient();\n  ";
const IN_PLACE = [
  ["awaited", (b: string) => `await (async () => { ${b} })();`],
  ["returned", (b: string) => `return (async () => { ${b} })();`],
  ["a function expression", (b: string) => `await (async function () { ${b} })();`],
  ["two deep", (b: string) => `await (async () => { await (async () => { ${b} })(); })();`],
] as const;

describe.each(IN_PLACE)("a write in a function called in place is judged as in the enclosing body, %s (GitLab #3828)", (_form, inPlace) => {
  const ERROR = `${SB}const { error } = await sb.auth.getUser();\n  `;
  const CLAIMS = `${SB}const { data } = await sb.auth.getClaims();\n  `;
  const SESSION = "const s = await auth();\n  ";
  it.each([
    ["finally, a stop on the error getUser returns", ERROR, `try { if (error) redirect("/login"); } finally { ${WRITE} }`],
    ["catch, a redirect on the error getUser returns", ERROR, `try { if (error) redirect("/login"); } catch { ${WRITE} }`],
    ["finally, a throw on that error", ERROR, `try { if (error) throw error; } finally { ${WRITE} }`],
    ["finally, a denial on the claims", CLAIMS, `try { if (!data) redirect("/login"); } finally { ${WRITE} }`],
    ["finally, a denial on a session", SESSION, `try { if (!s) redirect("/login"); } finally { ${WRITE} }`],
    ["finally, a check that denies", "", `try { await requireUser(); } finally { ${WRITE} }`],
    ["catch, a check that denies", "", `try { await requireUser(); } catch { ${WRITE} }`],
  ])("reports it in %s", (_name, before, body) => {
    expect(titles(before + body)).toHaveLength(1);
    expect(titles(before + inPlace(body))).toEqual(titles(before + body));
  });

  it.each([
    ["after a stop on the error getUser returns", ERROR, `if (error) redirect("/login"); ${WRITE}`],
    ["after a denial on the claims", CLAIMS, `if (!data) redirect("/login"); ${WRITE}`],
    ["in a finally after the denial", SESSION, `if (!s) redirect("/login"); try { console.log(1); } finally { ${WRITE} }`],
    ["in the try after the check", "", `try { await requireUser(); ${WRITE} } catch (e) { console.error(e); }`],
  ])("stays silent %s", (_name, before, body) => {
    expect(titles(before + body)).toEqual([]);
    expect(titles(before + inPlace(body))).toEqual([]);
  });
});
