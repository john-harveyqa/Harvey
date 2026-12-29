import { describe, expect, it } from "vitest";
import { detectAppRouterFindings } from "./app-router.js";

// GitLab #3833: a write in a function that runs when the promise of a caller check rejects runs exactly for the
// callers the check refuses, so the check is no guard of it. GitLab #3828: a write in a function called where it is
// written is judged as the same write in the enclosing body is.

const AUTH = /missing authorization check/;
const WRITE = "await db.post.update({ where: { id }, data: { done: true } });";
const HEADER = `"use server";
import { db } from "@/lib/db";
import { requireUser } from "@/lib/auth";
import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase";
async function save() { const id = "a"; ${WRITE} }
async function other() { const id = "b"; ${WRITE} }
function logErr(e: unknown) { console.error(e); }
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

  it("is reported for a session read as one nothing denies on", () => {
    expect(titles(`await auth().catch(${f});`)).toEqual(["Server Action `run` writes data without denying a caller who has no session"]);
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
