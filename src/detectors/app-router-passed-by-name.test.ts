import { describe, expect, it, vi } from "vitest";
import { detectAppRouterFindings } from "./app-router.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #3685: a write inside a function a Server Action hands to a call by its name (`items.map(save)`,
// `Array.from(items, save)`) drew no missing-authorization row, because the write check read only the action's own
// body. The receiving call is now a write of the action when the function is declared at the top level of the same
// file, writes, and makes no caller check of its own.

const AUTH = /missing authorization check/;
const HEADER = '"use server";\nimport { db } from "@/lib/db";\nimport { requireUser } from "@/lib/auth";\n';
const HELPERS = "async function each<T>(xs: T[], f: (x: T) => unknown) { for (const x of xs) await f(x); }\ndeclare function fetchOne(): Promise<{ id: string }>;\n";
const WRITE = "await db.post.update({ where: { id: item.id }, data: { done: true } });";
const SAVE = `async function save(item: { id: string }) { ${WRITE} }\n`;
const SAVE_CHECKED = `async function save(item: { id: string }) { await requireUser(); ${WRITE} }\n`;
const action = (body: string, name = "run") => `export async function ${name}(items: { id: string }[]) {\n  ${body}\n}\n`;
const scan = (files: Record<string, string>) => detectAppRouterFindings(Object.entries(files).map(([path, text]) => ({ path, text })), "next");
const authRows = (files: Record<string, string>) => scan(files).filter((f) => AUTH.test(f.taxonomy));
const one = (body: string, save = SAVE) => authRows({ "app/a.ts": `${HEADER}${HELPERS}${save}${action(body)}` });

const FORMS = [
  ["a collection method", "items.map(save);"],
  ["Promise.all over a collection method", "await Promise.all(items.map(save));"],
  ["forEach", "items.forEach(save);"],
  ["filter", "items.filter(save);"],
  ["flatMap", "items.flatMap(save);"],
  ["Array.from", "Array.from(items, save);"],
  ["a helper that calls what it is given", "await each(items, save);"],
  ["bind as the argument", "items.map(save.bind(null));"],
  ["a timer", "setTimeout(save, 0);"],
  ["then", "await fetchOne().then(save);"],
] as const;

describe("a write in a function a Server Action passes by name (GitLab #3685)", () => {
  it.each(FORMS)("reports the action and names the write: %s", (_name, body) => {
    const rows = one(body);
    expect(rows.map((f) => f.title)).toEqual(["Server Action `run` mutates data with no visible auth check"]);
    expect(rows[0]!.evidence).toContain("The write (`update`, line 6) is reached through `save`, which `run` hands by name to the call at line 8. No caller check was found to run before that write on every path, in `save` or before that call. (GitLab #3685.)");
    expect(rows[0]!.severity).toBe("High");
  });

  it.each(FORMS)("stays silent when the passed function checks the caller itself: %s", (_name, body) => {
    expect(one(body, SAVE_CHECKED)).toEqual([]);
  });

  it.each(FORMS)("stays silent when the action checks the caller before the call: %s", (_name, body) => {
    expect(one(`await requireUser();\n  ${body}`)).toEqual([]);
  });

  it.each(FORMS)("reports the write before the check when the action checks after the call: %s", (_name, body) => {
    const rows = one(`${body}\n  await requireUser();`);
    expect(rows.map((f) => f.title)).toEqual(["Server Action `run` writes data before its caller check runs"]);
    expect(rows[0]!.evidence).toContain("is reached through `save`, which `run` hands by name to the call at line 8");
    expect(rows[0]!.location).toBe("app/a.ts:8");
  });

  it("reads a function bound to a constant, and a Prisma verb on a database receiver", () => {
    for (const save of [`const save = async (item: { id: string }) => { ${WRITE} };\n`, `const save = async function (item: { id: string }) { ${WRITE} };\n`, "async function save(item: { id: string }) { await db.post.createMany({ data: [item] }); }\n"]) {
      expect(one("items.map(save);", save)).toHaveLength(1);
      expect(one("await requireUser();\n  items.map(save);", save)).toEqual([]);
    }
  });

  it("does not take a function with no write, or one whose only mutation is on a built-in collection", () => {
    expect(one("items.map(save);", "async function save(item: { id: string }) { console.log(item.id); }\n")).toEqual([]);
    expect(one("items.map(save);", "const seen = new Map<string, number>();\nfunction save(item: { id: string }) { seen.delete(item.id); }\n")).toEqual([]);
    expect(one("items.map(save);", "function save(item: { id: string }) { Object.create(item); }\n")).toEqual([]);
  });

  it("follows a function that hands another one on, and names the write at the end", () => {
    const text = `${HEADER}${SAVE}async function all(items: { id: string }[]) { await Promise.all(items.map(save)); }\n${action("await each([items], all);")}${HELPERS}`;
    const rows = authRows({ "app/a.ts": text });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("The write (`update`, line 4) is reached through `all`");
    expect(authRows({ "app/a.ts": text.replace("async function save(item: { id: string }) {", "async function save(item: { id: string }) { await requireUser();") })).toEqual([]);
  });

  it("ends on two functions that hand each other on, and on a long chain of them", () => {
    const loop = `${HEADER}async function a(items: { id: string }[]) { [items].map(b); }\nasync function b(items: { id: string }[]) { [items].map(a); ${WRITE.replace("item.id", "items[0]!.id")} }\n${action("[items].map(a);")}`;
    expect(authRows({ "app/a.ts": loop })).toHaveLength(1);
    const n = 3000;
    const chain = `${HEADER}${Array.from({ length: n }, (_, i) => `async function s${i}(items: { id: string }[]) { ${i === n - 1 ? WRITE.replace("item.id", "items[0]!.id") : `[items].map(s${i + 1});`} }`).join("\n")}\n${action("[items].map(s0);")}`;
    const rows = authRows({ "app/a.ts": chain });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`The write (\`update\`, line ${n + 3}) is reached through \`s0\``);
  });

  // Several units in one run, in both orders: the verdict on a function is kept for the scan.
  it("judges each action on its own when several pass the same function, in either order", () => {
    const open = action("items.map(save);", "open");
    const guarded = action("await requireUser();\n  items.map(save);", "guarded");
    const late = action("items.forEach(save);\n  await requireUser();", "late");
    for (const order of [[open, guarded, late], [late, guarded, open], [guarded, open, late]]) {
      const rows = authRows({ "app/a.ts": `${HEADER}${SAVE}${order.join("")}` });
      expect(rows.map((f) => f.title).sort()).toEqual(["Server Action `late` writes data before its caller check runs", "Server Action `open` mutates data with no visible auth check"]);
    }
    const files = (save: string) => ({ "app/a.ts": `${HEADER}${save}${action("items.map(save);")}`, "app/b.ts": `${HEADER}${SAVE}${action("items.map(save);", "other")}` });
    expect(authRows(files(SAVE_CHECKED)).map((f) => f.location)).toEqual(["app/b.ts:5"]);
    expect(authRows(Object.fromEntries(Object.entries(files(SAVE_CHECKED)).reverse())).map((f) => f.location)).toEqual(["app/b.ts:5"]);
    expect(authRows(files(SAVE))).toHaveLength(2);
  });

  it("keeps a write of the action's own beside a passed one, and reports the earlier unguarded one", () => {
    const rows = one(`items.map(save);\n  await requireUser();\n  await db.post.delete({ where: { id: items[0]!.id } });`);
    expect(rows.map((f) => f.title)).toEqual(["Server Action `run` writes data before its caller check runs"]);
    expect(rows[0]!.location).toBe("app/a.ts:8");
    expect(one(`await requireUser();\n  items.map(save);\n  await db.post.delete({ where: { id: items[0]!.id } });`)).toEqual([]);
  });

  // The forms this change leaves unread (see the comment at passedOpenWrites): each is silent, as before.
  it.each([
    ["a direct call", "await save(items[0]!);", SAVE],
    ["a name bound to the function first", "const f = save;\n  items.map(f);", SAVE],
    ["a name the action declares itself", "const save = (x: unknown) => x;\n  items.map(save);", SAVE],
    ["a function reassignable at the top level", "items.map(save);", `let save = async (item: { id: string }) => { ${WRITE} };\n`],
    ["a method", "items.map(repo.save);", `const repo = { async save(item: { id: string }) { ${WRITE} } };\n`],
    ["an arrow that calls it", "items.map((item) => save(item));", SAVE],
    ["a call whose own name holds a caller-check word", "await requireUser(save);", SAVE],
  ] as const)("does not read %s", (_name, body, save) => {
    expect(one(body, save)).toEqual([]);
  });

  it("does not read a function imported from another file", () => {
    const files = { "lib/save.ts": `import { db } from "@/lib/db";\nexport ${SAVE}`, "app/a.ts": `"use server";\nimport { save } from "@/lib/save";\n${action("items.map(save);")}` };
    expect(authRows(files)).toEqual([]);
  });

  // Review round 1 of the pull request. A passed call is judged only when the action's own writes draw no report,
  // so it can add a report and never remove one (419-R1-1, 419-S1-1).
  describe("an action that also writes itself keeps the report its own writes draw", () => {
    const CLAIMS = 'import { createClient } from "@/lib/supabase";\nimport { auth } from "@/lib/auth";\n';
    const rowsOf = (body: string, save = SAVE) => authRows({ "app/a.ts": `${HEADER}${CLAIMS}${HELPERS}${save}${action(body)}` });
    const own = (body: string) => rowsOf(body.replace(/each\(items, save\)|items\.map\(save\)/g, "console.log(items)"));

    it.each([
      ["a session condition around the passed call only, then a write of the action's own", "if (await auth()) { await each(items, save); }\n  await db.post.create({ data: { id: items[0]!.id } });"],
      ["a write on a receiver the pass does not place, a claims check, then the passed call", 'const supabase = await createClient();\n  await supabase.rpc("bump", { id: items[0]!.id });\n  const { data: claims } = await supabase.auth.getClaims();\n  if (!claims) throw new Error("no");\n  await Promise.all(items.map(save));'],
      ["the passed call under the claims, the other write before it", 'const supabase = await createClient();\n  await supabase.rpc("bump", { id: items[0]!.id });\n  const { data: claims } = await supabase.auth.getClaims();\n  if (claims) { items.map(save); }'],
      ["the passed call under the claims, the other write after it", 'const supabase = await createClient();\n  const { data: claims } = await supabase.auth.getClaims();\n  if (claims) { items.map(save); }\n  await supabase.rpc("bump", { id: items[0]!.id });'],
    ])("reports as without the passed call: %s", (_name, body) => {
      const rows = rowsOf(body);
      expect(rows).toHaveLength(1);
      // The same row as the action draws with the passed call replaced by a call that writes nothing.
      expect(rows.map((f) => [f.title, f.location, f.evidence])).toEqual(own(body).map((f) => [f.title, f.location, f.evidence]));
      expect(rows[0]!.evidence).not.toContain("hands by name");
    });

    it("judges the passed call when the action's own writes are all guarded", () => {
      const rows = rowsOf("items.map(save);\n  await requireUser();\n  await db.post.delete({ where: { id: items[0]!.id } });");
      expect(rows.map((f) => f.location)).toEqual(["app/a.ts:10"]);
      expect(rows[0]!.evidence).toContain("hands by name to the call at line 10");
    });
  });

  // 419-R1-2: a function handed by name to a check runs only after it, as an inline callback does.
  it("stays silent on a function handed to a check that can deny, and on one that denies on the read it is handed", () => {
    expect(one("await requireUser().then(save);")).toEqual([]);
    const onAbsence = `async function save(s: { user: { id: string } } | null) { if (!s) throw new Error("no"); await db.post.update({ where: { id: s.user.id }, data: {} }); }\n`;
    const onRead = "async function save(s: { user: { id: string } }) { await db.post.update({ where: { id: s.user.id }, data: {} }); }\n";
    const ignores = 'async function save(_s: unknown) { await db.post.update({ where: { id: "x" }, data: {} }); }\n';
    const auth = 'import { auth } from "@/lib/auth";\n';
    expect(one("await auth().then(save);", auth + onAbsence)).toEqual([]);
    expect(one("await auth().then(save);", auth + onRead)).toEqual([]);
    expect(one("await auth().then(save);", auth + ignores)).toHaveLength(1);
  });

  // 419-R1-3: one defect, one finding. The purge check leaves the action to the write check.
  it("draws one authorization row for a passed write beside a cache purge on a client value", () => {
    const text = `${HEADER}import { revalidatePath } from "next/cache";\n${SAVE}export async function run(items: { id: string; path: string }[]) {\n  await Promise.all(items.map(save));\n  revalidatePath(items[0]!.path);\n}\n`;
    const rows = authRows({ "app/a.ts": text });
    expect(rows.map((f) => f.title)).toEqual(["Server Action `run` mutates data with no visible auth check"]);
  });

  // 419-R1-4: the sentence says what was found, for a function whose check comes after its write or on one branch.
  it.each([
    ["after its write", `async function save(item: { id: string }) { ${WRITE} await requireUser(); }\n`],
    ["on one branch", `async function save(item: { id: string }) { if (item.id.length > 5) await requireUser(); ${WRITE} }\n`],
  ])("does not say the function makes no caller check when it has one %s", (_name, save) => {
    const rows = one("items.map(save);", save);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("The write (`update`, line 6) is reached through `save`, which `run` hands by name to the call at line 8. No caller check was found to run before that write on every path, in `save` or before that call. (GitLab #3685.)");
    expect(rows[0]!.evidence).not.toContain("makes no caller check");
  });

  // 419-R2-1, 419-S2-1: the sentence names the write that was judged unguarded, not the function's first write.
  describe("names the unguarded write of a function whose first write is guarded", () => {
    const GUARDED = "await db.mine.update({ where: { id: item.id }, data: {} });";
    const OPEN = "await db.all.delete({ where: { id: item.id } }); // open";
    it.each([
      ["a guarded branch, then an open write", `  if (item.own) {\n    await requireUser();\n    ${GUARDED}\n  }\n  ${OPEN}`],
      ["if and else", `  if (item.own) {\n    await requireUser();\n    ${GUARDED}\n  } else {\n    ${OPEN}\n  }`],
      ["a session read with a denial in one arm, an open else arm", `  if (item.own) {\n    const s = await auth();\n    if (!s) throw new Error("no");\n    ${GUARDED}\n  } else {\n    ${OPEN}\n  }`],
      ["an early return", `  if (item.own) {\n    await requireUser();\n    ${GUARDED}\n    return;\n  }\n  ${OPEN}`],
      ["the open write in the catch arm", `  try {\n    await requireUser();\n    ${GUARDED}\n  } catch {\n    ${OPEN}\n  }`],
      ["switch arms", `  switch (item.kind) {\n    case "a":\n      await requireUser();\n      ${GUARDED}\n      break;\n    default:\n      ${OPEN}\n  }`],
    ])("%s", (_name, body) => {
      const text = `${HEADER}import { auth } from "@/lib/auth";\n${HELPERS}async function save(item: { id: string; own?: boolean; kind?: string }) {\n${body}\n}\n${action("items.map(save);")}`;
      const open = text.split("\n").findIndex((l) => l.includes("// open")) + 1;
      const rows = authRows({ "app/a.ts": text });
      expect(rows).toHaveLength(1);
      expect(rows[0]!.evidence).toContain(`The write (\`delete\`, line ${open}) is reached through \`save\``);
      expect(rows[0]!.evidence).not.toContain("`update`");
    });
  });

  // 419-R1-5, 419-S1-3: a call is decided once, over every function it receives.
  it.each([
    ["then(save, logErr)", "await Promise.resolve(items[0]!).then(save, logErr);"],
    ["then(logErr, save)", "await Promise.resolve(items[0]!).then(logErr, save);"],
    ["each(items, save, safe)", "await each(items, save, safe);"],
    ["each(items, safe, save)", "await each(items, safe, save);"],
    ["each(items, logErr, safe, save, logErr)", "await each(items, logErr, safe, save, logErr);"],
  ])("reports a call that receives several functions whichever comes last: %s", (_name, body) => {
    const more = `function logErr(e: unknown) { console.error(e); }\nasync function safe(item: { id: string }) { await requireUser(); ${WRITE} }\n`;
    const rows = one(body, SAVE + more);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("is reached through `save`");
    expect(one(body.replace(/\bsave\b/g, "safe"), SAVE + more)).toEqual([]);
  });

  // 419-S1-2: the first write of a function is read once, however often the function is passed.
  it("names the first write of a large function passed many times", () => {
    const n = 400;
    const big = `async function save(item: { id: string }) {\n${Array.from({ length: n }, () => `  ${WRITE}`).join("\n")}\n}\n`;
    const rows = one(Array.from({ length: n }, () => "items.map(save);").join("\n  "), big);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("The write (`update`, line 7) is reached through `save`");
  });

  // The issue measured the same gap on next-safe-action actions.
  it("reports a next-safe-action action that passes the function, and stays silent behind a middleware that denies", () => {
    const nsa = 'import { createSafeActionClient } from "next-safe-action";\nimport { getServerSession } from "next-auth";\n';
    const denies = ".use(async ({ next }) => { const s = await getServerSession(); if (!s) throw new Error('no'); return next({ ctx: { user: s.user } }); })";
    const files = (chain: string, save = SAVE) => ({
      "lib/c.ts": `${nsa}export const c = createSafeActionClient()${chain};\n`,
      "app/a.ts": `"use server";\nimport { c } from "@/lib/c";\nimport { db } from "@/lib/db";\nimport { requireUser } from "@/lib/auth";\n${save}export const go = c.inputSchema(S).action(async ({ parsedInput: { items } }) => { await Promise.all(items.map(save)); });\n`,
    });
    const rows = authRows(files(""));
    expect(rows.map((f) => f.location)).toEqual(["app/a.ts:6"]);
    expect(rows[0]!.evidence).toContain("is reached through `save`, which `go` hands by name to the call at line 6");
    expect(authRows(files(denies))).toEqual([]);
    expect(authRows(files("", SAVE_CHECKED))).toEqual([]);
  });

  it("draws the input-validation row for such an action as for one that writes itself", () => {
    const titles = scan({ "app/a.ts": `${HEADER}${SAVE}${action("items.map(save);")}` }).filter((f) => f.severity !== "Info").map((f) => f.title);
    expect(titles).toEqual(["Server Action `run` mutates data with no visible auth check", "Server Action `run` has no input schema validation"]);
  });
});
