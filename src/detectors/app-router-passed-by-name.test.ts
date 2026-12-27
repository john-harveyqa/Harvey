import { describe, expect, it } from "vitest";
import { detectAppRouterFindings } from "./app-router.js";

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
    expect(rows[0]!.evidence).toContain("The write (`update`, line 6) is in `save`, which `run` hands by name to the call at line 8 and which makes no caller check of its own. (GitLab #3685.)");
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
    expect(rows[0]!.evidence).toContain("is in `save`, which `run` hands by name to the call at line 8");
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
    expect(rows[0]!.evidence).toContain("The write (`update`, line 4) is in `all`");
    expect(authRows({ "app/a.ts": text.replace("async function save(item: { id: string }) {", "async function save(item: { id: string }) { await requireUser();") })).toEqual([]);
  });

  it("ends on two functions that hand each other on, and on a long chain of them", () => {
    const loop = `${HEADER}async function a(items: { id: string }[]) { [items].map(b); }\nasync function b(items: { id: string }[]) { [items].map(a); ${WRITE.replace("item.id", "items[0]!.id")} }\n${action("[items].map(a);")}`;
    expect(authRows({ "app/a.ts": loop })).toHaveLength(1);
    const n = 3000;
    const chain = `${HEADER}${Array.from({ length: n }, (_, i) => `async function s${i}(items: { id: string }[]) { ${i === n - 1 ? WRITE.replace("item.id", "items[0]!.id") : `[items].map(s${i + 1});`} }`).join("\n")}\n${action("[items].map(s0);")}`;
    const rows = authRows({ "app/a.ts": chain });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`The write (\`update\`, line ${n + 3}) is in \`s0\``);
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
    ["a call whose own name is a caller check", "await requireUser(save);", SAVE],
  ] as const)("does not read %s", (_name, body, save) => {
    expect(one(body, save)).toEqual([]);
  });

  it("does not read a function imported from another file", () => {
    const files = { "lib/save.ts": `import { db } from "@/lib/db";\nexport ${SAVE}`, "app/a.ts": `"use server";\nimport { save } from "@/lib/save";\n${action("items.map(save);")}` };
    expect(authRows(files)).toEqual([]);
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
    expect(rows[0]!.evidence).toContain("is in `save`, which `go` hands by name to the call at line 6");
    expect(authRows(files(denies))).toEqual([]);
    expect(authRows(files("", SAVE_CHECKED))).toEqual([]);
  });

  it("draws the input-validation row for such an action as for one that writes itself", () => {
    const titles = scan({ "app/a.ts": `${HEADER}${SAVE}${action("items.map(save);")}` }).filter((f) => f.severity !== "Info").map((f) => f.title);
    expect(titles).toEqual(["Server Action `run` mutates data with no visible auth check", "Server Action `run` has no input schema validation"]);
  });
});
