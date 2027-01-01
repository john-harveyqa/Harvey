import { describe, expect, it, vi } from "vitest";
import { detectAppRouterFindings } from "./app-router.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #2356: Prisma's write verbs (create, createMany, updateMany, deleteMany, ...) are data writes
// to the Server Action checks, as insert/update/upsert/delete already were. A verb counts only on a
// database receiver, because `create` is also Object.create and stripe.customers.create.

const NO_AUTH = "mutates data with no visible auth check";
const NO_VALIDATION = "has no input schema validation";
const LATE = "writes data before its caller check runs";

function titles(body: string, head = `import { db } from "@/lib/db";\nimport { requireUser } from "@/lib/auth";\n`): string[] {
  const text = `"use server";\n${head}\nexport async function act(title: string) {\n${body}\n}\n`;
  return detectAppRouterFindings([{ path: "app/actions.ts", text }]).map((f) => f.title);
}
const has = (rows: string[], needle: string) => rows.some((t) => t.includes(needle));

const VERBS = ["create", "createMany", "createManyAndReturn", "updateMany", "updateManyAndReturn", "deleteMany"];

describe("Prisma write verbs count as writes in a Server Action (#2356)", () => {
  for (const verb of VERBS) {
    it(`db.post.${verb} with no check draws the no-auth and no-validation rows`, () => {
      const rows = titles(`  await db.post.${verb}({ data: { title } });`);
      expect(has(rows, NO_AUTH)).toBe(true);
      expect(has(rows, NO_VALIDATION)).toBe(true);
    });

    it(`db.post.${verb} before the caller check draws the ordering row`, () => {
      const rows = titles(`  await db.post.${verb}({ data: { title } });\n  await requireUser();`);
      expect(has(rows, LATE)).toBe(true);
    });

    it(`db.post.${verb} after the caller check stays silent on auth and ordering`, () => {
      const rows = titles(`  await requireUser();\n  await db.post.${verb}({ data: { title } });`);
      expect(has(rows, NO_AUTH)).toBe(false);
      expect(has(rows, LATE)).toBe(false);
    });
  }

  it("a write in a $transaction body counts", () => {
    const rows = titles(`  await db.$transaction(async (tx) => {\n    await tx.post.createMany({ data: [{ title }] });\n  });`);
    expect(has(rows, NO_AUTH)).toBe(true);
  });

  it("a write in a $transaction array counts", () => {
    const rows = titles(`  await prisma.$transaction([prisma.post.deleteMany({ where: { title } })]);`, `import { prisma } from "@/lib/db";\n`);
    expect(has(rows, NO_AUTH)).toBe(true);
  });

  it("$executeRawUnsafe on a database handle counts", () => {
    const rows = titles("  await db.$executeRawUnsafe(`DELETE FROM post WHERE title = '${title}'`);");
    expect(has(rows, NO_AUTH)).toBe(true);
  });

  it("an action that also scrubs headers still draws the row for the create", () => {
    const rows = titles(`  const headers = new Headers();\n  headers.delete("host");\n  await db.post.create({ data: { title } });`);
    expect(has(rows, NO_AUTH)).toBe(true);
  });
});

describe("names and receivers that are not database writes stay silent (#2356)", () => {
  const SILENT: Array<[string, string]> = [
    ["Object.create", `  const o = Object.create(null);\n  return o;`],
    ["document.createElement", `  const el = document.createElement("div");\n  return el;`],
    ["crypto.createHash", `  return crypto.createHash("sha256");`],
    ["a read on a database handle", `  return db.post.findMany({ where: { title } });`],
    ["a createdAt column read", `  const p = await db.post.findFirst({ select: { createdAt: true } });\n  return p?.createdAt;`],
    ["a method that contains a verb", `  const updater = { updateManyThings: () => 1, creator: () => 2 };\n  return updater.updateManyThings() + updater.creator();`],
    ["a create on a non-database receiver", `  return stripe.customers.create({ name: title });`],
    ["a createMany on a non-database receiver", `  return queue.createMany([title]);`],
  ];
  for (const [name, body] of SILENT) {
    it(name, () => {
      const rows = titles(body);
      expect(has(rows, NO_AUTH)).toBe(false);
      expect(has(rows, LATE)).toBe(false);
    });
  }
});
