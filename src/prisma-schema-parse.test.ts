import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { tenantKeySchemaFinding } from "./diverged-clones.js";
import { readTextsInside } from "./fs-walk.js";
import { parsePrismaSchema, prismaTenantKeys } from "./prisma-schema-parse.js";

describe("parsePrismaSchema (#758) — schema.prisma model/field extraction, CLI-independent", () => {
  it("extracts scalar fields from a model, using the model name as the table name", () => {
    const schema = `
      model User {
        id    String   @id @default(cuid())
        email String   @unique
        phone String?
        createdAt DateTime @default(now())
      }
    `;
    const columns = parsePrismaSchema(schema);
    expect(columns).toEqual(
      expect.arrayContaining([
        { table_name: "User", column_name: "id", data_type: "text" },
        { table_name: "User", column_name: "email", data_type: "text" },
        { table_name: "User", column_name: "phone", data_type: "text" },
        { table_name: "User", column_name: "createdAt", data_type: "timestamptz" },
      ]),
    );
  });

  it("skips relation fields — their type is another model, not a scalar, and the backing FK scalar is captured instead", () => {
    const schema = `
      model User {
        id    String @id
        notes Note[]
      }
      model Note {
        id     String @id
        userId String
        user   User   @relation(fields: [userId], references: [id])
      }
    `;
    const columns = parsePrismaSchema(schema);
    expect(columns.some((c) => c.column_name === "notes")).toBe(false);
    expect(columns.some((c) => c.column_name === "user" && c.table_name === "Note")).toBe(false);
    expect(columns).toContainEqual({ table_name: "Note", column_name: "userId", data_type: "text" });
  });

  it("honors @map (column rename) and @@map (table rename)", () => {
    const schema = `
      model Customer {
        id           String @id
        paymentRef   String @map("payment_ref")
        @@map("customers")
      }
    `;
    const columns = parsePrismaSchema(schema);
    expect(columns).toContainEqual({ table_name: "customers", column_name: "payment_ref", data_type: "text" });
    expect(columns.some((c) => c.table_name === "Customer")).toBe(false);
  });

  it("maps every Prisma scalar type to a data_type the classifier's boolean/jsonb checks recognize", () => {
    const schema = `
      model Widget {
        active   Boolean
        payload  Json
        blob     Bytes
        price    Decimal
        qty      Int
        bigNum   BigInt
        ratio    Float
      }
    `;
    const byName = Object.fromEntries(parsePrismaSchema(schema).map((c) => [c.column_name, c.data_type]));
    expect(byName.active).toBe("boolean");
    expect(byName.payload).toBe("jsonb");
    expect(byName.blob).toBe("bytea");
    expect(byName.price).toBe("numeric");
    expect(byName.qty).toBe("integer");
    expect(byName.bigNum).toBe("bigint");
    expect(byName.ratio).toBe("double precision");
  });

  it("strips // line comments before parsing", () => {
    const schema = `
      // A user account
      model User {
        id String @id // primary key
        email String
      }
    `;
    expect(parsePrismaSchema(schema)).toEqual([
      { table_name: "User", column_name: "id", data_type: "text" },
      { table_name: "User", column_name: "email", data_type: "text" },
    ]);
  });

  it("returns no columns for schema text with no model blocks", () => {
    const schema = `
      generator client {
        provider = "prisma-client-js"
      }
      datasource db {
        provider = "postgresql"
        url      = env("DATABASE_URL")
      }
    `;
    expect(parsePrismaSchema(schema)).toEqual([]);
  });

  it("captures an enum-typed field as a column by name, but still skips a model-typed relation (#854)", () => {
    const schema = `
      enum Gender { MALE FEMALE OTHER }
      enum Role { ADMIN MEMBER }
      model User {
        id     String @id
        gender Gender
        roles  Role[]
        posts  Post[]
      }
      model Post {
        id     String @id
        userId String
      }
    `;
    const columns = parsePrismaSchema(schema);
    // enum fields (incl. an enum array) are stored columns → classified by name
    expect(columns).toContainEqual({ table_name: "User", column_name: "gender", data_type: "gender" });
    expect(columns).toContainEqual({ table_name: "User", column_name: "roles", data_type: "role" });
    // a model-typed relation has no column of its own
    expect(columns.some((c) => c.column_name === "posts")).toBe(false);
  });

  it("parses composite `type` blocks like models so their embedded fields become columns (#854)", () => {
    const schema = `
      type Address {
        street String
        city   String
      }
      model User {
        id       String  @id
        homeAddr Address
      }
    `;
    const columns = parsePrismaSchema(schema);
    expect(columns).toContainEqual({ table_name: "Address", column_name: "street", data_type: "text" });
    expect(columns).toContainEqual({ table_name: "Address", column_name: "city", data_type: "text" });
    // the embedded-object field itself is not a stored scalar column
    expect(columns.some((c) => c.column_name === "homeAddr")).toBe(false);
  });

  it("skips a field whose capitalized type is declared nowhere — under-extract, don't guess", () => {
    const schema = `
      model User {
        id    String @id
        thing Mystery
      }
    `;
    expect(parsePrismaSchema(schema).some((c) => c.column_name === "thing")).toBe(false);
  });

  it("parses multiple models independently, each with its own table name", () => {
    const schema = `
      model Account {
        id    String @id
        email String
      }
      model Session {
        id        String @id
        sessionId String
      }
    `;
    const columns = parsePrismaSchema(schema);
    expect(columns.filter((c) => c.table_name === "Account")).toHaveLength(2);
    expect(columns.filter((c) => c.table_name === "Session")).toHaveLength(2);
  });
});

// GitLab #2146: the diverged-clone pass reads a target's own tenant key from its schema.
describe("prismaTenantKeys (GitLab #2146) — the relation key the most models hang off", () => {
  const owned = (model: string, key: string, parent: string) => `
model ${model} {
  id String @id
  ${key} String
  ${parent.toLowerCase()} ${parent} @relation(fields: [${key}], references: [id], onDelete: Cascade)
}`;
  const accountSchema = ["Rule", "Label", "Digest"].map((m) => owned(m, "emailAccountId", "EmailAccount")).join("\n") + owned("Premium", "userId", "User");

  it("names the key three or more models carry (inbox-zero's emailAccountId)", () => {
    expect(prismaTenantKeys([accountSchema])).toEqual(["emailAccountId"]);
  });

  it("reads a schema split over several files whole", () => {
    expect(prismaTenantKeys(["Rule", "Label", "Digest"].map((m) => owned(m, "emailAccountId", "EmailAccount")))).toEqual(["emailAccountId"]);
  });

  it("returns every key tied at the top, and none below three models", () => {
    const tied = ["A", "B", "C"].flatMap((m) => [owned(`${m}Team`, "teamId", "Team"), owned(`${m}User`, "userId", "User")]).join("\n");
    expect(prismaTenantKeys([tied])).toEqual(["teamId", "userId"]);
    expect(prismaTenantKeys([owned("Rule", "emailAccountId", "EmailAccount") + owned("Label", "emailAccountId", "EmailAccount")])).toEqual([]);
  });

  it("counts a model once however many relations it holds on the key, and ignores commented-out ones", () => {
    const twice = `model Rule {\n  emailAccountId String\n  a EmailAccount @relation("a", fields: [emailAccountId], references: [id])\n  b EmailAccount @relation("b", fields: [emailAccountId], references: [id])\n}`;
    const commented = ["Label", "Digest"].map((m) => owned(m, "emailAccountId", "EmailAccount").replace("  emailaccount", "  // emailaccount")).join("\n");
    expect(prismaTenantKeys([twice, owned("Label", "emailAccountId", "EmailAccount")])).toEqual([]);
    expect(prismaTenantKeys([owned("Rule", "emailAccountId", "EmailAccount"), commented])).toEqual([]);
  });

  // 47-S1-1: a schema line is the client's text; one longer than 2000 characters is not scanned, so a
  // line of unclosed `@relation(` text costs one length check, not a regex search per position.
  it("skips a relation line longer than 2000 characters and reads one at the limit", () => {
    const padded = (width: number) => ["Rule", "Label", "Digest"].map((m) => owned(m, "emailAccountId", "EmailAccount").replace(/(onDelete: Cascade\))/, (rel, _g, at: number, text: string) => {
      const lineStart = text.lastIndexOf("\n", at) + 1;
      return `${rel}${" ".repeat(width - (at + rel.length - lineStart))}`;
    }));
    expect(prismaTenantKeys(padded(2000))).toEqual(["emailAccountId"]);
    expect(prismaTenantKeys(padded(2001))).toEqual([]);
    expect(prismaTenantKeys([`model Rule {\n  emailAccountId String\n  ${"@relation(".repeat(32_000)}\n}`])).toEqual([]);
  });
});

// PR 47 review 47-R2-1: readTextsInside gives the reason each schema it left out was not read, and tenantKeySchemaFinding
// turns that list into one M4-TKEY-00 row naming each path relative to the target. Only these two functions run here;
// that the CLI delivers the row to the findings file and the rendered report is held in src/cli/quality-scan.test.ts.
describe("readTextsInside and M4-TKEY-00 — a Prisma schema left out is disclosed", () => {
  const dirs: string[] = [];
  afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });
  const owned = (model: string) => `model ${model} {\n  id String @id\n  emailAccountId String\n  emailAccount EmailAccount @relation(fields: [emailAccountId], references: [id])\n}\n`;
  const target = () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-tkey-"));
    const outside = mkdtempSync(join(tmpdir(), "harvey-tkey-outside-"));
    dirs.push(root, outside);
    mkdirSync(join(root, "prisma"));
    writeFileSync(join(root, "prisma", "rules.prisma"), owned("Rule") + owned("Label"));
    writeFileSync(join(outside, "digest.prisma"), owned("Digest"));
    return { root, outside };
  };

  it("names an over-size schema and a link out of the target, with their reasons and no machine path", () => {
    const { root, outside } = target();
    writeFileSync(join(root, "prisma", "big.prisma"), `${owned("Digest")}//${"x".repeat(2 * 1024 * 1024)}\n`);
    symlinkSync(join(outside, "digest.prisma"), join(root, "prisma", "linked.prisma"));
    const read = readTextsInside(root, ["prisma/rules.prisma", "prisma/big.prisma", "prisma/linked.prisma"], 2 * 1024 * 1024);
    expect(read.texts).toHaveLength(1);
    expect(prismaTenantKeys(read.texts)).toEqual([]);
    const rows = tenantKeySchemaFinding(read.skipped);
    expect(rows.map((row) => [row.id, row.category, row.location])).toEqual([["M4-TKEY-00", "Coverage", "(repo-wide)"]]);
    expect(rows[0]!.evidence).toContain("prisma/big.prisma (it is larger than the 2 MiB bound); prisma/linked.prisma (it is a link that resolves outside the target)");
    expect(rows[0]!.evidence).not.toContain("prisma/rules.prisma");
    for (const machine of [root, outside, tmpdir()]) expect(JSON.stringify(rows)).not.toContain(machine);
  });

  it("gives no row when every schema is read, or when the target has none", () => {
    const { root } = target();
    writeFileSync(join(root, "prisma", "digest.prisma"), owned("Digest"));
    const read = readTextsInside(root, ["prisma/rules.prisma", "prisma/digest.prisma"], 2 * 1024 * 1024);
    expect(prismaTenantKeys(read.texts)).toEqual(["emailAccountId"]);
    expect(tenantKeySchemaFinding(read.skipped)).toEqual([]);
    expect(tenantKeySchemaFinding(readTextsInside(root, [], 2 * 1024 * 1024).skipped)).toEqual([]);
  });
});
