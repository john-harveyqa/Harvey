// #1300 / #126 option (1). The failing direction is BOTH ways and both matter:
//   - a house-style guard must be discovered, or the route-noauth FP #126 measured 122 of survives;
//   - a mutating handler that happens to read a session and throw must NOT be discovered, because
//     a wrongly-admitted name SILENCES a real missing-auth finding, which is worse than the FP.

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { EXPORT_FORMS } from "../cli/export-forms-test-support.js";
import { supabaseSessionReads } from "../detectors/unverified-session.js";
import { discoverAuthGuards } from "./auth-guard-discovery.js";
import { partitionGuardTokenSuppressed } from "./semgrep.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const GUARD_MODULE = `
import { getServerSession } from "next-auth";
export async function mustBeOwner(req) {
  const session = await getServerSession(req);
  if (!session || session.user.role !== "owner") {
    const err = new Error("Forbidden");
    err.status = 403;
    throw err;
  }
  return session;
}
export function slugify(value) {
  return String(value).toLowerCase();
}
`;

describe("discoverAuthGuards (#1300)", () => {
  it("discovers a house-style guard whose name matches neither built-in bucket", () => {
    const names = discoverAuthGuards([{ path: "lib/guards.js", text: GUARD_MODULE }]);
    expect(names).toContain("mustBeOwner");
    expect(names).not.toContain("slugify");
  });

  it("discovers the arrow-function form too", () => {
    const names = discoverAuthGuards([
      {
        path: "lib/gate.ts",
        text: `
          import { auth } from "@/auth";
          export const onlyTeamLead = async () => {
            const session = await auth();
            if (!session) throw new Error("nope");
            return session;
          };
        `,
      },
    ]);
    expect(names).toContain("onlyTeamLead");
  });

  it("does NOT admit a mutating handler that reads a session and throws — that would silence a real finding", () => {
    const names = discoverAuthGuards([
      {
        path: "lib/users.ts",
        text: `
          import { getServerSession } from "next-auth";
          export async function createUser(req) {
            const session = await getServerSession(req);
            if (!req.body.email) throw new Error("email required");
            return db.from("users").insert({ email: req.body.email, by: session.user.id });
          }
        `,
      },
    ]);
    expect(names).not.toContain("createUser");
  });

  it("does NOT admit a function that rejects without ever looking up an identity", () => {
    const names = discoverAuthGuards([
      { path: "lib/validate.ts", text: `export function assertPositive(n) { if (n <= 0) throw new Error("bad"); return n; }` },
    ]);
    expect(names).not.toContain("assertPositive");
  });
});

describe("partitionGuardTokenSuppressed with project guards (#1300)", () => {
  const withRoute = (body: string): { dir: string; file: string; lines: number } => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-project-guard-"));
    const file = join(dir, "delete.js");
    writeFileSync(file, body);
    return { dir, file, lines: body.split("\n").length };
  };

  const ROUTE = [
    "export default async function handler(req, res) {",
    "  await mustBeOwner(req);",
    '  await admin.from("widgets").delete().eq("id", req.body.id);',
    "}",
  ].join("\n");

  it("a route guarded only by a discovered house-style helper is cleared", () => {
    const { dir, file, lines } = withRoute(ROUTE);
    try {
      const { reported, guarded } = partitionGuardTokenSuppressed(
        { results: [{ check_id: "harvey-route-noauth", path: file, start: { line: 1 }, end: { line: lines } }] },
        ["mustBeOwner"],
      );
      expect(reported).toEqual([]);
      expect(guarded).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("the same route with NO project guards supplied is still reported — the pre-#1300 behaviour", () => {
    const { dir, file, lines } = withRoute(ROUTE);
    try {
      const { reported, guarded } = partitionGuardTokenSuppressed({
        results: [{ check_id: "harvey-route-noauth", path: file, start: { line: 1 }, end: { line: lines } }],
      });
      expect(guarded).toEqual([]);
      expect(reported).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a project guard name does not clear an unrelated identifier that merely contains it", () => {
    const { dir, file, lines } = withRoute(
      ["export default async function handler(req, res) {", "  const h = authorHistory(req);", "  await admin.from('w').delete();", "}"].join("\n"),
    );
    try {
      const { reported } = partitionGuardTokenSuppressed(
        { results: [{ check_id: "harvey-route-noauth", path: file, start: { line: 1 }, end: { line: lines } }] },
        ["author"],
      );
      expect(reported).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// GitLab #2355: a helper whose only look at the caller is Supabase's `auth.getSession()` reads the cookie
// and verifies nothing, so its name must not clear a route.
describe("a helper that only reads Supabase auth.getSession() is not a guard (GitLab #2355)", () => {
  const SSR = `import { createServerClient } from "@supabase/ssr";`;
  const factory = { path: "lib/supabase.ts", text: `${SSR}\nexport async function createClient() { return createServerClient("u", "k", { cookies: {} }); }` };
  const guard = (body: string) => ({ path: "lib/guard.ts", text: `import { createClient } from "./supabase";\nexport async function mustBeMember() {\n  const supabase = await createClient();\n  ${body}\n}` });
  const names = (...files: { path: string; text: string }[]) => discoverAuthGuards(files, supabaseSessionReads(files, []));

  it("discovers the getUser and getClaims twins and not the getSession one", () => {
    expect(names(factory, guard(`const { data: { session } } = await supabase.auth.getSession();\n  if (!session) throw new Error("no");\n  return session.user;`))).toEqual([]);
    expect(names(factory, guard(`const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("no");\n  return user;`))).toEqual(["mustBeMember"]);
    expect(names(factory, guard(`const { data } = await supabase.auth.getClaims();\n  if (!data) throw new Error("no");\n  return data;`))).toEqual(["mustBeMember"]);
  });

  it("keeps a guard that also verifies the caller, and one whose getSession is not Supabase's", () => {
    expect(names(factory, guard(`const { data: { session } } = await supabase.auth.getSession();\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("no");\n  return session;`))).toEqual(["mustBeMember"]);
    expect(names({ path: "lib/guard.ts", text: `import { getSession } from "next-auth/react";\nexport async function mustBeMember() {\n  const s = await getSession();\n  if (!s) throw new Error("no");\n}` })).toEqual(["mustBeMember"]);
  });

  it("keeps a guard that verifies the session's token through a variable or a named library import", () => {
    const body = (verify: string) => `const { data: { session } } = await supabase.auth.getSession();\n  if (!session) throw new Error("no");\n  const token = session.access_token;\n  ${verify}`;
    const jwt = guard(body("check(token, key);"));
    expect(names(factory, { ...jwt, text: `import { verify as check } from "jsonwebtoken";\n${jwt.text}` })).toEqual(["mustBeMember"]);
    const helper = guard(body("await readClaims(token);"));
    expect(names(factory, { path: "lib/token.ts", text: `import jwt from "jsonwebtoken";\nexport async function readClaims(t) { return jwt.verify(t, key); }` }, { ...helper, text: `import { readClaims } from "./token";\n${helper.text}` })).toEqual(["mustBeMember"]);
  });

  // Operator ruling 2026-12-25 on GitHub PR 324: a verifier behind one of the wider export forms gives no credit.
  it("keeps a guard whose verifying helper is a plain export, and drops the one behind any other form or whose helper only decodes", () => {
    for (const [form, build] of Object.entries(EXPORT_FORMS)) {
      const at = (body: string) => {
        const { files, from } = build("readClaims", "t", body, `import { jwtVerify, decodeJwt } from "jose";`);
        const g = guard(`const { data: { session } } = await supabase.auth.getSession();\n  if (!session) throw new Error("no");\n  await readClaims(session.access_token);`);
        return names(factory, ...Object.entries(files).map(([path, text]) => ({ path, text })), { ...g, text: `${from("../")}\n${g.text}` });
      };
      const found = at("return (await jwtVerify(t, key)).payload;");
      if (form === "a named export") expect.soft(found, form).toContain("mustBeMember");
      else expect.soft(found, form).not.toContain("mustBeMember");
      expect.soft(at("return decodeJwt(t);"), `${form}, only decoded`).not.toContain("mustBeMember");
    }
  });

  // The loader checks nobody: a getSession in a helper it calls must not lend it a row lookup's name.
  it("does not take a data loader for a guard because a helper it calls reads the session", () => {
    const loader = { path: "lib/profile.ts", text: `import { trace } from "./trace";\nimport { findRow } from "./rows";\nexport async function loadProfile(id) {\n  await trace();\n  const row = await findRow(id);\n  if (!row) throw new Error("no such user");\n  return row;\n}` };
    const rows = (method: string) => ({ path: "lib/rows.ts", text: `export async function findRow(id) { return repo.${method}(id); }` });
    const trace = (body: string) => ({ path: "lib/trace.ts", text: `import { createClient } from "./supabase";\nexport async function trace() {\n  const supabase = await createClient();\n  ${body}\n}` });
    const session = "const { data } = await supabase.auth.getSession();\n  log(data);";
    for (const method of ["getUser", "getToken"]) {
      expect(names(factory, loader, rows(method), trace(session)), method).toEqual([]);
      expect(names(factory, loader, rows(method), trace("log(supabase);")), `${method}, no session read`).toEqual([]);
    }
  });

  it("does not take a bare getClaims, a lookup of somebody's permissions, for a caller check", () => {
    expect(names({ path: "lib/users.ts", text: `import { getClaims } from "./rpc";\nexport async function permissionsOf(db, userId) {\n  const raw = await getClaims(db, userId);\n  if (raw.error) throw new Error("no permission row");\n  return raw.data;\n}` })).toEqual([]);
  });
});
