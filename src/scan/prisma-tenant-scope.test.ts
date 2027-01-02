import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import { parseFresh, withSourceParseCache } from "../detectors/common.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredMechanicalDetectors } from "./mechanical-detector-registry.js";
import * as detector from "./prisma-tenant-scope.js";

// A scan hands the detector the shared read-only tree, a bare call an ordinary one. Every row below is judged on
// both, so a comparison that holds on only one of them fails here (GitLab #4268).
const emptyRoot = mkdtempSync(join(tmpdir(), "harvey-prisma-scope-"));
afterAll(() => rmSync(emptyRoot, { recursive: true, force: true }));
const detectPrismaTenantScopeFindings: typeof detector.detectPrismaTenantScopeFindings = (files, options) => {
  const fresh = detector.detectPrismaTenantScopeFindings(files, options);
  const context = new MechanicalScanContext(emptyRoot);
  try {
    const shared = context.withAstCache(() => detector.detectPrismaTenantScopeFindings(files));
    const { astCacheRejectedEntries, astCacheMaxEntries } = context.metrics();
    expect(astCacheRejectedEntries, "files the shared tree did not hold").toBeLessThanOrEqual(Math.max(0, files.length - astCacheMaxEntries));
    expect.soft(shared, "on the shared tree").toEqual(fresh);
  } finally {
    context.dispose();
  }
  return fresh;
};

// Each negative differs from the positive by exactly one gate, so a single-gate regression fails a
// specific test rather than only the whole-target calibration count.

const positive = `import { prisma } from "./client";
export async function deleteTask(id: string) {
  return prisma.task.delete({ where: { id } });
}
`;

const file = (text: string, path = "src/db/task-repo.ts") => [{ path, text }];

// GitLab #1845: tRPC procedures whose middleware checks membership, in Langfuse's shape
// (web/src/server/api/trpc.ts @ 0ca8994: a `.find` over the session's projects, then a throw).
const MEMBER_TRPC = `import { initTRPC, TRPCError } from "@trpc/server";
const t = initTRPC.context<any>().create();
export const publicProcedure = t.procedure;
const enforceProjectMember = t.middleware(async (opts) => {
  const { ctx, next } = opts;
  if (!ctx.session || !ctx.session.user) throw new TRPCError({ code: "UNAUTHORIZED" });
  const parsed = schema.safeParse(await opts.getRawInput());
  const projectId = parsed.data.projectId;
  const sessionProject = ctx.session.user.organizations.flatMap((org) => org.projects).find((project) => project.id === projectId);
  if (!sessionProject) {
    if (ctx.session.user.admin === true) return next({ ctx });
    throw new TRPCError({ code: "UNAUTHORIZED" });
  }
  return next({ ctx });
});
async function enforceOrgMember({ ctx, input, next }) {
  const membership = await ctx.prisma.organizationMembership.findFirst({ where: { orgId: input.orgId, userId: ctx.session.user.id } });
  if (!membership) throw new TRPCError({ code: "FORBIDDEN" });
  return next();
}
export const protectedProjectProcedure = t.procedure.use(enforceProjectMember);
export const protectedOrganizationProcedure = publicProcedure.use(t.middleware(enforceOrgMember));
`;

describe("prisma-tenant-scope (#760 — Prisma query filtered by primary key alone, no tenant scope)", () => {
  it("flags the unscoped delete at review tier, naming the model and verb", () => {
    const findings = detectPrismaTenantScopeFindings(file(positive));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "High", precisionTier: "review" });
    expect(findings[0]?.evidence).toContain("prisma-tenant-scope");
    expect(findings[0]?.title).toContain("prisma.task.delete");
  });

  it("stays silent when the where carries a tenant column", () => {
    const scoped = positive.replace("{ where: { id } }", "{ where: { id, organizationId } }");
    expect(detectPrismaTenantScopeFindings(file(scoped))).toHaveLength(0);
  });

  it("clears a tenant scope nested under a relation filter", () => {
    const relational = positive.replace(
      "{ where: { id } }",
      "{ where: { id, organization: { members: { some: { userId: ctx.userId } } } } }",
    );
    expect(detectPrismaTenantScopeFindings(file(relational))).toHaveLength(0);
  });

  it("catches every scoped verb (findUnique/findFirst/update/updateMany/deleteMany)", () => {
    for (const verb of ["findUnique", "findFirst", "update", "updateMany", "deleteMany"]) {
      const text = `export const f = () => prisma.task.${verb}({ where: { id } });`;
      expect(detectPrismaTenantScopeFindings(file(text)), verb).toHaveLength(1);
    }
  });

  it("stays silent on non-selecting verbs (create/findMany)", () => {
    const create = `export const f = () => prisma.task.create({ data: { id, name } });`;
    const findMany = `export const f = () => prisma.task.findMany();`;
    expect(detectPrismaTenantScopeFindings(file(create))).toHaveLength(0);
    expect(detectPrismaTenantScopeFindings(file(findMany))).toHaveLength(0);
  });

  it("stays silent when the filter is not a primary-key lookup", () => {
    const bySlug = positive.replace("{ where: { id } }", "{ where: { slug } }");
    expect(detectPrismaTenantScopeFindings(file(bySlug))).toHaveLength(0);
  });

  it("does not fire on a same-shaped call on a non-Prisma-named object", () => {
    const notPrisma = positive.replace("prisma.task.delete", "cache.task.delete");
    expect(detectPrismaTenantScopeFindings(file(notPrisma))).toHaveLength(0);
  });

  it("fires through a `this.prisma`/`ctx.db` client accessor", () => {
    const viaThis = `export const f = () => this.prisma.task.delete({ where: { id } });`;
    const viaCtx = `export const f = () => ctx.db.task.delete({ where: { id } });`;
    expect(detectPrismaTenantScopeFindings(file(viaThis))).toHaveLength(1);
    expect(detectPrismaTenantScopeFindings(file(viaCtx))).toHaveLength(1);
  });

  // #911: an app built on a tenant-scoping wrapper library still drew this finding, because the
  // wrapper injects the predicate at runtime and the AST at the call site can't see it.
  // #1067: the gate no longer returns [] — an empty result is indistinguishable from "assessed and
  // clean", so it now returns the M1-WRAPPER-00 disclosure counting what it withheld.
  describe("wrapper-injected gate (#911) discloses instead of going silent (#1067)", () => {
    it("names the wrapper dependency and its section, and counts the withheld call sites", () => {
      const files = [
        { path: "package.json", text: JSON.stringify({ dependencies: { "@zenstackhq/runtime": "^2.0.0" } }) },
        { path: "src/db/task-repo.ts", text: positive },
      ];
      const findings = detectPrismaTenantScopeFindings(files);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("M1-WRAPPER-00");
      expect(findings[0]?.severity).toBe("Info");
      expect(findings[0]?.evidence).toContain("@zenstackhq/runtime (dependencies)");
      expect(findings[0]?.evidence).toContain("1 call site");
      expect(findings[0]?.evidence).toContain("src/db/task-repo.ts");
    });

    // The devDependency case is the one that matters most: a wrapper used only in tests would
    // otherwise switch the production detector off with nothing said about it.
    it("says so when the only signal is a devDependency", () => {
      const files = [
        { path: "package.json", text: JSON.stringify({ devDependencies: { "prisma-rls": "^1.0.0" } }) },
        { path: "src/db/task-repo.ts", text: positive },
      ];
      const findings = detectPrismaTenantScopeFindings(files);
      expect(findings.map((f) => f.id)).toEqual(["M1-WRAPPER-00"]);
      expect(findings[0]?.evidence).toContain("prisma-rls (devDependencies)");
    });

    it("names the file when the signal is an in-tree $extends(...).$allOperations wrapper", () => {
      const wrapper = `export const db = prisma.$extends({ query: { $allModels: { async $allOperations({ args, query }) { return query(args); } } } });`;
      const files = [
        { path: "src/lib/rls.ts", text: wrapper },
        { path: "src/db/task-repo.ts", text: positive },
      ];
      const findings = detectPrismaTenantScopeFindings(files);
      expect(findings.map((f) => f.id)).toEqual(["M1-WRAPPER-00"]);
      expect(findings[0]?.evidence).toContain("src/lib/rls.ts vendors the $extends");
    });

    it("discloses zero withheld call sites rather than nothing, when the wrapper target has none", () => {
      const files = [{ path: "package.json", text: JSON.stringify({ dependencies: { zenstack: "^2.0.0" } }) }];
      const findings = detectPrismaTenantScopeFindings(files);
      expect(findings.map((f) => f.id)).toEqual(["M1-WRAPPER-00"]);
      expect(findings[0]?.evidence).toContain("0 call sites");
    });

    it("still fires the real finding when no wrapper dependency or in-tree extension is present", () => {
      expect(detectPrismaTenantScopeFindings(file(positive))).toHaveLength(1);
    });

    it("does not suppress on an unrelated package.json (no recognized wrapper dependency)", () => {
      const files = [
        { path: "package.json", text: JSON.stringify({ dependencies: { "@prisma/client": "^5.0.0" } }) },
        { path: "src/db/task-repo.ts", text: positive },
      ];
      expect(detectPrismaTenantScopeFindings(files)).toHaveLength(1);
    });
  });

  // GitLab #1714 (Langfuse @ 0ca8994, 0 real in 191 reachable leads): three shapes the detector read
  // as unscoped. Each negative has a twin one gate away that must still fire.
  describe("project-keyed, own-row and post-fetch-checked queries (#1714)", () => {
    it("treats project / projectId / project_id as a tenant column", () => {
      for (const key of ["projectId", "project_id", "project"]) {
        const scoped = positive.replace("{ where: { id } }", `{ where: { id, ${key}: input.projectId } }`);
        expect(detectPrismaTenantScopeFindings(file(scoped)), key).toHaveLength(0);
      }
      // A key that merely contains "project" is not the column.
      const near = positive.replace("{ where: { id } }", "{ where: { id, projectName: input.name } }");
      expect(detectPrismaTenantScopeFindings(file(near))).toHaveLength(1);
    });

    it("clears a user row selected by the caller's own session id, directly or through a binding", () => {
      for (const body of [
        "return ctx.prisma.user.findUnique({ where: { id: ctx.session.user.id } });",
        "const userId = ctx.session.user.id;\n  return ctx.prisma.user.update({ where: { id: userId }, data: {} });",
        "const { id } = session.user;\n  return prisma.user.findUnique({ where: { id } });",
        "const session = await getServerSession();\n  return prisma.user.delete({ where: { id: session!.user.id } });",
      ]) {
        expect(detectPrismaTenantScopeFindings(file(`export async function me(ctx, session) {\n  ${body}\n}\n`)), body).toHaveLength(0);
      }
    });

    it("still flags a session-id lookup on a non-user model, and a user lookup by a request id", () => {
      const otherModel = "export async function f(ctx) { return ctx.prisma.project.findUnique({ where: { id: ctx.session.user.id } }); }";
      expect(detectPrismaTenantScopeFindings(file(otherModel))).toHaveLength(1);
      const requestId = "export async function f(ctx, input) { return ctx.prisma.user.findUnique({ where: { id: input.userId } }); }";
      expect(detectPrismaTenantScopeFindings(file(requestId))).toHaveLength(1);
      const paramBinding = "export async function f(ctx, userId) { return ctx.prisma.user.findUnique({ where: { id: userId } }); }";
      expect(detectPrismaTenantScopeFindings(file(paramBinding))).toHaveLength(1);
    });

    // Fix round of GitLab #1714: a tenant row selected by its own key clears only where the key is
    // proven to be the caller's. A request-supplied own key is the canonical cross-tenant IDOR.
    it("clears the tenant row selected by its own key only when the key is session-derived or gated by its procedure", () => {
      const gated = (procedure: string, call: string) => `export const r = ${procedure}.input(schema).query(async ({ ctx, input }) => ${call});`;
      // GitLab #1845: a procedure clears by its definition's membership middleware, not by its name.
      const withTrpc = (text: string) => [...file(`import { protectedProjectProcedure, protectedOrganizationProcedure } from "../server/trpc";\n${text}`), { path: "src/server/trpc.ts", text: MEMBER_TRPC }];
      for (const text of [
        gated("protectedProjectProcedure", "ctx.prisma.project.findUnique({ where: { id: input.projectId } })"),
        gated("protectedOrganizationProcedure", "ctx.prisma.organization.update({ where: { id: input.orgId }, data: {} })"),
      ]) {
        // The project middleware lets a platform administrator through, which is told in a row of its own (GitLab #3646).
        expect(detectPrismaTenantScopeFindings(withTrpc(text)).filter((f) => f.id !== "M1-ADMIN-FLAG-00"), text).toHaveLength(0);
      }
      for (const text of [
        "export const f = (ctx) => ctx.prisma.organization.delete({ where: { id: ctx.session.orgId } });",
        "export async function f() { const session = await getServerSession(authOptions); return prisma.organization.findFirst({ where: { id: session.user.organizationId } }); }",
      ]) {
        expect(detectPrismaTenantScopeFindings(file(text)), text).toHaveLength(0);
      }
      for (const text of [
        "export default async function handler(req, res) { return prisma.organization.findUnique({ where: { id: req.query.orgId } }); }",
        "export default async function handler(req, res) { const { orgId } = req.body; return prisma.organization.update({ where: { id: orgId }, data: {} }); }",
        "export const f = (projectId: string) => prisma.project.findUnique({ where: { id: projectId } });",
        gated("protectedOrganizationProcedure", "ctx.prisma.project.findUnique({ where: { id: input.projectId } })"),
        gated("publicProcedure", "ctx.prisma.project.findUnique({ where: { id: input.projectId } })"),
        gated("publicProjectProcedure", "ctx.prisma.project.findUnique({ where: { id: input.projectId } })"),
        gated("protectedProjectProcedure", "ctx.prisma.project.findUnique({ where: { id: input.datasetId } })"),
        gated("protectedProjectProcedure", "ctx.prisma.organization.findUnique({ where: { id: input.projectId } })"),
        "export const f = (input) => prisma.project.findUnique({ where: { id: input.projectId } });",
        // A session-derived key of ANOTHER entity, and a session tenant key on a non-tenant model.
        "export const f = (ctx) => ctx.prisma.organization.update({ where: { id: ctx.session.projectId }, data: {} });",
        "export const f = (ctx) => ctx.prisma.dataset.delete({ where: { id: ctx.session.projectId } });",
      ]) {
        expect(detectPrismaTenantScopeFindings(file(text)), text).toHaveLength(1);
      }
    });

    it("judges a session id by the chain's root, never by a name containing 'session'", () => {
      for (const body of [
        "return prisma.user.findUnique({ where: { id: req.body.sessionUserId } });",
        "return prisma.user.findUnique({ where: { id: lookupSessionUser(req.query.id) } });",
        "const sessionUserId = req.body.userId;\n  return prisma.user.update({ where: { id: sessionUserId }, data: {} });",
        "return prisma.user.findUnique({ where: { id: req.query.session } });",
        "const session = await getServerSession(req.query.token);\n  return prisma.user.findUnique({ where: { id: session.user.id } });",
      ]) {
        expect(detectPrismaTenantScopeFindings(file(`export async function handler(req, res) {\n  ${body}\n}\n`)), body).toHaveLength(1);
      }
      expect(detectPrismaTenantScopeFindings(file("export async function handler(req, res) {\n  return prisma.user.findUnique({ where: { id: req.session.userId } });\n}\n"))).toHaveLength(0);
      // A session-named root still refuses a request bag on its chain.
      expect(detectPrismaTenantScopeFindings(file("export const h = (userSession) => prisma.user.findUnique({ where: { id: userSession.body.userId } });"))).toHaveLength(1);
    });

    const checked = (guard: string, verb = "findUnique") => `export async function upsert(tx, modelId: string, projectId: string) {
  const existing = await tx.model.${verb}({ where: { id: modelId } });
  ${guard}
  return existing;
}
`;

    it("clears a findUnique whose fetched row's tenant column is compared and rejected right after", () => {
      for (const guard of [
        'if (existing && existing.projectId !== projectId) { throw new Error("Not found"); }',
        "if (existing.projectId !== projectId) throw new NotFound();",
        "if (!existing || existing?.organizationId != ctx.session.orgId) return null;",
        "if (projectId !== existing.projectId) { return undefined; }",
        'if (existing.ownerId !== user.id) return res.status(404).json({ error: "not found" });',
      ]) {
        expect(detectPrismaTenantScopeFindings(file(checked(guard))), guard).toHaveLength(0);
      }
      expect(detectPrismaTenantScopeFindings(file(checked("if (existing.projectId !== projectId) throw new NotFound();", "findFirstOrThrow")))).toHaveLength(0);
    });

    it("still flags the fetch when the check does not end the flow, compares a non-tenant column, a literal, or is conjoined with another condition", () => {
      for (const guard of [
        'if (existing.projectId !== projectId) { console.warn("mismatch"); }',
        "if (existing.name !== projectId) throw new NotFound();",
        'if (existing.projectId !== "p1") throw new NotFound();',
        "if (existing.projectId !== projectId && isAdmin) throw new NotFound();",
        "if (existing.projectId === projectId) throw new NotFound();",
        "if (existing.ownerId !== user.id) return res.json(existing);",
        "if (existing.projectId !== projectId) { log(); return { data: existing }; }",
        "",
      ]) {
        expect(detectPrismaTenantScopeFindings(file(checked(guard))), guard).toHaveLength(1);
      }
    });

    it("does not credit a check that sits beyond the window or follows a mutation", () => {
      const late = checked("foo(); bar(); baz();\n  if (existing.projectId !== projectId) throw new NotFound();");
      expect(detectPrismaTenantScopeFindings(file(late))).toHaveLength(1);
      const mutation = `export async function rm(tx, id: string, projectId: string) {
  const removed = await tx.model.delete({ where: { id } });
  if (removed.projectId !== projectId) throw new NotFound();
}
`;
      expect(detectPrismaTenantScopeFindings(file(mutation))).toHaveLength(1);
    });
  });
});

// GitLab #1984: a binding the session check trusts is trusted only when every write to it, or to a
// member on the path it is read through, is itself session-derived. The full write list, one row per
// form, is in src/scan/tenant-identity-table.test.ts (rows P2-W-*); these are the issue's own cases.
describe("prisma-tenant-scope — writes to a trusted binding (GitLab #1984)", () => {
  const h = (pre: string, read = "userId") => `import { prisma } from "./db";
export async function h(req: any, session: any) {
${pre}
  return prisma.user.findUnique({ where: { id: ${read} } });
}
`;
  const rows = (text: string) => detectPrismaTenantScopeFindings(file(text, "src/lib/h.ts")).length;

  it("reports the issue's reproduction: a session id overwritten from the request (criterion 1)", () => {
    expect(rows(h("  let userId = session.user.id;\n  if (req.query.as) userId = req.query.as;"))).toBe(1);
  });

  it("still clears when every write is itself from the session (criterion 2)", () => {
    expect(rows(h("  let userId = session.user.id;\n  userId = session.impersonating?.id ?? userId;"))).toBe(0);
  });

  it("follows writes through aliases and closures, and ignores an unrelated member and a shadowing binding", () => {
    expect(rows(h("  const u = session.user;\n  u.id = req.query.as;", "session.user.id"))).toBe(1);
    expect(rows(h("  let userId = session.user.id;\n  const pick = () => { userId = req.query.as; };\n  pick();"))).toBe(1);
    expect(rows(h("  session.user.name = req.body.name;", "session.user.id"))).toBe(0);
    expect(rows(h("  let userId = session.user.id;\n  { let userId = 1; userId = req.query.as; }"))).toBe(0);
  });

  // 257-S4-3: one memo per (binding, path), so a chain of bindings each written from the next costs a
  // fixed number of steps per binding. MEASURED: 25 + 20 per binding (k = 1 to 64); the alias walk
  // this replaced cost 234 at k = 8 and grew fourfold per doubling.
  it("judges a chain of bindings each written from the next in linear steps", () => {
    const chain = (k: number) => h(`${Array.from({ length: k }, (_, i) => `  let s${i + 1} = session;`).join("\n")}\n${Array.from({ length: k - 1 }, (_, i) => `  s${i + 1} = s${i + 2};`).join("\n")}`, "s1.user.id");
    const steps = (k: number) => {
      const counters = { steps: 0, parses: {} as Record<string, number> };
      expect(detectPrismaTenantScopeFindings(file(chain(k), "src/lib/h.ts"), { counters })).toHaveLength(0);
      return counters.steps;
    };
    const [s4, s8, s16] = [steps(4), steps(8), steps(16)];
    expect(s8).toBeLessThanOrEqual(200);
    expect(s16 - s8).toBeLessThanOrEqual(2 * (s8 - s4));
  });

  it("ends on a cycle of bindings and on a chain past its depth bound without throwing", () => {
    expect(rows(h("  let a = session; let b = session; let c = session;\n  a = b; b = c; c = a; c = req.body.s;", "a.user.id"))).toBe(1);
    expect(rows(h("  let a = session; let b = session;\n  a = b; b = a;", "a.user.id"))).toBe(0);
    const deep = h(`${Array.from({ length: 200 }, (_, i) => `  let s${i + 1} = session;`).join("\n")}\n${Array.from({ length: 199 }, (_, i) => `  s${i + 1} = s${i + 2};`).join("\n")}`, "s1.user.id");
    expect(() => detectPrismaTenantScopeFindings(file(deep, "src/lib/h.ts"))).not.toThrow();
  });

  // 274-S1-1: bindings assigned from each other are re-walked along every simple path, so one file's
  // write walks stop at WRITE_WALK_BUDGET (100,000 steps) and each answer still needed is the one
  // that reports, with the reason in the row's evidence. MEASURED at the fix: a clique of 5, 6 and 8
  // bindings walks 2,349, 14,045 and (stopped) about 100,000 steps; with no budget 8 takes 800,992
  // and clears, as 5 and 6 do.
  it("stops a file's write walks at the work budget and reports by refusal, saying so", () => {
    const clique = (n: number) => {
      const names = Array.from({ length: n }, (_, i) => `a${i}`);
      return h(`  let ${names.map((x) => `${x} = session.user.id`).join(", ")};\n${names.flatMap((x) => names.filter((y) => y !== x).map((y) => `  ${x} = ${y};`)).join("\n")}`, "a0");
    };
    const notes: boolean[] = [];
    for (const [n, expected] of [[5, 0], [6, 0], [8, 1]] as const) {
      const counters = { steps: 0, parses: {} as Record<string, number>, walks: {} as Record<string, number> };
      const out = detectPrismaTenantScopeFindings(file(clique(n), "src/lib/h.ts"), { counters });
      expect(counters.walks["src/lib/h.ts"], `n = ${n}`).toBeLessThanOrEqual(100_000 + 1_000);
      expect(out, `n = ${n}`).toHaveLength(expected);
      notes.push(...out.map((f) => f.evidence.includes("stopped at its work budget for this file (100,000 steps)")));
    }
    expect(notes).toEqual([true]);
  });
});

// GitLab #2005: the post-fetch owner check never clears on a compared value that is request data
// inside the handler. Identity set by middleware and tRPC `input` keep main's answer.
describe("prisma-tenant-scope — a post-fetch owner check against request data (GitLab #2005)", () => {
  const handler = (compared: string, pre = "") => `export default async function handler(req, res) {${pre}
  const row = await prisma.doc.findUnique({ where: { id: req.query.id } });
  if (row.orgId !== ${compared}) throw new Error("forbidden");
  return res.json(row);
}
`;
  const rows = (text: string) => detectPrismaTenantScopeFindings(file(text, "src/pages/api/x.ts")).length;

  it("reports the issue's reproduction and request data reached through bindings", () => {
    expect(rows(handler("req.query.orgId"))).toBe(1);
    expect(rows(handler("orgId", "\n  const { orgId } = req.body;"))).toBe(1);
    expect(rows(handler("orgId", "\n  let orgId = req.user.orgId;\n  if (req.query.org) orgId = req.query.org;"))).toBe(1);
  });

  it("keeps clearing identity set by middleware and a function parameter (257-R2-1, calibration owner-checked-repo)", () => {
    expect(rows(handler("req.user.orgId"))).toBe(0);
    expect(rows(handler("req.auth.orgId"))).toBe(0);
    expect(detectPrismaTenantScopeFindings(file(`export async function get(modelId, projectId) {
  const existing = await prisma.pricingModel.findUnique({ where: { id: modelId } });
  if (existing && existing.projectId !== projectId) throw new Error("Model not found");
  return existing;
}
`))).toHaveLength(0);
  });

  // 274-S1-1 and 274-S1-2: a write walk that does not finish counts the compared value as request
  // data, so the owner check does not clear. MEASURED at the fix: 7 bindings assigned from each other
  // walk 23,569 steps and clear (the full walk finds no request write); 8 stop at the budget and
  // report. With no budget 8 takes 192,284 steps and clears. The depth bound's rows are in the
  // tenant-identity table (P2-2005-alias-depth-*).
  it("does not clear on a compared value whose write walk stopped at the budget", () => {
    const ring = (n: number) => {
      const names = Array.from({ length: n }, (_, i) => `a${i}`);
      return `export default async function handler(req, res) {
  const scope = { orgId: req.user.orgId };
  let ${names.map((x) => `${x} = scope`).join(", ")};
${names.flatMap((x) => names.filter((y) => y !== x).map((y) => `  ${x} = ${y};`)).join("\n")}
  const row = await prisma.doc.findUnique({ where: { id: req.query.id } });
  if (row.orgId !== a0.orgId) throw new Error("forbidden");
  return res.json(row);
}
`;
    };
    expect(rows(ring(7))).toBe(0);
    const out = detectPrismaTenantScopeFindings(file(ring(8), "src/pages/api/x.ts"));
    expect(out.map((f) => f.evidence.includes("stopped at its work budget"))).toEqual([true]);
  });
});

// GitLab #1845: a procedure named like a membership gate used to clear its tenant-row read by that
// name. A bare alias of one with no middleware reports (saying so); a chain whose middleware checks
// membership of the key clears; everything else reports with procedureNote's reason.
describe("prisma-tenant-scope — a procedure named like a membership gate (GitLab #1845)", () => {
  const TRPC = `import { initTRPC } from "@trpc/server";\nconst t = initTRPC.context<any>().create();\nexport const publicProcedure = t.procedure;\n`;
  const router = (imports: string, local = "") => `${imports}\n${local}\nexport const r = protectedProjectProcedure.input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n`;
  const run = (files: Record<string, string>) => detectPrismaTenantScopeFindings(Object.entries(files).map(([path, text]) => ({ path, text })));
  // The findings. The row that counts checks credited with an administrator exception is not one.
  const ADMIN_ROW = "M1-ADMIN-FLAG-00";
  const scan = (files: Record<string, string>) => run(files).filter((f) => f.id !== ADMIN_ROW).length;
  const BARE = "is an alias of one with no middleware";
  const UNVERIFIED = "Cleared by procedure name only; membership check not verified";
  // Fix-round-3 middleware rows: the parameter list, the deny and the tail.
  const P3 = "async ({ ctx, input, next }) => {";
  const T3 = `throw new Error("x")`;
  const E3 = "return next(); }";
  const bare = (files: Record<string, string>) => run(files).filter((f) => f.evidence.includes(BARE)).length;
  const unverified = (files: Record<string, string>) => run(files).filter((f) => f.evidence.includes(UNVERIFIED)).length;

  it("reports the verifier's probe: a same-file alias of publicProcedure, saying it has no middleware", () => {
    const files = { "src/server/trpc.ts": TRPC, "src/server/routers/docs.ts": router(`import { publicProcedure } from "../trpc";`, "const protectedProjectProcedure = publicProcedure;") };
    expect(scan(files)).toBe(1);
    expect(bare(files)).toBe(1);
    expect(run(files)[0]?.evidence).toContain("The `input.projectId` key is cleared by the name of the tRPC procedure `protectedProjectProcedure` only");
  });

  it("reports, with the reason, a middleware not shown to check membership, an ambient declaration, a package import and an alias cycle", () => {
    const withUse = `${TRPC}export const protectedProjectProcedure = t.procedure.use(isMember);\n`;
    const cases: Record<string, Record<string, string>> = {
      "a middleware the check does not read": { "src/server/trpc.ts": withUse, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) },
      "an ambient declaration": { "src/server/routers/docs.ts": router("", "declare const protectedProjectProcedure: any;") },
      "a package import": { "src/other/trpc.ts": `${TRPC}export const protectedProjectProcedure = publicProcedure;\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "@acme/trpc";`) },
      "an alias cycle": { "src/server/trpc.ts": `${TRPC}export const a = b;\nexport const b = a;\nexport const protectedProjectProcedure = a;\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) },
      "a name nothing declares": { "src/server/routers/docs.ts": router("") },
      "a parameter": { "src/server/routers/docs.ts": `export const make = (protectedProjectProcedure) => protectedProjectProcedure.input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n` },
    };
    for (const [name, files] of Object.entries(cases)) {
      expect(scan(files), name).toBe(1);
      expect(unverified(files), name).toBe(1);
    }
    expect(run(cases["an ambient declaration"]!)[0]?.evidence).toContain("the tRPC procedure `protectedProjectProcedure` is named like a project membership gate, but this check did not find in its definition or at this call a middleware that compares `projectId` with the signed-in caller's session");
  });

  // Criterion 2 of GitLab #1845: the locally aliased probe (above), and the same name over middleware
  // that only reads a session, checks another key, or denies without throwing.
  it("reports a middleware that checks only a session, another key, or does not throw; clears one that checks this key", () => {
    const procedureWith = (mw: string, chain = "t.procedure.use(mw)") => ({ "src/server/trpc.ts": `${TRPC}const mw = t.middleware(${mw});\nexport const protectedProjectProcedure = ${chain};\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) });
    const notMembership: Record<string, string> = {
      "session presence only": `async ({ ctx, next }) => { if (!ctx.session) throw new Error("no"); return next(); }`,
      "another key": `async ({ ctx, input, next }) => { if (!ctx.session.user.orgs.includes(input.orgId)) throw new Error("no"); return next(); }`,
      "a comparison that returns instead of throwing": `async ({ ctx, input, next }) => { if (!ctx.session.user.projects.includes(input.projectId)) return next(); return next(); }`,
      "the key compared with request data, not the caller": `async ({ ctx, input, next }) => { if (input.projectId !== ctx.headers.projectId) throw new Error("no"); return next(); }`,
      "a throw inside a nested callback only": `async ({ ctx, input, next }) => { if (ctx.session.user.projects.includes(input.projectId)) { setTimeout(() => { throw new Error("x"); }); } return next(); }`,
    };
    for (const [name, mw] of Object.entries(notMembership)) expect(unverified(procedureWith(mw)), name).toBe(1);
    const membership: Record<string, string> = {
      "an includes over the session's projects": `async ({ ctx, input, next }) => { if (!ctx.session.user.projects.includes(input.projectId)) throw new Error("no"); return next(); }`,
      "a membership query keyed by both, through opts.ctx": `async (opts) => { const m = await db.member.findFirst({ where: { projectId: opts.input.projectId, userId: opts.ctx.session.user.id } }); if (!m) throw new Error("no"); return opts.next(); }`,
      "a destructured session": `async ({ ctx, input, next }) => { const { session } = ctx; const ok = session.projects.some((p) => p.id === input.projectId); if (!ok) { throw new Error("no"); } return next(); }`,
    };
    for (const [name, mw] of Object.entries(membership)) expect(scan(procedureWith(mw)), name).toBe(0);
    const member = membership["an includes over the session's projects"]!;
    expect(scan(procedureWith(member, "publicProcedure.use(mw).use(other)")), "a chain on an alias, second use unread").toBe(0);
    expect(scan(procedureWith(member, "publicProcedure.use(other)")), "the membership middleware not on the chain").toBe(1);
    const inline = { "src/server/trpc.ts": `${TRPC}export const protectedProjectProcedure = publicProcedure.use(async ({ ctx, input, next }) => { if (!ctx.session.user.projects.includes(input.projectId)) throw new Error("no"); return next(); });\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) };
    expect(scan(inline), "an inline middleware").toBe(0);
    const callSite = { "src/server/trpc.ts": `${TRPC}export const protectedProjectProcedure = publicProcedure;\nexport const isMember = t.middleware(${member});\n`, "src/server/routers/docs.ts": `import { protectedProjectProcedure, isMember } from "../trpc";\nexport const r = protectedProjectProcedure.use(isMember).input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n` };
    expect(scan(callSite), "a membership middleware at the call site").toBe(0);
    expect(scan({ ...callSite, "src/server/trpc.ts": `${TRPC}export const protectedProjectProcedure = publicProcedure;\nexport const isMember = t.middleware(${notMembership["session presence only"]});\n` }), "a session-only middleware at the call site").toBe(1);
  });

  // Fix round 2 (327-R1-1, 327-S1-2): a key counts only when it is read from the procedure's input,
  // and only when the throw sits on the non-member side of the read.
  it("reports a key the request did not send, a deny-list, and a read that throws for members (fix round 2)", () => {
    const procedureWith = (mw: string) => ({ "src/server/trpc.ts": `${TRPC}const mw = t.middleware(${mw});\nexport const protectedProjectProcedure = t.procedure.use(mw);\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) });
    const rows: Record<string, string> = {
      "a key read off the session": `async ({ ctx, next }) => { if (ctx.session.user.projectId == null) throw new Error("x"); return next(); }`,
      "a typeof check of the session's key": `async ({ ctx, next }) => { if (typeof ctx.session.user.projectId !== "string") throw new Error("x"); return next(); }`,
      "the auth context's own key": `async ({ ctx, next }) => { if (ctx.auth.projectId === null) throw new Error("x"); return next(); }`,
      "a key destructured from the auth context": `async ({ ctx, next }) => { const { projectId } = ctx.auth; if (projectId === undefined) throw new Error("x"); return next(); }`,
      "the caller's active project, not the request's": `async ({ ctx, next }) => { const projectId = ctx.session.activeProjectId; if (!ctx.session.user.projects.some((p) => p.id === projectId)) throw new Error("x"); return next(); }`,
      "a deny-list that throws on a match": `async ({ ctx, input, next }) => { if (ctx.session.user.blockedProjectIds.includes(input.projectId)) throw new Error("x"); return next(); }`,
      "a membership read that throws for members": `async ({ ctx, input, next }) => { if (ctx.session.user.projects.some((p) => p.id === input.projectId)) throw new Error("x"); return next(); }`,
      // Fix round 3, polarity (327-R2-1, 327-S2-1): each throws for members, or says nothing about membership.
      "indexOf !== -1 on a deny-list": `${P3} if (ctx.session.user.blockedProjectIds.indexOf(input.projectId) !== -1) ${T3}; ${E3}`,
      "findIndex !== -1 on a deny-list": `${P3} if (ctx.session.user.blocked.findIndex((p) => p.id === input.projectId) !== -1) ${T3}; ${E3}`,
      "indexOf >= 0 on a deny-list": `${P3} if (ctx.session.user.blockedProjectIds.indexOf(input.projectId) >= 0) ${T3}; ${E3}`,
      "a deny count !== 0": `${P3} const n = await ctx.prisma.block.count({ where: { projectId: input.projectId, userId: ctx.session.user.id } }); if (n !== 0) ${T3}; ${E3}`,
      "a deny count > 0": `${P3} const n = await ctx.prisma.block.count({ where: { projectId: input.projectId, userId: ctx.session.user.id } }); if (n > 0) ${T3}; ${E3}`,
      "a deny filter(...).length !== 0": `${P3} if (ctx.session.user.blockedProjectIds.filter((p) => p === input.projectId).length !== 0) ${T3}; ${E3}`,
      "!every(!==) on a deny-list": `${P3} if (!ctx.session.user.blockedProjectIds.every((p) => p !== input.projectId)) ${T3}; ${E3}`,
      "!some(!==)": `${P3} if (!ctx.session.user.projects.some((p) => p.id !== input.projectId)) ${T3}; ${E3}`,
      "every(===)": `${P3} if (ctx.session.user.projects.every((p) => p.id === input.projectId)) ${T3}; ${E3}`,
      "!indexOf (index 0 is falsy)": `${P3} if (!ctx.session.user.projectIds.indexOf(input.projectId)) ${T3}; ${E3}`,
      // Fix round 3, input tracing (327-R2-2): the compared operand does not evaluate to the request's key.
      "session-first ??": `${P3} const projectId = ctx.session.activeProjectId ?? input.projectId; if (!ctx.session.user.projects.includes(projectId)) ${T3}; ${E3}`,
      "session-first ||": `${P3} const projectId = ctx.session.activeProjectId || input.projectId; if (!ctx.session.user.projects.includes(projectId)) ${T3}; ${E3}`,
      "inline ?? argument": `${P3} if (!ctx.session.user.projects.includes(ctx.session.activeProjectId ?? input.projectId)) ${T3}; ${E3}`,
      "input-first ?? (Prisma reads undefined as no filter)": `${P3} const projectId = input.projectId ?? ctx.session.activeProjectId; if (!ctx.session.user.projects.includes(projectId)) ${T3}; ${E3}`,
      "a callback parameter named input": `async ({ ctx, next }) => { if (!ctx.session.user.projects.some((input) => input.projectId === ctx.session.activeProjectId)) ${T3}; ${E3}`,
      "a re-assigned let": `${P3} let projectId = input.projectId; projectId = ctx.session.activeProjectId; if (!ctx.session.user.projects.includes(projectId)) ${T3}; ${E3}`,
      "another object's .input": `${P3} const job = ctx.session.user.lastJob; if (!ctx.session.user.projects.includes(job.input.projectId)) ${T3}; ${E3}`,
      // Fix round 4 (GitLab #2213, 327-R3-1): an OR array does not scope the lookup to the key.
      "the key only in an OR array": `${P3} const m = await ctx.prisma.member.findFirst({ where: { OR: [{ projectId: input.projectId }, { userId: ctx.session.user.id }] } }); if (!m) ${T3}; ${E3}`,
      "a spread of the input only in an OR array": `${P3} const m = await ctx.prisma.member.findFirst({ where: { OR: [{ ...input }, { userId: ctx.session.user.id }] } }); if (!m) ${T3}; ${E3}`,
      "a trimmed key only in an OR array": `${P3} const m = await ctx.prisma.member.findFirst({ where: { OR: [{ projectId: input.projectId.trim() }, { userId: ctx.session.user.id }] } }); if (!m) ${T3}; ${E3}`,
      "a session key wrapped in .trim()": `${P3} if (!ctx.session.user.projects.includes(ctx.session.activeProjectId.trim())) ${T3}; ${E3}`,
      "a spread of a member of the input": `${P3} const m = await ctx.prisma.member.findFirst({ where: { ...input.filters, userId: ctx.session.user.id } }); if (!m) ${T3}; ${E3}`,
      "a spread of the session's own object": `${P3} const m = await ctx.prisma.member.findFirst({ where: { ...ctx.session.scope, userId: ctx.session.user.id } }); if (!m) ${T3}; ${E3}`,
    };
    for (const [name, mw] of Object.entries(rows)) expect.soft(unverified(procedureWith(mw)), name).toBe(1);
    // The organization form of the auth-context key (Clerk's active organization), on the org procedure.
    const orgOnAuth = { "src/server/trpc.ts": `${TRPC}const mw = t.middleware(async ({ ctx, next }) => { if (ctx.auth.orgId === null) throw new Error("x"); return next(); });\nexport const protectedOrganizationProcedure = t.procedure.use(mw);\n`, "src/server/routers/o.ts": `import { protectedOrganizationProcedure } from "../trpc";\nexport const r = protectedOrganizationProcedure.input(schema).query(({ input }) => prisma.organization.findUnique({ where: { id: input.orgId } }));\n` };
    expect.soft(unverified(orgOnAuth), "the organization procedure over ctx.auth.orgId").toBe(1);
  });

  // Fix round 3, polarity (327-R2-1, 327-S2-1): a membership read compared with its sentinel.
  it("clears a membership read compared with its sentinel, and a negated every (fix round 3)", () => {
    const procedureWith = (mw: string) => ({ "src/server/trpc.ts": `${TRPC}const mw = t.middleware(${mw});\nexport const protectedProjectProcedure = t.procedure.use(mw);\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) });
    const CNT = "const n = await ctx.prisma.member.count({ where: { projectId: input.projectId, userId: ctx.session.user.id } });";
    const rows: Record<string, string> = {
      "count === 0": `${P3} ${CNT} if (n === 0) ${T3}; ${E3}`,
      "count == 0": `${P3} ${CNT} if (n == 0) ${T3}; ${E3}`,
      "count < 1": `${P3} ${CNT} if (n < 1) ${T3}; ${E3}`,
      "!count": `${P3} ${CNT} if (!n) ${T3}; ${E3}`,
      "filter(...).length === 0": `${P3} if (ctx.session.user.projects.filter((p) => p.id === input.projectId).length === 0) ${T3}; ${E3}`,
      "indexOf === -1": `${P3} if (ctx.session.user.projectIds.indexOf(input.projectId) === -1) ${T3}; ${E3}`,
      "findIndex === -1": `${P3} if (ctx.session.user.projects.findIndex((p) => p.id === input.projectId) === -1) ${T3}; ${E3}`,
      "indexOf < 0": `${P3} if (ctx.session.user.projectIds.indexOf(input.projectId) < 0) ${T3}; ${E3}`,
      "every(!==)": `${P3} if (ctx.session.user.projects.every((p) => p.id !== input.projectId)) ${T3}; ${E3}`,
      "includes(...) !== true": `${P3} if (ctx.session.user.projectIds.includes(input.projectId) !== true) ${T3}; ${E3}`,
    };
    for (const [name, mw] of Object.entries(rows)) expect.soft(scan(procedureWith(mw)), name).toBe(0);
  });

  // Fix round 4 (GitLab #2213, 327-R3-1): the key nested in an AND array, carried by a spread of the
  // whole input, or normalised with a no-argument string call.
  it("clears a membership lookup with the key in an AND array, through ...input, or normalised (fix round 4)", () => {
    const procedureWith = (mw: string) => ({ "src/server/trpc.ts": `${TRPC}const mw = t.middleware(${mw});\nexport const protectedProjectProcedure = t.procedure.use(mw);\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) });
    const rows: Record<string, string> = {
      "an AND array": `${P3} const m = await ctx.prisma.member.findFirst({ where: { AND: [{ projectId: input.projectId }, { userId: ctx.session.user.id }] } }); if (!m) ${T3}; ${E3}`,
      "an AND array through a const where": `${P3} const where = { AND: [{ projectId: input.projectId }, { userId: ctx.session.user.id }] }; const m = await ctx.prisma.member.findFirst({ where }); if (!m) ${T3}; ${E3}`,
      "a spread of the input": `${P3} const m = await ctx.prisma.member.findFirst({ where: { ...input, userId: ctx.session.user.id } }); if (!m) ${T3}; ${E3}`,
      "a spread of opts.input": `async (opts) => { const m = await opts.ctx.prisma.member.findFirst({ where: { ...opts.input, userId: opts.ctx.session.user.id } }); if (!m) ${T3}; return opts.next(); }`,
      "input.projectId.trim()": `${P3} if (!ctx.session.user.projectIds.includes(input.projectId.trim())) ${T3}; ${E3}`,
      "input.projectId.toLowerCase()": `${P3} if (!ctx.session.user.projectIds.includes(input.projectId.toLowerCase())) ${T3}; ${E3}`,
    };
    for (const [name, mw] of Object.entries(rows)) expect.soft(scan(procedureWith(mw)), name).toBe(0);
  });

  // Fix round 3, input tracing (327-R2-2): the procedure's own input in each form it takes.
  it("clears a membership read on the procedure's own input in each form it takes (fix round 3)", () => {
    const procedureWith = (mw: string) => ({ "src/server/trpc.ts": `${TRPC}const mw = t.middleware(${mw});\nexport const protectedProjectProcedure = t.procedure.use(mw);\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) });
    const rows: Record<string, string> = {
      "opts.input with opts.ctx": `async (opts) => { const m = await opts.ctx.prisma.member.findFirst({ where: { projectId: opts.input.projectId, userId: opts.ctx.session.user.id } }); if (!m) ${T3}; return opts.next(); }`,
      "const { projectId } = input": `${P3} const { projectId } = input; const m = await ctx.prisma.member.findFirst({ where: { projectId, userId: ctx.session.user.id } }); if (!m) ${T3}; ${E3}`,
      "a compound unique key": `${P3} const m = await ctx.prisma.member.findUnique({ where: { userId_projectId: { userId: ctx.session.user.id, projectId: input.projectId } } }); if (!m) ${T3}; ${E3}`,
      "opts.getRawInput()": `async (opts) => { const raw = await opts.getRawInput(); if (!opts.ctx.session.user.projects.includes(raw.projectId)) ${T3}; return opts.next(); }`,
      "schema.safeParse(opts.rawInput)": `async (opts) => { const parsed = schema.safeParse(opts.rawInput); if (!opts.ctx.session.user.projects.includes(parsed.data.projectId)) ${T3}; return opts.next(); }`,
      "rawInput as {...}": `async ({ ctx, rawInput, next }) => { const { projectId } = rawInput as { projectId: string }; if (!ctx.session.user.projects.includes(projectId)) ${T3}; return next(); }`,
      "a where object through a const": `${P3} const where = { projectId: input.projectId, userId: ctx.session.user.id }; const m = await ctx.prisma.member.findFirst({ where }); if (!m) ${T3}; ${E3}`,
    };
    for (const [name, mw] of Object.entries(rows)) expect.soft(scan(procedureWith(mw)), name).toBe(0);
  });

  // GitLab #2214: a condition is judged whole, a coerced read keeps its own kind, and a helper counts
  // by its body. `gate` is a middleware on the procedure, `helpers` the rest of its module.
  const gate = (mw: string, helpers = "", more: Record<string, string> = {}) => ({ "src/server/trpc.ts": `${helpers}\n${TRPC}const mw = t.middleware(${mw});\nexport const protectedProjectProcedure = t.procedure.use(mw);\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`), ...more });
  const deny = (condition: string, pre = "") => `${P3} ${pre} if (${condition}) ${T3}; ${E3}`;
  const MEMBER = "ctx.session.user.projectIds.includes(input.projectId)";
  const INDEX = "ctx.session.user.projectIds.indexOf(input.projectId)";
  const both = (reports: Record<string, ReturnType<typeof gate>>, clears: Record<string, ReturnType<typeof gate>>) => {
    for (const [name, files] of Object.entries(reports)) expect.soft(unverified(files), `reports: ${name}`).toBe(1);
    for (const [name, files] of Object.entries(clears)) expect.soft(scan(files), `clears: ${name}`).toBe(0);
  };

  it("credits an && deny only when both sides deny every non-member (GitLab #2214)", () => {
    both({
      "the issue's row, a flag the caller sends": gate(deny(`!${MEMBER} && input.force`)),
      "the flag first": gate(deny(`input.force && !${MEMBER}`)),
      "the conjunction through a const": gate(deny("denied", `const denied = !${MEMBER} && input.force;`)),
      "a negated ||": gate(deny(`!(${MEMBER} || input.force)`)),
      "two memberships of different keys": gate(deny(`!${MEMBER} && !ctx.session.user.orgIds.includes(input.orgId)`)),
      "an && inside an ||": gate(deny(`(!${MEMBER} && input.force) || input.other`)),
      "an index conjunct": gate(deny(`${INDEX} === -1 && input.force`)),
    }, {
      "the membership alone": gate(deny(`!${MEMBER}`)),
      "an || beside it": gate(deny(`!${MEMBER} || input.force`)),
      "an || through a const": gate(deny("denied", `const denied = input.force || !${MEMBER};`)),
      "a negated &&": gate(deny(`!(${MEMBER} && input.confirmed)`)),
      "two memberships of the same key": gate(deny(`!${MEMBER} && !ctx.session.user.guestProjectIds.includes(input.projectId)`)),
    });
  });

  const THROW = `if (!${MEMBER}) ${T3};`;
  const flow = (body: string, head = P3) => gate(`${head} ${body} }`);

  it("credits a deny only when no non-member gets past it, whatever control flow stands around it (GitLab #3646)", () => {
    const NEXT = "return next();";
    both({
      "a request flag inside the deny": flow(`if (!${MEMBER}) { if (input.force) ${T3}; } ${NEXT}`),
      "a request flag around the deny": flow(`if (input.strict) { ${THROW} } ${NEXT}`),
      "a request flag that returns first": flow(`if (input.skip) ${NEXT} ${THROW} ${NEXT}`),
      "a request flag that returns inside the deny": flow(`if (!${MEMBER}) { if (input.force) ${NEXT} ${T3}; } ${NEXT}`),
      "a deny that is caught": flow(`try { ${THROW} } catch {} ${NEXT}`),
      "a deny whose catch returns next": flow(`try { ${THROW} ${NEXT} } catch { ${NEXT} }`),
      "a deny whose catch rethrows only some": flow(`try { ${THROW} } catch (e) { if (e.code) throw e; } ${NEXT}`),
      "a deny whose finally returns next": flow(`try { ${THROW} } finally { ${NEXT} }`),
      "a flag in an else": flow(`if (input.open) { log(input); } else ${THROW} ${NEXT}`),
      "a flag beside an administrator's return": flow(`if (ctx.session.user.isAdmin || input.force) ${NEXT} ${THROW} ${NEXT}`),
      "a request without the key returns first": flow(`if (!input.projectId) ${NEXT} ${THROW} ${NEXT}`),
      "a caller without a session returns first": flow(`if (!ctx.session) ${NEXT} ${THROW} ${NEXT}`),
      "a loop that may run no round": flow(`for (const mode of input.modes) { ${THROW} } ${NEXT}`),
      "a label left early": flow(`check: { if (input.skip) break check; ${THROW} } ${NEXT}`),
      "a switch case": flow(`switch (input.mode) { case "strict": ${THROW} } ${NEXT}`),
      "a switch left by a break": flow(`switch (input.mode) { case "open": break; default: ${THROW} ${NEXT} } ${NEXT}`),
      "next run before the check": flow(`const result = await next(); ${THROW} return result;`),
      "next run before the check, through opts": flow(`const { ctx, input } = opts; const result = await opts.next({ ctx }); ${THROW} return result;`, "async (opts) => {"),
      "next run before the check, renamed": flow(`const result = await proceed(); ${THROW} return result;`, "async ({ ctx, input, next: proceed }) => {"),
      "next run before the check, by a local function": flow(`const run = () => next(); const result = await run(); ${THROW} return result;`),
      "next run before the check, by a function declaration": flow(`const result = await run(); ${THROW} return result; async function run() { return next(); }`),
      "next run before the check, by a callback": flow(`const result = await tracer.span("x", () => next()); ${THROW} return result;`),
      "next run in a condition before the check": flow(`if (!(await next()).ok) log(input); ${THROW} ${NEXT}`),
      "next run in a loop's header before the check": flow(`for (const r of [await next()]) log(r); ${THROW} ${NEXT}`),
      "next run in what the deny throws": flow(`if (!${MEMBER}) throw await next(); ${NEXT}`),
      "a throw for everyone": flow(T3 + ";"),
    }, {
      "the check alone": flow(`${THROW} ${NEXT}`),
      "a throw for the flag as well": flow(`if (!${MEMBER}) { if (input.force) ${T3}; ${T3}; } ${NEXT}`),
      "a check in both branches of a flag": flow(`if (input.strict) { ${THROW} } else { ${THROW} } ${NEXT}`),
      "steps before the check that do not run next": flow(`const { path } = input; log.info("check", { next: 1, path }); if (!ctx.session) ${T3}; for (const h of ctx.hooks) h(); ${THROW} ${NEXT}`),
      "a flag that does not return": flow(`if (input.verbose) { log(input); } ${THROW} ${NEXT}`),
      "a deny whose catch rethrows": flow(`try { ${THROW} ${NEXT} } catch (e) { log(e); throw e; }`),
      "a deny whose catch throws another error": flow(`try { ${THROW} } catch (e) { if (e.code) throw e; throw new Error("y"); } ${NEXT}`),
      "a deny with a finally": flow(`try { ${THROW} ${NEXT} } finally { log(input); }`),
      "a caught step before the check": flow(`try { await touch(ctx); } catch {} ${THROW} ${NEXT}`),
      "a member returns, everyone else is thrown out": flow(`if (${MEMBER}) ${NEXT} ${T3};`),
      "a member in the then, a throw in the else": flow(`if (${MEMBER}) { ${NEXT} } else { ${T3}; }`),
      "a switch whose every way out checks": flow(`switch (input.mode) { case "a": ${THROW} ${NEXT} default: ${THROW} ${NEXT} }`),
      "a local function that runs next after the check": flow(`const run = () => next(); ${THROW} return run();`),
    });
  });

  // 374-R1-1, 374-S1-1: these spellings reported before GitLab #3646, so one clears only on a reading
  // nothing in the middleware can make false.
  // 374-R2-1, 374-S2-1, 374-S2-2: the reads that do not tie the caller to the key, and the parameter list.
  it("clears a member who returns first only on a filter by the caller and the key, in a body that writes to nothing (GitLab #3646)", () => {
    const ME = "ctx.session.user.id";
    const KEY = "projectId: input.projectId";
    const spelled = (pre: string, member = "m", head = P3, onward = "return next();") => ({
      "returns first": flow(`${pre} if (${member}) ${onward} ${T3};`, head),
      "in the then, a throw in the else": flow(`${pre} if (${member}) { ${onward} } else { ${T3}; }`, head),
      "or an administrator returns": flow(`${pre} if ((${member}) || ctx.session.user.isAdmin) ${onward} ${T3};`, head),
      "an enclosing condition": flow(`${pre} if (!(${member})) { log(input); } else { ${onward} } ${T3};`, head),
    });
    const rows = (all: Record<string, [string, string?, string?, string?]>) => Object.fromEntries(Object.entries(all).flatMap(([name, a]) => Object.entries(spelled(...a)).map(([how, files]) => [`${name}, ${how}`, files])));
    const find = (args: string) => `const m = await ctx.prisma.member.findFirst(${args});`;
    const GOOD = find(`{ where: { ${KEY}, userId: ${ME} } }`);
    const OPTIONAL = find(`{ where: { ${KEY}, userId: ctx.session?.user?.id } }`);
    const DRIZZLE = 'import { and, eq, or } from "drizzle-orm";\n';
    const reports = rows({
      "the caller under OR": [find(`{ where: { ${KEY}, OR: [{ userId: ${ME} }, { public: true }] } }`)],
      "the caller's membership under OR": [`const m = await ctx.prisma.project.findFirst({ where: { id: input.projectId, OR: [{ public: true }, { members: { some: { userId: ${ME} } } }] } });`],
      "the key under not": [find(`{ where: { projectId: { not: input.projectId }, userId: ${ME} } }`)],
      "the key under NOT": [find(`{ where: { NOT: { ${KEY} }, userId: ${ME} } }`)],
      "a count with the caller under NOT": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, NOT: { userId: ${ME} } } });`],
      "Drizzle's or(), query API": [`const m = await db.query.member.findFirst({ where: or(eq(member.projectId, input.projectId), eq(member.userId, ${ME})) });`],
      "Drizzle's or(), a select chain": [`const [m] = await db.select().from(member).where(or(eq(member.projectId, input.projectId), eq(member.userId, ${ME})));`],
      "the key only in cursor": [find(`{ where: { userId: ${ME} }, cursor: { ${KEY} } }`)],
      "a later spread of request filters": [find(`{ where: { ${KEY}, userId: ${ME}, ...input.filters } }`)],
      "a user id from the request, the session as a fallback": [find(`{ where: { ${KEY}, userId: input.userId ?? ${ME} } }`)],
      "another id of the caller": [find(`{ where: { ${KEY}, regionId: ctx.session.user.regionId } }`)],
      "undefined where the miss may be null": [GOOD, "m !== undefined"],
      "a part of the caller's one id": ["", "ctx.session.user.projectId.includes(input.projectId)"],
      "a part of the caller's one id, through a const": ["const own = ctx.session.user.projectId;", "own.includes(input.projectId)"],
      "a part of the caller's one name": ["", "ctx.session.user.projectSlug.includes(input.projectId)"],
      "a list joined with the request's": ["const ids = [...ctx.session.user.projectIds, ...input.ids];", "ids.includes(input.projectId)"],
      "a predicate that compares the request with itself": ["", "ctx.session.user.projects.some((p) => input.other === input.projectId)"],
      "a list mapped to the key": ["const { projectId } = input;", "ctx.session.user.projects.map(() => projectId).includes(projectId)"],
      "a caller's value with the key as a fallback": ["", "(ctx.session.user.projectId ?? input.projectId) === input.projectId"],
      "a member variable written by a pattern": [`let ${GOOD.slice(6)} ({ member: m } = input);`],
      "a member variable written by an array pattern": [`let ${GOOD.slice(6)} [m] = input.list;`],
      "a member variable written by a loop": [`let ${GOOD.slice(6)} for (m of input.list) break;`],
      "a member variable of an inner block": [`{ ${GOOD} log(m); }`],
      "a member variable declared again in an inner block": [`const m = input.member; { ${GOOD} log(m); }`],
      "ctx re-assigned": ["ctx = input.ctx;", MEMBER],
      "ctx re-assigned by a pattern": ["({ ctx } = input);", MEMBER],
      "ctx taken from the input": ["", MEMBER, "async ({ input: { ctx }, input, next }) => {"],
      "the input taken from another member": ["", MEMBER, "async ({ ctx, meta: input, next }) => {"],
      "ctx.session written over": ["ctx.session = input.session;", MEMBER],
      "ctx.session.user written over": ["ctx.session.user = input.user;", MEMBER],
      "the flag written over": ["ctx.session.user.isAdmin = input.isAdmin;", MEMBER],
      "Object.assign on the user": ["Object.assign(ctx.session.user, input.user);", MEMBER],
      "a push onto the session's list": ["ctx.session.user.projectIds.push(input.projectId);", MEMBER],
      "a push through an alias": ["const ids = ctx.session.user.projectIds; ids.push(input.projectId);", MEMBER],
      "an add to the session's set": ["ctx.session.user.projectSet.add(input.projectId);", "ctx.session.user.projectSet.has(input.projectId)"],
      // 374-S2-1: a member of a member of the request is another field than the one the query uses.
      "the key inside another field": ["", "ctx.session.user.projectIds.includes(input.scope.projectId)"],
      "the key inside another field, a lookup": [find(`{ where: { projectId: input.scope.projectId, userId: ${ME} } }`)],
      "the key inside another field, by a pattern": ["const { projectId } = input.scope;", "ctx.session.user.projectIds.includes(projectId)"],
      "the key inside another field, through a const": ["const filters = input.filters;", "ctx.session.user.projectIds.includes(filters.projectId)"],
      "the key inside another field, parsed": ["const f = schema.parse(input.filters);", "ctx.session.user.projectIds.includes(f.projectId)"],
      "the key inside another field, of a safeParse": ["const { data } = schema.safeParse(input);", "ctx.session.user.projectIds.includes(data.scope.projectId)"],
      // 374-R2-1
      "a join that ties nothing": [`const [m] = await db.select().from(project).innerJoin(member, eq(member.userId, ${ME})).where(eq(project.projectId, input.projectId));`],
      "a join on a role": [`const [m] = await db.select().from(project).innerJoin(member, eq(member.role, "OWNER")).where(and(eq(project.projectId, input.projectId), eq(member.userId, ${ME})));`],
      "a join that ties nothing, a list": [`const m = await db.select().from(project).innerJoin(member, eq(member.userId, ${ME})).where(eq(project.projectId, input.projectId));`, "m.length > 0"],
      "a left join under or()": [`const [m] = await db.select().from(project).leftJoin(member, or(eq(member.projectId, project.projectId), eq(member.role, "OWNER"))).where(and(eq(project.projectId, input.projectId), eq(member.userId, ${ME})));`],
      "filters on two tables and no join": [`const [m] = await db.select().from(project).where(and(eq(project.projectId, input.projectId), eq(member.userId, ${ME})));`],
      "a count that selects": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: ${ME} }, select: { _all: true } });`],
      "an input handed on to next": [GOOD, "m", P3, "return next({ getRawInput: async () => input.other });"],
      "a list that is not awaited": [`const m = ctx.prisma.member.findMany({ where: { ${KEY}, userId: ${ME} } });`, "m.length !== 0"],
      // 374-S2-2
      "a parameter default that assigns the user": ["", MEMBER, "async ({ ctx, input, next, x = (ctx.session.user = input.user) }) => {"],
      "a parameter default that merges into the user": ["", MEMBER, "async ({ ctx, input, next, x = Object.assign(ctx.session.user, input.user) }) => {"],
      "a parameter default that pushes": ["", MEMBER, "async ({ ctx, input, next, x = ctx.session.user.projectIds.push(input.projectId) }) => {"],
      "a computed parameter name that assigns": ["", MEMBER, "async ({ ctx, input, next, [(ctx.session.user = input.user)]: x }) => {"],
      "a parameter default that calls next": ["", MEMBER, "async ({ ctx, input, next, x = next() }) => {"],
      "an enum named like the member variable": [`${GOOD} { enum m { A = 1 } log(m); }`],
      "an and() of its own": [`const and = (...all) => or(...all); const m = await db.query.member.findFirst({ where: and(eq(member.projectId, input.projectId), eq(member.userId, ${ME})) });`],
      "an eq() of its own": [`function eq() { return true; } const m = await db.query.member.findFirst({ where: and(eq(member.projectId, input.projectId), eq(member.userId, ${ME})) });`],
      "or() taken as and": [`const m = await db.query.member.findFirst({ where: (t, { eq, or: and }) => and(eq(t.projectId, input.projectId), eq(t.userId, ${ME})) });`],
      // 374-S3-2: undefined for a signed-out caller, and Prisma drops an undefined filter.
      "an optional id": [OPTIONAL],
      "an optional id of the user": [find(`{ where: { ${KEY}, userId: ctx.user?.id } }`)],
      "an optional id, through a const": [`const userId = ctx.session?.user?.id; ${find(`{ where: { ${KEY}, userId } }`)}`],
      "an optional id of a destructured user": [`const { user } = ctx.session; ${find(`{ where: { ${KEY}, userId: user?.id } }`)}`],
      "an optional id in a count": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: ctx.session?.user?.id } });`],
      "an optional id in a relation filter": [`const m = await ctx.prisma.project.findFirst({ where: { id: input.projectId, members: { some: { userId: ctx.session?.user?.id } } } });`],
      "a user id that may be absent": [find(`{ where: { ${KEY}, userId: ctx.userId } }`)],
      "an optional id behind a throw for less": [`if (!ctx.session) ${T3}; ${OPTIONAL}`],
      "an optional id behind a throw a flag skips": [`if (!ctx.session?.user && input.strict) ${T3}; ${OPTIONAL}`],
      "an optional id behind a return": [`if (!ctx.session?.user) { if (input.open) return next(); ${T3}; } ${OPTIONAL}`],
      // 374-S3-3
      "a renamed next handed an input": [GOOD, "m", "async ({ ctx, input, next: proceed }) => {", "return proceed({ getRawInput: async () => input.other });"],
      "a const next handed an input": [`const proceed = next; ${GOOD}`, "m", P3, "return proceed({ getRawInput: async () => input.other });"],
      "next.call handed an input": [GOOD, "m", P3, "return next.call(null, { getRawInput: async () => input.other });"],
      "next handed to a function": [GOOD, "m", P3, "return run(next, input.other);"],
      "a string with a plural name": ["", "ctx.session.user.scopes.includes(input.projectId)"],
      "a string named alias": ["", "ctx.session.user.alias.includes(input.projectId)"],
      "the rest of the parameter named input": [GOOD, "m", "async ({ ctx, next, ...input }) => {"],
      "a helper, whose body is read loosely": ["", `await isMember(${ME}, input.projectId)`],
    });
    for (const [name, files] of Object.entries(reports)) {
      const withHelper = { ...files, "src/server/trpc.ts": `${DRIZZLE}async function isMember(userId, projectId) { return prisma.member.findFirst({ where: { projectId, OR: [{ userId }, { public: true }] } }); }\n${files["src/server/trpc.ts"]}` };
      expect.soft(unverified(withHelper), `reports: ${name}`).toBe(1);
      expect.soft(run(withHelper).filter((f) => f.id === ADMIN_ROW), name).toEqual([]);
    }
    // 374-S3-3: a name the module gives another meaning.
    const topped = (top: string, pre: string, member = "m") => Object.entries(spelled(pre, member)).map(([how, files]) => [how, { ...files, "src/server/trpc.ts": `${top}\n${files["src/server/trpc.ts"]}` }] as const);
    const LOOKUP = `const m = await db.query.member.findFirst({ where: and(eq(member.projectId, input.projectId), eq(member.userId, ${ME})) });`;
    const COUNTED = `const [m] = await db.select({ n: shape.n }).from(member).where(and(eq(member.projectId, input.projectId), eq(member.userId, ${ME})));`;
    const PARSED = "ctx.session.user.projectIds.includes(schema.parse(input).projectId)";
    for (const [reported, top, pre, member] of [
      [0, 'import { and, eq } from "drizzle-orm";', LOOKUP],
      [1, 'import { eq, or as and } from "drizzle-orm";', LOOKUP],
      [1, 'import { and, eq } from "./filters";', LOOKUP],
      [1, 'import { eq } from "drizzle-orm"; import and from "./or";', LOOKUP],
      [1, 'import { eq } from "drizzle-orm"; import * as d from "drizzle-orm"; const { or: and } = d;', LOOKUP],
      [1, "const eq = () => true;", LOOKUP],
      [1, "function and() { return true; }", LOOKUP],
      [1, 'import { and, count, eq } from "drizzle-orm"; const shape = { n: count() };', COUNTED],
      [0, 'import { z } from "zod"; const schema = z.object({ projectId: z.string() });', "", PARSED],
      [0, 'import { schema } from "./schema";', "", PARSED],
      [1, "const schema = { parse: (x) => x.scope };", "", PARSED],
      [1, 'import { z } from "zod"; const schema = z.any().transform((x) => x.scope);', "", PARSED],
      [1, "function parse(x) { return x.scope; }", "", "ctx.session.user.projectIds.includes(parse(input).projectId)"],
    ] as const) for (const [how, files] of topped(top, pre, member)) expect.soft(reported ? unverified(files) : scan(files), `${top} ${how}`).toBe(reported);
    const clears = rows({
      "a lookup by the key and the caller": [GOOD],
      "the same, not null": [GOOD, "m != null"],
      "a relation filter": [`const m = await ctx.prisma.project.findFirst({ where: { id: input.projectId, members: { some: { userId: ${ME} } } } });`],
      "Drizzle's and()": [`const [m] = await db.select().from(member).where(and(eq(member.projectId, input.projectId), eq(member.userId, ${ME})));`],
      "a count": [`const n = await ctx.prisma.member.count({ where: { ${KEY}, userId: ${ME} } });`, "n > 0"],
      "the session's list": ["", MEMBER],
      "the session's projects, through a const": ["const { session } = ctx; const project = session.user.organizations.flatMap((org) => org.projects.map((p) => ({ ...p, organization: org }))).find((p) => p.id === input.projectId);", "project"],
      "the caller's own project": ["", "ctx.session.user.projectId === input.projectId"],
      "the session's list, through consts": ["const { projects } = ctx.session.user; const ids = projects.map((p) => p.id);", "ids.includes(input.projectId)"],
      "the key of the whole input, parsed": ["const { projectId } = schema.parse(input);", "ctx.session.user.projectIds.includes(projectId)"],
      "the key of the whole input, of a safeParse": ["const parsed = await schema.safeParseAsync(input);", "ctx.session.user.projectIds.includes(parsed.data.projectId)"],
      "the data of a safeParse, by a pattern": ["const { data } = schema.safeParse(input);", "ctx.session.user.projectIds.includes(data.projectId)"],
      "a join on the project": [`const [m] = await db.select().from(project).innerJoin(member, eq(member.projectId, project.projectId)).where(and(eq(project.projectId, input.projectId), eq(member.userId, ${ME})));`],
      "a join on the project and the caller": [`const [m] = await db.select().from(project).innerJoin(member, and(eq(member.projectId, project.projectId), eq(member.userId, ${ME}))).where(eq(project.projectId, input.projectId));`],
      "a join, both filters on one table": [`const [m] = await db.select().from(schema.member).leftJoin(schema.role, eq(schema.role.name, "OWNER")).where(and(eq(schema.member.projectId, input.projectId), eq(schema.member.userId, ${ME})));`],
      "an awaited list": [`const m = await ctx.prisma.member.findMany({ where: { ${KEY}, userId: ${ME} } });`, "m.length !== 0"],
      "the operators of a filter callback": [`const m = await db.query.member.findFirst({ where: (t, { and, eq }) => and(eq(t.projectId, input.projectId), eq(t.userId, ${ME})) });`],
      "an optional id behind a throw for no session": [`if (!ctx.session?.user) ${T3}; ${OPTIONAL}`],
      "an optional id behind a throw for no session or user": [`if (!ctx.session || !ctx.session.user) { log(1); ${T3}; } ${OPTIONAL}`],
      "an optional id behind a throw for no id, through a const": [`const userId = ctx.session?.user?.id; if (userId == null) ${T3}; ${find(`{ where: { ${KEY}, userId } }`)}`],
      // GitLab #3754: the throw refuses a signed-out caller wherever it stands before next.
      "an optional id before the throw": [`${OPTIONAL} if (!ctx.session?.user) ${T3};`],
      "a user id behind a throw for none": [`if (!ctx.userId) ${T3}; ${find(`{ where: { ${KEY}, userId: ctx.userId } }`)}`],
      "an optional id in Drizzle's eq": [`const [m] = await db.select().from(member).where(and(eq(member.projectId, input.projectId), eq(member.userId, ctx.session?.user?.id)));`],
      "the session's optional list": ["", "ctx.session?.user?.projectIds.includes(input.projectId)"],
      "next through a const": ["const proceed = next;", MEMBER, P3, "return proceed({ ctx: { ...ctx, member: 1 } });"],
    });
    both({}, Object.fromEntries(Object.entries(clears).map(([name, files]) => [name, { ...files, "src/server/trpc.ts": `${DRIZZLE}${files["src/server/trpc.ts"]}` }])));
  });

  // A stand-in for the Prisma client, not Prisma: it drops an undefined filter and throws on null, on a list that
  // holds undefined and on a unique key with a part missing, as Prisma 7.10.1 did when that was measured for
  // GitLab #3754. `reaches` runs a middleware against it.
  const standIn = () => {
    type Row = Record<string, unknown>;
    const MEMBERS: Row[] = [{ projectId: "p1", userId: "in", email: "in@x", role: "member" }, { projectId: "p2", userId: "out", email: "out@x", role: "member" }];
    const holds = (value: unknown, x: unknown): boolean => {
      if (value === null) throw new Error("must not be null");
      if (typeof value !== "object") return value === undefined || value === x;
      const { equals, in: list, contains, gte } = value as { equals?: unknown; in?: unknown[]; contains?: string; gte?: string };
      if (list?.includes(undefined)) throw new Error("undefined in a list");
      return holds(equals, x) && (gte === undefined || String(x) >= gte) && (list === undefined || list.includes(x)) && (contains === undefined || String(x).includes(contains));
    };
    const matches = (where: Row, row: Row): boolean => Object.entries(where).every(([name, v]) => {
      if (name === "AND") return (v as Row[]).every((w) => matches(w, row));
      if (name === "OR") return (v as Row[]).some((w) => matches(w, row));
      if (name === "user") return holds((v as Row).id, row.userId);
      if (name === "members") return MEMBERS.some((m) => m.projectId === row.id && matches((v as { some: Row }).some, m));
      if (name !== "projectId_userId") return holds(v, row[name]);
      if (Object.values(v as Row).some((x) => x == null)) throw new Error("a part of the unique key is missing");
      return matches(v as Row, row);
    });
    const table = (rows: Row[]) => {
      const found = async ({ where }: { where: Row }) => rows.filter((r) => matches(where, r));
      const first = async (args: { where: Row }) => (await found(args))[0] ?? null;
      return { findFirst: first, findUnique: first, findMany: found, count: async (args: { where: Row }) => (await found(args)).length };
    };
    const prisma = { member: table(MEMBERS), project: table([{ id: "p1" }, { id: "p2" }]) };
    const names = {
      prisma,
      member: { projectId: "projectId", userId: "userId" },
      db: { query: { member: { findFirst: async ({ where }: { where: (r: Row) => boolean }) => MEMBERS.find(where) } } },
      eq: (column: string, v: unknown) => (r: Row) => r[column] === v,
      and: (...all: ((r: Row) => boolean)[]) => (r: Row) => all.every((f) => f(r)),
    };
    // Whether a caller of any of `sessions` reaches `next`.
    const reaches = async (mw: string, helpers: string, sessions: unknown[], input: object = {}): Promise<boolean> => {
      const run = new Function(...Object.keys(names), `${helpers}; return (${mw});`)(...Object.values(names)) as (opts: unknown) => Promise<unknown>;
      let ran = false;
      for (const session of sessions) {
        const user = (session as { user?: unknown } | undefined)?.user;
        await run({ ctx: { prisma, session, user, req: { body: input } }, input: { projectId: "p1", ...input }, next: async () => { ran = true; } }).catch(() => undefined);
      }
      return ran;
    };
    const who = (id: string) => [{ user: { id, email: `${id}@x`, projectIds: id === "in" ? ["p1"] : ["p2"] } }];
    return { reaches, who };
  };

  // GitLab #3754: Prisma drops a filter whose value is undefined, so a lookup by an id read through `?.` finds any
  // member of the project when nobody is signed in. Each row is also run: as a member, as a non-member and signed
  // out, against a client that treats a filter as Prisma does (MEASURED on Prisma 7.10.1: undefined,
  // `{ equals: undefined }` and `{ in: undefined }` filter nothing; null, `[undefined]` and a unique key with a
  // part undefined throw).
  it("credits a lookup by an optionally chained caller id only when a signed-out caller is refused (GitLab #3754)", async () => {
    const { reaches, who } = standIn();
    const ID = "ctx.session?.user?.id";
    const KEY = "projectId: input.projectId";
    const by = (v: string) => `const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ${v} } });`;
    const guarded = (condition: string) => `if (${condition}) ${T3}; ${by(ID)}`;
    // One helper that takes the id, one that takes the session.
    const helper = (guard: string, read = "return prisma.member.findFirst({ where: { projectId, userId } });") => `async function isMember(userId, projectId) { ${guard} ${read} }`;
    const ofSession = (guard: string, v = "session?.user?.id") => `async function isMember(session, projectId) { ${guard} return prisma.member.findFirst({ where: { projectId, userId: ${v} } }); }`;
    const CALL = `const m = await isMember(${ID}, input.projectId);`;
    const CALL_SESSION = "const m = await isMember(ctx.session, input.projectId);";
    // 401-R1-1: the same lookup reads the caller a second time, where that does not limit the rows it finds.
    const lookup = (more: string, options = "") => `await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ${ID}${more} }${options} })`;
    const mine = `await ctx.prisma.member.findFirst({ where: { userId: ${ID} } })`;
    const OTHER = "!m || m.projectId !== input.projectId";
    const twice: Record<string, [lookup: string, condition?: string]> = {
      "the caller again in select": [lookup("", ", select: { id: true, role: ctx.session?.user ? true : false }")],
      "the caller again in orderBy": [lookup("", ', orderBy: { createdAt: ctx.session?.user ? "asc" : "desc" }')],
      "the caller again in include": [lookup("", ", include: { user: ctx.session?.user?.isAdmin === true }")],
      "the caller again in take": [lookup("", ", take: ctx.session?.user?.pageSize ?? 1")],
      "the caller again in a text filter with an empty default": [lookup(', email: { contains: ctx.session?.user?.email ?? "" }')],
      "a condition on the session around the lookup": [`ctx.session ? ${mine} : null`, OTHER],
      "a list of roles chosen by the caller's flag": [lookup(', role: { in: ctx.session?.user?.isAdmin ? ["admin", "member"] : ["member"] }')],
      "a role spread in by the caller's flag": [lookup(', ...(ctx.session?.user?.isAdmin ? {} : { role: "member" })')],
      "a role chosen by the caller's flag, in an alternative": [`await ctx.prisma.member.findFirst({ where: { ${KEY}, OR: [{ userId: ctx.session?.user?.id ?? "" }, { role: ctx.session?.user?.isAdmin ? "admin" : "member", userId: ${ID} }] } })`],
    };
    const relation = (name: string, init: string, of: string, model = "member") => `const ${name} = ${init}; const m = await ctx.prisma.${model}.findFirst({ where: { ${of} } });`;
    const reports: Record<string, [pre: string, condition?: string, helpers?: string]> = {
      ...Object.fromEntries(Object.entries(twice).map(([name, [find, condition]]) => [name, [`const m = ${find};`, condition]])),
      "a condition for no user around the lookup": [`const m = !ctx.session?.user ? ${mine} : await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ctx.session.user.id } });`, OTHER],
      "no session or the lookup": [`const m = !ctx.session || (${mine});`, OTHER],
      "a helper's row compared with the key": [`const m = await isMember(${ID}, input.projectId);`, OTHER, helper("")],
      "the session in front of the lookup": [`const m = ctx.session && (${mine});`, OTHER],
      "the caller in a log call before the lookup": [`globalThis.String(ctx.session?.user?.id); ${by(ID)}`],
      "the caller in the handler of a failed lookup": [`const m = ${lookup("")}.catch(() => { globalThis.String(ctx.session?.user); return null; });`],
      // 401-S1-1: a const named as the filter's own field.
      "a const named user in the user relation": [relation("user", "ctx.session?.user", `${KEY}, user: { id: user?.id }`)],
      "a const named id beside the filter's id": [relation("id", ID, "id: input.projectId, members: { some: { userId: id } }", "project")],
      "a user taken out of the context, in the user relation": [`const { user } = ctx; const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, user: { id: user?.id } } });`],
      "a const named userId, in shorthand": [relation("userId", ID, `${KEY}, userId`)],
      "behind an else if for another value": [`if (!input.projectId) ${T3}; else if (!ctx.session) ${T3}; ${by(ID)}`],
      "behind an else if after a branch that goes on": [`if (input.projectId) { globalThis.String(input); } else if (!ctx.session?.user) ${T3}; ${by(ID)}`],
      "the session's id": [by(ID)],
      "ctx.user's id": [by("ctx.user?.id")],
      "one optional step": [by("ctx.session?.user.id")],
      "in the condition itself": ["", `!(await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ${ID} } }))`],
      "through a const": [`const userId = ${ID}; const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, userId } });`],
      "of a const user": [`const user = ctx.session?.user; ${by("user?.id")}`],
      "of a user taken out of an empty default": [`const { user } = ctx.session ?? {}; ${by("user?.id")}`],
      "an id taken out of an empty default": [`const { id } = ctx.session?.user ?? {}; ${by("id")}`],
      "through a const filter": [`const where = { ${KEY}, userId: ${ID} }; const m = await ctx.prisma.member.findFirst({ where });`],
      "through a spread filter": [`const mine = { userId: ${ID} }; const m = await ctx.prisma.member.findFirst({ where: { ...mine, ${KEY} } });`],
      "in a count": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: ${ID} } });`],
      "in a count compared with 0": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: ${ID} } });`, "m === 0"],
      "in a relation filter": [`const m = await ctx.prisma.project.findFirst({ where: { id: input.projectId, members: { some: { userId: ${ID} } } } });`],
      "in an AND": [`const m = await ctx.prisma.member.findFirst({ where: { AND: [{ ${KEY} }, { userId: ${ID} }] } });`],
      "in an equals": [by(`{ equals: ${ID} }`)],
      "in a list of memberships": [`const all = await ctx.prisma.member.findMany({ where: { userId: ${ID} } });`, "!all.some((x) => x.projectId === input.projectId)"],
      "with a promise step": [`const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ${ID} } }).catch(() => null);`],
      "trimmed": [by(`${ID}.trim()`)],
      "a string key": [by('ctx.session?.["user"]?.id')],
      "undefined as a fallback": [by(`${ID} ?? undefined`)],
      "a choice of undefined": [by("ctx.session?.user ? ctx.session.user.id : undefined")],
      "an && with the session": [by("ctx.session?.user && ctx.session.user.id")],
      // A guard that says too little.
      "behind a throw for no session only": [guarded("!ctx.session")],
      "behind a throw for a null user": [guarded("ctx.session?.user === null")],
      "behind a throw for an undefined user": [guarded("ctx.session?.user === undefined")],
      "behind a throw for a null email": [guarded("ctx.session?.user?.email === null")],
      'behind a typeof that a null user passes': [guarded('typeof ctx.session?.user === "undefined"')],
      "behind a throw a flag skips": [guarded("!ctx.session?.user && input.strict")],
      "behind a throw for another value": [guarded("!input.projectId")],
      "behind a throw that is caught": [`try { if (!ctx.session?.user) ${T3}; } catch {} ${by(ID)}`],
      "behind a check that only logs": [`if (!ctx.session?.user) globalThis.String(input); ${by(ID)}`],
      "handed to a helper": [CALL, "!m", helper("")],
      "handed to a helper in an object": [`const m = await isMember({ userId: ${ID}, projectId: input.projectId });`, "!m", "async function isMember({ userId, projectId }) { return prisma.member.findFirst({ where: { projectId, userId } }); }"],
      "handed to a helper that lists memberships": [CALL, "!m", helper("", "const rows = await prisma.member.findMany({ where: { userId } }); return rows.some((r) => r.projectId === projectId);")],
      "the session handed to a helper": [CALL_SESSION, "!m", ofSession("")],
      "the session handed to a helper that refuses for less": [CALL_SESSION, "!m", ofSession("if (!session) return false;")],
    };
    const clears: Record<string, [pre: string, condition?: string, helpers?: string]> = {
      ...Object.fromEntries(Object.entries(twice).map(([name, [find, condition]]) => [`${name}, behind a throw for no user`, [`if (!ctx.session?.user) ${T3}; const m = ${find};`, condition]])),
      "a condition for the user around the lookup": [`const m = ctx.session?.user ? ${mine} : null;`, OTHER],
      "a const named user in the user relation, behind a throw": [`const user = ctx.session?.user; if (!user) ${T3}; const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, user: { id: user?.id } } });`],
      "a const named id beside the filter's id, behind a throw": [`const id = ${ID}; if (!id) ${T3}; const m = await ctx.prisma.project.findFirst({ where: { id: input.projectId, members: { some: { userId: id } } } });`],
      "a const named userId in shorthand, behind a throw": [`const userId = ${ID}; if (!userId) ${T3}; const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, userId } });`],
      "the caller in one of two alternatives": [`const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, OR: [{ userId: ctx.session.user.id }, { email: ctx.session.user.email }] } });`],
      "behind an else if for no user": [`if (!input.projectId) ${T3}; else if (!ctx.session?.user) ${T3}; ${by(ID)}`],
      "behind the last of three": [`if (!input.projectId) ${T3}; else if (!ctx.session) ${T3}; else if (!ctx.session.user) ${T3}; ${by(ID)}`],
      "behind a throw for no user": [guarded("!ctx.session?.user")],
      "behind a throw for no session or user": [guarded("!ctx.session || !ctx.session.user")],
      "behind a throw for no id": [guarded(`!${ID}`)],
      "behind a throw for another member of the user": [guarded("!ctx.session?.user?.email")],
      "behind == null": [guarded("ctx.session?.user == null")],
      "behind null ==": [guarded("null == ctx.session?.user")],
      "behind === null and === undefined": [guarded("ctx.session?.user === null || ctx.session?.user === undefined")],
      "behind an undefined id": [guarded(`${ID} === undefined`)],
      "behind an undefined id, the literal first": [guarded(`undefined === ${ID}`)],
      "behind a typeof of the id": [guarded(`typeof ${ID} !== "string"`)],
      "behind a typeof undefined of the id": [guarded(`typeof ${ID} === "undefined"`)],
      "behind !Boolean()": [guarded("!Boolean(ctx.session?.user)")],
      "behind !! === false": [guarded("!!ctx.session?.user === false")],
      "behind a negated &&": [guarded("!(ctx.session && ctx.session.user)")],
      "behind a throw in an else": [`if (ctx.session?.user) { globalThis.String(input); } else { ${T3}; } ${by(ID)}`],
      "behind a throw in an else, != null": [`if (ctx.session?.user != null) { globalThis.String(input); } else ${T3}; ${by(ID)}`],
      "behind a throw for no const": [`const user = ctx.session?.user; if (!user) ${T3}; ${by("user?.id")}`],
      "before the throw for no user": [`${by(ID)} if (!ctx.session?.user) ${T3};`],
      "in one condition with the check for no user": [by(ID), "!ctx.session?.user || !m"],
      "in one condition, the lookup first": [by(ID), "!m || !ctx.session?.user"],
      "in a branch for signed-in callers": [`const m = ${ID} ? await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ${ID} } }) : null;`],
      "after && with the id": [`const m = ${ID} && (await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ${ID} } }));`],
      "an id with no optional step": [by("ctx.session.user.id")],
      "a user read with no optional step": [`const user = ctx.session?.user; ${by("user.id")}`],
      "an empty string as a fallback": [by(`${ID} ?? ""`)],
      "a part of a unique key": [`const m = await ctx.prisma.member.findUnique({ where: { projectId_userId: { ${KEY}, userId: ${ID} } } });`],
      "in a list of one": [by(`{ in: [${ID}] }`)],
      "in Drizzle's eq": [`const m = await db.query.member.findFirst({ where: and(eq(member.projectId, input.projectId), eq(member.userId, ${ID})) });`],
      "the session's optional list": ["", "!ctx.session?.user?.projectIds.includes(input.projectId)"],
      "handed to a helper that refuses without it": [CALL, "!m", helper("if (!userId) return false;")],
      "handed to a helper that throws without it": [CALL, "!m", helper("if (userId == null) throw new Error();")],
      "handed to a helper that reads by a unique key": [CALL, "!m", helper("", "return prisma.member.findUnique({ where: { projectId_userId: { projectId, userId } } });")],
      "handed to a helper behind a throw": [`if (!ctx.session?.user) ${T3}; ${CALL}`, "!m", helper("")],
      "the session handed to a helper that refuses without a user": [CALL_SESSION, "!m", ofSession("if (!session?.user) return false;")],
      "the session handed to a helper behind a throw": [`if (!ctx.session?.user) ${T3}; ${CALL_SESSION}`, "!m", ofSession("")],
      "the session handed to a helper that reads it plainly": [CALL_SESSION, "!m", ofSession("", "session.user.id")],
    };
    for (const [rows, passes] of [[reports, true], [clears, false]] as const) for (const [name, [pre, condition = "!m", helpers = ""]] of Object.entries(rows)) {
      const mw = deny(condition, pre);
      const files = gate(mw, helpers);
      if (passes) expect.soft(unverified(files), `reports: ${name}`).toBe(1);
      else expect.soft(scan(files), `clears: ${name}`).toBe(0);
      expect.soft(await reaches(mw, helpers, [undefined, null, {}, { user: null }]), `signed out: ${name}`).toBe(passes);
      expect.soft(await reaches(mw, helpers, who("in")), `a member: ${name}`).toBe(true);
      expect.soft(await reaches(mw, helpers, who("out")), `a non-member: ${name}`).toBe(false);
    }
  });

  // GitLab #3810, #3821: the rule is not a list of spellings. A lookup is credited only when everything the id can be
  // is the signed-in caller's, or nobody's. Each row is run signed out, naming a member's id where the request can.
  describe("a caller id read back out of something else (GitLab #3810, #3821)", () => {
    const { reaches, who } = standIn();
    const ID = "ctx.session?.user?.id";
    const ME = "ctx.session.user.id";
    const KEY = "projectId: input.projectId";
    const SIGNED_OUT = [undefined, null, {}, { user: null }];
    const GUARD = `if (!ctx.session?.user) ${T3};`;
    const NAMED = { userId: "in", user: { id: "in" }, ids: ["p1"], userIds: ["in"], strict: true };
    const OTHER = "!m || m.projectId !== input.projectId";
    const AND = "ctx.session && ctx.session.user && ctx.session.user.id";
    const by = (v: string) => `const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, userId: ${v} } });`;
    const MEMBER_OF = "const memberOf = async (userId, projectId) => prisma.member.findFirst({ where: { userId, projectId } });";
    type Spelling = [pre: string, condition?: string, helpers?: string];
    const spellings: Record<string, Spelling> = {
      // #3810
      "an empty default kept in a const": [`const user = ctx.session?.user ?? {}; ${by("user.id")}`],
      "an empty default by ||": [`const user = ctx.session?.user || {}; ${by("user.id")}`],
      "a default that holds undefined": [`const user = ctx.session?.user ?? { id: undefined }; ${by("user.id")}`],
      "a destructuring default": [`const { user = {} } = ctx.session ?? {}; ${by("user.id")}`],
      "a destructuring default, destructured again": [`const { user = {} } = ctx.session ?? {}; const { id } = user; ${by("id")}`],
      "?? void 0": [by(`${ID} ?? void 0`)],
      "|| void 0": [by(`${ID} || void 0`)],
      "out of an object": [`const who = { id: ${ID} }; ${by("who.id")}`],
      "out of an object, destructured": [`const { id } = { id: ${ID} }; ${by("id")}`],
      "out of an object in an object": [`const f = { mine: { userId: ${ID} } }; const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, ...f.mine } });`],
      "out of an array": [`const who = [${ID}]; ${by("who[0]")}`],
      "out of a spread": [`const who = { ...ctx.session?.user }; ${by("who.id")}`],
      "out of a spread over another id": [`const who = { id: "", ...{ id: ${ID} } }; ${by("who.id")}`],
      "out of Object.assign": [`const who = Object.assign({}, { id: ${ID} }); ${by("who.id")}`],
      "out of a JSON copy": [`const who = JSON.parse(JSON.stringify({ id: ${ID} })); ${by("who.id")}`],
      "an awaited Promise.resolve": [by(`await Promise.resolve(${ID})`)],
      "an awaited Promise.resolve, and a callback": [by("await Promise.resolve(ctx.session).then((s) => s?.user?.id)")],
      "a helper that returns it": [by(`same(${ID})`), "!m", "const same = (x) => x;"],
      "a helper that reads the session": [by("idOf(ctx.session)"), "!m", "const idOf = (s) => s?.user?.id;"],
      "a function called where it is written": [by(`(() => ${ID})()`)],
      "a function that returns nothing for no user": [by(`(() => { if (!ctx.session?.user) return; return ${ME}; })()`)],
      "a getter": [`const who = { get id() { return ${ID}; } }; ${by("who.id")}`],
      "the whole session to a helper, its row compared": ["const m = await memberOf(ctx.session, input.projectId);", OTHER, "const memberOf = async (session, projectId) => prisma.member.findFirst({ where: { userId: session?.user?.id, projectId } });"],
      "two && checks": [by(AND)],
      "two && checks, through a const": [`const id = ${AND}; ${by("id")}`],
      "two && checks, in a relation filter": [`const m = await ctx.prisma.project.findFirst({ where: { id: input.projectId, members: { some: { userId: ${AND} } } } });`],
      "two && checks, in a count": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: ${AND} } });`],
      "two && checks, to a helper": [`const m = await memberOf(${AND}, input.projectId);`, "!m", MEMBER_OF],
      "a helper's row, in a condition on the session": [`const m = ctx.session ? await memberOf(${ID}, input.projectId) : await memberOf(${ID}, input.projectId);`, OTHER, MEMBER_OF],
      "a helper's row, after &&": [`const m = ctx.session !== 1 && (await memberOf(${ID}, input.projectId));`, OTHER, MEMBER_OF],
      "a helper's row, before ?? null": [`const m = (await memberOf(${ID}, input.projectId)) ?? null;`, OTHER, MEMBER_OF],
      "a helper's row, followed by .catch": [`const m = await memberOf(${ID}, input.projectId).catch(() => null);`, OTHER, MEMBER_OF],
      "a helper's row, followed by .then": [`const m = await memberOf(${ID}, input.projectId).then((x) => x);`, OTHER, MEMBER_OF],
      "a made-up user in a session default": [`const session = ctx.session ?? { user: { id: "in" } }; ${by("session.user.id")}`],
      "a made-up user in a destructuring default": [`const { user = { id: "in" } } = ctx.session ?? {}; ${by("user.id")}`],
      // #3821
      "?? input.userId": [by(`${ID} ?? input.userId`)],
      "|| input.userId": [by(`${ID} || input.userId`)],
      "?? input.userId, through a const": [`const userId = ${ID} ?? input.userId; ${by("userId")}`],
      "?? input.userId, out of an object": [`const who = { id: ${ID} ?? input.userId }; ${by("who.id")}`],
      "?? input.userId, before an empty string": [by(`${ID} ?? input.userId ?? ""`)],
      "?? input.userId, in a count": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: ${ID} ?? input.userId } });`],
      "?? input.userId, in a list": [by(`{ in: [${ID} ?? input.userId] }`)],
      "?? input.userId, to a helper": [`const m = await memberOf(${ID} ?? input.userId, input.projectId);`, "!m", MEMBER_OF],
      "?? input.user": [`const user = ctx.session?.user ?? input.user; ${by("user.id")}`],
      "? : input.userId": [by(`ctx.session?.user ? ${ME} : input.userId`)],
      "a destructuring default of input.userId": [`const { id = input.userId } = { id: ${ID} }; ${by("id")}`],
      "the fallback on a made-up id": [by(`${ID} ?? "in"`)],
    };
    const judged = async (name: string, [pre, condition = "!m", helpers = ""]: Spelling, want: { rows: 0 | 1; signedOut: boolean; outsider?: boolean }) => {
      const mw = deny(condition, pre);
      if (want.rows) expect.soft(unverified(gate(mw, helpers)), `reports: ${name}`).toBe(1);
      else expect.soft(scan(gate(mw, helpers)), `clears: ${name}`).toBe(0);
      expect.soft(await reaches(mw, helpers, SIGNED_OUT, NAMED), `signed out: ${name}`).toBe(want.signedOut);
      expect.soft(await reaches(mw, helpers, who("out"), NAMED), `a non-member who names a member: ${name}`).toBe(want.outsider ?? false);
      expect.soft(await reaches(mw, helpers, who("in")), `a member: ${name}`).toBe(true);
    };

    it("reports each spelling a signed-out caller passes", async () => {
      for (const [name, row] of Object.entries(spellings)) await judged(name, row, { rows: 1, signedOut: true });
    });

    it("clears the same spellings behind a throw for no user", async () => {
      for (const [name, [pre, ...rest]] of Object.entries(spellings)) await judged(`${name}, behind a throw`, [`${GUARD} ${pre}`, ...rest], { rows: 0, signedOut: false });
    });

    it("reports an id any caller can name, behind a throw for no user too", async () => {
      const rows: Record<string, Spelling> = {
        "input.userId ?? the caller": [by(`input.userId ?? ${ME}`)],
        "input.userId || the caller": [by(`input.userId || ${ME}`)],
        "a flag that takes input.userId": [by(`input.strict ? input.userId : ${ME}`)],
      };
      for (const [name, [pre]] of Object.entries(rows)) for (const guard of ["", GUARD]) await judged(name, [`${guard} ${pre}`], { rows: 1, signedOut: !guard, outsider: true });
    });

    it("does not take a name with a default as proof that its source is there", async () => {
      const rows: Record<string, Spelling> = {
        "a default that holds no id": [`const { user = { id: undefined } } = ctx.session ?? {}; if (!user) ${T3}; ${by("user.id")}`],
        "an empty default": [`const { user = {} } = ctx.session ?? {}; if (!user) ${T3}; ${by("user.id")}`],
        "a default, and the source read again": [`const { user = { id: "x" } } = ctx.session ?? {}; if (!user) ${T3}; ${by(ID)}`],
        "an object built of it": [`const who = Object.assign({}, { id: ${ID} }); if (!who) ${T3}; ${by("who.id")}`],
      };
      for (const [name, row] of Object.entries(rows)) await judged(name, row, { rows: 1, signedOut: true });
      const proofs: Record<string, Spelling> = {
        "the id out of an empty default": [`const user = ctx.session?.user ?? {}; if (!user.id) ${T3}; ${by("user.id")}`],
        "the id out of an object": [`const who = { id: ${ID} }; if (!who.id) ${T3}; ${by("who.id")}`],
        "what a helper makes of the session": [`const id = idOf(ctx.session); if (!id) ${T3}; ${by("id")}`, "!m", "const idOf = (s) => s?.user?.id;"],
      };
      for (const [name, row] of Object.entries(proofs)) await judged(name, row, { rows: 0, signedOut: false });
    });

    it("clears a fallback that is the caller or nobody", async () => {
      const rows: Record<string, Spelling> = {
        "an empty string": [by(`${ID} ?? ""`)],
        "null, which Prisma refuses": [by(`${ID} ?? null`)],
        "minus one": [by(`${ID} ?? -1`)],
        "the nil UUID": [by(`${ID} ?? "00000000-0000-0000-0000-000000000000"`)],
        "a user with no id": [`const user = ctx.session?.user ?? { id: "" }; ${by("user.id")}`],
        "the caller, read plainly": [by(`ctx.user?.id ?? ${ME}`)],
        "a fallback the plain id never needs": [by(`${ME} ?? input.userId`)],
        "the plain id out of an object": [`const who = { id: ${ME} }; ${by("who.id")}`],
        "the plain id of a function called where it is written": [by(`(() => ${ME})()`)],
        "the id as text": [by(`String(${ID})`)],
        "an empty list": ["", "!(ctx.session?.user?.projectIds ?? []).includes(input.projectId)"],
      };
      for (const [name, row] of Object.entries(rows)) await judged(name, row, { rows: 0, signedOut: false });
      const list = (pre: string, of: string): Spelling => [pre, `!${of}.includes(input.projectId)`];
      await judged("a list of the request's", list("", "(ctx.session?.user?.projectIds ?? input.ids)"), { rows: 1, signedOut: true });
      await judged("a list of the request's, as a default", list("const { projectIds = input.ids } = ctx.session?.user ?? {};", "projectIds"), { rows: 1, signedOut: true });
    });

    // One answer is kept for each const, so the names and the procedures that share one are read in both orders.
    it("judges each of several ids on its own, in either order", () => {
      const BOTH = 'const { user = { id: "in" }, org = {} } = ctx.session ?? {};';
      const byUser = "await ctx.prisma.member.findFirst({ where: { projectId: input.projectId, userId: user.id } })";
      const [made, mine] = [`!(${byUser})`, `!(await ctx.prisma.member.findFirst({ where: { projectId: input.projectId, orgOwner: org.ownerId, userId: ${ME} } }))`];
      expect.soft(unverified(gate(deny(made, BOTH))), "the made-up user alone").toBe(1);
      for (const pair of [[made, mine], [mine, made]]) {
        expect.soft(unverified(gate(deny(pair.join(" && "), BOTH))), "both must deny").toBe(1);
        expect.soft(scan(gate(deny(pair.join(" || "), BOTH))), "either denies").toBe(0);
      }
      // Two middlewares of one module that read through the same helper.
      const two = (first: string, second: string) => {
        const of = (v: string) => deny("!m", `const m = await memberOf(${v}, input.projectId);`);
        const files = gate(of(first), MEMBER_OF);
        return { ...files, "src/server/trpc.ts": `${files["src/server/trpc.ts"]}\nexport const otherMiddleware = t.middleware(${of(second)});\n` };
      };
      expect.soft(unverified(two(`${ID} ?? input.userId`, ME)), "the open one is used").toBe(1);
      expect.soft(scan(two(ME, `${ID} ?? input.userId`)), "the closed one is used").toBe(0);
    });

    it("reads objects spread into each other once, and reports what is nested too deep", () => {
      const chain = (k: number, next: (prev: string) => string, first: string) => `const c0 = ${first}; ${Array.from({ length: k }, (_, i) => `const c${i + 1} = ${next(`c${i}`)};`).join(" ")}`;
      const steps = (pre: string, v: string, rows?: number): number => {
        const counters = { steps: 0, parses: {} as Record<string, number> };
        const files = gate(deny("!m", `${pre} ${by(v)}`));
        const found = detectPrismaTenantScopeFindings(Object.entries(files).map(([path, text]) => ({ path, text })), { counters }).length;
        if (rows !== undefined) expect(found, pre.slice(0, 80)).toBe(rows);
        return counters.steps;
      };
      const shapes: Record<string, [next: (prev: string) => string, first: string, member: string]> = {
        "the last object spread twice": [(p) => `{ ...${p}, ...${p} }`, `{ id: ${ME} }`, ".id"],
        "the last object spread twice, no such member": [(p) => `{ ...${p}, ...${p} }`, `{ x: ${ME} }`, ".id"],
        "the last array twice": [(p) => `[${p}, ${p}]`, `[${ME}]`, ".flat(99)[0]"],
        "the last value in both sides of a choice": [(p) => `input.q ? ${p} : ${p}`, ME, ""],
        "the last value in both sides of ??": [(p) => `${p} ?? ${p}`, ID, ""],
        "the last value after itself": [(p) => `${p} && ${p}`, ID, ""],
        "the last value given twice": [(p) => `same(${p}, ${p})`, ID, ""],
      };
      for (const [name, [next, first, member]] of Object.entries(shapes)) {
        const of = (k: number) => steps(chain(k, next, first), `c${k}${member}`, k > 24 ? 1 : undefined); // past the depth limit it reports
        // MEASURED with the answers not kept: 8,326 steps for 12 objects spread twice, doubling with each one.
        for (const k of [12, 20, 60]) expect.soft(of(k), `${name}, ${k} consts`).toBeLessThan(600);
      }
      expect.soft(steps(chain(3, (p) => `{ ...${p}, ...${p} }`, `{ id: ${ME} }`), "c3.id", 0)).toBeLessThan(600);
      steps("const a = { ...b }; const b = { ...a };", "a.id", 1); // a cycle ends
    });

    // Round 1 of the reviews of GitHub PR 576. The rule each row is held to: an id is the caller's only when every way
    // it can come about is read and gives the caller or nobody.
    const WHO = "const who = ";
    const compound = (v: string) => `const m = await ctx.prisma.member.findUnique({ where: { projectId_userId: { ${KEY}, userId: ${v} } } });`;
    const filtered = (filter: string) => `const m = await ctx.prisma.member.findFirst({ where: { ${KEY}, ${filter} } });`;
    const LOAD = `const load = async () => { if (!ctx.session?.user) ${T3}; return ${ME}; };`;
    const COPY = "const same = (x) => x;";
    const FIRST = "const firstOf = (a, b) => a || b;";

    it("keeps what a caller read out of an object, a copy or a getter may be missing (576-S1-1, 576-S1-2, 576-S1-3, 576-S1-5)", async () => {
      const GETTER = "const who = { get id() { return input.userId; } };";
      const CHOICE = "const u = { ...(ctx.user ?? ctx.session.user) };";
      const rows: Record<string, Spelling> = {
        "the user in an object": [`const auth = { user: ctx.user }; ${by("auth.user?.id")}`],
        "the session in an object": [`const auth = { session: ctx.session }; ${by("auth.session?.user?.id")}`],
        "the session in an object, one optional step": [`const auth = { session: ctx.session }; ${by("auth.session?.user.id")}`],
        "the user in shorthand": [`const { user } = ctx; const auth = { user }; ${by("auth.user?.id")}`],
        "the session in shorthand": [`const { session } = ctx; const auth = { session }; ${by("auth.session?.user?.id")}`],
        "the session's user in an object": [`const auth = { user: ctx.session.user }; ${by("auth.user?.id")}`],
        "the user in an array": [`const auth = [ctx.user]; ${by("auth[0]?.id")}`],
        "the user in an object in an object": [`const auth = { me: { user: ctx.user } }; ${by("auth.me.user?.id")}`],
        "the user in an object, its id in a const": [`const auth = { user: ctx.user }; const id = auth.user?.id; ${by("id")}`],
        "the user in an object, in a count": [`const auth = { user: ctx.user }; const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: auth.user?.id } });`],
        "the user in an object, to a helper": ["const auth = { user: ctx.user }; const m = await memberOf(auth.user?.id, input.projectId);", "!m", MEMBER_OF],
        "a spread of ??, read by ?.": [`${CHOICE} ${by("u?.id")}`],
        "a spread of ??, read plainly": [`${CHOICE} ${by("u.id")}`],
        "a spread of ? :": [`const u = { ...(input.strict ? ctx.user : ctx.session.user) }; ${by("u?.id")}`],
        "a spread of a function's result": [`const u = { ...(() => ctx.user)() }; ${by("u?.id")}`],
        "a spread of a structuredClone": [`const u = { ...structuredClone(ctx.user) }; ${by("u?.id")}`],
        "a spread of an element": [`const u = { ...[ctx.user][0] }; ${by("u?.id")}`],
        "a getter of the request's after ? :": [`${GETTER} ${by("ctx.user ? ctx.user.id : who?.id")}`],
        "a getter of the request's after ??": [`${GETTER} ${by("ctx.user?.id ?? who?.id")}`],
        "a getter of the request's after ||, read plainly": [`${GETTER} ${by("ctx.user?.id || who.id")}`],
        "a getter of a made-up id": [`const who = { get id() { return "in"; } }; ${by("ctx.user?.id ?? who.id")}`],
        "a getter of undefined": [`const who = { get id() { return undefined; } }; ${by("ctx.user?.id ?? who.id")}`],
        "Object.assign of an empty default": [`${WHO}Object.assign({}, ctx.session?.user ?? {}); ${by("who.id")}`],
        "Object.assign of an empty default, in place": [by("Object.assign({}, ctx.session?.user ?? {}).id")],
        "a JSON copy of an empty default": [`${WHO}JSON.parse(JSON.stringify(ctx.session?.user ?? {})); ${by("who.id")}`],
        "a helper's copy of an empty default": [`${WHO}same(ctx.session?.user ?? {}); ${by("who.id")}`, "!m", COPY],
        "a helper's copy of an empty default, behind a check that it is there": [`${WHO}same(ctx.session?.user ?? {}); if (!who) ${T3}; ${by("who.id")}`, "!m", COPY],
        "a helper's copy of an object that holds the id, behind a check that it is there": [`${WHO}same({ id: ${ID} }); if (!who) ${T3}; ${by("who.id")}`, "!m", COPY],
        "text of what a helper makes of two ids": [by(`String(firstOf(${ID}, input.userId))`), "!m", FIRST],
        "a template of what a helper makes of two ids": [by(`\`\${firstOf(${ID}, input.userId)}\``), "!m", FIRST],
        "null with no guard, read by ?.": [`const user = ctx.session?.user ?? null; ${by("user?.id")}`],
      };
      for (const [name, [pre, ...rest]] of Object.entries(rows)) {
        await judged(name, [pre, ...rest], { rows: 1, signedOut: true });
        // The helper that is handed the request's id is not read, so it reports there too.
        if (rest[1] !== FIRST) await judged(`${name}, behind a throw`, [`if (!ctx.user || !ctx.session?.user) ${T3}; ${pre}`, ...rest], { rows: 0, signedOut: false });
      }
    });

    it("clears a user that is null or refused (576-R1-1)", async () => {
      for (const init of ["ctx.session?.user ?? null", "ctx.session?.user || null", "ctx.session ? ctx.session.user : null", "ctx.user ?? null"]) for (const refused of ["!user", "user === null", "user == null"]) {
        const user = `const user = ${init}; if (${refused}) ${T3};`;
        const rows: Record<string, Spelling> = {
          "the id": [`${user} ${by("user.id")}`],
          "the id, destructured": [`${user} const { id } = user; ${by("id")}`],
          "the email": [`${user} ${filtered("email: user.email")}`],
          "the id to a helper": [`${user} const m = await memberOf(user.id, input.projectId);`, "!m", MEMBER_OF],
          "a unique key": [`${user} ${compound("user.id")}`],
        };
        for (const [name, row] of Object.entries(rows)) await judged(`${init}, ${refused}, ${name}`, row, { rows: 0, signedOut: false });
      }
      await judged("a plain read of null throws", [`const user = ctx.session?.user ?? null; ${by("user.id")}`], { rows: 0, signedOut: false });
      await judged("a guard on the user, not on the object it is in", [`const auth = { user: ctx.user }; if (!ctx.user) ${T3}; ${by("auth.user?.id")}`], { rows: 0, signedOut: false });
    });

    it("reports a request value that code not read, a compound key, a chosen filter or a later write lets in, behind a throw too (576-R1-2, 576-R1-3, 576-R1-4, 576-R1-6, 576-S1-6)", async () => {
      const rows: Record<string, Spelling> = {
        "a helper given the session and the input": [by("actingUser(ctx.session, input)"), "!m", "const actingUser = (s, i) => i.userId ?? s.user.id;"],
        "a helper given two ids": [by(`firstOf(input.userId, ${ME})`), "!m", FIRST],
        "the first of a list": [by(`[input.userId, ${ME}].find(Boolean)`)],
        "the first of a filtered list": [by(`[input.userId, ${ME}].filter(Boolean)[0]`)],
        "Object.assign over the id": [by(`Object.assign({ userId: ${ME} }, input).userId`)],
        "a list with the request's joined to it": [by(`{ in: [${ME}].concat(input.userIds ?? []) }`)],
        "a made-up id in a list": [by(`{ in: [${ME}].concat("in") }`)],
        "an element of Promise.all": [by(`(await Promise.all([input.userId ?? ${ME}, ${ME}]))[0]`)],
        "the caller's list with the request's joined to it": ["", "!ctx.session.user.projectIds.concat(input.ids ?? []).includes(input.projectId)"],
        "the caller's list spread beside the request's": ["const ids = [...ctx.session.user.projectIds, ...(input.ids ?? [])];", "!ids.includes(input.projectId)"],
        "a unique key: an element": [compound(`[input.userId ?? ${ME}, ${ME}][0]`)],
        "a unique key: a spread over the id": [`const who = { id: ${ME}, ...input.user }; ${compound("who.id")}`],
        "a unique key: a function called in place": [compound(`(() => { if (input.userId) return input.userId; return ${ME}; })()`)],
        "a flag that chooses the filter": [by(`input.strict ? { equals: input.userId } : { equals: ${ME} }`)],
        "a flag that chooses the filter spread in": [filtered(`...(input.strict ? { userId: input.userId } : { userId: ${ME} })`)],
        "the input spread over the filter": [filtered(`userId: ${ME}, ...(input.userId ? { userId: input.userId } : {})`)],
        "a default of a function's second parameter": [by(`((a, b = input.userId) => b ?? a)(${ME})`)],
        "the caller's list mapped to the request's key": ["", "!ctx.session.user.projectIds.map(() => input.projectId).includes(input.projectId)"],
        "a flag that empties an AND": [filtered(`AND: [...(input.strict ? [] : [{ userId: ${ME} }])]`)],
        "a later write to the filter, before .catch": [`const where = { ${KEY}, userId: ${ME} }; if (input.userId) where.userId = input.userId; const m = await ctx.prisma.member.findFirst({ where }).catch(() => null);`],
        "an object pattern that writes the id": [`let id = ${ME}; if (input.userId) ({ userId: id } = input); ${by("id")}`],
        "an array pattern that writes the id": [`let id = ${ME}; [id] = [input.userId ?? id]; ${by("id")}`],
        "a loop that writes the id": [`let id = ${ME}; for (id of input.userIds ?? []) {} ${by("id")}`],
        "a quoted property name": [`const { "userId": id } = { id: ${ME}, userId: input.userId ?? ${ME} }; ${by("id")}`],
        "a later write to a member": [`const who = { id: ${ME} }; if (input.userId) who.id = input.userId; ${by("who.id")}`],
        "a later write through another name": [`const who = { id: ${ME} }; const same = who; if (input.userId) same["id"] = input.userId; ${by("who.id")}`],
        "Object.assign into it later": [`const who = { id: ${ME} }; Object.assign(who, input.user); ${by("who.id")}`],
        "a later write to the filter": [`const where = { ${KEY}, userId: ${ME} }; if (input.userId) where.userId = input.userId; const m = await ctx.prisma.member.findFirst({ where });`],
      };
      for (const [name, [pre, ...rest]] of Object.entries(rows)) for (const guard of ["", GUARD]) {
        const mw = deny(rest[0] ?? "!m", `${guard} ${pre}`);
        expect.soft(unverified(gate(mw, rest[1] ?? "")), `reports: ${name}`).toBe(1);
        expect.soft(await reaches(mw, rest[1] ?? "", who("out"), NAMED), `a non-member who names a member: ${name}`).toBe(true);
        expect.soft(await reaches(mw, rest[1] ?? "", who("in")), `a member: ${name}`).toBe(true);
      }
    });

    it("reports a signed-out caller let in by a chosen filter, a caught throw, a later write or an empty text (576-R1-2 to 576-R1-5, 576-S1-5, 576-S1-6)", async () => {
      const rows: Record<string, Spelling> = {
        "a caller's list with the request's joined to it": ["", "!(ctx.session?.user?.projectIds ?? []).concat(input.ids ?? []).includes(input.projectId)"],
        "a getter of the request's list": ["const own = { get ids() { return input.ids; } };", "!(ctx.session?.user?.projectIds ?? own.ids).includes(input.projectId)"],
        "an empty default to a helper": [by(`clean(${ID} ?? "")`), "!m", "const clean = (x) => x || undefined;"],
        "a unique key: a spread over the request's id": [`const who = { id: input.userId, ...ctx.session?.user }; ${compound("who.id")}`],
        "a choice of filters": [by(`ctx.session?.user ? { equals: ${ME} } : { equals: input.userId }`)],
        "a choice of a filter or none": [by(`ctx.session?.user ? { equals: ${ME} } : {}`)],
        "a choice of filters, by && and ||": [by(`(ctx.session?.user && { equals: ${ME} }) || { equals: input.userId }`)],
        "a choice of filters, in a const": [`const mine = ctx.session?.user ? { equals: ${ME} } : { equals: input.userId }; ${by("mine")}`],
        "a choice of filters, in a count": [`const m = await ctx.prisma.member.count({ where: { ${KEY}, userId: ctx.session?.user ? { equals: ${ME} } : { equals: input.userId } } });`],
        "a choice of relation filters": [filtered(`user: ctx.session?.user ? { id: ${ME} } : { id: input.userId }`)],
        "a choice of filters, spread in": [filtered("...(ctx.user ? { userId: ctx.user.id } : { userId: input.userId })")],
        "a caught rejection that gives undefined": [`${LOAD} ${by("await load().catch(() => undefined)")}`],
        "a caught rejection that gives nothing": [`${LOAD} ${by("await load().catch(() => {})")}`],
        "a caught rejection that gives the request's id": [`${LOAD} ${by("await load().catch(() => input.userId)")}`],
        "a caught rejection of a callback": [by(`await Promise.resolve().then(() => ${ME}).catch(() => undefined)`)],
        "the second callback of .then": [by(`await Promise.resolve().then(() => ${ME}).then((x) => x, () => undefined)`)],
        "allSettled": [`${LOAD} ${by("(await Promise.allSettled([load()]))[0].value")}`],
        "a function called where it is written, caught": [by(`await (async () => ${ME})().catch(() => undefined)`)],
        "a helper that catches": [by(`attempt(() => ${ME})`), "!m", "const attempt = (f) => { try { return f(); } catch { return undefined; } };"],
        "a later write to a member": [`const who = { id: ${ID} ?? "" }; if (!who.id) who.id = input.userId; ${by("who.id")}`],
        "a member deleted later": [`const who = { id: ${ID} ?? "" }; if (!who.id) delete who.id; ${by("who.id")}`],
        "a later write to the filter": [`const where = { ${KEY}, userId: ${ID} ?? "" }; if (!where.userId) where.userId = input.userId; const m = await ctx.prisma.member.findFirst({ where });`],
        "a pattern that writes the id": [`let id = ${ID} ?? ""; if (!id) ({ userId: id } = input); ${by("id")}`],
        "contains an empty id": [`const user = ctx.session?.user ?? { id: "" }; ${by("{ contains: user.id }")}`],
        "gte an empty id": [by(`{ gte: ${ID} ?? "" }`)],
      };
      for (const [name, row] of Object.entries(rows)) {
        const outsider = await reaches(deny(row[1] ?? "!m", row[0]), row[2] ?? "", who("out"), NAMED);
        await judged(name, row, { rows: 1, signedOut: true, outsider });
      }
    });

    it("clears what the same rule proves (576 round 1)", async () => {
      const rows: Record<string, Spelling> = {
        "a unique key with an id that may be undefined": [compound(ID)],
        "a unique key, the id out of an object": [`const who = { id: ${ID} }; ${compound("who.id")}`],
        "a choice of the caller or nobody": [by(`ctx.session?.user ? { equals: ${ME} } : { equals: "" }`)],
        "a caught rejection that gives null": [`${LOAD} ${by("await load().catch(() => null)")}`],
        "a caught rejection, behind a throw": [`${GUARD} ${LOAD} ${by("await load().catch(() => undefined)")}`],
        "a getter of an empty id": [`const who = { get id() { return ""; } }; ${by("ctx.user?.id ?? who.id")}`],
        "a write to another member": [`const who = { id: ${ME}, at: 0 }; who.at = input.at; ${by("who.id")}`],
        "a write to the same member of another object": [`const out = {}; out.id = input.projectId; const who = { id: ${ME} }; ${by("who.id")}`],
        "a write of the caller's own id": [`const who = { id: ${ME} }; who.id = ctx.user.id; ${by("who.id")}`],
        "a constant of the module spread over the filter": [filtered(`userId: ${ME}, ...active`), "!m", 'const active = { role: "member" };'],
        "a role spread in by a flag": [filtered(`userId: ${ME}, ...(input.role ? { role: input.role } : {})`)],
        "the caller's own list, a step on it": [`const ids = (ctx.session?.user?.projectIds ?? []).map((p) => p); ${filtered("AND: [{ projectId: { in: ids } }]")}`],
        "the caller's own list in a Set": ["const ids = new Set(ctx.session?.user?.projectIds ?? []);", "!ids.has(input.projectId)"],
        "a row looked up by the caller": [`const u = await ctx.prisma.member.findFirst({ where: { userId: ${ME} } }); if (!u) ${T3}; ${by("u.userId")}`],
      };
      for (const [name, row] of Object.entries(rows)) await judged(name, row, { rows: 0, signedOut: false });
    });

    it("clears the caller's own list with an empty default under any step (576-R2-1)", async () => {
      const LIST = "ctx.session?.user?.projectIds";
      const is = "(p) => p === input.projectId";
      const lists: Record<string, [pre: string, list: string]> = {
        "?? []": ["", `(${LIST} ?? [])`],
        "|| []": ["", `(${LIST} || [])`],
        ": []": ["", "(ctx.session?.user ? ctx.session.user.projectIds : [])"],
        "a destructuring default": ["const { projectIds = [] } = ctx.session?.user ?? {};", "projectIds"],
        "a const": [`const ids = ${LIST} ?? [];`, "ids"],
        "a const, beside a write to another list": [`const ids = ${LIST} ?? []; ctx.projectId = input.projectId;`, "ids"],
        "mapped": ["", `(${LIST} ?? []).map((p) => p)`],
      };
      const steps: Record<string, (list: string) => string> = {
        "some": (l) => `!${l}.some(${is})`,
        "find": (l) => `!${l}.find(${is})`,
        "filter": (l) => `${l}.filter(${is}).length === 0`,
        "includes": (l) => `!${l}.includes(input.projectId)`,
        "a Set": (l) => `!new Set(${l}.map((p) => p)).has(input.projectId)`,
      };
      for (const [list, [pre, l]] of Object.entries(lists)) for (const [step, of] of Object.entries(steps)) for (const guard of ["", GUARD]) {
        await judged(`${list}, ${step}${guard && ", behind a throw"}`, [`${guard} ${pre}`, of(l)], { rows: 0, signedOut: false });
      }
      await judged("rows looked up, or none", [`const rows = (await ctx.prisma.member.findMany({ where: { userId: ${ME} } })) ?? [];`, "!rows.some((m) => m.projectId === input.projectId)"], { rows: 0, signedOut: false });
      // The request's list in the default, in an object and joined on.
      await judged("?? input.ids", ["", `!(${LIST} ?? input.ids ?? []).some(${is})`], { rows: 1, signedOut: true });
      await judged("a member of an object", ["const own = { ids: input.ids ?? [] };", `!(${LIST} ?? own.ids).some(${is})`], { rows: 1, signedOut: true });
      await judged("joined", ["", `![...(${LIST} ?? []), ...(input.ids ?? [])].some(${is})`], { rows: 1, signedOut: true, outsider: true });
    });

    it("reports a request value a promise callback gives, behind a check of the result (576-R2-2)", async () => {
      const through = (of: string, callback: string) => `const id = await Promise.resolve(${of}).then(${callback}); if (!id) ${T3};`;
      const rows: Record<string, [pre: string, outsider?: boolean]> = {
        "?? input.userId": [through(ID, "(v) => v ?? input.userId")],
        "|| input.userId": [through(ID, "(v) => v || input.userId")],
        "the session": [through("ctx.session", "(s) => s?.user?.id ?? input.userId")],
        "the user": [through("ctx.session?.user", "(u) => u?.id ?? input.userId")],
        "an async function": [`const id = await (async () => ${ID})().then((v) => v ?? input.userId); if (!id) ${T3};`],
        "a made-up id": [through(ID, '(v) => v ?? "in"')],
        "a block": [through(ID, "(v) => { if (v) return v; return input.userId; }")],
        "a const": [`const orElse = (v) => v ?? input.userId; ${through(ID, "orElse")}`],
        "a callback that is handed nothing": [through(ID, `() => input.userId ?? ${ID}`), true],
        "undefined before it": [through("undefined", `() => input.userId ?? ${ID}`), true],
        "a made-up id handed to it": [through(`ctx.user ? ${ID} : "in"`, "(v) => v")],
        "a default after null": [through(`${ID} ?? null`, "(v) => v ?? input.userId")],
        "a const of the request's": [`const other = input.userId ?? ${ID}; ${through(ID, "() => other")}`, true],
      };
      for (const [name, [pre, outsider = false]] of Object.entries(rows)) {
        await judged(name, [`${pre} ${by("id")}`], { rows: 1, signedOut: true, outsider });
        await judged(`${name}, a unique key`, [`${pre} ${compound("id")}`], { rows: 1, signedOut: true, outsider });
        await judged(`${name}, to a helper`, [`${pre} const m = await memberOf(id, input.projectId);`, "!m", MEMBER_OF], { rows: 1, signedOut: true, outsider });
      }
      for (const [of, callback] of [[ID, "(v) => v"], [ID, "String"], ["ctx.session", "(s) => s?.user?.id"], ["ctx.session", '(s) => s?.user?.id ?? ""'], ["ctx.session", "(s) => s?.user?.id ?? null"], ["ctx.session", "(s) => same(s?.user?.id)"]] as const) {
        await judged(`${of}, ${callback}`, [`${through(of, callback)} ${by("id")}`, "!m", "const same = (x) => x;"], { rows: 0, signedOut: false });
      }
    });

    it("takes the falsy side of && for null too (576-R2-3)", async () => {
      const inits = ["ctx.user && { id: ctx.user.id }", "ctx.user && { ...ctx.user }", "ctx.session?.user && ctx.session.user"];
      for (const init of inits) for (const refused of ["user === undefined", 'typeof user === "undefined"']) {
        await judged(`${init}, ${refused}`, [`const user = ${init}; if (${refused}) ${T3}; ${by("user?.id")}`], { rows: 1, signedOut: true });
      }
      for (const init of inits) for (const refused of ["!user", "user == null"]) {
        await judged(`${init}, ${refused}`, [`const user = ${init}; if (${refused}) ${T3}; ${by("user?.id")}`], { rows: 0, signedOut: false });
      }
    });

    it("counts a write for the filter only where it can reach it (576-R2-4)", async () => {
      const lookups: Record<string, (line: string) => string> = {
        "before": (line) => `${line} ${by(ME)}`,
        "after": (line) => `${by(ME)} if (!m) ${T3}; ${line}`,
        "a unique key": (line) => `${line} ${compound(ME)}`,
        "a const filter": (line) => `const where = { ${KEY}, userId: ${ME} }; ${line} const m = await ctx.prisma.member.findFirst({ where });`,
        "a const filter with AND": (line) => `const where = { AND: [{ ${KEY} }, { userId: ${ME} }] }; ${line} const m = await ctx.prisma.member.findFirst({ where });`,
        "the id in an object": (line) => `const who = { id: ${ME} }; ${line} ${by("who.id")}`,
      };
      const unrelated = [
        "Object.assign(ctx, { traceId: input.traceId });", "Object.assign(ctx, { user: ctx.session.user });", 'Object.defineProperty(ctx, "at", { value: 1 });', "cache[input.projectId] = 1;", "delete cache[input.projectId];",
        'const seen = ["a"].reduce((all, t) => { all[t] = true; return all; }, {});', "const out = new Array(2); for (let i = 0; i < 2; i++) out[i] = i;", "ctx.meta = {}; ctx.meta[input.projectId] = 1;",
      ];
      for (const line of unrelated) for (const [name, of] of Object.entries(lookups)) await judged(`${line} ${name}`, [`${GUARD} ${of(line)}`, "!m", "const cache = {};"], { rows: 0, signedOut: false });
      // Another way to the filter than its name.
      const WRITE = "if (input.userId)";
      const reached = [
        `const same = where; ${WRITE} same.userId = input.userId;`, `const same = input.strict === 1 ? {} : where; ${WRITE} same.userId = input.userId;`, `let same; same = where; ${WRITE} same.userId = input.userId;`, `const same = Object.assign(where, {}); ${WRITE} same.userId = input.userId;`,
        `[where].forEach((w) => { ${WRITE} w.userId = input.userId; });`, `for (const w of [where]) ${WRITE} w.userId = input.userId;`, `const box = { where }; ${WRITE} box.where.userId = input.userId;`, `const it = () => where; ${WRITE} it().userId = input.userId;`,
        `${WRITE} (input.strict === 1 ? {} : where).userId = input.userId;`, `ctx.where = where; ${WRITE} ctx.where.userId = input.userId;`, `cache.where = where; ${WRITE} cache.where["userId"] = input.userId;`, `${WRITE} where[input.key ?? "userId"] = input.userId;`, `Object.assign(where, input.userId ? { userId: input.userId } : {});`,
      ];
      for (const line of reached) {
        const row: Spelling = [`${GUARD} ${lookups["a const filter"]!(line)}`, "!m", "const cache = {};"];
        await judged(line, row, { rows: 1, signedOut: false, outsider: true });
      }
      for (const line of [`const own = where.AND[1]; ${WRITE} own.userId = input.userId;`, `${WRITE} where.AND[1].userId = input.userId;`, `const [, own] = where.AND; ${WRITE} own.userId = input.userId;`, `Object.assign(ctx, where); ${WRITE} ctx.AND[1].userId = input.userId;`, `const copy = { ...where }; ${WRITE} copy.AND[1].userId = input.userId;`]) {
        await judged(line, [`${GUARD} ${lookups["a const filter with AND"]!(line)}`], { rows: 1, signedOut: false, outsider: true });
      }
    });

    it("does not let a check speak for what is written after it (576-R2-5)", async () => {
      const rows: Record<string, [pre: string, id?: string]> = {
        "an empty id, == null": [`const who = { id: "" }; if (who.id == null) ${T3}; who.id = ${ID};`],
        "an empty id, === undefined": [`const who = { id: "" }; if (who.id === undefined) ${T3}; who.id = ${ID};`],
        "null, === undefined": [`const who = { id: null }; if (who.id === undefined) ${T3}; who.id = ${ID};`],
        "||=": [`const who = { id: "" }; if (who.id == null) ${T3}; who.id ||= ${ID};`],
        "through a const": [`const who = { id: "" }; if (who.id == null) ${T3}; who.id = ${ID}; const id = who.id;`, "id"],
        "through another name": [`const who = { id: "" }; const same = who; if (same.id == null) ${T3}; who.id = ${ID};`, "same.id"],
        "Object.assign": [`const who = { id: "" }; if (who.id == null) ${T3}; Object.assign(who, { id: ${ID} });`],
        "the user above the id": [`const box = { user: { id: "" } }; if (box.user.id == null) ${T3}; box.user = ctx.session?.user;`, "box.user?.id"],
      };
      for (const [name, [pre, id = "who.id"]] of Object.entries(rows)) await judged(name, [`${pre} ${by(id)}`], { rows: 1, signedOut: true });
      const strict = deny("!m", `const who = { id: ${ME} }; if (!who.id) ${T3}; if (input.strict) who.id = undefined; ${by("who.id")}`);
      expect.soft(unverified(gate(strict, "")), "reports: an id a flag empties").toBe(1);
      expect.soft(await reaches(strict, "", who("out"), { strict: true }), "a non-member: an id a flag empties").toBe(true);
      await judged("a check after the write", [`const who = { id: "" }; who.id = ${ID}; if (!who.id) ${T3}; ${by("who.id")}`], { rows: 0, signedOut: false });
      await judged("a write to another object after the check", [`const who = { id: ${ID} }; if (!who.id) ${T3}; ctx.id = who.id; ${by("who.id")}`], { rows: 0, signedOut: false });
    });

    it("reports a caller kept in an object whose id is written to, and a filter whose key is taken away (576-S2-2)", async () => {
      const PUT = "const put = (a, b) => { if (b.userId) a.id = b.userId; }; const putIn = (a, b) => { if (b.userId) a.user.id = b.userId; };";
      const writes = [
        "if (input.userId) auth.user.id = input.userId;", 'if (input.userId) auth.user["id"] = input.userId;', "if (input.userId) ctx.user.id = input.userId;", "const u = auth.user; if (input.userId) u.id = input.userId;",
        "const { user } = auth; if (input.userId) user.id = input.userId;", "if (input.userId) ({ userId: auth.user.id } = input);", "if (input.userId) delete auth.user.id;", "if (input.userId) Object.assign(auth.user, input.user);", "put(auth.user, input);", "put(ctx.user, input);", "putIn(auth, input);", "putIn(ctx, input);",
      ];
      const KEPT = `const auth = { user: ctx.user }; if (!ctx.user) ${T3};`;
      for (const write of writes) await judged(write, [`${KEPT} ${write} ${by("auth.user?.id")}`, "!m", PUT], { rows: 1, signedOut: false, outsider: true });
      await judged("the session in an object", [`const auth = { session: ctx.session }; if (!ctx.session?.user) ${T3}; if (input.userId) auth.session.user.id = input.userId; ${by("auth.session?.user?.id")}`], { rows: 1, signedOut: false, outsider: true });
      await judged("no write", [`${KEPT} ${by("auth.user?.id")}`], { rows: 0, signedOut: false });
      const own = `({ id: ${ME} })?.id`;
      const filters: Record<string, string> = {
        "the key deleted": `const where = { ${KEY}, userId: ${own} }; delete where.projectId;`,
        "the key deleted, a plain id": `const where = { ${KEY}, userId: ${ME} }; delete where.projectId;`,
        "the key set to undefined": `const where = { ${KEY}, userId: ${ME} }; where.projectId = undefined;`,
        "another AND list": `const where = { AND: [{ ${KEY} }, { userId: ${own} }] }; where.AND = [{ userId: ${ME} }];`,
      };
      for (const [name, pre] of Object.entries(filters)) await judged(name, [`${GUARD} ${pre} const m = await ctx.prisma.member.findFirst({ where });`], { rows: 1, signedOut: false, outsider: true });
      // The id of an object written out, read by `?.`: a write to the caller's own id can reach it, one to the object is read.
      await judged("the context's own id written", [`${GUARD} if (input.userId) ctx.user.id = input.userId; const who = { id: ctx.user.id }; ${by("who?.id")}`], { rows: 1, signedOut: false, outsider: true });
      await judged("the object's own id written", [`const who = { id: ${ID} }; who.id = ctx.user?.id; ${compound("who?.id")}`], { rows: 0, signedOut: false });
      await judged("the same key written again", [`${GUARD} const where = { ${KEY}, userId: ${ME} }; where.projectId = input.projectId; const m = await ctx.prisma.member.findFirst({ where });`], { rows: 0, signedOut: false });
    });

    const SESSION_HELPER = "const memberOf = async (session, projectId) => prisma.member.findFirst({ where: { userId: session?.user?.id } });";
    const handing = (v: string) => `const m = await memberOf(${v}, input.projectId);`;
    const HANDED: Record<string, string> = {
      "the session ?? {}": "ctx.session ?? {}",
      "the session || {}": "ctx.session || {}",
      "a spread copy of the session": "{ ...ctx.session }",
      "an object with the user and an empty default": "{ user: ctx.session?.user ?? {} }",
      "an object with a user literal holding an optional id": "{ user: { id: ctx.session?.user?.id } }",
    };
    // The helper beside the middleware, and in a module of its own.
    const inModules = (mw: string, helpers: string, names: string) => [gate(mw, helpers), gate(mw, `import { ${names} } from "./access";`, { "src/server/access.ts": `import { prisma } from "./db";\n${helpers.replace(/^(?=const |function |async function )/gm, "export ")}\n` })];

    it("reports a helper handed the session with an empty default, when the deny is the project comparison (GitLab #4285)", async () => {
      const helpers: Record<string, string> = {
        "": SESSION_HELPER,
        ", destructured": "const memberOf = async ({ user }) => prisma.member.findFirst({ where: { userId: user?.id } });",
        ", destructured with a default": "const memberOf = async (session) => { const { user } = session ?? {}; return prisma.member.findFirst({ where: { userId: user?.id } }); };",
        ", with the key": "const memberOf = async (session, projectId) => prisma.member.findFirst({ where: { userId: session?.user?.id, projectId } });",
      };
      for (const [kind, helper] of Object.entries(helpers)) for (const [name, v] of Object.entries(HANDED)) {
        await judged(`${name}${kind}`, [handing(v), OTHER, helper], { rows: 1, signedOut: true });
        await judged(`${name}${kind}, through a const`, [`const handed = ${v}; ${handing("handed")}`, OTHER, helper], { rows: 1, signedOut: true });
        await judged(`${name}${kind}, behind a throw for no session`, [`if (!ctx.session) ${T3}; ${handing(v)}`, OTHER, helper], { rows: 1, signedOut: true });
        await judged(`${name}${kind}, behind a throw for no user`, [`${GUARD} ${handing(v)}`, OTHER, helper], { rows: 0, signedOut: false });
        await judged(`${name}${kind}, behind a throw for no id`, [`if (!${ID}) ${T3}; ${handing(v)}`, OTHER, helper], { rows: 0, signedOut: false });
        for (const files of inModules(deny(OTHER, handing(v)), helper, "memberOf")) expect.soft(unverified(files), `reports: ${name}${kind}, ${Object.keys(files).length} modules`).toBe(1);
      }
    });

    it("clears a helper handed an empty default that finds nobody without a user (GitLab #4285)", async () => {
      const helpers: Record<string, string> = {
        "refuses without a user": "const memberOf = async (session) => { if (!session?.user?.id) return null; return prisma.member.findFirst({ where: { userId: session.user.id } }); };",
        "has an empty id for no user": 'const memberOf = async (session) => prisma.member.findFirst({ where: { userId: session?.user?.id ?? "" } });',
        "reads a unique key": "const memberOf = async (session, projectId) => prisma.member.findUnique({ where: { projectId_userId: { projectId, userId: session?.user?.id } } });",
      };
      for (const [kind, helper] of Object.entries(helpers)) for (const [name, v] of Object.entries(HANDED)) {
        await judged(`${name}, a helper that ${kind}`, [handing(v), OTHER, helper], { rows: 0, signedOut: false });
        for (const files of inModules(deny(OTHER, handing(v)), helper, "memberOf")) expect.soft(scan(files), `clears: ${name}, ${kind}, ${Object.keys(files).length} modules`).toBe(0);
      }
      const PLAIN = "const memberOf = async (session) => prisma.member.findFirst({ where: { userId: session.user.id } });";
      await judged("a default, to a helper that reads the user plainly", [handing("ctx.session ?? {}"), OTHER, PLAIN], { rows: 0, signedOut: false });
      await judged("an empty user, to a helper that reads the id plainly", [handing("{ user: ctx.session?.user ?? {} }"), OTHER, PLAIN], { rows: 1, signedOut: true });
      await judged("an id that no row has", [handing(`{ user: { id: ${ID} ?? "" } }`), OTHER, SESSION_HELPER], { rows: 0, signedOut: false });
      await judged("a value beside it that throws for nobody", [handing("{ user: ctx.session?.user ?? {}, email: ctx.session.user.email }"), OTHER, SESSION_HELPER], { rows: 0, signedOut: false });
      await judged("a user of the request's as the default", [handing("ctx.session ?? { user: input.user }"), OTHER, SESSION_HELPER], { rows: 1, signedOut: true });
    });

    const OWN_LIST = "(ctx.session?.user?.projectIds ?? [])";
    const IS_KEY = "(p) => p === input.projectId";
    const ASKED: Record<string, (list: string) => string> = {
      some: (l) => `!${l}.some(${IS_KEY})`,
      find: (l) => `!${l}.find(${IS_KEY})`,
      filter: (l) => `${l}.filter(${IS_KEY}).length === 0`,
      includes: (l) => `!${l}.includes(input.projectId)`,
      indexOf: (l) => `${l}.indexOf(input.projectId) === -1`,
      "a Set": (l) => `!new Set(${l}).has(input.projectId)`,
    };
    type Listed = [pre: string, list: string, helpers?: string];

    it("reports a membership test on a list the request can name, whatever joins it to the caller's (GitLab #4284)", async () => {
      const joined = `[...${OWN_LIST}, ...(input.ids ?? [])]`;
      const lists: Record<string, Listed> = {
        "the request's, the caller's joined by concat": ["", `(input.ids ?? []).concat(${OWN_LIST})`],
        "the same in a const": [`const all = (input.ids ?? []).concat(${OWN_LIST});`, "all"],
        "a function called in place": ["", `(() => { if (input.ids) return input.ids; return ${OWN_LIST}; })()`],
        "a function called in place, a choice": ["", `(() => input.ids ?? ${OWN_LIST})()`],
        "a local function (576-S3-4)": [`const pick = () => { if (input.ids) return input.ids; return ${OWN_LIST}; };`, "pick()"],
        "a local function handed the input": [`const pick = (i) => { if (i.ids) return i.ids; return ${OWN_LIST}; };`, "pick(input)"],
        "a helper": ["", "listOf(ctx.session, input)", "const listOf = (s, i) => i.ids ?? s?.user?.projectIds ?? [];"],
        "a helper of two returns": ["", "listOf(ctx.session, input)", "function listOf(s, i) { if (i.ids) return i.ids; return s?.user?.projectIds ?? []; }"],
        "a helper that writes to a name": ["", "listOf(ctx.session, input)", "function listOf(s, i) { let ids = s?.user?.projectIds ?? []; if (i.ids) ids = i.ids; return ids; }"],
        "a helper handed the list": ["", "listOf(ctx.session, input.ids)", "const listOf = (s, ids = []) => ids.concat(s?.user?.projectIds ?? []);"],
        "a helper handed one object": ["", "listOf({ session: ctx.session, input })", "const listOf = ({ session, input }) => input.ids ?? session?.user?.projectIds ?? [];"],
        "a helper handed what another gives": ["", "copyOf(listOf(ctx.session, input))", "const listOf = (s, i) => i.ids ?? s?.user?.projectIds ?? [];\nconst copyOf = (ids) => [...ids];"],
        "both, a member of an object": [`const own = { ids: ${joined} };`, "own.ids"],
        "both, destructured": [`const { ids } = { ids: ${joined} };`, "ids"],
        "both, destructured out of a const": [`const own = { ids: ${joined} }; const { ids } = own;`, "ids"],
        "Object.values of both": ["", `Object.values({ mine: ${OWN_LIST}, more: input.ids ?? [] }).flat()`],
        "Object.values of a const": [`const both = { mine: ${OWN_LIST}, more: input.ids ?? [] };`, "Object.values(both).flat()"],
        // These reported before.
        "the caller's, the request's joined by concat": ["", `${OWN_LIST}.concat(input.ids ?? [])`],
        "the spread of both": ["", joined],
      };
      for (const [name, [pre, list, helpers = ""]] of Object.entries(lists)) {
        for (const [step, of] of Object.entries(ASKED)) for (const guard of ["", GUARD]) {
          await judged(`${name}, ${step}${guard && ", behind a throw"}`, [`${guard} ${pre}`, of(list), helpers], { rows: 1, signedOut: !guard, outsider: true });
        }
        if (helpers) for (const files of inModules(deny(ASKED.includes!(list), pre), helpers, "listOf, copyOf")) expect.soft(unverified(files), `reports: ${name}, ${Object.keys(files).length} modules`).toBe(1);
      }
      await judged("?? the request's", ["", ASKED.includes!("(ctx.session?.user?.projectIds ?? input.ids ?? [])")], { rows: 1, signedOut: true });
    });

    it("clears a membership test on the caller's own list however it is made (GitLab #4284)", async () => {
      const mine = "(p) => (ctx.session?.user?.projectIds ?? []).includes(p)";
      const lists: Record<string, Listed> = {
        "the list": ["", OWN_LIST],
        "joined to an empty list": ["", `[].concat(${OWN_LIST})`],
        "joined to itself": ["", `${OWN_LIST}.concat(ctx.user?.projectIds ?? [])`],
        "joined to a constant of the module": ["", `SHARED.concat(${OWN_LIST})`, "const SHARED = [];"],
        "a function called in place": ["", `(() => { if (!ctx.session?.user) return []; return ${OWN_LIST}; })()`],
        "a local function that leaves one of the request's out": [`const own = (i) => ${OWN_LIST}.filter((p) => p !== i.skip);`, "own(input)"],
        "a helper handed the input": ["", "listOf(ctx.session, input)", "const listOf = (s, i) => (s?.user?.projectIds ?? []).filter((p) => p !== i.skip);"],
        "a helper handed the key": ["", "listOf(ctx.session, input.projectId)", "function listOf(s, id) { if (!s?.user || !id) return []; return s.user.projectIds; }"],
        "a helper that keeps the caller's of the request's": ["", "listOf(ctx.session, input)", "const listOf = (s, i) => (i.ids ?? []).filter((p) => (s?.user?.projectIds ?? []).includes(p)).concat(s?.user?.projectIds ?? []);"],
        "a helper that checks each of the request's": ["", "listOf(ctx.session, input)", "function listOf(s, i) { const own = s?.user?.projectIds ?? []; if (i.ids && i.ids.every((p) => own.includes(p))) return i.ids; return own; }"],
        "a member of an object, the request's beside it": [`const own = { ids: ${OWN_LIST}, asked: input.ids };`, "own.ids"],
        "the request's, kept where the caller has it": ["", `(input.ids ?? []).filter(${mine}).concat(${OWN_LIST})`],
        "Object.values of the caller's": ["", `Object.values({ a: ${OWN_LIST}, b: ctx.user?.projectIds ?? [] }).flat()`],
        "rows anybody may see, the caller's joined": ['const open = (await ctx.prisma.member.findMany({ where: { role: "guest" } })).map((m) => m.projectId);', `open.concat(${OWN_LIST})`],
      };
      for (const [name, [pre, list, helpers = ""]] of Object.entries(lists)) {
        for (const [step, of] of Object.entries(ASKED)) for (const guard of ["", GUARD]) {
          await judged(`${name}, ${step}${guard && ", behind a throw"}`, [`${guard} ${pre}`, of(list), helpers], { rows: 0, signedOut: false });
        }
        if (helpers) for (const files of inModules(deny(ASKED.includes!(list), pre), helpers, "listOf, SHARED")) expect.soft(scan(files), `clears: ${name}, ${Object.keys(files).length} modules`).toBe(0);
      }
    });

    // 645-S1-1, 645-R1-1, 645-S1-2: each of these reported before the list was read by what it is made of.
    it("still reports a list with something in it that is not read to the end, or looked up in no list of the caller's", async () => {
      const own = "ctx.session.user.projectIds";
      const both = (made: string) => `[...${own}, ...${made}]`;
      const ids = "(input.ids ?? [])";
      const lists: Record<string, Listed> = {
        "a Set filled in a loop": [`const more = new Set(); for (const id of ${ids}) more.add(id);`, both("more")],
        "a Set filled by forEach, joined by concat": [`const more = new Set(); ${ids}.forEach((id) => more.add(id));`, `${own}.concat([...more])`],
        "Array.from of such a Set": [`const more = new Set(); for (const id of ${ids}) more.add(id);`, `${own}.concat(Array.from(more))`],
        "the keys of a Map filled later": [`const more = new Map(); for (const id of ${ids}) more.set(id, true);`, both("more.keys()")],
        "an object written to later": [`const more = {}; more.a = ${ids};`, both("Object.values(more).flat()")],
        "an object filled in a loop": [`const more = {}; for (const id of ${ids}) more[id] = id;`, both("Object.values(more)")],
        "an object merged into later": [`const more = {}; Object.assign(more, { a: ${ids} });`, both("Object.values(more).flat()")],
        "a getter of an object": ["", both(`Object.values({ get a() { return ${ids}; } }).flat()`)],
        "a function that fills a list of its own": [`const more = () => { const all = []; all.push(...${ids}); return all; };`, both("more()")],
        "a function handed the context": ["const more = (c) => c.req.body.ids ?? [];", both("more(ctx)")],
        "the default of a parameter": [`const more = (list = ${ids}) => list;`, both("more()")],
        "a rest parameter after another": ["const more = (first, ...list) => list;", both(`more(0, 1, ...${ids})`)],
        "a parameter given another value": [`const more = (list) => { list = ${ids}; return list; };`, both("more([])")],
        "reduce, a spread": ["", `${ids}.reduce((all, id) => [...all, id], ${own})`],
        "reduce, a push": ["", `${ids}.reduce((all, id) => { all.push(id); return all; }, [...${own}])`],
        "reduce, a concat": ["", `${ids}.reduce((all, id) => all.concat(id), ${own})`],
        "reduce, each once": ["", `${ids}.reduce((all, id) => (all.includes(id) ? all : [...all, id]), ${own})`],
        reduceRight: ["", `${ids}.reduceRight((all, id) => [...all, id], ${own})`],
        "the caller's reduced into the request's": ["", `${own}.reduce((all, id) => [...all, id], ${ids})`],
        "each looked up in a list joined to the request's": [`const more = () => { if (${ids}.every((id) => ${own}.concat(${ids}).includes(id))) return ${ids}; return []; };`, both("more()")],
        "each looked up in the list itself": [`const all = ${own}.with(0, input.projectId);`, "all.filter((id) => all.includes(id))"],
        "each looked up in a text that holds it": ["", `${both(ids)}.filter((id) => \`${"${ctx.session.user.id}"} ${"${id}"}\`.includes(id))`],
        "a name given the request's after the check": [`const more = () => { let list = []; if (list.every((id) => ${own}.includes(id))) { list = ${ids}; return list; } return []; };`, both("more()")],
        "a parameter given the request's after the check": [`const more = (list) => { if (list.every((id) => ${own}.includes(id))) { list = ${ids}; return list; } return []; };`, both("more([])")],
      };
      for (const [name, [pre, list]] of Object.entries(lists)) for (const step of ["includes", "some"]) {
        await judged(`${name}, ${step}`, [`${GUARD} ${pre}`, ASKED[step]!(list)], { rows: 1, signedOut: false, outsider: true });
      }
      const clear: Record<string, Listed> = {
        "a Set of it": [`const more = new Set(${own});`, both("more")],
        "a default of the caller's": [`const more = (list = ${own}) => list;`, both("more()")],
        "reduced from an empty list": ["", `${own}.reduce((all, id) => [...all, id], [])`],
      };
      for (const [name, [pre, list]] of Object.entries(clear)) await judged(name, [`${GUARD} ${pre}`, ASKED.includes!(list)], { rows: 0, signedOut: false });
    });

    // 645-R1-3, and the list side of 645-R1-4.
    it("reads a name given another value by what can still be in it, and a checked list by what it was checked against (GitLab #4284)", async () => {
      const own = "s?.user?.projectIds ?? []";
      const open: Record<string, string> = {
        "if (!ids) ids = own": `if (!ids) ids = ${own}; return ids;`,
        "the same in a block": `if (!ids) { ids = ${own}; } return ids;`,
        "ids ??= own": `ids ??= ${own}; return ids;`,
        "ids = ids ?? own": `ids = ids ?? ${own}; return ids;`,
        "a loop": `for (const p of ${own}) ids = [...(ids ?? []), p]; return ids;`,
        "a let of it": `let all = ids; if (!all) all = ${own}; return all;`,
        "taken out of an object": `let { list } = { list: ids }; list ??= ${own}; return list;`,
        "given to it by a pattern": `let all = ${own}; if (ids) { ({ all } = { all: ids }); } return all;`,
        "checked against itself": `if (ids && ids.every((p) => ids.includes(p))) return ids; return ${own};`,
        "checked against both": `const mine = ${own}; if (ids && ids.every((p) => mine.concat(ids).includes(p))) return ids; return mine;`,
        "checked for another item": `const mine = ${own}; if (ids && ids.every(() => mine.includes(mine[0]))) return ids; return mine;`,
        "checked for some other": `const mine = ${own}; return ids && ids.every((p) => mine.some((q) => q !== p || true)) ? ids : mine;`,
        "checked on one condition": `const mine = ${own}; if (mine.length > 5 && ids && !ids.every((p) => mine.includes(p))) return []; return ids ?? mine;`,
        "checked before it is given": `const mine = ${own}; let all = mine; if (!all.every((p) => mine.includes(p))) return []; all = ids ?? mine; return all;`,
      };
      const closed: Record<string, string> = {
        "always overwritten": `ids = ${own}; return ids;`,
        "overwritten by what the caller has of it": `const mine = ${own}; ids = (ids ?? mine).filter((p) => mine.includes(p)); return ids;`,
        "a let overwritten": `const mine = ${own}; let all = ids ?? mine; all = all.filter((p) => mine.includes(p)); return all;`,
        "a list made in a loop": `ids = []; for (const p of ${own}) ids = [...ids, p]; return ids;`,
        "refused unless each is the caller's": `const mine = ${own}; if (ids && !ids.every((p) => mine.includes(p))) ${T3}; return ids ?? mine;`,
        "refused if one is not the caller's": `const mine = ${own}; if (ids?.some((p) => !mine.includes(p))) ${T3}; return ids ?? mine;`,
        "a choice": `const mine = ${own}; return ids && ids.every((p) => mine.includes(p)) ? ids : mine;`,
        "each found by some": `const mine = ${own}; return ids && ids.every((p) => mine.some((q) => q === p)) ? ids : mine;`,
      };
      for (const [want, bodies] of [[{ rows: 1, signedOut: false, outsider: true }, open], [{ rows: 0, signedOut: false }, closed]] as const) for (const [name, of] of Object.entries(bodies)) for (const step of ["includes", "some"]) {
        const asked = ASKED[step]!("listOf(ctx.session, input.ids)");
        await judged(`${name}, a helper, ${step}`, [GUARD, asked, `function listOf(s, ids) { ${of} }`], want);
        await judged(`${name}, a local function, ${step}`, [`${GUARD} const listOf = (s, ids) => { ${of} };`, asked], want);
        await judged(`${name}, handed the caller's, ${step}`, [GUARD, ASKED[step]!("listOf(ctx.session, ctx.user?.projectIds)"), `function listOf(s, ids) { ${of} }`], { rows: 0, signedOut: false });
      }
      await judged("members of the input, a let", [GUARD, ASKED.includes!("listOf(ctx.session, input)"), `function listOf(s, i) { let { ids } = i; ids ??= ${own}; return ids; }`], { rows: 1, signedOut: false, outsider: true });
      await judged("no guard", ["", ASKED.includes!("listOf(ctx.session, input.ids)"), `function listOf(s, ids) { ids ??= ${own}; return ids; }`], { rows: 1, signedOut: true, outsider: true });
      await judged("one id, refused unless it is the caller's", [GUARD, ASKED.includes!("listOf(ctx.session, input.projectId)"), `function listOf(s, id) { if (!(${own}).includes(id)) return []; return [id]; }`], { rows: 0, signedOut: false });
      await judged("the caller's that the request names, handed to a helper that adds the caller's", [GUARD, ASKED.includes!("listOf(ctx.session, (ctx.user?.projectIds ?? []).filter((p) => (input.ids ?? [input.projectId]).includes(p)))"), `const listOf = (s, ids) => (ids ?? []).concat(${own});`], { rows: 0, signedOut: false });
      await judged("one id, found by some", [GUARD, ASKED.includes!("listOf(ctx.session, input.projectId)"), `function listOf(s, id) { if (!(${own}).some((p) => p === id)) return []; return [id]; }`], { rows: 0, signedOut: false });
      await judged("one id, some other found", [GUARD, ASKED.includes!("listOf(ctx.session, input.projectId)"), `function listOf(s, id) { if (!(${own}).some((p) => p !== id || true)) return []; return [id]; }`], { rows: 1, signedOut: false, outsider: true });
    });

    // 645-R1-2. `null`: the helper finds nobody without an id.
    it("reads a helper's filter however it takes the id (GitLab #4285)", async () => {
      const find = (where: string) => `prisma.member.findFirst({ where: ${where} })`;
      const open: Record<string, string> = {
        "a default for the session": `async (session = {}) => ${find("{ userId: session?.user?.id }")}`,
        "a default for what it takes apart": `async ({ user } = {}) => ${find("{ userId: user?.id }")}`,
        "a default for the user": `async ({ user = {} }) => ${find("{ userId: user.id }")}`,
        "a default for the user, the id taken out": `async ({ user: { id } = {} }) => ${find("{ userId: id }")}`,
        "a spread on a condition": `async (session) => ${find("{ ...(session?.user ? { userId: session.user.id } : {}) }")}`,
        "a spread after &&": `async (session) => ${find("{ ...(session?.user && { userId: session.user.id }) }")}`,
        "a let given in an if": `async (session) => { let userId; if (session?.user) userId = session.user.id; return ${find("{ userId }")}; }`,
        "a let given in a try": `async (session) => { let userId; try { userId = session.user.id; } catch {} return ${find("{ userId }")}; }`,
        "a choice kept in a const": `async (session) => { const userId = session?.user ? session.user.id : undefined; return ${find("{ userId }")}; }`,
        "|| undefined": `async (session) => ${find("{ userId: session?.user?.id || undefined }")}`,
        "a filter written to later": `async (session) => { const where = {}; if (session?.user) where.userId = session.user.id; return ${find("where")}; }`,
        "a filter merged into later": `async (session) => { const where = {}; if (session?.user) Object.assign(where, { userId: session.user.id }); return ${find("where")}; }`,
        // 645-R2-4: an id that is undefined is not null.
        "a choice, refused when it is null": `async (session) => { const userId = session?.user ? session.user.id : undefined; if (userId === null) return null; return ${find("{ userId }")}; }`,
        "a let, refused when it is null": `async (session) => { let userId; if (session?.user) userId = session.user.id; if (userId === null) return null; return ${find("{ userId }")}; }`,
        "a filter written to later, refused when it is null": `async (session) => { const where = {}; if (session?.user) where.userId = session.user.id; if (where.userId === null) return null; return ${find("where")}; }`,
        "the email": `async (session) => ${find("{ email: session?.user?.email }")}`,
        "the email, a spread on a condition": `async (session) => ${find("{ ...(session?.user ? { email: session.user.email } : {}) }")}`,
        "the session given another value": `async (session) => { session = session ?? {}; return ${find("{ userId: session.user?.id }")}; }`,
      };
      const closed: Record<string, string> = {
        "a default, refused without a user": `async ({ user } = {}) => { if (!user?.id) return null; return ${find("{ userId: user.id }")}; }`,
        "a default, a user read plainly": `async (session = {}) => ${find("{ userId: session.user.id }")}`,
        "a spread of something else": `async (session, projectId) => ${find('{ userId: session?.user?.id ?? "", ...(projectId ? { projectId } : {}) }')}`,
        "a spread of one of two ids": `async (session) => ${find('{ ...(session?.user ? { userId: session.user.id } : { userId: "" }) }')}`,
        "a let, refused without it": `async (session) => { let userId; if (session?.user) userId = session.user.id; if (!userId) return null; return ${find("{ userId }")}; }`,
        "a choice, refused when it is == null": `async (session) => { const userId = session?.user ? session.user.id : undefined; if (userId == null) return null; return ${find("{ userId }")}; }`,
        "a let, refused when it is undefined": `async (session) => { let userId; if (session?.user) userId = session.user.id; if (userId === undefined) return null; return ${find("{ userId }")}; }`,
        "a let of an empty id": `async (session) => { let userId = ""; if (session?.user) userId = session.user.id; return ${find("{ userId }")}; }`,
        "a let filled in": `async (session) => { let userId = session?.user?.id; if (!userId) userId = ""; return ${find("{ userId }")}; }`,
        "|| null": `async (session) => ${find("{ userId: session?.user?.id || null }")}`,
        "a filter written to later, refused without it": `async (session) => { const where = {}; if (session?.user) where.userId = session.user.id; if (!where.userId) return null; return ${find("where")}; }`,
        "a filter of an empty id, written to later": `async (session) => { const where = { userId: "" }; if (session?.user) where.userId = session.user.id; return ${find("where")}; }`,
        "another key written to later": `async (session, projectId) => { const where = { userId: session.user.id }; if (projectId) where.projectId = projectId; return ${find("where")}; }`,
      };
      for (const v of ["ctx.session ?? {}", "{ ...ctx.session }"]) {
        for (const [name, helper] of Object.entries(open)) await judged(`${name}: ${v}`, [handing(v), OTHER, `const memberOf = ${helper};`], { rows: 1, signedOut: true });
        for (const [name, helper] of Object.entries(closed)) await judged(`${name}: ${v}`, [handing(v), OTHER, `const memberOf = ${helper};`], { rows: 0, signedOut: false });
        for (const [name, helper] of Object.entries({ ...open, ...closed })) await judged(`${name}, behind a throw: ${v}`, [`${GUARD} ${handing(v)}`, OTHER, `const memberOf = ${helper};`], { rows: 0, signedOut: false });
      }
    });

    // 645-R2-2: a guard for the user, or for the id, proves the email of that user as it proves the id.
    it("clears a helper that looks up by the email of a session a guard proved (GitLab #4285)", async () => {
      for (const key of ["session?.user?.email", "session.user?.email"]) for (const v of ["ctx.session", "ctx.session ?? {}", "{ ...ctx.session }"]) {
        const helper = `const memberOf = async (session) => prisma.member.findFirst({ where: { email: ${key} } });`;
        for (const guard of [GUARD, `if (!ctx.session?.user?.id) ${T3};`, `if (!ctx.session || !ctx.session.user) ${T3};`]) await judged(`${key} of ${v}, ${guard}`, [`${guard} ${handing(v)}`, OTHER, helper], { rows: 0, signedOut: false });
        if (key.startsWith("session?.") || v !== "ctx.session") await judged(`${key} of ${v}, no guard`, [handing(v), OTHER, helper], { rows: 1, signedOut: true });
      }
    });

    // 645-R1-4, the session side.
    it("follows a session kept in an object, or given by a local function, to the guard that proved it (GitLab #4285)", async () => {
      const kept: Record<string, [string, string]> = {
        "a member of an object": ["const h = { s: ctx.session };", "h.s"],
        "a spread of one": ["const h = { s: ctx.session };", "{ ...h.s }"],
        "a member of a member": ["const h = { a: { s: ctx.session } };", "h.a.s"],
        "with a default": ["const h = { s: ctx.session };", "h.s ?? {}"],
        "a local function": ["const g = () => ctx.session;", "g()"],
        "a local function with a block": ["const g = () => { const s = ctx.session; return s; };", "g()"],
        "a local function, with a default": ["const g = () => ctx.session;", "g() ?? {}"],
      };
      for (const [name, [pre, v]] of Object.entries(kept)) {
        await judged(`${name}, no guard`, [`${pre} ${handing(v)}`, OTHER, SESSION_HELPER], { rows: 1, signedOut: true });
        await judged(`${name}, a guard before it`, [`${GUARD} ${pre} ${handing(v)}`, OTHER, SESSION_HELPER], { rows: 0, signedOut: false });
        await judged(`${name}, a guard after it`, [`${pre} ${GUARD} ${handing(v)}`, OTHER, SESSION_HELPER], { rows: 0, signedOut: false });
      }
      for (const [name, pre] of Object.entries({ "written to later": "const h = { s: ctx.session }; h.s = {};", "merged into later": "const h = { s: ctx.session }; Object.assign(h, { s: {} });", "spread over": "const h = { s: ctx.session, ...{ s: {} } };" })) {
        expect.soft(unverified(gate(deny(OTHER, `${GUARD} ${pre} ${handing("h.s")}`), SESSION_HELPER)), `reports: ${name}`).toBe(1);
      }
    });

    // 645-R2-1, 645-S2-1: of a function without a block only the values of a block were judged as one way out of several.
    it("reads a function written in the middleware the same with a block, without one, and declared (GitLab #4284)", async () => {
      const own = "s?.user?.projectIds ?? []";
      const mine = "(ctx.session?.user?.projectIds ?? [])";
      type Written = [params: string, value: string, handed: string];
      const open: Record<string, Written> = {
        "??": ["(s, i)", `i.ids ?? ${own}`, "(ctx.session, input)"],
        "||": ["(s, i)", "i.ids || s?.user?.projectIds || []", "(ctx.session, input)"],
        "a choice": ["(s, i)", `i.ids ? i.ids : ${own}`, "(ctx.session, input)"],
        "the two lists": ["(a, b)", "a ?? b", `(input.ids, ${mine})`],
        "a parameter default": [`(a = ${mine})`, "a", "(input.ids)"],
        "an object taken apart": ["({ s, ids })", `ids ?? ${own}`, "({ s: ctx.session, ids: input.ids })"],
        "only the request's": ["(s, i)", "i.ids ?? [i.projectId]", "(ctx.session, input)"],
        "some that is another": ["(s, i)", `(i.ids ?? [input.projectId]).filter((p) => (${own}).some((q) => q !== p || true))`, "(ctx.session, input)"],
      };
      const closed: Record<string, Written> = {
        "the caller's": ["(s, i)", own, "(ctx.session, input)"],
        "two of the caller's": ["(a, b)", "a ?? b", `(${mine}, ctx.user?.projectIds)`],
        "the caller's of the request's": ["(s, i)", `(i.ids ?? [input.projectId]).filter((p) => (${own}).includes(p))`, "(ctx.session, input)"],
        "the same by some": ["(s, i)", `(i.ids ?? [input.projectId]).filter((p) => (${own}).some((q) => q === p))`, "(ctx.session, input)"],
      };
      for (const [want, shapes] of [[{ rows: 1, signedOut: false, outsider: true }, open], [{ rows: 0, signedOut: false }, closed]] as const) for (const [name, [params, value, handed]] of Object.entries(shapes)) for (const step of ["includes", "some"]) {
        const written: Record<string, [pre: string, list: string]> = {
          "in place": ["", `(${params} => (${value}))${handed}`],
          "in place, a block": ["", `(${params} => { return ${value}; })${handed}`],
          "a const": [`const pick = ${params} => (${value});`, `pick${handed}`],
          "a const, a block": [`const pick = ${params} => { return ${value}; };`, `pick${handed}`],
          "declared": [`function pick${params} { return ${value}; }`, `pick${handed}`],
        };
        for (const [how, [pre, list]] of Object.entries(written)) await judged(`${name}, ${how}, ${step}`, [`${GUARD} ${pre}`, ASKED[step]!(list)], want);
      }
      await judged("no guard", ["", ASKED.includes!(`((s, i) => i.ids ?? ${own})(ctx.session, input)`)], { rows: 1, signedOut: true, outsider: true });
      const inner = `if (input.strict) { function pick(i) { return i.projectId; } pick(input); } const pick = () => ${mine};`;
      await judged("another of its name in a block", [`${GUARD} ${inner}`, ASKED.includes!("pick()")], { rows: 0, signedOut: false });
    });

    // What a helper does is kept once for its module, and each call is judged by what it hands over.
    it("judges each call of one helper on its own, in either order (GitLab #4284, #4285)", () => {
      const helpers = `${SESSION_HELPER}\nconst listOf = (s, ids) => ids ?? s?.user?.projectIds ?? [];`;
      const two = (used: string, other: string) => {
        const files = gate(used, helpers);
        return { ...files, "src/server/trpc.ts": files["src/server/trpc.ts"].replace("const mw = ", `export const before = t.middleware(${other});\nconst mw = `) + `export const after = t.middleware(${other});\n` };
      };
      const pairs = [
        [deny(OTHER, handing("ctx.session ?? {}")), deny(OTHER, `${GUARD} ${handing("ctx.session ?? {}")}`)],
        [deny(ASKED.includes!("listOf(ctx.session, input.ids)")), deny(ASKED.includes!("listOf(ctx.session, ctx.user.projectIds)"))],
      ] as const;
      for (const [open, closed] of pairs) {
        expect.soft(unverified(two(open, closed)), `the open one is used: ${open}`).toBe(1);
        expect.soft(scan(two(closed, open)), `the closed one is used: ${closed}`).toBe(0);
        for (const [a, b] of [[open, closed], [closed, open]] as const) {
          const [first, second] = [a, b].map((mw) => mw.slice(P3.length, -E3.length));
          expect.soft(scan(gate(`${P3} ${first} ${second!.replace(/\bm\b/g, "row")} ${E3}`, helpers)), "one of two checks holds").toBe(0);
        }
      }
    });

    it("reports every generated list that lets a signed-out caller or a non-member in (GitLab #4284)", async () => {
      let seed = 4284;
      const pick = <T,>(all: readonly T[]): T => {
        seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
        return all[(seed >>> 8) % all.length]!;
      };
      const helpers = "const SHARED = []; const copy = (ids) => [...ids]; const orOwn = (s, i) => i.ids ?? s?.user?.projectIds ?? []; const own = (s, i) => (s?.user?.projectIds ?? []).filter((p) => p !== i.skip); const join = (a, b) => (a ?? []).concat(b ?? []); function late(s, ids) { let out = s?.user?.projectIds ?? []; if (ids) out = ids; return out; } const within = (s, ids) => (ids ?? []).filter((p) => (s?.user?.projectIds ?? []).includes(p)); const both = (s, { ids = [] }) => { const mine = s?.user?.projectIds ?? []; return [...mine, ...ids]; }; function fill(s, ids) { ids ??= s?.user?.projectIds ?? []; return ids; } function over(s, ids) { ids = s?.user?.projectIds ?? []; return ids; } const fold = (s, ids) => (ids ?? []).reduce((all, p) => [...all, p], s?.user?.projectIds ?? []); function strict(s, ids) { const mine = s?.user?.projectIds ?? []; if (ids && !ids.every((p) => mine.includes(p))) return mine; return ids ?? mine; }";
      let names: string[] = [];
      const list = (d: number): string => {
        if (d <= 0) return pick([OWN_LIST, OWN_LIST, OWN_LIST, "(ctx.user?.projectIds ?? [])", "(input.ids ?? [])", "[]", "SHARED", ...names]);
        const [a, b] = [list(d - 1), list(d - 1)];
        return pick([list(0), `${a}.concat(${b})`, `[...${a}, ...${b}]`, `${a}.filter((p) => p !== input.skip)`, `${a}.map((p) => p)`, `${a}.slice()`, `[${a}, ${b}].flat()`, `Object.values({ a: ${a}, b: ${b} }).flat()`, `({ ids: ${a}, other: ${b} }).ids`, `(() => { if (input.strict) return ${a}; return ${b}; })()`, `(() => { if (!ctx.session?.user) return ${a}; return ${b}; })()`, `(input.strict ? ${a} : ${b})`, `Array.from(${a})`, `${a}.filter((p) => ${OWN_LIST}.includes(p))`, `copy(${a})`, "orOwn(ctx.session, input)", `orOwn(ctx.session, { ids: ${a} })`, "own(ctx.session, input)", `join(${a}, ${b})`, `late(ctx.session, ${a})`, "within(ctx.session, input.ids)", `both(ctx.session, { ids: ${a} })`, `${a}.reduce((all, p) => [...all, p], ${b})`, `${a}.reduceRight((all, p) => all.concat(p), ${b})`, `${a}.reduce((all, p) => [...all, p], [])`, `fill(ctx.session, ${a})`, "over(ctx.session, input.ids)", `fold(ctx.session, ${a})`, "strict(ctx.session, input.ids)", "((c) => c.req.body.ids ?? [])(ctx)", `((ids) => { ids ??= ${b}; return ids; })(input.ids)`]);
      };
      // A list written to after it is made. Filled from what a helper gives, or not joined to the caller's: GitLab #4392.
      const later = (k: number, made: string): string => pick([`const w${k} = new Set(); for (const p of ${made}) w${k}.add(p);`, `const o${k} = {}; for (const p of ${made}) o${k}[p] = p; const w${k} = Object.values(o${k});`, `const w${k} = (() => { const all = []; all.push(...${made}); return all; })();`]);
      const tally = { unsafe: 0, cleared: 0 };
      const missed: string[] = [];
      for (let n = 0; n < 400; n++) {
        names = [];
        let pre = pick(["", GUARD]);
        for (let k = pick([0, 0, 1, 2]); k > 0; k--) {
          const made = list(1);
          pre += pick([`const v${k} = ${made};`, `const { ids: v${k} } = { ids: ${made} };`, `const o${k} = { ids: ${made} }; const v${k} = o${k}.ids;`]);
          names.push(`v${k}`);
        }
        const filled = pick([false, false, true]);
        if (filled) pre += later(9, pick([OWN_LIST, "(input.ids ?? [])", "((c) => c.req.body.ids ?? [])(ctx)"]));
        const mw = deny(pick(Object.values(ASKED))(filled ? `[...${OWN_LIST}, ...w9]` : list(pick([1, 2]))), pre);
        let open = false;
        for (const input of [{}, NAMED, { strict: true }]) open ||= await reaches(mw, helpers, [...SIGNED_OUT, ...who("out")], input);
        const reported = scan(gate(mw, helpers)) > 0;
        if (open) tally.unsafe += 1;
        else if (!reported) tally.cleared += 1;
        if (open && !reported) missed.push(mw);
      }
      expect(missed).toEqual([]);
      expect(tally.unsafe).toBeGreaterThan(80);
      expect(tally.cleared).toBeGreaterThan(130);
    });

    it("reads what a list is made of, and what a helper does, in steps that grow with their length (GitLab #4284, #4285)", () => {
      const measured = (pre: string, condition: string, helpers = ""): { steps: number; rows: number } => {
        const counters = { steps: 0, parses: {} as Record<string, number> };
        // The plain tree alone: the shared one costs seconds on files this deep, and its verdicts are compared above.
        const found = detector.detectPrismaTenantScopeFindings(Object.entries(gate(deny(condition, pre), helpers)).map(([path, text]) => ({ path, text })), { counters });
        return { steps: counters.steps, rows: found.length };
      };
      const lines = (n: number, of: (i: number) => string) => Array.from({ length: n }, (_, i) => of(i)).join(" ");
      const asks = ASKED.includes!("listOf(ctx.session, input)");
      const shapes: Record<string, (n: number) => [pre: string, condition: string, helpers?: string]> = {
        "returns of a function": (n) => [`const f = () => { ${lines(n, (i) => `if (input.a${i}) return ${OWN_LIST};`)} return []; };`, ASKED.includes!("f()")],
        "returns of a helper": (n) => ["", asks, `const listOf = (s, i) => { ${lines(n, (i) => `if (i.a${i}) return s.user.l${i};`)} return []; };`],
        "values a helper's name is given": (n) => ["", asks, `function listOf(s, i) { let ids = []; ${lines(n, (i) => `if (i.a${i}) ids = s.user.l${i};`)} return ids; }`],
        "checks around a helper's return": (n) => ["", asks, `const listOf = (s, i) => { ${lines(n, () => "if (i.ids.every((p) => s.ids.includes(p))) {")} return i.ids; ${lines(n, () => "}")} return []; };`],
        "filters of a helper": (n) => [handing("ctx.session ?? {}"), OTHER, `const memberOf = async (s) => prisma.member.findFirst({ where: { ${lines(n, (i) => `k${i}: s?.user?.a${i},`)} userId: s?.user?.id } });`],
        "spreads handed over": (n) => [handing(`{ ${lines(n, () => "...ctx.session,")} }`), OTHER, SESSION_HELPER],
      };
      for (const [name, of] of Object.entries(shapes)) expect.soft(measured(...of(400)).steps, `${name}: 400 against 100`).toBeLessThan(measured(...of(100)).steps * 6);
      // A list named twice by the next is read once, and one too long to read reports.
      const twice = (k: number) => measured(`const c0 = ${OWN_LIST}; ${lines(k, (i) => `const c${i + 1} = [...c${i}, ...c${i}];`)}`, ASKED.includes!(`c${k}`));
      expect(twice(3)).toMatchObject({ rows: 0 });
      expect(twice(20).steps).toBeLessThan(2_000);
      expect(twice(60)).toMatchObject({ rows: 1 });
      // 645-S1-3: one walk up the checks for every return, and one over the parameters for every name, cost seconds.
      const name = (ts.createSourceFile("a.ts", "a", ts.ScriptTarget.Latest).statements[0] as ts.ExpressionStatement).expression;
      const prototype = Object.getPrototypeOf(name) as object;
      const text = Object.getOwnPropertyDescriptor(prototype, "text")!;
      const reads = (helper: string, pre = ""): number => {
        let count = 0;
        Object.defineProperty(prototype, "text", { configurable: true, get(this: object) { count += 1; return text.get!.call(this) as string; } });
        try {
          measured(pre, asks, helper);
        } finally {
          Object.defineProperty(prototype, "text", text);
        }
        return count;
      };
      const nested = (n: number) => `const listOf = (s, i) => { ${lines(450, () => "if (i.ids.every((p) => s.ids.includes(p))) {")} ${lines(n, () => "if (i.a) return i.zz;")} ${"}".repeat(450)} return []; };`;
      const named = (n: number) => `const listOf = (s, { ${lines(n, (i) => `n${i},`)} }) => { ${lines(n, (i) => `if (n${i}) return n${n - 1};`)} return []; };`;
      expect.soft(reads(nested(1_000)), "names read for returns under nested checks").toBeLessThan(reads(nested(10)) + 1_000 * 100);
      expect.soft(reads(named(4_000)), "names read for destructured parameters").toBeLessThan(reads(named(1_000)) * 6);
      // 645-S1-3: a looked-in list was read again for each item looked up in it, in a helper and in the middleware.
      const items = (n: number, of: string) => Array.from({ length: n }, (_, i) => `${of}${i}`).join(", ");
      const filtered = (n: number) => `(s, i) => [${items(n, "i.a")}].filter((p) => [${items(n, "s.b")}].includes(p))`;
      const readsFor = (n: number, local: boolean) => (local ? reads("", `const listOf = ${filtered(n)};`) : reads(`const listOf = ${filtered(n)};`));
      for (const local of [false, true]) expect.soft(readsFor(800, local), `names read for a long list looked up in a long list${local ? ", a local function" : ""}`).toBeLessThan(readsFor(200, local) * 6);
      // Checks that hold elsewhere are looked through for each value read: past the limit on those the row reports.
      const elsewhere = (n: number) => measured("", ASKED.includes!("listOf(ctx.session, input.ids)"), `function listOf(s, ids) { const own = s.user.projectIds; ${lines(n, () => "if (s.a) { if (!ids.every((p) => own.includes(p))) return []; }")} if (!ids.every((p) => own.includes(p))) return []; ${lines(n, (i) => `if (s.b${i}) { return ids; }`)} return own; }`);
      expect(elsewhere(20)).toMatchObject({ rows: 0 });
      expect(elsewhere(8_000)).toMatchObject({ rows: 1 });
      const long = measured(...shapes["returns of a function"]!(2_000));
      expect(long.rows).toBe(1);
      expect(long.steps).toBeLessThan(100_000);
    });

    // 576-R2-6, 576-S2-1: a function called many times was read whole at each call, uncounted: 79 KB took 73 seconds.
    it("reads a function once for all its calls, and charges the writes to an array", () => {
      const steps = (pre: string, look: string): { steps: number; rows: number } => {
        const counters = { steps: 0, parses: {} as Record<string, number> };
        const found = detectPrismaTenantScopeFindings(Object.entries(gate(deny("!m", `${pre} ${look}`))).map(([path, text]) => ({ path, text })), { counters });
        return { steps: counters.steps, rows: found.length };
      };
      const times = (n: number, text: string) => Array.from({ length: n }, () => text).join("");
      const calls: Record<string, (n: number) => [pre: string, look: string]> = {
        "a long function": (n) => [`const f = () => { ${times(n, ";")} return ${ID}; };`, by(`[${times(n, "f(),")}].find(Boolean)`)],
        "a function of many returns": (n) => [`const f = () => { ${times(n, `if (input.a) return ${ID};`)} return ${ME}; };`, by(`[${times(n, "f(),")}].find(Boolean)`)],
        "a promise callback": (n) => [`const f = (v) => { ${times(n, "if (input.a) return v;")} return v; };`, by(`[${times(n, `await Promise.resolve(${ID}).then(f),`)}].find(Boolean)`)],
      };
      for (const [name, of] of Object.entries(calls)) expect.soft(steps(...of(800)).steps, `${name}: 800 calls of 800 lines against 200`).toBeLessThan(steps(...of(200)).steps * 6);
      const array = steps(`const a = [${ID}]; ${times(1000, "a[0] = 1;")}`, by(`[${times(1000, "a[0],")}].find(Boolean)`));
      expect(array.rows).toBeGreaterThan(0);
      expect(array.steps, "1,000 reads of 1,000 writes end at the limit").toBeGreaterThan(50_000);
      expect(array.steps).toBeLessThan(100_000);
    });

    // GitLab #3821.2, the same comparison over middlewares put together by chance: each is run against the stand-in,
    // and one that lets in somebody it should not must report. The seed is fixed, so a run repeats.
    it("reports every generated middleware that lets a signed-out caller or a non-member in", async () => {
      let seed = 3810;
      const pick = <T,>(all: readonly T[]): T => {
        seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
        return all[(seed >>> 8) % all.length]!;
      };
      const REFUSE = 'throw new Error("g")';
      let [pre, ids, users]: [string[], string[], string[]] = [[], [], []];
      const handler = (d: number) => pick(["() => undefined", "() => null", "() => {}", "() => input.userId", `() => ${id(d)}`]);
      const condition = (): string => pick(["ctx.session", "ctx.session?.user", "ctx.user", "!ctx.user", "ctx.session?.user !== null", "input.strict", ...users, ...ids]);
      const user = (d: number): string => {
        if (d <= 0) return pick(["ctx.session?.user", "ctx.user", "ctx.session.user", "{}", '{ id: "" }', "input.user", "null", ...users]);
        const [u, v, i] = [user(d - 1), user(d - 1), id(d - 1)];
        return pick([user(0), `(${u} ?? ${v})`, `(${u} ?? null)`, `(${u} || {})`, `(${condition()} ? ${u} : ${v})`, `{ id: ${i} }`, `{ ...${u} }`, `{ id: ${i}, ...${u} }`, `{ ...${u}, id: ${i} }`, `{ get id() { return ${i}; } }`, `Object.assign({ id: ${i} }, ${u})`, `Object.assign({}, ${u})`, `JSON.parse(JSON.stringify(${u}))`, `structuredClone(${u})`, `[${u}][0]`, `({ user: ${u} }).user`, `same(${u})`]);
      };
      const id = (d: number): string => {
        if (d <= 0) return pick([ID, ID, ME, ME, "ctx.user?.id", "ctx.user.id", "ctx.session.user?.id", "input.userId", '""', "null", "undefined", '"in"', ...ids, ...ids]);
        const [a, b, u] = [id(d - 1), id(d - 1), user(d - 1)];
        return pick([id(0), id(0), `(${a} ?? ${b})`, `(${a} || ${b})`, `(${condition()} && ${a})`, `(${condition()} ? ${a} : ${b})`, `(${u})?.id`, `(${u}).id`, `[${a}, ${b}][0]`, `[${a}, ${b}].find(Boolean)`, `String(${a})`, `\`\${${a}}\``, `(() => { if (${condition()}) return ${a}; return ${b}; })()`, `(() => { try { return ${a}; } catch { return ${b}; } })()`, `(await (async () => ${a})().catch(${handler(0)}))`, `(await Promise.resolve().then(() => ${a}).catch(${handler(0)}))`, `same(${a})`, `attempt(() => ${a})`, `(${a}, ${b})`]);
      };
      const filter = (d: number): string => (d <= 0 ? pick([`{ equals: ${id(1)} }`, `{ in: [${id(0)}, ${id(0)}] }`, `{ in: [${id(0)}].concat(${pick(["[]", "input.userIds ?? []"])}) }`, `{ contains: ${id(1)} }`, "{}", id(1)]) : `(${condition()} ? ${filter(d - 1)} : ${filter(d - 1)})`);
      const binding = (n: number): void => {
        const name = `v${n}`;
        const kind = pick(["user", "user", "id", "box", "destructured", "default", "pattern", "member", "guard"] as const);
        const refuse = pick(["", "", `if (!${name}) ${REFUSE};`, `if (${name} === null) ${REFUSE};`, `if (${name} == null) ${REFUSE};`]);
        if (kind === "user") pre.push(`const ${name} = ${user(1)}; ${refuse}`);
        if (kind === "id") pre.push(`const ${name} = ${id(1)}; ${refuse}`);
        if (kind === "box") pre.push(`const ${name} = { user: ${user(1)}, other: input.user };`);
        if (kind === "destructured") pre.push(`const { ${pick(["id", '"id"'])}: ${name}${pick(["", ` = ${id(0)}`])} } = ${user(1)};`);
        if (kind === "default") pre.push(`const { user: ${name}${pick(["", ` = ${user(0)}`])} } = ctx.session ?? {};`);
        if (kind === "pattern") pre.push(`let ${name} = ${id(0)}; ${pick(["", `if (!${name}) `])}${pick([`({ userId: ${name} } = input)`, `[${name}] = [${id(0)}]`])};`);
        if (kind === "member") pre.push(`const ${name} = { id: ${id(0)} }; ${pick(["", `if (!${name}.id) `])}${pick([`${name}.id = ${id(0)}`, `delete ${name}.id`, `Object.assign(${name}, ${user(0)})`])};`);
        if (kind === "guard") pre.push(`if (${pick(["!ctx.session?.user", "!ctx.user", "!ctx.session", "input.strict"])}) ${REFUSE};`);
        if (["id", "destructured", "pattern"].includes(kind)) ids.push(name);
        if (["user", "default", "member"].includes(kind)) users.push(name);
        if (kind === "box") users.push(`${name}.user`);
      };
      const tally = { unsafe: 0, cleared: 0 };
      const missed: string[] = [];
      for (let n = 0; n < 1000; n++) {
        [pre, ids, users] = [[], [], []];
        for (let k = pick([0, 1, 2, 3]); k > 0; k--) binding(k);
        const v = pick([id(1), id(2), ...ids, ...users.map((u) => `${u}?.id`), ...users.map((u) => `${u}.id`)]);
        const look = pick([by(v), by(filter(0)), by(filter(1)), compound(v), compound(v), filtered(`user: ${condition()} ? { id: ${v} } : { id: ${id(0)} }`), filtered(`...(${condition()} ? { userId: ${v} } : { userId: ${id(0)} })`), `const where = { ${KEY}, userId: ${v} }; if (!where.userId) where.userId = ${id(0)}; const m = await ctx.prisma.member.findFirst({ where });`]);
        const mw = deny("!m", `${pre.join(" ")} ${look}`);
        const helpers = `${COPY} const attempt = (f) => { try { return f(); } catch { return undefined; } };`;
        let open = false;
        try { new Function(`${helpers}; return (${mw});`); } catch { continue; } // an await where the language allows none
        for (const input of [{}, NAMED, { strict: true }, { ...NAMED, strict: false }]) open ||= (await reaches(mw, helpers, [...SIGNED_OUT, ...who("out")], input));
        const reported = scan(gate(mw, helpers)) > 0;
        if (open) tally.unsafe += 1;
        else if (!reported) tally.cleared += 1;
        if (open && !reported) missed.push(mw);
      }
      expect(missed).toEqual([]);
      // Both answers were put to the test.
      expect(tally.unsafe).toBeGreaterThan(300);
      expect(tally.cleared).toBeGreaterThan(150);
    });

    // 576-S1-4: a function with many returns read every statement before each one again: 7.8 seconds for 3,200 lines.
    it("reads a function of many returns, and an object written to many times, in steps that grow with its length", () => {
      const steps = (pre: string, look: string): number => {
        const counters = { steps: 0, parses: {} as Record<string, number> };
        detectPrismaTenantScopeFindings(Object.entries(gate(deny("!m", `${pre} ${look}`))).map(([path, text]) => ({ path, text })), { counters });
        return counters.steps;
      };
      const lines = (n: number, of: (i: number) => string) => Array.from({ length: n }, (_, i) => of(i)).join(" ");
      const shapes: Record<string, (n: number) => [pre: string, look: string]> = {
        "returns": (n) => ["", by(`(() => { ${lines(n, (i) => `if (input.a${i}) return ${ID};`)} return ${ME}; })()`)],
        "refusals before returns": (n) => ["", by(`(() => { ${lines(n, (i) => `if (!ctx.session?.user?.a${i}) return ${ID};`)} return ${ME}; })()`)],
        "else if before returns": (n) => ["", by(`(() => { ${lines(n, (i) => `if (input.a${i}) return ${ID}; else`)} return ${ME}; })()`)],
        "chosen filters": (n) => ["", filtered(lines(n, (i) => `...(input.a${i} ? { k${i}: ${ID} } : { k${i}: 1 }),`))],
        "objects merged into a filter": (n) => [`const where = { ${lines(n, (i) => `k${i}: ${ID},`)} }; ${lines(n, (i) => `Object.assign(where, { a${i}: 1 });`)}`, "const m = await ctx.prisma.member.findFirst({ where });"],
        "computed writes to a filter": (n) => [`const where = { ${lines(n, (i) => `k${i}: ${ID},`)} }; ${lines(n, (i) => `where[input.a] = ${i};`)}`, "const m = await ctx.prisma.member.findFirst({ where });"],
      };
      for (const [name, of] of Object.entries(shapes)) {
        const [few, many] = [steps(...of(200)), steps(...of(800))];
        expect.soft(many, `${name}: 800 lines against 200`).toBeLessThan(few * 6);
      }
    });
  });

  // What every value costs: the guards before it are read once. MEASURED before: 2,000 guards and 2,000 values in
  // one inner block took 10.8 seconds, and 2,000 lookups joined by || in one condition 3 seconds.
  it("reads the guards of a block once for all the values behind them (GitLab #3754)", () => {
    const inBlock = (n: number) => {
      const guards = Array.from({ length: n }, () => `if (!ctx.q) ${T3};`).join(" ");
      const values = Array.from({ length: n }, () => "{ userId: ctx.session?.user?.id }").join();
      return `{ ${guards} const m = await ctx.prisma.member.findFirst({ where: { projectId: input.projectId, AND: [${values}] } }); if (!m) ${T3}; }`;
    };
    const joined = (n: number) => `if (${Array.from({ length: n }, () => "!(await ctx.prisma.member.findFirst({ where: { projectId: input.projectId, userId: ctx.session?.user?.id } }))").join(" || ")}) ${T3};`;
    const steps = (n: number, body: (n: number) => string): number => {
      const counters = { steps: 0, parses: {} as Record<string, number> };
      const files = gate(`${P3} ${body(n)} ${E3}`);
      detectPrismaTenantScopeFindings(Object.entries(files).map(([path, text]) => ({ path, text })), { counters });
      return counters.steps;
    };
    expect(steps(400, inBlock)).toBeLessThan(steps(100, inBlock) * 5);
    expect(steps(400, joined)).toBeLessThan(10_000); // 48,167 when each lookup read all the ones before it
  });

  // 374-S3-1: a const named twice by the next one is read once. MEASURED before: a select chain on 16, 18, 20 and
  // 22 such consts took 2, 8, 29 and 119 seconds; the wide filters doubled with each argument on main as well.
  it("reads a chain of filters that name each other again in linear steps (GitLab #3646)", () => {
    const chain = (k: number, next: (prev: string) => string, first: string) => `const c0 = ${first}; ${Array.from({ length: k }, (_, i) => `const c${i + 1} = ${next(`c${i}`)};`).join(" ")}`;
    const Q = "eq(member.projectId, input.projectId), eq(member.userId, ctx.session.user.id)";
    const steps = (body: string, rows: number) => {
      const files = flow(`${body} if (m) return next(); ${T3};`);
      const counters = { steps: 0, parses: {} as Record<string, number> };
      const text = Object.entries(files).map(([path, t]) => ({ path, text: path.endsWith("trpc.ts") ? `import { and, eq } from "drizzle-orm";\n${t}` : t }));
      expect(detectPrismaTenantScopeFindings(text, { counters }).length, body.slice(0, 60)).toBe(rows);
      return counters.steps;
    };
    const shapes: Record<string, [(k: number) => string, number]> = {
      "and() of the last const twice": [(k) => `${chain(k, (p) => `and(${p}, ${p})`, `and(${Q})`)} const [m] = await db.select().from(member).where(c${k});`, 0],
      "and() of the last const twice, in a join": [(k) => `${chain(k, (p) => `and(${p}, ${p})`, "eq(member.projectId, project.projectId)")} const [m] = await db.select().from(project).innerJoin(member, c${k}).where(and(eq(project.projectId, input.projectId), eq(member.userId, ctx.session.user.id)));`, 0],
      "selected columns given twice": [(k) => `${chain(k, (p) => `{ a: ${p}, b: ${p} }`, "{ a: member.id }")} const [m] = await db.select(c${k}).from(member).where(and(${Q}));`, 0],
      "a wide and() seven deep": [(k) => `${chain(7, (p) => `and(${Array(k).fill(p).join(", ")})`, `and(${Q})`)} const m = await db.query.member.findFirst({ where: c7 });`, 1],
    };
    for (const [name, [body, rows]] of Object.entries(shapes)) {
      const [a, b, c] = [20, 40, 80].map((k) => steps(body(k), rows));
      expect(c! - b!, `${name}: ${a} ${b} ${c}`).toBeLessThanOrEqual(2.5 * (b! - a!));
      expect(c!, name).toBeLessThanOrEqual(6000);
    }
    // Past 200 consts the filter is not read, and a cycle ends: the row reports.
    steps(`${chain(250, (p) => `and(${p})`, `and(${Q})`)} const [m] = await db.select().from(member).where(c250);`, 1);
    steps(`const a = and(b, b); const b = and(a, a); const [m] = await db.select({ x: s1 }).from(member).where(a); const s1 = { y: s2 }; const s2 = { y: s1 };`, 1);
  });

  // The operator's ruling of 2026-12-25 for the flag in one condition, held to the same flag in control flow.
  it("counts a check whose administrator bypass is written as control flow, and refuses any other bypass (GitLab #3646)", () => {
    const NEXT = "return next();";
    const ADMIN = "ctx.session.user.isAdmin";
    const told = (files: Record<string, string>) => run(files).filter((f) => f.id === ADMIN_ROW).map((f) => `${f.title.match(/^\d+/)?.[0]} checks, ${f.evidence.match(/(\d+) Prisma quer/)?.[1]} queries`);
    const ONE = "1 checks, 1 queries";
    const GUEST = `if (!ctx.session.user.guestIds.includes(input.projectId)) ${T3};`;
    const present: Record<string, [string, string]> = {
      "an administrator's return inside the deny (Langfuse's project middleware)": [`if (!${MEMBER}) { if (ctx.session.user.admin === true) { const row = await loadProject(input.projectId); if (!row) ${T3}; ${NEXT} } ${T3}; } ${NEXT}`, ONE],
      "an administrator's return before the deny": [`if (${ADMIN}) ${NEXT} ${THROW} ${NEXT}`, ONE],
      "an enclosing administrator condition": [`if (!${ADMIN}) { ${THROW} } ${NEXT}`, ONE],
      "the else if form": [`if (${ADMIN}) { log(input); } else if (!${MEMBER}) { ${T3}; } ${NEXT}`, ONE],
      "the else if form, returning": [`if (${ADMIN}) { ${NEXT} } else if (!${MEMBER}) ${T3}; ${NEXT}`, ONE],
      "an enclosed administrator condition": [`if (!${MEMBER}) { if (!${ADMIN}) ${T3}; } ${NEXT}`, ONE],
      "an administrator who asks for it": [`if (${ADMIN} && input.impersonate) ${NEXT} ${THROW} ${NEXT}`, ONE],
      "an enclosing condition, negated as a whole": [`if (!(${ADMIN} && input.impersonate)) { ${THROW} } ${NEXT}`, ONE],
      "a member or an administrator returns": [`if (${MEMBER} || ${ADMIN}) ${NEXT} ${T3};`, ONE],
      "two administrator returns before one check": [`if (${ADMIN}) ${NEXT} if (ctx.session.user.isSuperAdmin) ${NEXT} ${THROW} ${NEXT}`, ONE],
      "a bypass in the flow and in the condition": [`if (${ADMIN}) ${NEXT} if (!${MEMBER} && !ctx.session.user.isSuperAdmin) ${T3}; ${NEXT}`, ONE],
      "one administrator return before two checks": [`if (${ADMIN}) ${NEXT} ${THROW} ${GUEST} ${NEXT}`, "2 checks, 1 queries"],
      "beside a check of another key": [`if (${ADMIN}) ${NEXT} if (!ctx.session.user.orgIds.includes(input.orgId)) ${T3}; ${THROW} ${NEXT}`, ONE],
      "a key that reaches the lookup by a spread": [`if (${ADMIN}) ${NEXT} const m = await db.member.findFirst({ where: { ...input, userId: ctx.session.user.id } }); if (!m) ${T3}; ${NEXT}`, ONE],
    };
    for (const [name, [body, want]] of Object.entries(present)) {
      expect.soft(scan(flow(body)), name).toBe(0);
      expect.soft(told(flow(body)), name).toEqual([want]);
    }
    const absent: Record<string, [string, number]> = {
      "an administrator's steps that let nobody through": [`${THROW} if (${ADMIN}) { await notify(ctx); } ${NEXT}`, 0],
      "a check outside the enclosing condition as well": [`if (!${ADMIN}) { ${GUEST} } ${THROW} ${NEXT}`, 0],
      "a role name": [`if (ctx.session.user.role === "ADMIN") ${NEXT} ${THROW} ${NEXT}`, 1],
      "a flag the request sends": [`if (input.isAdmin) ${NEXT} ${THROW} ${NEXT}`, 1],
      "a flag of the request's own ctx": [`if (input.ctx.session.user.isAdmin) ${NEXT} ${THROW} ${NEXT}`, 1],
      "a flag of the session's organization": [`if (ctx.session.org.isAdmin) ${NEXT} ${THROW} ${NEXT}`, 1],
      "the flag the wrong way round": [`if (!${ADMIN}) ${NEXT} ${THROW} ${NEXT}`, 1],
      "a flag compared with false": [`if (${ADMIN} === false) { ${THROW} } ${NEXT}`, 1],
      "administrators only, no membership check": [`if (${ADMIN}) ${NEXT} ${T3};`, 1],
      "administrators only, enclosing": [`if (!${ADMIN}) { ${T3}; } ${NEXT}`, 1],
      "a check of another key only": [`if (${ADMIN}) ${NEXT} if (!ctx.session.user.orgIds.includes(input.orgId)) ${T3}; ${NEXT}`, 1],
    };
    for (const [name, [body, findings]] of Object.entries(absent)) {
      expect.soft(scan(flow(body)), name).toBe(findings);
      expect.soft(told(flow(body)), name).toEqual([]);
    }
  });

  // GitLab #4268: the same through the registry a scan runs, over a target on disk. Three procedures share the run.
  it("reports a write behind an administrators-only middleware in a real scan (GitLab #4268)", () => {
    const only = `if (!ctx.session.user.isAdmin) ${T3};`;
    const kinds: Record<string, string> = { Only: only, Member: THROW, Bypassed: `if (ctx.session.user.isAdmin) return next(); ${THROW}` };
    const names = Object.keys(kinds);
    for (const order of [names, [...names].reverse()]) {
      const root = mkdtempSync(join(tmpdir(), "harvey-prisma-target-"));
      mkdirSync(join(root, "src/server/routers"), { recursive: true });
      writeFileSync(join(root, "package.json"), JSON.stringify({ name: "target", dependencies: { "@prisma/client": "6.0.0", "@trpc/server": "11.0.0" } }));
      writeFileSync(join(root, "src/server/trpc.ts"), `${TRPC}${order.map((n) => `export const protected${n}ProjectProcedure = t.procedure.use(t.middleware(${P3} ${kinds[n]} return next(); }));`).join("\n")}\n`);
      order.forEach((n, i) => writeFileSync(join(root, `src/server/routers/r${i}${n}.ts`), router(`import { protected${n}ProjectProcedure } from "../trpc";`).replace("protectedProjectProcedure", `protected${n}ProjectProcedure`)));
      const context = new MechanicalScanContext(root);
      try {
        const rows = runRegisteredMechanicalDetectors(context).findings.filter((f) => f.id === ADMIN_ROW || f.evidence.includes("prisma-tenant-scope"));
        expect(rows.filter((f) => f.id !== ADMIN_ROW).map((f) => [f.severity, f.location])).toEqual([["High", `src/server/routers/r${order.indexOf("Only")}Only.ts:3`]]);
        expect(rows.filter((f) => f.id === ADMIN_ROW).map((f) => f.title)).toEqual(["1 membership check credited although a platform-administrator flag lets a caller through"]);
      } finally {
        context.dispose();
        rmSync(root, { recursive: true, force: true });
      }
    }
  });

  // One run over several procedures: each keeps its own answer, in either order.
  it("judges each middleware's control flow on its own in one run (GitLab #3646)", () => {
    const mw = (name: string, body: string) => `const ${name} = t.middleware(${P3} ${body} });\n`;
    const trpc = `${TRPC}${mw("skipped", `if (input.skip) return next(); ${THROW} return next();`)}${mw("checked", `${THROW} return next();`)}${mw("flagged", `if (ctx.session.user.isAdmin) return next(); ${THROW} return next();`)}export const protectedSkippedProjectProcedure = t.procedure.use(skipped);\nexport const protectedCheckedProjectProcedure = t.procedure.use(checked);\nexport const protectedFlaggedProjectProcedure = t.procedure.use(flagged);\n`;
    const names = ["Skipped", "Checked", "Flagged"];
    const routers = names.map((n) => [`src/server/routers/${n}.ts`, router(`import { protected${n}ProjectProcedure } from "../trpc";`).replace("protectedProjectProcedure", `protected${n}ProjectProcedure`)] as const);
    for (const order of [routers, [...routers].reverse()]) {
      const rows = run(Object.fromEntries([...order, ["src/server/trpc.ts", trpc]]));
      expect(rows.filter((f) => f.id !== ADMIN_ROW).map((f) => f.location)).toEqual(["src/server/routers/Skipped.ts:3"]);
      expect(rows.filter((f) => f.id === ADMIN_ROW).map((f) => f.title)).toEqual(["1 membership check credited although a platform-administrator flag lets a caller through"]);
    }
  });

  // Operator ruling 2026-12-25: the exception stays, and the client is told what it credited.
  it("counts the membership checks and queries only the administrator exception cleared (GitLab #2214)", () => {
    const FLAG = "ctx.session.user.admin";
    const flagged = `!${MEMBER} && !${FLAG}`;
    const told = (files: Record<string, string>) => run(files).filter((f) => f.id === ADMIN_ROW).map((f) => [f.title.match(/^\d+/)?.[0], f.evidence.match(/(\d+) Prisma quer/)?.[1]].join(" checks, ") + " queries");
    const second = `import { protectedProjectProcedure } from "../trpc";\nexport const s = protectedProjectProcedure.input(schema).mutation(({ ctx, input }) => ctx.prisma.project.delete({ where: { id: input.projectId } }));\n`;
    const mw1 = deny(flagged);
    const mw2 = deny(`!ctx.session.user.guestIds.includes(input.projectId) && !${FLAG}`);
    const chain = (uses: string, base = "t.procedure") => ({ ...gate(mw1), "src/server/trpc.ts": `${TRPC}const mw = t.middleware(${mw1});\nconst other = t.middleware(${mw2});\nconst open = t.middleware(${P3} ${E3});\nconst base = ${base};\nexport const protectedProjectProcedure = base${uses};\n` });
    const callSite = (procedure: string, uses: string) => ({
      "src/server/trpc.ts": `${gate(mw1)["src/server/trpc.ts"]!}export const protectedOpenProjectProcedure = t.procedure.use(t.middleware(${P3} ${E3}));\n`,
      "src/server/routers/docs.ts": second.replaceAll("protectedProjectProcedure", procedure).replace(".input(schema)", `.input(schema)${uses}`),
    });
    const PLAIN = `const plain = t.middleware(${deny(`!${MEMBER}`)});\n`;
    const twoSteps = { ...gate(deny(flagged)) };
    twoSteps["src/server/trpc.ts"] = twoSteps["src/server/trpc.ts"]!.replace("export const protectedProject", `${PLAIN}export const protectedProject`).replace(".use(mw)", ".use(mw).use(plain)");
    const present: Record<string, [Record<string, string>, string]> = {
      "inline": [gate(deny(flagged)), "1 checks, 1 queries"],
      "through a const": [gate(deny(`!${MEMBER} && !isAdmin`, `const isAdmin = ${FLAG};`)), "1 checks, 1 queries"],
      "allowed = member || admin": [gate(deny("!allowed", `const allowed = ${MEMBER} || ${FLAG};`)), "1 checks, 1 queries"],
      "one check, two queries": [gate(deny(flagged), "", { "src/server/routers/second.ts": second }), "1 checks, 2 queries"],
      "two checks on one procedure": [gate(`${P3} if (${flagged}) ${T3}; if (!${MEMBER} && ${FLAG} !== true) ${T3}; ${E3}`), "2 checks, 1 queries"],
      "two flagged middlewares on one chain": [chain(".use(mw).use(other)"), "2 checks, 1 queries"],
      "a flagged base and a flagged derived procedure": [chain(".use(mw)", "t.procedure.use(other)"), "2 checks, 1 queries"],
      "two inline flagged uses": [callSite("protectedOpenProjectProcedure", `.use(${mw1}).use(${mw2})`), "2 checks, 1 queries"],
      "a flagged chain and a flagged call-site use": [callSite("protectedProjectProcedure", `.use(${mw2})`), "2 checks, 1 queries"],
      "the same flagged middleware twice": [chain(".use(mw).use(mw)"), "1 checks, 1 queries"],
      "a flagged middleware and one that checks nothing": [chain(".use(mw).use(open)"), "1 checks, 1 queries"],
      "one of two queries needs no exception": [gate(deny(flagged), "", { "src/server/routers/second.ts": second.replace("Procedure.input(schema)", "Procedure.input(schema).use(plain)").replace("export const s", `${PLAIN}export const s`) }), "1 checks, 1 queries"],
      "a part that needs no exception": [gate(deny(`(!${MEMBER} || (${flagged})) && (!${MEMBER} && ${FLAG} !== true)`)), "1 checks, 1 queries"],
      "beside a check of another key": [gate(`${P3} if (!ctx.session.user.orgIds.includes(input.orgId)) ${T3}; if (${flagged}) ${T3}; ${E3}`), "1 checks, 1 queries"],
    };
    for (const [name, [files, want]] of Object.entries(present)) {
      expect.soft(scan(files), name).toBe(0);
      expect.soft(told(files), name).toEqual([want]);
    }
    const absent: Record<string, [Record<string, string>, number]> = {
      "no flag": [gate(deny(`!${MEMBER}`)), 0],
      "a second check needs no exception": [gate(`${P3} if (${flagged}) ${T3}; if (!${MEMBER}) ${T3}; ${E3}`), 0],
      "a second middleware needs no exception": [twoSteps, 0],
      "the row reports": [gate(deny(`${flagged} && input.force`)), 1],
      "the flag alone": [gate(deny(`!${FLAG}`)), 1],
      "no query behind the check": [{ "src/server/trpc.ts": gate(deny(flagged))["src/server/trpc.ts"]! }, 0],
    };
    for (const [name, [files, findings]] of Object.entries(absent)) {
      expect.soft(scan(files), name).toBe(findings);
      expect.soft(told(files), name).toEqual([]);
    }
  });

  it("states the administrator exception in fixed text, with counts and no name from the target (GitLab #2214)", () => {
    const files = gate(deny(`!${MEMBER} && !ctx.session.user.isSuperAdmin`));
    const [row, ...rest] = run(files);
    expect(rest).toEqual([]);
    expect(row).toMatchObject({ id: ADMIN_ROW, severity: "Info", confidence: "N/A", coverageClass: "method-limit", location: "(repo-wide)" });
    expect(row!.title).toBe("1 membership check credited although a platform-administrator flag lets a caller through");
    expect(row!.evidence).toBe("1 membership check was credited although it lets a caller who is not a member through when a platform-administrator flag is set on the signed-in user's own session record. On that basis 1 Prisma query that filters by `id` alone is not reported as a finding. Confirm that the flag marks an administrator of the whole platform and not an administrator of one tenant: this check cannot tell the two apart.");
    for (const name of ["isSuperAdmin", "projectId", "src/", "protectedProjectProcedure"]) expect(JSON.stringify(row)).not.toContain(name);
    // A target the wrapper gate withholds still says it: the withheld count leaves the credited queries out.
    const gated = run({ ...files, "package.json": JSON.stringify({ dependencies: { zenstack: "^2.0.0" } }) });
    expect(gated.map((f) => f.id)).toEqual(["M1-WRAPPER-00", ADMIN_ROW]);
    expect(gated[0]!.evidence).toContain("0 call sites");
  });

  // Langfuse's organization middleware (web/src/server/api/trpc.ts @ 0ca8994) lets a platform
  // administrator through with `&& ctx.session.user.admin !== true`.
  it("sets aside only a boolean administrator flag of the session's own user (GitLab #2214)", () => {
    both({
      "a role name, as often one tenant's administrator": gate(deny(`!${MEMBER} && ctx.session.user.role !== "ADMIN"`)),
      "a flag the request sends": gate(deny(`!${MEMBER} && !input.admin`)),
      "a flag of the session's organization": gate(deny(`!${MEMBER} && !ctx.session.org.admin`)),
      "another flag of the user": gate(deny(`!${MEMBER} && !ctx.session.user.verified`)),
      "the flag the wrong way round": gate(deny(`!${MEMBER} && ctx.session.user.admin`)),
      "the flag alone": gate(deny("ctx.session.user.admin !== true")),
      "the flag and one the request sends": gate(deny(`!${MEMBER} && !ctx.session.user.admin && input.force`)),
    }, {
      "Langfuse's !== true": gate(deny(`!${MEMBER} && ctx.session.user.admin !== true`)),
      "a negated flag, through a const": gate(deny(`!${MEMBER} && !isAdmin`, "const isAdmin = ctx.session.user.isAdmin;")),
      "allowed = member || admin": gate(deny("!allowed", `const { user } = ctx.session; const allowed = ${MEMBER} || user.isSuperAdmin === true;`)),
    });
  });

  it("takes a coerced read's own kind, and never credits a value that cannot say 'no' (GitLab #2214)", () => {
    const FIND = "ctx.prisma.member.findFirst({ where: { projectId: input.projectId, userId: ctx.session.user.id } })";
    const FILTER = "ctx.session.user.projects.filter((p) => p.id === input.projectId)";
    both({
      "the issue's row, !Boolean(indexOf)": gate(deny(`!Boolean(${INDEX})`)),
      "!!indexOf": gate(deny(`!!!${INDEX}`)),
      "Boolean(indexOf) === false": gate(deny(`Boolean(${INDEX}) === false`)),
      "Boolean(indexOf) === -1": gate(deny(`Boolean(${INDEX}) === -1`)),
      "!String(indexOf)": gate(deny(`!String(${INDEX})`)),
      "!String(includes): the text \"false\" is truthy": gate(deny(`!String(${MEMBER})`)),
      "Boolean(includes) that throws for members": gate(deny(`Boolean(${MEMBER})`)),
      "Boolean(includes) === null": gate(deny(`Boolean(${MEMBER}) === null`)),
      "an empty list is truthy": gate(deny(`!${FILTER}`)),
      "a findMany is truthy": gate(deny("!rows", `const rows = await ${FIND.replace("findFirst", "findMany")};`)),
      "a promise is truthy": gate(deny("!m", `const m = ${FIND};`)),
      "includes is never null": gate(deny(`${MEMBER} === null`)),
      "a row is never false": gate(deny("m === false", `const m = await ${FIND};`)),
    }, {
      "!Boolean(includes)": gate(deny(`!Boolean(${MEMBER})`)),
      "!!!includes": gate(deny(`!!!${MEMBER}`)),
      "Boolean(includes) === false": gate(deny(`Boolean(${MEMBER}) === false`)),
      "Boolean(includes) !== true through a const": gate(deny("ok !== true", `const ok = Boolean(${MEMBER});`)),
      "Boolean(indexOf === -1)": gate(deny(`Boolean(${INDEX} === -1)`)),
      "the list's length": gate(deny(`!${FILTER}.length`)),
      "findMany's length": gate(deny("rows.length === 0", `const rows = await ${FIND.replace("findFirst", "findMany")};`)),
      "a promise awaited later": gate(deny("!(await m)", `const m = ${FIND};`)),
      "a row === null": gate(deny("m === null", `const m = await ${FIND};`)),
      "a query builder's row": gate(deny("!m", `const m = await db.selectFrom("member").select("id").where("projectId", "=", input.projectId).where("userId", "=", ctx.session.user.id).executeTakeFirst();`)),
      "a query builder's list, by length": gate(deny("rows.length === 0", `const rows = await db.select().from(member).where(and(eq(member.projectId, input.projectId), eq(member.userId, ctx.session.user.id)));`)),
    });
  });

  const WHERE = "{ where: { userId, projectId } }";
  const CALL = "!(await isMember(ctx.session.user.id, input.projectId))";
  it("credits a helper only when its own body is a membership read of the caller and the key (GitLab #2214)", () => {
    const helper = (body: string, condition = CALL) => gate(deny(condition), body);
    both({
      "the issue's row, an audit write": gate(deny("!(await audit.write({ user: ctx.session.user.id, projectId: input.projectId }))")),
      "a helper nothing defines": gate(deny(CALL)),
      "a method of an object": gate(deny("!(await access.isMember(ctx.session.user.id, input.projectId))")),
      "a write named like a check": helper(`async function isMember(userId, projectId) { return prisma.audit.create({ data: { userId, projectId } }); }`),
      "a helper that ignores the caller": helper(`async function isMember(userId, projectId) { return prisma.project.findFirst({ where: { projectId } }); }`),
      "a helper that ignores the key": helper(`async function isMember(userId, projectId) { return prisma.member.findFirst({ where: { userId } }); }`),
      "a helper that lets some non-members through": helper(`async function isMember(userId, projectId) { if (flags.open) return true; const m = await prisma.member.findFirst(${WHERE}); return !!m; }`),
      "a helper that answers true when the query fails": helper(`async function isMember(userId, projectId) { try { return !!(await prisma.member.findFirst(${WHERE})); } catch { return true; } }`),
      "an inverted helper": helper(`async function isMember(userId, projectId) { return !(await prisma.member.findFirst(${WHERE})); }`),
      "a helper returning an index": helper(`const isMember = (ids, projectId) => ids.indexOf(projectId);`, "!isMember(ctx.session.user.projectIds, input.projectId)"),
      "a helper that is only a second hop": helper(`const inner = async (userId, projectId) => prisma.member.findFirst(${WHERE});\nconst isMember = async (userId, projectId) => inner(userId, projectId);`),
      "a helper not awaited": helper(`async function isMember(userId, projectId) { return !!(await prisma.member.findFirst(${WHERE})); }`, "!isMember(ctx.session.user.id, input.projectId)"),
      "a boolean helper compared with null": helper(`async function isMember(userId, projectId) { return !!(await prisma.member.findFirst(${WHERE})); }`, "(await isMember(ctx.session.user.id, input.projectId)) === null"),
      "the caller handed twice": helper(`const isMember = async (userId, projectId) => prisma.member.findFirst(${WHERE});`, "!(await isMember(ctx.session.user.id, ctx.session.activeProjectId))"),
      "a parameter the helper re-assigns": helper(`async function isMember(userId, projectId) { projectId = current(); return prisma.member.findFirst(${WHERE}); }`),
      "another function of that name inside the middleware": gate(deny(CALL, "const isMember = async (a, b) => true;"), `const isMember = async (userId, projectId) => prisma.member.findFirst(${WHERE});`),
      "a helper && a flag": helper(`const isMember = async (userId, projectId) => prisma.member.findFirst(${WHERE});`, `${CALL} && input.force`),
      "a loop that can answer true": helper(`function isMember(ids, projectId) { for (const id of ids) { return true; } return ids.includes(projectId); }`, "!isMember(ctx.session.user.projectIds, input.projectId)"),
    }, {
      "a query returned": helper(`async function isMember(userId, projectId) { return prisma.member.findFirst(${WHERE}); }`),
      "a query through a const, coerced": helper(`async function isMember(userId, projectId) { const m = await prisma.member.findUnique({ where: { userId_projectId: { userId, projectId } } }); return m !== null; }`),
      "a count": helper(`const isMember = async (userId, projectId) => (await prisma.member.count(${WHERE})) > 0;`),
      "early returns": helper(`async function isMember(userId, projectId) { if (!userId) return false; const m = await prisma.member.findFirst(${WHERE}); if (!m) return false; return true; }`),
      "if (m) return true": helper(`async function isMember(userId, projectId) { const m = await prisma.member.findFirst(${WHERE}); if (m) { return true; } else { return false; } }`),
      "false when the query fails": helper(`async function isMember(userId, projectId) { try { return !!(await prisma.member.findFirst(${WHERE})); } catch { return false; } }`),
      "one object argument": helper(`const isMember = async ({ userId, projectId }) => prisma.member.findFirst(${WHERE});`, "!(await isMember({ userId: ctx.session.user.id, projectId: input.projectId }))"),
      "one object argument read by member": helper(`const isMember = async (args) => prisma.member.findFirst({ where: { userId: args.userId, projectId: args.projectId } });`, "!(await isMember({ userId: ctx.session.user.id, projectId: input.projectId }))"),
      "the session handed whole": helper(`const isMember = (session, projectId) => session.user.projects.some((p) => p.id === projectId);`, "!isMember(ctx.session, input.projectId)"),
      "the arguments the other way round": helper(`const isMember = async (projectId, userId) => prisma.member.findFirst(${WHERE});`, "!(await isMember(input.projectId, ctx.session.user.id))"),
      "through a const, compared with false": gate(deny("ok === false", "const ok = await isMember(ctx.session.user.id, input.projectId);"), `async function isMember(userId, projectId) { return !!(await prisma.member.findFirst(${WHERE})); }`),
      "a row compared with null": helper(`const isMember = async (userId, projectId) => prisma.member.findFirst(${WHERE});`, "(await isMember(ctx.session.user.id, input.projectId)) === null"),
    });
  });

  // Fix round 1 (346-S1-1): an unset flag, a bare return and an optional chain all give undefined.
  it("never takes a value that can be undefined for a strict false or null (GitLab #2214)", () => {
    const FLAG = "ctx.session.user.isAdmin";
    const HELD = "ctx.session.user.projectIds?.includes(input.projectId)";
    const AT = "ctx.session.user.projectIds?.indexOf(input.projectId)";
    const ASK = "await isMember(ctx.session.user.id, input.projectId)";
    const BARE = `async function isMember(userId, projectId) { const m = await prisma.member.findFirst(${WHERE}); if (!m) return; return true; }`;
    const BARE_ROW = BARE.replace("return true", "return m");
    both({
      "flag === false": gate(deny(`!${MEMBER} && ${FLAG} === false`)),
      "flag === false through a const": gate(deny("denied", `const denied = !${MEMBER} && ${FLAG} === false;`)),
      "flag == false": gate(deny("denied", `const denied = !${MEMBER} && ${FLAG} == false;`)),
      "!(flag !== false)": gate(deny(`!${MEMBER} && !(${FLAG} !== false)`)),
      "allowed = member || flag !== false": gate(deny("!allowed", `const allowed = ${MEMBER} || ${FLAG} !== false;`)),
      "a bare return === false": gate(deny(`(${ASK}) === false`), BARE),
      "a bare return === false through a const": gate(deny("denied", `const ok = ${ASK}; const denied = ok === false || input.z;`), BARE),
      "a bare return === null": gate(deny(`(${ASK}) === null`), BARE_ROW),
      "a bare return in a loop === false": gate(deny(`(${ASK}) === false`), `async function isMember(userId, projectId) { for (const k of kinds) { const m = await prisma.member.findFirst(${WHERE}); if (!m) return; } return false; }`),
      "a helper that runs off the end === false": gate(deny(`(${ASK}) === false`), BARE.replace("if (!m) return; return true;", "if (m) return true;")),
      "?.includes === false": gate(deny(`${HELD} === false`)),
      "?.includes === false through a const": gate(deny("denied", `const denied = ${HELD} === false || input.z;`)),
      "?.includes == false": gate(deny(`${HELD} == false`)),
      "?.indexOf === -1": gate(deny(`${AT} === -1`)),
      "?.filter().length === 0": gate(deny("ctx.session.user.projects?.filter((p) => p.id === input.projectId).length === 0")),
      "?.every, true only for a list": gate(deny("ctx.session.user.projects?.every((p) => p.id !== input.projectId)")),
    }, {
      "flag !== true": gate(deny("denied", `const denied = !${MEMBER} && ${FLAG} !== true;`)),
      "flag != true": gate(deny(`!${MEMBER} && ${FLAG} != true`)),
      "!!flag === false": gate(deny(`!${MEMBER} && !!${FLAG} === false`)),
      "a coerced const === false": gate(deny(`!${MEMBER} && isAdmin === false`, `const isAdmin = !!${FLAG};`)),
      "!helper with a bare return": gate(deny(`!(${ASK})`), BARE),
      "a bare return !== true": gate(deny("denied", `const ok = ${ASK}; const denied = ok !== true || input.z;`), BARE),
      "a bare return == null": gate(deny(`(${ASK}) == null`), BARE_ROW),
      "a try/catch that always returns === false": gate(deny(`(${ASK}) === false`), `async function isMember(userId, projectId) { try { return !!(await prisma.member.findFirst(${WHERE})); } catch { return false; } }`),
      "!?.includes": gate(deny(`!${HELD}`)),
      "?.includes !== true": gate(deny("denied", `const denied = ${HELD} !== true || input.z;`)),
      "(?.includes ?? false) === false": gate(deny(`(${HELD} ?? false) === false`)),
      "!(?.indexOf >= 0)": gate(deny(`!(${AT} >= 0)`)),
    });
  });

  // Fix round 1 (346-S1-2): only the middleware's own parameter holds the server's context.
  it("takes no flag or membership list from a ctx the request sends (GitLab #2214)", () => {
    const own = (body: string) => gate(`async (opts) => { ${body} return opts.next(); }`);
    both({
      "a flag under input.ctx": gate(deny(`!${MEMBER} && !input.ctx.user.admin`)),
      "a flag under input.ctx.session, through a const": gate(deny("denied", `const denied = !${MEMBER} && !input.ctx.session.user.admin;`)),
      "a flag under a const from the input": gate(deny(`!${MEMBER} && !body.ctx.user.admin`, "const body = input.body;")),
      "a list under input.ctx": gate(deny("!input.ctx.session.user.projectIds.includes(input.projectId)")),
      "a ctx destructured from the input": gate(`async ({ input, next }) => { const { ctx } = input; if (!${MEMBER}) ${T3}; ${E3}`),
      "a const ctx that is the input's": gate(`async ({ input, next }) => { const ctx = input.ctx; if (!${MEMBER}) ${T3}; ${E3}`),
      "a const ctx parsed from the input": gate(`async ({ input, next }) => { const ctx = schema.parse(input).ctx; if (!${MEMBER}) ${T3}; ${E3}`),
      "the input renamed ctx": gate(`async ({ input: ctx, input, next }) => { if (!${MEMBER}) ${T3}; ${E3}`),
    }, {
      "opts.ctx": own(`if (!opts.ctx.session.user.projectIds.includes(opts.input.projectId) && !opts.ctx.session.user.admin) ${T3};`),
      "a ctx destructured from opts": own(`const { ctx, input } = opts; if (!${MEMBER}) ${T3};`),
      "a const ctx from opts": own(`const ctx = opts.ctx; if (!ctx.session.user.projectIds.includes(opts.input.projectId)) ${T3};`),
      "a const ctx built from opts.ctx": own(`const ctx = { ...opts.ctx, db }; if (!ctx.session.user.projectIds.includes(opts.input.projectId)) ${T3};`),
      "rest.ctx": gate(`async ({ input, next, ...rest }) => { if (!rest.ctx.session.user.projectIds.includes(input.projectId)) ${T3}; ${E3}`),
    });
  });

  // Fix round 2 (346-S2-1): the exception trusts only the middleware's own ctx, whatever another object
  // under that name is taken from. Each route inline, through a const and as member-or-flag.
  it("gives a ctx the request sends or the middleware builds no administrator exception (GitLab #2214)", () => {
    const listed = `!${MEMBER}`;
    const FLAG = "ctx.session.user.isAdmin";
    const routes: Record<string, [string, string]> = {
      "a nested parameter pattern": ["async ({ input: { ctx }, input, next }) => {", ""],
      "a nested parameter pattern, renamed": ["async ({ input: { context: ctx }, input, next }) => {", ""],
      "a nested const pattern": ["async ({ input, next }) => {", "const { body: { ctx } } = input;"],
      "an array const pattern": ["async ({ input, next }) => {", "const [ctx] = input.list;"],
      "a re-assigned parameter": [P3, "ctx = input.ctx;"],
      "a parameter re-assigned by a pattern": [P3, "({ ctx } = input);"],
      "a parameter re-assigned by a loop": [P3, "for (ctx of input.list) break;"],
      "a let that first held opts.ctx": ["async (opts) => { const { input, next } = opts;", "let ctx = opts.ctx; ctx = input.ctx;"],
      "a let given the input's by a pattern": ["async (opts) => { const { input, next } = opts;", "let ctx = opts.ctx; ({ ctx } = input);"],
      "opts.ctx written over": ["async (opts) => { const { input, next } = opts;", "opts.ctx = input.ctx; const ctx = opts.ctx;"],
      "opts[\"ctx\"] written over": ["async (opts) => { const { input, next } = opts;", `opts["ctx"] = input.ctx; const ctx = opts.ctx;`],
      "a request header": ["async ({ input, next }) => {", `const ctx = JSON.parse(headers().get("x-ctx"));`],
      "a parsed raw body": ["async (opts) => { const { input, next } = opts;", "const raw = await opts.req.json(); const ctx = schema.parse(raw);"],
      "a user loaded by an input value": ["async ({ input, next }) => {", "const user = await db.user.findUnique({ where: { email: input.email } }); const ctx = { session: { user } };"],
      "a ctx built from opts.ctx": ["async (opts) => { const { input, next } = opts;", "const ctx = { ...opts.ctx, ...input.extra };"],
      "a ctx of an outer function": ["async ({ input, next }) => {", ""],
      "the whole parameter": ["async (ctx) => { const { input, next } = ctx;", ""],
    };
    const spelled = (head: string, pre: string): Record<string, string> => ({
      inline: `${head} ${pre} if (${listed} && !${FLAG}) ${T3}; ${E3}`,
      "through a const": `${head} ${pre} const denied = ${listed} && !${FLAG}; if (denied) ${T3}; ${E3}`,
      "member-or-flag": `${head} ${pre} const allowed = ${MEMBER} || ${FLAG}; if (!allowed) ${T3}; ${E3}`,
      "a flag const": `${head} ${pre} const { user } = ctx.session; const { isAdmin } = user; if (${listed} && !isAdmin) ${T3}; ${E3}`,
    });
    const rows = (all: Record<string, [string, string]>) => Object.fromEntries(Object.entries(all).flatMap(([name, [head, pre]]) => Object.entries(spelled(head, pre)).map(([how, mw]) => [`${name}, ${how}`, gate(mw)])));
    const reports = {
      ...rows(routes),
      "a user written over by a pattern": gate(deny(`${listed} && !user.isAdmin`, "let { user } = ctx.session; ({ user } = input);")),
      "a flag written over by a pattern": gate(deny(`${listed} && !isAdmin`, "let { isAdmin } = ctx.session.user; ({ isAdmin } = input);")),
      "a ctx declared again in a block": gate(`${P3} { const { body: { ctx } } = input; if (${listed} && !${FLAG}) ${T3}; } ${E3}`),
    };
    // Fix round 3 (346-S3-1): a default, a name of another scope, and a parameter written to.
    const OPTS = "async (opts) => { const { input, next } = opts;";
    const named = (head: string, pre: string, flag: string) => ({
      inline: `${head} ${pre} if (${listed} && !${flag}) ${T3}; ${E3}`,
      "through a const": `${head} ${pre} const denied = ${listed} && !${flag}; if (denied) ${T3}; ${E3}`,
      "member-or-flag": `${head} ${pre} const allowed = ${MEMBER} || ${flag}; if (!allowed) ${T3}; ${E3}`,
    });
    const flags = (all: Record<string, [string, string, string]>) => Object.fromEntries(Object.entries(all).flatMap(([name, [head, pre, flag]]) => Object.entries(named(head, pre, flag)).map(([how, mw]) => [`${name}, ${how}`, gate(mw)])));
    const LATE = "const { ctx } = opts;";
    Object.assign(reports, flags({
      "a flag defaulted from the input": [P3, "const { isAdmin = input.isAdmin } = ctx.session.user;", "isAdmin"],
      "a flag defaulted to true": [P3, "const { isAdmin = true } = ctx.session.user;", "isAdmin"],
      "a renamed flag defaulted from the input": [P3, "const { isAdmin: root = input.isAdmin } = ctx.session.user;", "root"],
      "a user defaulted from the input": [P3, "const { user = input.user } = ctx.session;", "user.isAdmin"],
      "a session defaulted from the input": [P3, "const { session = input.session } = ctx;", "session.user.isAdmin"],
      "a ctx defaulted from the input": ["async (opts) => {", "const { input, next } = opts; const { ctx = opts.input.ctx } = opts;", FLAG],
      "a parameter ctx defaulted": ["async ({ input, next, ctx = input.ctx }) => {", "", FLAG],
      "a flag of the parameter pattern, declared again in a block": ["async ({ ctx, input, input: { isAdmin }, next }) => {", "{ const { isAdmin } = ctx.session.user; log(isAdmin); }", "isAdmin"],
      "a user of the parameter pattern, declared again in a function": ["async ({ ctx, input, input: { user }, next }) => {", "const f = () => { const { user } = ctx.session; return user; };", "user.isAdmin"],
      "a flag declared only in a block": [P3, "{ const { isAdmin } = ctx.session.user; log(isAdmin); }", "isAdmin"],
      "a flag declared only in a function": [P3, "const f = () => { var isAdmin = ctx.session.user.isAdmin; return isAdmin; };", "isAdmin"],
      "a flag declared only in a loop": [P3, "for (const { isAdmin } = ctx.session.user; ; ) break;", "isAdmin"],
      "opts.ctx written through an alias": [OPTS, `const o = opts; o.ctx = input.ctx; ${LATE}`, FLAG],
      "opts.ctx written through an alias of an alias": [OPTS, `const o = opts as any; let p; p = o; p["ctx"] = input.ctx; ${LATE}`, FLAG],
      "opts.ctx written through an object that holds it": [OPTS, `const box = { opts }; box.opts.ctx = input.ctx; ${LATE}`, FLAG],
      "opts.ctx written through a pattern's alias": [OPTS, `const [o] = [opts]; o.ctx = input.ctx; ${LATE}`, FLAG],
      "Object.assign on opts": [OPTS, `Object.assign(opts, input.extra); ${LATE}`, FLAG],
      "Object.assign on an alias, opts.ctx read": [OPTS, "const o = opts; Object.assign(o, { ctx: input.ctx });", "opts.ctx.session.user.isAdmin"],
      "opts re-assigned by an array pattern": [OPTS, `[opts] = [input.opts]; ${LATE}`, FLAG],
      "opts re-assigned by an object pattern": [OPTS, `({ opts } = input); ${LATE}`, FLAG],
    }));
    Object.assign(reports, { "a flag of the parameter pattern, declared again by a later var": gate(`async ({ ctx, input, input: { isAdmin }, next }) => { if (${listed} && !isAdmin) ${T3}; var { isAdmin } = ctx.session.user; ${E3}`) });
    const clears = flags({
      "a flag defaulted to false": [P3, "const { isAdmin = false } = ctx.session.user;", "isAdmin"],
      "a renamed flag defaulted to null": [P3, "const { isAdmin: root = null } = ctx.session.user;", "root"],
      "a user defaulted to undefined": [P3, "const { user = undefined } = ctx.session;", "user.isAdmin"],
      "a flag, user and session with no default": [P3, "const { session } = ctx; const { user } = session; const { isAdmin } = user;", "isAdmin"],
      "an alias of opts only read": [OPTS, `const o = opts; log(o.path); ${LATE}`, FLAG],
      "Object.assign on another object": [OPTS, `Object.assign(log, { path: opts.path }); ${LATE}`, FLAG],
    });
    both(reports, { ...clears, "a flag declared in the block that reads it": gate(`${P3} { const { isAdmin } = ctx.session.user; if (${listed} && !isAdmin) ${T3}; } ${E3}`), ...rows({
      "the parameter's own ctx": [P3, ""],
      "a const of opts.ctx": ["async (opts) => { const { input, next } = opts;", "const ctx = opts.ctx;"],
      "a ctx destructured from opts": ["async (opts) => {", "const { ctx, input, next } = opts;"],
      "a write to another object's ctx": [P3, "log.ctx = input.note; seen[input.projectId] = true;"],
      "a const of rest.ctx": ["async ({ input, next, ...rest }) => {", "const ctx = rest.ctx;"],
    }) });
    for (const [name, files] of Object.entries(reports)) expect.soft(run(files).filter((f) => f.id === ADMIN_ROW), name).toEqual([]);
  });

  // Fix round 1 (346-R1-1): the steps an ORM puts after a lookup, and its other call forms. Each form
  // that clears has a twin beside it that lets a non-member through.
  const IDS = "{ projectId: input.projectId, userId: ctx.session.user.id }";
  const FIND = `ctx.prisma.member.findFirst({ where: ${IDS} })`;
  const ROWS = "db.select().from(member).where(and(eq(member.projectId, input.projectId), eq(member.userId, ctx.session.user.id)))";
  const got = (read: string, condition = "!m") => gate(deny(condition, `const m = await ${read};`));
  it("reads a lookup through a promise step, a transaction and an ORM's other forms (GitLab #2214)", () => {
    const QB = `repo.createQueryBuilder("m").where("m.userId = :userId", { userId: ctx.session.user.id }).andWhere("m.projectId = :projectId", { projectId: input.projectId })`;
    both({
      "a catch that answers true": got(`${FIND}.catch(() => true)`),
      "a catch that answers a row": got(`${FIND}.catch(() => ({ role: "x" }))`),
      "a catch that may answer true": got(`${FIND}.catch((e) => { if (e.code) return true; return null; })`),
      "a catch that answers undefined, === null": got(`${FIND}.catch(() => undefined)`, "m === null"),
      "a then that negates": got(`${FIND}.then((r) => !r)`),
      "a then that ignores the row": got(`${FIND}.then(() => true)`),
      "a then not awaited": gate(deny("!m", `const m = ${FIND}.then(Boolean);`)),
      "a then with two callbacks": got(`${FIND}.then((r) => r, () => true)`),
      "a list through then": got(`${ROWS}.then((r) => r)`),
      "a transaction that answers true": got("ctx.prisma.$transaction(async (tx) => { await tx.member.findFirst({ where: " + IDS + " }); return true; })"),
      "a transaction not awaited": gate(deny("!m", `const m = ctx.prisma.$transaction((tx) => tx.member.findFirst({ where: ${IDS} }));`)),
      "lean on another tenant's row": got("Member.findOne({ projectId: input.projectId }).lean()"),
      "lean with the caller only in an OR": got("Member.findOne({ projectId: input.projectId, $or: [{ userId: ctx.session.user.id }, { open: true }] }).lean()"),
      "catch null on an or()": got("db.query.member.findFirst({ where: or(eq(member.projectId, input.projectId), eq(member.userId, ctx.session.user.id)) }).catch(() => null)"),
      "exec not awaited": gate(deny("!m", `const m = Member.findOne(${IDS}).exec();`)),
      "a Mongoose list": got(`Member.find(${IDS}).lean()`),
      "exists({ where }) === null": got(`repo.exists({ where: ${IDS} })`, "m === null"),
      "the second row": got(ROWS, "!m[1]"),
      "the first row of a count": got(ROWS.replace("select()", "select({ n: count() })"), "!m[0]"),
      "the first row of an or()": got(ROWS.replace("and(", "or("), "!m[0]"),
      "the first row of a ne()": got(ROWS.replace("eq(member.projectId", "ne(member.projectId"), "!m[0]"),
      "the first row of a left join's condition": got("db.select().from(project).leftJoin(member, and(eq(member.projectId, input.projectId), eq(member.userId, ctx.session.user.id)))", "!m[0]"),
      "the first row without the caller": got("db.select().from(member).where(eq(member.projectId, input.projectId)).limit(1)", "!m[0]"),
      "getOne with orWhere": got(`${QB.replace("andWhere", "orWhere")}.getOne()`),
      "getOne with OR in its text": got(`repo.createQueryBuilder("m").where("m.userId = :userId OR m.projectId = :projectId", ${IDS}).getOne()`),
      "getOne with a !=": got(`${QB.replace("m.projectId =", "m.projectId !=")}.getOne()`),
      "getOne whose where is replaced": got(`${QB.replace("andWhere", "where")}.getOne()`),
      "getCount the wrong way round": got(`${QB}.getCount()`, "m > 0"),
      "existsBy with Not()": got("repo.existsBy({ projectId: Not(input.projectId), userId: ctx.session.user.id })"),
      "existsBy a list of alternatives": got("repo.existsBy([{ projectId: input.projectId }, { userId: ctx.session.user.id }])"),
      "an entity-first lookup by the key alone": got("em.findOne(Member, { where: { projectId: input.projectId } })"),
      "an entity-first lookup, overwritten by a spread": got(`em.findOne(Member, { where: { ...${IDS}, ...input.filters } })`),
      "$count of an or()": got("db.$count(member, or(eq(member.projectId, input.projectId), eq(member.userId, ctx.session.user.id)))", "m === 0"),
    }, {
      "catch null": got(`${FIND}.catch(() => null)`),
      "catch null === null": got(`${FIND}.catch(() => null)`, "m === null"),
      "catch, log, null": got(`${FIND}.catch((e) => { console.error(e); return null; })`),
      "catch null, Drizzle's callback filter": got("db.query.member.findFirst({ where: (m, { and, eq }) => and(eq(m.projectId, input.projectId), eq(m.userId, ctx.session.user.id)) }).catch(() => null)"),
      "catch and throw": got(`${FIND}.catch((e) => { throw new Error("db"); })`),
      "then Boolean": got(`${FIND}.then(Boolean)`),
      "then Boolean === false": got(`${FIND}.then(Boolean)`, "m === false"),
      "then a double negation": got(`${FIND}.then((r) => !!r)`),
      "then a negation, thrown on": got(`${FIND}.then((r) => !r)`, "m"),
      "then Boolean, catch false": got(`${FIND}.then(Boolean).catch(() => false)`, "m === false"),
      "a transaction callback": got(`ctx.prisma.$transaction((tx) => tx.member.findFirst({ where: ${IDS} }))`),
      "a transaction callback with a const": got(`ctx.prisma.$transaction(async (tx) => { const row = await tx.member.findFirst({ where: ${IDS} }); return row; })`),
      "Drizzle then the first": got(`${ROWS}.then((r) => r[0])`),
      "Drizzle limit, then the first": got(`${ROWS}.limit(1).then((r) => r[0] ?? null)`),
      "Drizzle then the destructured first": got(`${ROWS}.limit(1).then(([r]) => r)`),
      "Drizzle's first row": gate(deny("!row", `const [row] = await ${ROWS}.limit(1);`)),
      "Drizzle's first row === undefined": got(ROWS, "m[0] === undefined"),
      "Drizzle $count": got("db.$count(member, and(eq(member.projectId, input.projectId), eq(member.userId, ctx.session.user.id)))", "m === 0"),
      "Mongoose lean": got(`Member.findOne(${IDS}).lean()`),
      "Mongoose exec": got(`Member.findOne(${IDS}).lean().exec()`),
      "Mongoose exists === null": got(`Member.exists(${IDS})`, "m === null"),
      "Mongoose exists": got(`Member.exists(${IDS})`),
      "a Mongoose list's length": got(`Member.find(${IDS}).lean()`, "m.length === 0"),
      "TypeORM getOne": got(`${QB}.getOne()`),
      "TypeORM getOne, one text": got(`repo.createQueryBuilder("m").where("m.userId = :userId AND m.projectId = :projectId", ${IDS}).getOne()`),
      "TypeORM getOne, an object": got(`repo.createQueryBuilder("m").where(${IDS}).getOne()`),
      "TypeORM getCount": got(`${QB}.getCount()`, "m === 0"),
      "TypeORM existsBy": got(`repo.existsBy(${IDS})`),
      "TypeORM entity-first findOne": got(`em.findOne(Member, { where: ${IDS} })`),
    });
  });

  // Fix round 1 (346-R1-2): ordinary result shapes of a one-hop helper, each beside a twin that lets a
  // non-member through.
  it("reads a one-hop helper's ordinary result shapes (GitLab #2214)", () => {
    const helper = (body: string, condition = CALL, pre = "") => gate(deny(condition), `${pre}\nasync function isMember(userId, projectId) { ${body} }`);
    const LIST = "const ms = await prisma.member.findMany({ where: { userId } });";
    const ONE = `const m = await prisma.member.findFirst(${WHERE});`;
    const SELECT = "await db.select().from(member).where(and(eq(member.userId, userId), eq(member.projectId, projectId)))";
    const cached = (wrap: string, line: string, body = `prisma.member.findFirst(${WHERE})`) => gate(deny(CALL), `${line}\nconst isMember = ${wrap}(async (userId, projectId) => ${body});`);
    both({
      "findMany of everyone, then some": helper("const ms = await prisma.member.findMany({ take: 9 }); return ms.some((m) => m.projectId === projectId);"),
      "findMany by the caller under not": helper("const ms = await prisma.member.findMany({ where: { userId: { not: userId } } }); return ms.some((m) => m.projectId === projectId);"),
      "findMany by the caller under OR": helper("const ms = await prisma.member.findMany({ where: { OR: [{ userId }, { open: true }] } }); return ms.some((m) => m.projectId === projectId);"),
      "findMany, some of another key": helper(`${LIST} return ms.some((m) => m.active === true);`),
      "findMany, some that differs": helper(`${LIST} return ms.some((m) => m.projectId !== projectId);`),
      "findMany, then a map that holds the key": helper(`${LIST} return ms.map(() => projectId).includes(projectId);`),
      "findMany, the list itself": helper(`${LIST} return ms;`),
      "findMany, catch a full list": helper("const ms = await prisma.member.findMany({ where: { userId } }).catch(() => [{ projectId }]); return ms.some((m) => m.projectId === projectId);"),
      "a ternary the wrong way round": helper(`${ONE} return m ? false : true;`),
      "a ternary that is always true": helper(`${ONE} return m ? true : flags.open;`),
      "?? true": helper(`return (await prisma.member.findFirst(${WHERE})) ?? true;`),
      "a role ?? a default role": helper(`${ONE} return m?.role ?? "guest";`),
      "a second row": helper(`const [, row] = ${SELECT}; return !!row;`),
      "a defaulted first row": helper(`const [row = {}] = ${SELECT}; return row;`),
      "a first row of the caller alone": helper("const [row] = await db.select().from(member).where(eq(member.userId, userId)); return !!row;"),
      "a first row the helper re-assigns": helper(`let [row] = ${SELECT}; row = await seed(); return !!row;`),
      "a count that is not one": helper(`const n = await prisma.member.count(${WHERE}); return n !== 1;`),
      "a count of zero": helper(`const n = await prisma.member.count(${WHERE}); return n === 0;`),
      "catch true": helper(`return prisma.member.findFirst(${WHERE}).catch(() => true);`),
      "then that negates": helper(`return prisma.member.findFirst(${WHERE}).then((m) => !m);`),
      "catch true at the call": helper(`${ONE} return !!m;`, "!(await isMember(ctx.session.user.id, input.projectId).catch(() => true))"),
      "a cache of another package": cached("cache", `import { cache } from "./cache";`),
      "a cached helper that checks nothing": cached("cache", `import { cache } from "react";`, "true"),
    }, {
      "findMany then some": helper(`${LIST} return ms.some((m) => m.projectId === projectId);`),
      "findMany, map, includes": helper(`${LIST} return ms.map((m) => m.projectId).includes(projectId);`),
      "findMany, find": helper(`${LIST} return ms.find((m) => m.projectId === projectId);`),
      "findMany by the key, then some caller": helper("const ms = await prisma.member.findMany({ where: { projectId } }); return ms.some((m) => m.userId === userId);"),
      "findMany, catch []": helper("const ms = await prisma.member.findMany({ where: { userId } }).catch(() => []); return ms.some((m) => m.projectId === projectId);"),
      "Drizzle's list then some": helper("const ms = await db.select().from(member).where(eq(member.userId, userId)); return ms.some((m) => m.projectId === projectId);"),
      "the user's own relation": helper("const user = await prisma.member.findFirst({ where: { userId }, include: { projects: true } }); return user?.projects?.some((p) => p.id === projectId) ?? false;"),
      "a ternary": helper(`${ONE} return m ? true : false;`),
      "a ternary === false": helper(`${ONE} return m ? true : false;`, "(await isMember(ctx.session.user.id, input.projectId)) === false"),
      "a role ?? null": helper(`${ONE} return m?.role ?? null;`),
      "an optional role": helper(`${ONE} return m?.role;`),
      "a lookup ?? null": helper(`return (await prisma.member.findFirst(${WHERE})) ?? null;`),
      "a destructured first row": helper(`const [row] = ${SELECT}.limit(1); return !!row;`),
      "the first element": helper(`const rows = ${SELECT}; return rows[0];`),
      "the first element's role": helper(`const rows = ${SELECT}; return rows[0]?.role ?? null;`),
      "a count of one": helper(`const n = await prisma.member.count(${WHERE}); return n === 1;`),
      "catch null": helper(`return prisma.member.findFirst(${WHERE}).catch(() => null);`),
      "then a double negation": helper(`return prisma.member.findFirst(${WHERE}).then((m) => !!m);`),
      "catch false at the call": helper(`${ONE} return !!m;`, "!(await isMember(ctx.session.user.id, input.projectId).catch(() => false))"),
      "React's cache": cached("cache", `import { cache } from "react";`),
      "React.cache": cached("React.cache", `import * as React from "react";`),
    });
  });

  it("reads a helper through its import, a rename and a barrel, and at the call site's own .use (GitLab #2214)", () => {
    const HELPER = `export async function isMember(userId, projectId) { return prisma.member.findFirst(${WHERE}); }\n`;
    const via = (line: string, more: Record<string, string>) => gate(deny(CALL), line, more);
    const callSite = (body: string) => ({ "src/server/trpc.ts": `${TRPC}export const protectedProjectProcedure = publicProcedure;\n`, "src/server/access.ts": body, "src/server/routers/docs.ts": `import { protectedProjectProcedure } from "../trpc";\nimport { isMember } from "../access";\nexport const r = protectedProjectProcedure.use(${deny(CALL)}).input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n` });
    const OPEN = `export async function isMember(userId, projectId) { return true; }\n`;
    both({
      "an imported helper that checks nothing": via(`import { isMember } from "./access";`, { "src/server/access.ts": OPEN }),
      "a package's helper": via(`import { isMember } from "@acme/access";`, { "src/server/access.ts": HELPER }),
      "a barrel with two of the name": via(`import { isMember } from "./barrel";`, { "src/server/barrel.ts": `export * from "./access";\nexport * from "./open";\n`, "src/server/access.ts": HELPER, "src/server/open.ts": OPEN }),
      "a barrel cycle that never defines it": via(`import { isMember } from "./barrel";`, { "src/server/barrel.ts": `export * from "./other";\n`, "src/server/other.ts": `export * from "./barrel";\n` }),
      "a helper that checks nothing, at the call site": callSite(OPEN),
    }, {
      "an import": via(`import { isMember } from "./access";`, { "src/server/access.ts": HELPER }),
      "a renamed import": via(`import { check as isMember } from "./access";`, { "src/server/access.ts": `${HELPER.replace("export ", "")}export { isMember as check };\n` }),
      "a barrel": via(`import { isMember } from "./barrel";`, { "src/server/barrel.ts": `export * from "./other";\nexport { isMember } from "./access";\n`, "src/server/access.ts": HELPER, "src/server/other.ts": "export const x = 1;\n" }),
      "at the call site": callSite(HELPER),
    });
  });

  // Several procedures in one run, in both orders: the same helper name means another function in
  // another module, and one kept answer must not serve both.
  it("gives each module's helper its own answer, whatever the order (GitLab #2214)", () => {
    const area = (name: string, helper: string): [string, string][] => [
      [`src/${name}/access.ts`, helper],
      [`src/${name}/trpc.ts`, `import { isMember } from "./access";\n${TRPC}const mw = t.middleware(${deny(CALL)});\nexport const protectedProjectProcedure = t.procedure.use(mw);\n`],
      [`src/${name}/docs.ts`, router(`import { protectedProjectProcedure } from "./trpc";`)],
    ];
    const files = [...area("a", `export const isMember = async (userId, projectId) => prisma.member.findFirst(${WHERE});\n`), ...area("b", `export const isMember = async (userId, projectId) => audit(userId, projectId);\n`)];
    for (const order of [files, [...files].reverse()]) expect(run(Object.fromEntries(order)).map((f) => f.location)).toEqual(["src/b/docs.ts:3"]);
  });

  // A const read many times is one shared part, judged once: without that, twelve reads a step over
  // twenty steps do not finish.
  it("judges a chain of repeated consts and a long helper without repeating work (GitLab #2214)", () => {
    const chain = Array.from({ length: 20 }, (_, i) => `const d${i + 1} = ${Array.from({ length: 12 }, () => `d${i}`).join(" || ")};`).join(" ");
    const long = Array.from({ length: 1500 }, (_, i) => `if (await prisma.m${i}.findFirst(${WHERE})) return true;`).join("\n");
    both({ "a flag in every repeated part": gate(deny("d20", `const d0 = !${MEMBER} && input.force; ${chain}`)) }, { "the helper's 1,500 returns": gate(deny(CALL), `async function isMember(userId, projectId) {\n${long}\nreturn false; }`) });
  });

  it("clears Langfuse's shape, and the organization procedure through a function declaration", () => {
    const routerFile = (procedure: string, call: string) => `import { ${procedure} } from "../trpc";\nexport const r = ${procedure}.input(schema).mutation(({ ctx, input }) => ${call});\n`;
    expect(scan({ "src/server/trpc.ts": MEMBER_TRPC, "src/server/routers/p.ts": routerFile("protectedProjectProcedure", "ctx.prisma.project.delete({ where: { id: input.projectId } })") })).toBe(0);
    expect(scan({ "src/server/trpc.ts": MEMBER_TRPC, "src/server/routers/o.ts": routerFile("protectedOrganizationProcedure", "ctx.prisma.organization.delete({ where: { id: input.orgId } })") })).toBe(0);
    // The project middleware does not check an organization key.
    expect(scan({ "src/server/trpc.ts": MEMBER_TRPC.replace("protectedOrganizationProcedure = publicProcedure.use(t.middleware(enforceOrgMember))", "protectedOrganizationProcedure = t.procedure.use(enforceProjectMember)"), "src/server/routers/o.ts": routerFile("protectedOrganizationProcedure", "ctx.prisma.organization.delete({ where: { id: input.orgId } })") })).toBe(1);
  });

  // 257-S1-2: a visited set and a hop bound; no exception escapes the detector.
  it("ends on a cross-file re-export cycle and on a deep alias chain without throwing", () => {
    const cyclic = { "src/server/a.ts": `export { protectedProjectProcedure } from "./b";\n`, "src/server/b.ts": `export { protectedProjectProcedure } from "./a";\n`, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../a";`) };
    expect(unverified(cyclic)).toBe(1);
    const deep = `${TRPC}export const a0 = publicProcedure;\n${Array.from({ length: 1000 }, (_, i) => `export const a${i + 1} = a${i};`).join("\n")}\nexport const protectedProjectProcedure = a1000;\n`;
    expect(unverified({ "src/server/trpc.ts": deep, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) })).toBe(1);
  });

  // 274-S1-1: one resolution walks each (module, name, hops) re-export key once. MEASURED at the fix:
  // k barrels each `export *` from every other cost 120, 306 and 592 steps at k = 3, 5, 7 (about
  // 12 k^2); without the memo, 556, 87,426 and 2,015,584. One file with k `export * from` itself costs
  // 76, 106 and 136 at k = 2, 4, 6; without the memo, 556, 87,426 and 2,015,584.
  it("walks mutual and duplicated `export *` lines in polynomial steps", () => {
    const steps = (files: Record<string, string>) => {
      const counters = { steps: 0, parses: {} as Record<string, number> };
      expect(detectPrismaTenantScopeFindings(Object.entries(files).map(([path, text]) => ({ path, text })), { counters })).toHaveLength(1);
      return counters.steps;
    };
    for (const k of [3, 5, 7]) {
      const barrels = Object.fromEntries(Array.from({ length: k }, (_, i) => [`src/server/b${i}.ts`, Array.from({ length: k }, (_, j) => j).filter((j) => j !== i).map((j) => `export * from "./b${j}";`).join("\n")]));
      expect(steps({ "src/server/trpc.ts": TRPC, ...barrels, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../b0";`) }), `k = ${k} barrels`).toBeLessThanOrEqual(25 * k * k);
    }
    for (const k of [2, 4, 6]) {
      const self = `${TRPC.replace("export const publicProcedure", "const publicProcedure")}${Array.from({ length: k }, () => `export * from "./trpc";`).join("\n")}\n`;
      expect(steps({ "src/server/trpc.ts": self, "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../trpc";`) }), `k = ${k} lines`).toBeLessThanOrEqual(100 + 20 * k);
    }
  });

  // GitLab #2062: each router file used to walk the whole re-export graph behind its import again.
  // MEASURED at the change: 100 routers over 80 barrels that each `export *` from every other cost
  // 86,760 steps with the walk shared and 4,466,520 without (the figure the issue quotes from the defect review).
  it("shares the walk behind an import across router files, so 100 routers over 80 barrels stay under a fixed step count", () => {
    const k = 80;
    const barrels = Object.fromEntries(Array.from({ length: k }, (_, i) => [`src/server/b${i}.ts`, Array.from({ length: k }, (_, j) => j).filter((j) => j !== i).map((j) => `export * from "./b${j}";`).join("\n")]));
    const routers = Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`src/server/routers/r${i}.ts`, router(`import { protectedProjectProcedure } from "../b0";`)]));
    const counters = { steps: 0, parses: {} as Record<string, number> };
    const files = { "src/server/trpc.ts": TRPC, ...barrels, ...routers };
    expect(detectPrismaTenantScopeFindings(Object.entries(files).map(([path, text]) => ({ path, text })), { counters })).toHaveLength(100);
    expect(counters.steps).toBeLessThanOrEqual(100_000);
  });

  // The shared walk is keyed by the module imported from, the name and the hops already spent. Two
  // routers import the same name from different modules (one a bare alias, one behind middleware),
  // and two reach the same module with different hops left: five re-export hops to the bare alias are
  // within MAX_ALIAS_HOPS from a direct import and past it behind a two-step local alias chain.
  // Every router gets the answer it gets alone, in either order.
  it("gives every router the answer it gets alone, whatever the order and whoever shares the walk", () => {
    const chain = Object.fromEntries(Array.from({ length: 4 }, (_, i) => [`src/server/c${i}.ts`, `export { protectedProjectProcedure } from "./c${i + 1}";\n`]));
    const shared = {
      "src/server/trpc.ts": `${TRPC}export const guardedProcedure = t.procedure.use(isMember);\n`,
      "src/server/bare.ts": `export { publicProcedure as protectedProjectProcedure } from "./trpc";\n`,
      "src/server/guarded.ts": `export { guardedProcedure as protectedProjectProcedure } from "./trpc";\n`,
      ...chain,
      "src/server/c4.ts": `export { protectedProjectProcedure } from "./bare";\n`,
    };
    const routers: Record<string, string> = {
      "src/server/routers/a-bare.ts": router(`import { protectedProjectProcedure } from "../bare";`),
      "src/server/routers/b-guarded.ts": router(`import { protectedProjectProcedure } from "../guarded";`),
      "src/server/routers/c-near.ts": router(`import { protectedProjectProcedure } from "../c0";`),
      "src/server/routers/d-far.ts": router(`import { protectedProjectProcedure as p0 } from "../c0";`, "const p1 = p0;\nconst protectedProjectProcedure = p1;"),
    };
    const reported = (names: string[]) => new Set(detectPrismaTenantScopeFindings([...Object.entries(shared), ...names.map((n) => [n, routers[n]!] as const)].map(([path, text]) => ({ path, text }))).filter((f) => f.evidence.includes(BARE)).map((f) => f.location.split(":")[0]));
    const alone = Object.keys(routers).filter((n) => reported([n]).has(n));
    expect(alone).toEqual(["src/server/routers/a-bare.ts", "src/server/routers/c-near.ts"]);
    for (const order of [Object.keys(routers), Object.keys(routers).reverse()]) expect([...reported(order)].sort()).toEqual(alone);
  });

  // A key met again answers as walking it again would: every name it reaches was entered the first
  // time, so each is "unknown". Here x.ts's procedure aliases an undeclared name ("not-found" the
  // first time); met again through b.ts it is "unknown", so m0.ts's `export *` lines find two
  // answers and the row keeps main's clearing. A memo that handed back the first answer would find
  // only t2.ts's and report. Through one branch only, the row reports.
  it("answers a re-export met again the way walking it again would", () => {
    const files = (lines: string) => ({
      "src/server/trpc.ts": TRPC,
      "src/server/m0.ts": lines,
      "src/server/a.ts": `export * from "./x";\n`,
      "src/server/b.ts": `export * from "./x";\n`,
      "src/server/x.ts": `export const protectedProjectProcedure = undeclaredThing;\n`,
      "src/server/t2.ts": `export { publicProcedure as protectedProjectProcedure } from "./trpc";\n`,
      "src/server/routers/docs.ts": router(`import { protectedProjectProcedure } from "../m0";`),
    });
    expect(bare(files(`export * from "./a";\nexport * from "./b";\nexport * from "./t2";\n`))).toBe(0);
    expect(unverified(files(`export * from "./a";\nexport * from "./b";\nexport * from "./t2";\n`))).toBe(1);
    expect(bare(files(`export * from "./a";\nexport * from "./t2";\n`))).toBe(1);
  });

  // 257-S2-2 / 257-S1-3: every file is parsed at most once per run, through the shared parse cache,
  // including a definition that lives in a file the detector does not report on.
  it("parses each file at most once per run, through the shared parse cache", () => {
    const files = [
      { path: "src/server/trpc.ts", text: TRPC },
      { path: "src/server/procedures.ts", text: `export { publicProcedure as protectedProjectProcedure } from "./trpc";\n` },
      { path: "src/server/routers/docs.ts", text: router(`import { protectedProjectProcedure } from "../procedures";`) },
      { path: "src/server/routers/more.ts", text: router(`import { protectedProjectProcedure } from "../procedures";`) },
      ...Array.from({ length: 20 }, (_, i) => ({ path: `src/lib/where${i}.ts`, text: `export const where${i} = (orgId) => ({ orgId });\n` })),
      { path: "scripts/def.ts", text: `export { publicProcedure as protectedProjectProcedure } from "../src/server/trpc";\n` },
      { path: "src/server/routers/via-script.ts", text: router(`import { protectedProjectProcedure } from "../../../scripts/def";`) },
    ];
    const seen = new Map<string, number>();
    const counters = { steps: 0, parses: {} as Record<string, number> };
    const out = withSourceParseCache({ parse: (path, text) => { seen.set(path, (seen.get(path) ?? 0) + 1); return parseFresh(path, text); } }, () => detectPrismaTenantScopeFindings(files, { counters }));
    expect(out.map((f) => f.location)).toEqual(["src/server/routers/docs.ts:3", "src/server/routers/more.ts:3", "src/server/routers/via-script.ts:3"]);
    expect([...seen.values()].every((n) => n === 1)).toBe(true);
    expect(seen).toEqual(new Map(Object.entries(counters.parses)));
    expect(seen.get("scripts/def.ts")).toBe(1);
  });
});
