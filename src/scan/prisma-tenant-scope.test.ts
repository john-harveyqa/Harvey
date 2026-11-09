import { describe, expect, it } from "vitest";
import { detectPrismaTenantScopeFindings } from "./prisma-tenant-scope.js";

// Each negative differs from the positive by exactly one gate, so a single-gate regression fails a
// specific test rather than only the whole-target calibration count.

const positive = `import { prisma } from "./client";
export async function deleteTask(id: string) {
  return prisma.task.delete({ where: { id } });
}
`;

const file = (text: string, path = "src/db/task-repo.ts") => [{ path, text }];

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
      for (const text of [
        gated("protectedProjectProcedure", "ctx.prisma.project.findUnique({ where: { id: input.projectId } })"),
        gated("protectedOrganizationProcedure", "ctx.prisma.organization.update({ where: { id: input.orgId }, data: {} })"),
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
