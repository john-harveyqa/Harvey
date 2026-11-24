// Batch B19 (#760, part of #756) — the Prisma-idiom of the cross-tenant BOLA class graduates into
// the scored M1 recall corpus, mirroring #433 (bola-owner) and #681/#684 (job-tenant-scope). The
// detector (src/scan/prisma-tenant-scope.ts, registered as scanPrismaTenantScope in
// runMechanicalScan) flags a `prisma.<model>.<verb>({ where: { id } })` read/write filtered by
// primary key alone with no tenant/owner column — the isolation gate a Prisma app has instead of
// RLS. Stays REVIEW tier: the AST proves the where clause carries no tenant column, not that an
// ownership check in a wrapper it can't see is absent. The negative scopes each query to
// organizationId and must clear. See #760, GROUND-TRUTH.md §B19.

import type { CorpusEntry } from "./types.js";

export const b19PrismaTenantScopeEntries: CorpusEntry[] = [
  {
    id: "P-PRISMA-TENANT-SCOPE",
    kind: "positive",
    cls: "Prisma query filtered by primary key with no tenant scope (cross-tenant BOLA/IDOR)",
    location: "src/db/task-repo.ts",
    match: ["prisma-tenant-scope"],
    expectedTier: "review",
    note: "#760: src/db/task-repo.ts calls prisma.task.findUnique/update/delete({ where: { id } }) — filtered by primary key alone. A Prisma app has no database-level tenant enforcement (no RLS), so this where clause is the only isolation gate; filtered by id alone, any authenticated caller who substitutes another tenant's task id reads or mutates that tenant's row — the shape that made proposit Critical. scanPrismaTenantScope (src/scan/prisma-tenant-scope.ts) proves the prisma.<model>.<verb> shape, an `id` filter, and NO tenant/owner column anywhere in the where → review. Discriminator: the MISSING tenant column, not the query's presence. Stays review: the AST can't see an ownership check in a wrapper. The negative adds organizationId and clears.",
  },
  {
    id: "N-PRISMA-TENANT-SCOPED",
    kind: "negative",
    cls: "same Prisma reads/writes, each scoped to the caller's organizationId in the where",
    location: "src/db/task-repo-safe.ts",
    match: ["prisma-tenant-scope"],
    note: "#760: src/db/task-repo-safe.ts runs the same reads/writes but with { where: { id, organizationId } } (findFirst/updateMany/deleteMany for the non-unique tenant predicate) — the tenant column confines the row to the caller's tenant, so hasTenantScopeKey() is satisfied and no finding fires. Cleared. Recorded to complete the corpus pair.",
  },
  {
    id: "N-PRISMA-PROJECT-SCOPED",
    kind: "negative",
    cls: "Prisma reads/writes scoped to the caller's project (projectId / project_id) in the where",
    location: "src/db/project-scoped-repo.ts",
    match: ["prisma-tenant-scope"],
    note: "GitLab #1714: Langfuse, Sentry and PostHog key tenant rows by project. src/db/project-scoped-repo.ts filters each query by { id, projectId } (and { id, project_id }), the dominant shape in GitLab #1714's Langfuse @ 0ca8994 evidence. TENANT_SCOPE_COLUMN (src/scan/scope-vocabulary.ts) admits `project`, so hasTenantScopeKey() is satisfied and no finding fires. With `project` removed from the vocabulary this row reports a false positive.",
  },
  {
    id: "N-PRISMA-SESSION-SELF",
    kind: "negative",
    cls: "the signed-in user's own user row, selected by the id on their session",
    location: "src/db/session-user-repo.ts",
    match: ["prisma-tenant-scope"],
    note: "GitLab #1714: prisma.user.findUnique({ where: { id: ctx.session.user.id } }) and an update through `const userId = ctx.session.user.id` (Langfuse userAccount.ts / organizationRouter.ts shape). A user row selected by the caller's own session id is the caller's own row; sessionDerived() in src/scan/prisma-tenant-scope.ts clears it on the user model only.",
  },
  {
    id: "N-PRISMA-OWNER-CHECKED",
    kind: "negative",
    cls: "findUnique by id followed by a rejected mismatch of the fetched row's project",
    location: "src/db/owner-checked-repo.ts",
    match: ["prisma-tenant-scope"],
    note: "GitLab #1714: `const existing = await prisma.pricingModel.findUnique({ where: { id } }); if (existing && existing.projectId !== projectId) throw ...` (Langfuse models.ts:281 and publicApiModelService.ts:276). The post-fetch comparison is the ownership check the finding's own fix text names; ownerCheckedAfterFetch() clears a read whose next three statements hold it with a throw or return.",
  },
  {
    id: "N-PRISMA-TENANT-ROW",
    kind: "negative",
    cls: "the tenant row itself selected by its own key, where the key is proven to be the caller's",
    location: "src/db/tenant-row-repo.ts",
    match: ["prisma-tenant-scope"],
    note: "GitLab #1714 (fix round): prisma.project.findUnique({ where: { id: input.projectId } }) inside a protectedProjectProcedure resolver, and prisma.organization.update({ where: { id: ctx.session.orgId } }). tenantRowByOwnKey() in src/scan/prisma-tenant-scope.ts clears an own-key tenant-row lookup only when the key is session-derived or the input of a procedure that gates that entity's membership (the Langfuse tRPC shape). GitLab #1845: the procedure is defined in the file over a middleware that finds the projectId among the session's projects and throws when it is absent; the procedure used to be an ambient `declare`, which cleared by its name alone and now reports. Twin of P-PRISMA-TENANT-ROW-REQUEST and P-PRISMA-TENANT-ROW-UNVERIFIED-PROCEDURE.",
  },
  {
    id: "P-PRISMA-TENANT-ROW-UNVERIFIED-PROCEDURE",
    kind: "positive",
    cls: "the tenant row selected by the input key of a procedure named like a membership gate whose middleware checks no membership",
    location: "src/db/tenant-row-unverified-procedure.ts",
    match: ["membership check not verified"],
    expectedTier: "review",
    note: "GitLab #1845: `protectedProjectProcedure = t.procedure.use(isAuthed)`, where isAuthed only throws when there is no session, then prisma.project.findUnique({ where: { id: input.projectId } }). Any signed-in caller reads any project's row. main cleared it by the procedure's name; the procedure is now followed to its middleware, which compares no projectId with the caller, so the row reports with the reason 'Cleared by procedure name only; membership check not verified'. Twin of N-PRISMA-TENANT-ROW.",
  },
  {
    id: "P-PRISMA-TENANT-ROW-REQUEST",
    kind: "positive",
    cls: "the tenant row selected by its own key taken from the request (cross-tenant IDOR)",
    location: "src/db/tenant-row-request.ts",
    match: ["prisma-tenant-scope"],
    expectedTier: "review",
    note: "GitLab #1714 fix round: prisma.organization.findUnique({ where: { id: req.query.orgId } }) reads whichever organization the caller names. The first #1714 version cleared every own-key tenant-row lookup whatever the key's source and went silent here (measured by the verifier: 1 finding on main, 0 at b0202182). It must report at review tier.",
  },
  {
    id: "P-PRISMA-OWNER-CHECK-REQUEST",
    kind: "positive",
    cls: "a post-fetch owner check whose compared value the request supplies (cross-tenant IDOR)",
    location: "src/db/owner-checked-request.ts",
    match: ["prisma-tenant-scope"],
    expectedTier: "review",
    note: "GitLab #2005 (row O-29 of the GitLab #2002 test table): prisma.doc.findUnique({ where: { id: req.query.id } }) followed by `if (row.orgId !== req.query.orgId) throw`. ownerCheckedAfterFetch() accepted any non-literal compared value, so it cleared this read although the caller chooses both the row and the organization it is compared with (MEASURED 2026-11-19 at 9d2ab06a3: 0 findings on this file). A compared value that is request data inside the handler, as src/scan/request-taint.ts recognises it, no longer clears. Twin of N-PRISMA-OWNER-CHECKED (owner-checked-repo.ts), whose compared value is a function parameter and stays clear.",
  },
];
