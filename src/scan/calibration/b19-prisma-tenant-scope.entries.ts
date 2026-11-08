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
    cls: "the tenant row itself (project, organization) selected by its own tenant key",
    location: "src/db/tenant-row-repo.ts",
    match: ["prisma-tenant-scope"],
    note: "GitLab #1714: prisma.project.findUnique({ where: { id: projectId } }) and prisma.organization.update({ where: { id: input.orgId } }). The tenant row selected by its own key is as scoped as { id, projectId }; tenantRowByOwnKey() in src/scan/prisma-tenant-scope.ts clears it only when the key names the model's own tenant entity. It cleared 26 of the 41 reachable Langfuse @ 0ca8994 rows left after the column, own-row and owner-check rules (MEASURED 2026-11-08).",
  },
];
