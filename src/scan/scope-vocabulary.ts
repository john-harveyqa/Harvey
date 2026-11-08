// The tenant/owner NAME vocabularies the M1-side detectors use, moved here unchanged (#1444) so the
// M4 diverged-clone pass (src/diverged-clones.ts) can ask "does this name scope a row?" without
// importing either detector. This module imports nothing: src/scan/external-corpus.ts reaches it
// through src/diverged-clones.ts, and the environment census interprets that import graph.

// #399: the tenant-key admission of the diverged-clone pass (touchesTenantSupabasePath,
// src/quality-scan.ts). Unanchored, so it also finds a key inside a longer string.
export const TENANT_KEY_RE = /\b(tenant_id|tenantId|organisation_id|organizationId|organization_id|org_id|orgId|workspace_id|workspaceId)\b/;

// A tenant/owner scoping column, in Prisma's idiom (src/scan/prisma-tenant-scope.ts, which
// re-exports it to the Drizzle and client-supplied-tenant detectors). The shared OWNERSHIP_COLUMN
// (owner-id.ts) only admits snake_case/`_id`, but Prisma schemas are overwhelmingly camelCase
// (`organizationId`, `tenantId`, `teamId`, `userId`) and Prisma also scopes through named RELATIONS
// (`where: { id, organization: { members: { some: { userId } } } }`), so this admits camelCase,
// `Id`/`_id` suffixes, and bare relation names, and adds `team`/`company` which the SaaS idiom uses.
export const TENANT_SCOPE_COLUMN =
  /^(user|owner|tenant|account|org|organisation|organization|customer|workspace|member|profile|team|company|createdby|created_by|author)(id|_id)?$/i;
