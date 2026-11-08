// The tenant/owner NAME vocabularies the M1-side detectors use, moved here unchanged (#1444) so the
// M4 diverged-clone pass (src/diverged-clones.ts) can ask "does this name scope a row?" without
// importing either detector. This module imports nothing: src/scan/external-corpus.ts reaches it
// through src/diverged-clones.ts, and the environment census interprets that import graph.

// #399: the tenant-key admission of the diverged-clone pass (touchesTenantSupabasePath,
// src/quality-scan.ts). Unanchored, so it also finds a key inside a longer string.
export const TENANT_KEY_RE = /\b(tenant_id|tenantId|organisation_id|organizationId|organization_id|org_id|orgId|workspace_id|workspaceId)\b/;

// #221/#465/#433: a column naming a row's owner or container, for the client-supplied-owner-id
// class (src/detectors/owner-id.ts and the detectors that import it from there).
export const OWNERSHIP_COLUMN = /^(user|owner|tenant|account|org|organisation|organization|customer|workspace|member|profile|created_by|author)(_id)?$/i;
