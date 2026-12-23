import type { Finding } from "../findings.js";
import { ORM_LABELS, type ScannedSupabaseSign, type TargetOrm } from "./framework-detect.js";

const NONE_FOUND = "No supabase folder or package declaration was found in the manifests read.";
const SIGNS_SHOWN = 5;
const DRIZZLE_IMPACT = "Mechanical tenant-scope coverage for this target is PARTIAL, not clean: the Drizzle query-builder chain is analysed, but the relational-query API (db.query.<table>.findFirst/findMany) and any raw-SQL escape hatch are NOT — a missing tenant predicate in those shapes would not be flagged. Coverage is therefore INCOMPLETE; recorded so the absence of further findings reads as \"partially assessed\" rather than \"assessed and clean\".";
const DRIZZLE_FIX = "Review tenant scoping in the relational-query API and any raw-SQL access by hand (or with the paid LLM semantic pass, which is not ORM-shape-bound): every read and write must filter on the tenant/owner column, not on the primary key alone.";
const unsupportedTitle = (label: string): string => `Tenant-scope checks not assessed — ${label} data layer`;
const unsupportedImpact = (label: string): string => `Mechanical tenant-scope coverage for this target is INCOMPLETE, not clean: a missing tenant predicate in a ${label} query would not be flagged by this tier. Recorded so the absence of M1 tenant-scope findings reads as "not assessed here" rather than "assessed and clean".`;
const unsupportedFix = (label: string): string => `Review tenant scoping in the ${label} data-access layer by hand (or with the paid LLM semantic pass, which is not ORM-shape-bound): every read and write must filter on the tenant/owner column, not on the primary key alone.`;

function prismaArchitectureNote(): Finding {
  return {
    id: "M1-ARCH-PRISMA", title: "DB-level RLS checks not applicable — Prisma/Postgres architecture", severity: "Info", confidence: "N/A", category: "Multi-tenant isolation", taxonomy: "Architecture — Prisma/Postgres (no DB-level RLS)", location: "(repo-wide)", status: "Open",
    evidence: `Target detected as a Prisma/Postgres app (schema.prisma / @prisma/client). ${NONE_FOUND} Supabase's Postgres RLS lives in supabase/migrations and is enforced by the database; a Prisma app has none of that surface, so the migration-RLS, PostgREST-exposure, and edge-config detectors have nothing to analyze.`,
    impact: "Not a defect. Tenant isolation in a Prisma app is entirely app-layer — enforced in query code, not by the database — so it is assessed by the app-layer M1 detectors (pg-idor, bola-owner, pg-response-exposure, service-role-literal) and the LLM semantic pass, not by the RLS detectors. This row records that the DB-level RLS tier is N/A by architecture rather than leaving its absence unstated.",
    fix: "None required. Confirm every query is tenant-scoped in application code (the app-layer M1 detectors cover this).", value: 1, ease: 5, safety: 5, mechanical: true,
  };
}

function drizzleArchitectureNote(): Finding {
  return {
    id: "M1-ARCH-DRIZZLE", title: "DB-level RLS checks not applicable — Drizzle/Postgres architecture; tenant-scope partially assessed", severity: "Info", confidence: "N/A", category: "Multi-tenant isolation", taxonomy: "Architecture — Drizzle (no DB-level RLS; builder-chain tenant-scope detector runs)", location: "(repo-wide)", status: "Open",
    evidence: `Target's data layer detected as Drizzle. ${NONE_FOUND} There is no DB-level RLS surface (the migration-RLS, PostgREST-exposure and edge-config detectors read supabase/migrations, supabase/config.toml and supabase/functions, none of which exist here). The Drizzle tenant-scope detector (#901, drizzle-tenant-scope) DID run: it flags a db.select()/update()/delete() chain whose .where(...) filters by the primary key alone (eq(table.id, …)) with no tenant/owner column.`,
    impact: DRIZZLE_IMPACT,
    fix: DRIZZLE_FIX, value: 1, ease: 5, safety: 5, mechanical: true,
  };
}

function coveredShape(orm: Exclude<TargetOrm, "unknown" | "supabase" | "prisma" | "drizzle">): string {
  return orm === "raw-sql"
    ? "The Express+`pg` app-layer detectors (pg-idor, pg-response-exposure) DID run and cover handlers written in that shape; queries issued from any other shape — a different HTTP framework, a hand-rolled query module — are matched by none of them."
    : `No detector matches ${ORM_LABELS[orm]} query shapes: the app-layer M1 detectors that ran cover Express+\`pg\` call sites, Supabase service-role clients, the Prisma idiom (#760), and the Drizzle builder chain (#901) only.`;
}

function unsupportedDataLayerNote(orm: Exclude<TargetOrm, "unknown" | "supabase" | "prisma" | "drizzle">): Finding {
  const label = ORM_LABELS[orm];
  return {
    id: `M1-ARCH-${orm.toUpperCase()}`, title: unsupportedTitle(label), severity: "Info", confidence: "N/A", category: "Multi-tenant isolation", taxonomy: `Architecture — ${label} (no DB-level RLS, no tenant-scope detector)`, location: "(repo-wide)", status: "Open",
    evidence: `Target's data layer detected as ${label}. ${NONE_FOUND} There is no DB-level RLS surface to analyse (the migration-RLS, PostgREST-exposure and edge-config detectors read supabase/migrations, supabase/config.toml and supabase/functions, none of which exist here), so tenant isolation is enforced entirely in application query code. ${coveredShape(orm)}`,
    impact: unsupportedImpact(label),
    fix: unsupportedFix(label), value: 1, ease: 5, safety: 5, mechanical: true,
  };
}

function listed(items: string[]): string {
  return items.slice(0, SIGNS_SHOWN).join("; ") + (items.length > SIGNS_SHOWN ? `; and ${items.length - SIGNS_SHOWN} more` : "");
}

const SOURCE_READ = "JavaScript and TypeScript files included in this scan go to the same source-code checks as the rest of the tree.";

// GitLab#3276: the data layer is read from the root, so a Supabase project elsewhere in the tree leaves the database
// checks switched off (mechanical-configuration-registry.ts `supabaseSurface`). Say that, never that there is none. A
// layer other than Prisma keeps its own impact and fix: its tenant-scope limit holds with or without the Supabase one.
// Nothing is read back off the other rows here: the source-text discovery check (GitLab #1959) follows property names.
function supabaseSignsNote(orm: Exclude<TargetOrm, "unknown" | "supabase">, signs: readonly ScannedSupabaseSign[]): Finding {
  const label = ORM_LABELS[orm];
  const tenantScope = orm === "prisma"
    ? "The Prisma app-layer checks of source code are separate and are not affected."
    : orm === "drizzle"
      ? "For Drizzle queries, the builder-chain tenant-scope detector (drizzle-tenant-scope) DID run; the relational-query API (db.query.<table>) and raw SQL were not assessed by it."
      : coveredShape(orm);
  const unread = signs.filter((sign) => !sign.signOpened).map((sign) => sign.signPhrase);
  const read = unread.length === 0
    ? `Read: its ${SOURCE_READ}`
    : `Not opened by this scan: ${listed(unread)}. No check here read what that sentence lists.${unread.length < signs.length ? ` Read: for the other signs, ${SOURCE_READ}` : ""}`;
  const impact = "Row-level security, policies and database settings of any Supabase project in this tree were not assessed from its committed files. No finding about them is not a clean result.";
  const fix = "Run the audit on the folder that holds the Supabase project for the checks of its committed files, and run the connected Supabase pass against its database.";
  const title = orm === "prisma"
    ? `Supabase database checks not run — the data layer at the audited root reads as ${label}`
    : orm === "drizzle"
      ? "Drizzle data layer: tenant-scope partially assessed; Supabase database checks not run"
      : `${unsupportedTitle(label)}; Supabase database checks not run`;
  const ownImpact = orm === "prisma" ? "" : `${orm === "drizzle" ? DRIZZLE_IMPACT : unsupportedImpact(label)} `;
  const ownFix = orm === "prisma" ? "" : `${orm === "drizzle" ? DRIZZLE_FIX : unsupportedFix(label)} `;
  return {
    id: `M1-ARCH-${orm.toUpperCase()}`, severity: "Info", confidence: "N/A", category: "Multi-tenant isolation", location: "(repo-wide)", status: "Open", value: 1, ease: 5, safety: 5, mechanical: true,
    title,
    taxonomy: `Architecture — ${label} at the root (Supabase database checks not run)`,
    evidence: `The data layer is read from the audited root, which reads as ${label}. A Supabase project may also sit in this tree: ${listed(signs.map((sign) => sign.signPhrase))}. Not read for it: the checks of committed Supabase files (migration row-level security and policies, SECURITY DEFINER functions, dynamic SQL, storage buckets, auth settings in config.toml, Edge Function JWT settings) did not run on this target, so its migrations, schema files and config.toml were not judged by those checks. ${read} ${tenantScope}`,
    impact: `${ownImpact}${impact}`,
    fix: `${ownFix}${fix}`,
  };
}

export function architectureFindings(orm: TargetOrm, signs: readonly ScannedSupabaseSign[] = []): Finding[] {
  if (orm === "supabase" || orm === "unknown") return [];
  if (signs.length) return [supabaseSignsNote(orm, signs)];
  return [orm === "prisma" ? prismaArchitectureNote() : orm === "drizzle" ? drizzleArchitectureNote() : unsupportedDataLayerNote(orm)];
}
