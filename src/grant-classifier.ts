// M1 DETECT DEEPER — RLS-no-policy grant classifier (briefs/scan-extras.txt).
// Turns "RLS enabled, zero policies, confirm intent" into a verdict per table by
// cross-referencing the client roles' effective privileges and RLS-relevant role
// attributes against whether client code (vs. only service-role) reads the table.
// Pure transform: src/cli/detect-deeper.ts does the live catalog query.

import type { Finding } from "./findings.js";

export type Verdict = "ok" | "flag" | "ambiguous";

export interface GrantRow {
  grantee: string;
  privilege: string;
}

// Whether RLS actually binds a client role is a property of the ROLE and the TABLE, not of the
// grant (#1308): a superuser, a BYPASSRLS role, or the table's owner (unless FORCE ROW LEVEL
// SECURITY) reads every row whatever the policies say. Without these facts "no policy = deny-all"
// is an assumption, so the classifier refuses to assert either deny-by-default or exposure.
export interface RoleAuthority {
  role: string;
  superuser: boolean;
  bypassRls: boolean;
  /** pg_has_role(role, table owner, 'USAGE') — the role is, or inherits, the owner. */
  ownerAccess: boolean;
}

export interface NoPolicyTable {
  schema: string;
  table: string;
  grants: GrantRow[];
  /** Does the client's own (non-service-role) code query this table? Caller-supplied
   *  from a static grep of the client repo — DB introspection alone can't tell. */
  queriedByClientCode: boolean;
  /** relforcerowsecurity. Required, with `authority`, before deny-by-default is asserted. */
  forced?: boolean;
  /** Effective RLS-relevant attributes of the client roles holding a grant. */
  authority?: RoleAuthority[];
}

export interface TableVerdict {
  table: string;
  verdict: Verdict;
  reason: string;
  clientSelectGrant: boolean;
  /** A client role holding SELECT is not bound by RLS on this table: every row is readable. */
  rlsBypassed: boolean;
  queriedByClientCode: boolean;
  /** Over-broad TRUNCATE/REFERENCES grants to anon/authenticated — bonus check, independent of the main verdict. */
  overBroadGrants: string[];
}

const CLIENT_ROLES = new Set(["anon", "authenticated"]);
const OVERBROAD_PRIVILEGES = new Set(["TRUNCATE", "REFERENCES"]);

function qualifiedName(t: Pick<NoPolicyTable, "schema" | "table">): string {
  return `${t.schema}.${t.table}`;
}

function clientSelectRoles(grants: GrantRow[]): string[] {
  return [...new Set(grants.filter((g) => CLIENT_ROLES.has(g.grantee) && g.privilege === "SELECT").map((g) => g.grantee))].sort();
}

function findOverBroadGrants(grants: GrantRow[]): string[] {
  return grants
    .filter((g) => CLIENT_ROLES.has(g.grantee) && OVERBROAD_PRIVILEGES.has(g.privilege))
    .map((g) => `${g.grantee}: ${g.privilege}`);
}

function bypassReason(a: RoleAuthority, forced: boolean): string | undefined {
  if (a.superuser) return "is a superuser";
  if (a.bypassRls) return "has BYPASSRLS";
  if (a.ownerAccess && !forced) return "owns the table (or inherits its owner) and FORCE ROW LEVEL SECURITY is off";
  return undefined;
}

export function classifyNoPolicyTable(t: NoPolicyTable): TableVerdict {
  const table = qualifiedName(t);
  const selectRoles = clientSelectRoles(t.grants);
  const base = {
    table,
    clientSelectGrant: selectRoles.length > 0,
    rlsBypassed: false,
    queriedByClientCode: t.queriedByClientCode,
    overBroadGrants: findOverBroadGrants(t.grants),
  };

  if (selectRoles.length === 0) {
    return { ...base, verdict: "ok", reason: "No anon/authenticated SELECT grant — deny-all by design; only service-role can read this table." };
  }

  const authority = selectRoles.map((role) => t.authority?.find((a) => a.role === role));
  if (t.forced === undefined || authority.some((a) => a === undefined)) {
    const missing = selectRoles.filter((_, i) => authority[i] === undefined);
    return {
      ...base,
      verdict: "ambiguous",
      reason: `${selectRoles.join("/")} holds SELECT on a table with RLS enabled and no policy, but the RLS-relevant facts (superuser, BYPASSRLS, table ownership${t.forced === undefined ? ", FORCE ROW LEVEL SECURITY" : ""}) were not supplied${missing.length ? ` for ${missing.join("/")}` : ""} — neither deny-by-default nor exposure is established.`,
    };
  }

  const bypassing = selectRoles.flatMap((role, i) => {
    const why = bypassReason(authority[i]!, t.forced!);
    return why ? [`${role} ${why}`] : [];
  });
  if (bypassing.length > 0) {
    return {
      ...base,
      verdict: "flag",
      rlsBypassed: true,
      reason: `RLS does not bind the client role here: ${bypassing.join("; ")}. Its SELECT grant reads every row — the missing policy is not a denial.`,
    };
  }

  const denied = `RLS deny-by-default: ${selectRoles.join("/")} holds SELECT but is not a superuser, has no BYPASSRLS and does not own the table${t.forced ? " (FORCE ROW LEVEL SECURITY is on)" : ""}, and no policy exists — every row is denied. This is missing-policy inventory, not exposure.`;
  return {
    ...base,
    verdict: "flag",
    reason: t.queriedByClientCode
      ? `${denied} Client code queries this table, so the read is silently returning zero rows (policy missing, not a working feature).`
      : `${denied} No client code queries this table — vestigial grant; either revoke it or add the intended policy.`,
  };
}

export function classifyNoPolicyTables(tables: NoPolicyTable[]): TableVerdict[] {
  return tables.map(classifyNoPolicyTable);
}

function verdictFinding(v: TableVerdict, id: string): Finding {
  const common = { id, category: "Multi-tenant security", taxonomy: "M1 — Multi-tenant security", location: v.table, status: "Open" as const, evidence: v.reason, value: 3, ease: 4, safety: 4 };
  if (v.verdict === "ambiguous") {
    return {
      ...common,
      title: `RLS-enabled, no policy: ${v.table} — effective client access not established`,
      severity: "Low",
      confidence: "Review",
      impact: "A client role holds SELECT and no policy exists. Whether that denies every row or reads every row depends on role attributes and ownership this run did not observe.",
      fix: "Re-run detect-deeper against the live catalog so superuser/BYPASSRLS/ownership/FORCE RLS are read, or confirm them by hand.",
    };
  }
  if (v.rlsBypassed) {
    return {
      ...common,
      title: `RLS does not bind a client role on ${v.table}: every row is readable`,
      severity: "High",
      confidence: "Review",
      value: 5,
      impact: "A client role that bypasses RLS (superuser, BYPASSRLS, or owner without FORCE ROW LEVEL SECURITY) reads every row through its SELECT grant. Enabling RLS with no policy does not protect this table from it.",
      fix: "Remove BYPASSRLS/superuser from the client role, transfer ownership away from it or enable FORCE ROW LEVEL SECURITY, then add the intended policy.",
      okWhen: "Every row of this table is intended to be public to that role.",
      notOkWhen: "The table holds tenant- or user-scoped rows.",
    };
  }
  return {
    ...common,
    title: v.queriedByClientCode
      ? `RLS deny-by-default (no policy): ${v.table} — client reads return zero rows`
      : `RLS deny-by-default (no policy): ${v.table} — vestigial client grant`,
    severity: v.queriedByClientCode ? "Medium" : "Low",
    confidence: "Review",
    impact: "RLS with no policy denies every row to this role regardless of grants — this is not a data leak. It signals either a dead permission or a client feature that is silently broken.",
    fix: "If the table should be client-readable, add the missing SELECT policy. If not, REVOKE the anon/authenticated grant.",
    okWhen: "The grant is a known leftover and no client feature depends on reading this table directly.",
    notOkWhen: "A client feature expects to read this table via PostgREST/supabase-js and is getting empty results because the policy is missing.",
  };
}

export function grantFindings(verdicts: TableVerdict[]): Finding[] {
  const findings: Finding[] = [];
  let n = 0;
  const nextId = () => `M1-GRANT-${String(++n).padStart(2, "0")}`;

  for (const v of verdicts) {
    if (v.verdict !== "ok") findings.push(verdictFinding(v, nextId()));
  }

  for (const v of verdicts) {
    if (v.overBroadGrants.length === 0) continue;
    findings.push({
      id: nextId(),
      title: `Over-broad grant on ${v.table}`,
      severity: "Low",
      confidence: "Confirmed",
      category: "Multi-tenant security",
      taxonomy: "M1 — Multi-tenant security",
      location: v.table,
      status: "Open",
      evidence: `Granted to a client role: ${v.overBroadGrants.join(", ")}.`,
      impact: "TRUNCATE/REFERENCES to anon/authenticated is never needed for a client role. Neither is governed by row policies, so the grant widens the blast radius if any SQL path ever lets the role exercise it. No such invocation path is asserted by this finding.",
      fix: "REVOKE the TRUNCATE/REFERENCES grant from anon/authenticated.",
      value: 2,
      ease: 5,
      safety: 5,
    });
  }

  return findings;
}
