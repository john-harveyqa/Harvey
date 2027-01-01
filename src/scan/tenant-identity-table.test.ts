// GitLab #2002 phase 2 (operator ruling of 2026-11-19, Option A): every row of the design's test
// table that this build can move, as one table-driven test over both tenant checks. The rows are
// src/scan/__fixtures__/tenant-identity-table.json (its `description` says how they were built).
//
// What the table pins, by group:
//   - moves (26): rows origin/main CLEARS that this batch reports: 13 by removing client-supplied-
//     tenant's session-word clearing (GitLab #1983), O-29 (#2005), A1-42 (#1845), A1-53 (#1984).
//     1983-2, A1-04 and A1-08 are correct NextAuth guards, reported as accepted false positives.
//     Batch m1-1845 (GitLab #1845 criterion 1) moved four more here: R1-6a, R1-7a and R1-7b (the
//     residual #1845 wrong clears) and A1-96, an accepted false positive (its membership middleware
//     sits behind a `compose` helper the procedure reader does not follow); its fix round 3 moved
//     A1-40 (the key only inside an `OR` array) and A2-N50 (a `??=` re-assignment), both residual.
//     GitLab #2214 moved A1-35 (a lookup never awaited) and A1-36 (`!m` on a findMany), both residual:
//     a promise and a list are truthy, so neither middleware ever throws. GitLab #3646 moved A1-38 (the
//     check runs after `await next()`) and A1-41 (its throw is caught), both residual.
//   - evidence (1): S1-1b, still reported, its planted literal no longer printed (GitLab #2006).
//   - control (8): correct code main clears; each must stay clear.
//   - residual (2): wrong clears this batch leaves in place. They are pinned at main's answer ONLY
//     so a change to them is seen; the row's `residual` names the defect and the issue that owns it.
//     None of them is correct code.
//   - pinned (193): rows main reports. A refusal-only change can never clear one.
//   - p2 (68): the rows the design table lacked (the issues' reproductions, every write form of
//     GitLab #1984, and the controls), and 274-S1-2's request write reached through 63, 64 and 70
//     aliases (P2-2005-alias-depth-*), which main clears and a walk that stops at the depth bound
//     must report.
// The 42 rows that exercise only the unbuilt Clerk engine (A2-01..A2-24, A2-30..A2-47) are left out.

import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { detectClientSuppliedTenantFindings } from "./client-supplied-tenant.js";
import { detectPrismaTenantScopeFindings } from "./prisma-tenant-scope.js";
import { TENANT_SCOPE_COLUMN } from "./scope-vocabulary.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

interface Row {
  id: string;
  detector: "prisma-tenant-scope" | "client-supplied-tenant";
  group: "moves" | "evidence" | "control" | "residual" | "pinned" | "p2";
  part?: string;
  acceptedFalsePositive?: string;
  residual?: string;
  from: string;
  subject: string;
  main: "report" | "clear";
  expected: "report" | "clear";
  locations: string[];
  files: Record<string, string>;
}

const table = JSON.parse(readFileSync(new URL("./__fixtures__/tenant-identity-table.json", import.meta.url), "utf8")) as { rows: Row[]; blobs: Record<string, string> };
const filesOf = (row: Row) => Object.entries(row.files).map(([path, blob]) => ({ path, text: table.blobs[blob]! }));
const run = (row: Row): Finding[] => (row.detector === "prisma-tenant-scope" ? detectPrismaTenantScopeFindings(filesOf(row)) : detectClientSuppliedTenantFindings(filesOf(row)));
const title = (row: Row) =>
  [
    `${row.id} (${row.group}${row.part ? `, ${row.part}` : ""}) ${row.detector} ${row.expected === "report" ? "reports" : "clears"} ${row.subject}`,
    row.acceptedFalsePositive ? `ACCEPTED FALSE POSITIVE: ${row.acceptedFalsePositive}` : "",
    row.residual ? `RESIDUAL WRONG CLEAR, pinned at main's answer only to see it move: ${row.residual}` : "",
  ]
    .filter(Boolean)
    .join(" — ");

// Every string literal and template text in a row's source. A literal of six or more characters
// must never reach a title or evidence; shorter ones are not checked, because a word such as "/docs"
// or "user" also occurs in a file path or in the fixed evidence text (MEASURED: all 28 such
// coincidences on this table are under six characters). A literal that is a tenant column name
// (`.eq("tenant_id", …)`) is allowed: TENANT_SCOPE_COLUMN is anchored, so it can only be one of a
// fixed set of words.
function literals(row: Row): string[] {
  const out = new Set<string>();
  for (const { path, text } of filesOf(row)) {
    if (!/\.(ts|tsx|js)$/.test(path)) continue;
    const visit = (n: ts.Node): void => {
      if (ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) out.add(n.text);
      ts.forEachChild(n, visit);
    };
    visit(ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, path.endsWith("x") ? ts.ScriptKind.TSX : ts.ScriptKind.TS));
  }
  return [...out].filter((l) => l.length >= 6 && !TENANT_SCOPE_COLUMN.test(l));
}

describe("GitLab #2002 phase 2: the tenant-identity test table", () => {
  it("holds the 230 design rows this build can move and the phase-2 rows, each group consistent with main", () => {
    const by = (g: Row["group"]) => table.rows.filter((r) => r.group === g);
    expect([by("moves").length, by("evidence").length, by("control").length, by("residual").length, by("pinned").length]).toEqual([26, 1, 8, 2, 193]);
    expect(table.rows.filter((r) => r.group !== "p2").length).toBe(230);
    for (const r of by("moves")) expect([r.id, r.main, r.expected]).toEqual([r.id, "clear", "report"]);
    for (const r of [...by("control"), ...by("residual")]) expect([r.id, r.main, r.expected]).toEqual([r.id, "clear", "clear"]);
    for (const r of [...by("pinned"), ...by("evidence")]) expect([r.id, r.main, r.expected]).toEqual([r.id, "report", "report"]);
    // Nothing this batch changes may clear a row main reports.
    expect(table.rows.filter((r) => r.main === "report" && r.expected === "clear").map((r) => r.id)).toEqual([]);
  });

  it.each(table.rows.map((r) => [title(r), r] as const))("%s", (name, row) => {
    const findings = run(row);
    expect(findings.some((f) => f.location === row.subject), name).toBe(row.expected === "report");
    expect(findings.map((f) => f.location), name).toEqual(row.locations);
  });

  it.each(table.rows)("$id prints no string literal from its source (GitLab #2006)", (row) => {
    const findings = run(row);
    for (const literal of literals(row)) {
      for (const f of findings) {
        expect(f.title.includes(literal) || f.evidence.includes(literal), `${row.id}: ${JSON.stringify(literal)} in ${f.location}`).toBe(false);
      }
    }
  });
});
