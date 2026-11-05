import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseRecordedReasons, validateRecordedReason } from "./recorded-reasons.js";
import { canProbeWrite, classifyWriteResponse, pgCodeOf, requiredColumns } from "./supabase-write-probe.js";

// The response shapes below are the ONES MEASURED 2026-07-26 against postgres:16-alpine +
// postgrest:v14.12 (docs/design/postgrest-write-eval-order.md). Keeping the fixture faithful to the
// measurement is the point: if PostgREST's eval order ever changed, these asserts would have to be
// re-measured, not merely re-written.

describe("classifyWriteResponse — measured PostgREST write eval-order", () => {
  it("PERMISSIVE table (WITH CHECK true + grant), body omits the NOT NULL column -> 400/23502 -> writable", () => {
    // Positive fixture: `open_writable` returned HTTP 400 {"code":"23502", ...not-null...}
    expect(classifyWriteResponse(400, "23502")).toBe("writable");
  });

  it("SCOPED table (RLS WITH CHECK rejects the row) -> 401/42501 -> denied", () => {
    // Negative fixture: `scoped` returned HTTP 401 {"code":"42501","message":"new row violates row-level security policy"}
    expect(classifyWriteResponse(401, "42501")).toBe("denied");
    expect(classifyWriteResponse(403, "42501")).toBe("denied");
  });

  it("NO INSERT grant -> 401/42501 (permission denied for table) -> denied", () => {
    // Negative fixture: `nogrant` returned HTTP 401 {"code":"42501","message":"permission denied for table"}
    expect(classifyWriteResponse(401, "42501")).toBe("denied");
  });

  it("any 2xx is impossible with an all-columns-omitted body and is surfaced loudly, never as a pass", () => {
    expect(classifyWriteResponse(201, null)).toBe("persisted");
    expect(classifyWriteResponse(200, null)).toBe("persisted");
  });

  it("a different 400 (not not-null) or any other status is inconclusive, not a finding", () => {
    expect(classifyWriteResponse(400, "22P02")).toBe("inconclusive"); // invalid input syntax
    expect(classifyWriteResponse(404, null)).toBe("inconclusive");
    expect(classifyWriteResponse(500, null)).toBe("inconclusive");
  });
});

describe("write-probe safety gate — only fire when non-persistence is guaranteed", () => {
  it("a table with required (NOT NULL, no-default) columns can be probed", () => {
    const def = { required: ["tenant_id", "secret"], properties: {} };
    expect(canProbeWrite(def)).toBe(true);
    expect(requiredColumns(def)).toEqual(["tenant_id", "secret"]);
  });

  it("a table with NO required column is NOT probed (an empty INSERT could persist)", () => {
    expect(canProbeWrite({ required: [], properties: {} })).toBe(false);
    expect(canProbeWrite({ properties: {} })).toBe(false);
    expect(canProbeWrite(null)).toBe(false);
  });
});

describe("pgCodeOf", () => {
  it("extracts the PostgREST error code, tolerating junk", () => {
    expect(pgCodeOf({ code: "23502", message: "x" })).toBe("23502");
    expect(pgCodeOf([])).toBeNull();
    expect(pgCodeOf(null)).toBeNull();
    expect(pgCodeOf("nope")).toBeNull();
  });
});

// GitLab #1070 — the DELETE decision is a recorded reason in this module's SAFETY block, not a
// runtime behaviour: the checker has no DELETE code path to exercise. So the contract is on the
// record itself. Each anchor is one load-bearing part of the reasoning; delete or water it down and
// the matching assertion fails. The request-side half (no DELETE reaches the checker) is the import-
// graph census in site/app/site-contract.test.ts.
describe("DELETE decision record (GitLab #1070)", () => {
  const source = readFileSync(new URL("./supabase-write-probe.ts", import.meta.url), "utf8");
  const comment = source
    .split("\n")
    .filter((line) => line.startsWith("//"))
    .map((line) => line.replace(/^\/\/ ?/, ""))
    .join(" ")
    .replace(/\s+/g, " ");
  const design = readFileSync(new URL("../docs/design/postgrest-write-eval-order.md", import.meta.url), "utf8");

  it("keeps the measured INSERT ordering it was written beside", () => {
    expect(comment).toContain("Postgres evaluates the GRANT and the RLS `WITH CHECK` policy BEFORE the not-null constraint");
    expect(comment).toContain("restrictive policy denies the row -> 401|403 / 42501");
  });

  it("names the limited grant-only signal and why an empty success is not a policy verdict", () => {
    expect(comment).toContain("No DELETE grant -> 401 / 42501");
    expect(comment).toContain(
      "RLS filters the row out silently, so an empty success says nothing about whether a policy would have allowed the delete",
    );
  });

  it("carries the statement-trigger counterexample to 'matches nothing changes nothing'", () => {
    expect(comment).toContain("AFTER DELETE ... FOR EACH STATEMENT trigger left the table's rows unchanged and wrote one audit row");
  });

  it("states the M2 boundary and the four-part frozen falsifier", () => {
    expect(comment).toContain("delete authorization is tested by the full M2 pentest on an isolated copy of the stack");
    for (const condition of [
      "(1) derives a predicate",
      "(2) prevents every database side effect",
      "(3) yields a response that distinguishes",
      "(4) has its safety control exercised",
    ]) {
      expect(comment).toContain(condition);
    }
  });

  it("records the decision as a well-formed empirical reason whose falsifier is the committed harness", () => {
    const reasons = parseRecordedReasons(source, "src/supabase-write-probe.ts");
    expect(reasons).toHaveLength(1);
    const [reason] = reasons;
    if (reason === undefined) throw new Error("src/supabase-write-probe.ts carries no REASON block");
    expect(validateRecordedReason(reason, (p) => existsSync(new URL(`../${p}`, import.meta.url)))).toEqual([]);
    expect(reason.fields.KIND).toBe("empirical");
    expect(reason.fields.PROVENANCE).toMatch(/^MEASURED \d{4}-\d{2}-\d{2}/);
    expect(reason.fields.FALSIFIER).toBe("node tools/postgrest-delete-probe.mjs");
    expect(reason.fields["FALSIFIER-TIER"]).toBe("m2-stack");
    expect(existsSync(new URL("../tools/postgrest-delete-probe.mjs", import.meta.url))).toBe(true);
  });

  it("no longer states the categorical claim the false-decline audit retired, here or in the design record", () => {
    const categorical = /DELETE\W+cannot be made non-destructive|can(?:'|&apos;|no)t be probed without risking a change/i;
    expect(source).not.toMatch(categorical);
    expect(design).not.toMatch(categorical);
  });
});
