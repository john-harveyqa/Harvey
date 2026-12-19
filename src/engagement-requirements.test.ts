import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { PROTECTION_CHECK_IDS, PROTECTION_CHECK_LABELS, loadProtectionEvidence } from "./pii-protection-review-evidence.js";
import { ENGAGEMENT_REQUIREMENTS, ENGAGEMENT_REQUIREMENTS_VERSION, engagementRequirement, renderEngagementRequirements } from "./engagement-requirements.js";

describe("shared non-secret engagement prerequisites #2134 #2141", () => {
  it("binds every capability to metadata, scoped access, a limit and a falsifier", () => {
    expect(ENGAGEMENT_REQUIREMENTS_VERSION).toBe("harvey-engagement-requirements/1");
    expect(new Set(ENGAGEMENT_REQUIREMENTS.map((r) => r.id)).size).toBe(ENGAGEMENT_REQUIREMENTS.length);
    for (const row of ENGAGEMENT_REQUIREMENTS) {
      expect(row.modules.length).toBeGreaterThan(0);
      expect(row.metadata.length).toBeGreaterThan(0);
      expect(row.access.length).toBeGreaterThan(0);
      for (const key of ["capability", "limitation", "falsifier", "nextStep"] as const) expect(row[key].trim()).not.toBe("");
    }
    expect(() => engagementRequirement("missing")).toThrow(/Unknown engagement requirement/);
  });
  it("renders the same registry and database contract into local intake documentation", () => {
    const document = renderEngagementRequirements();
    expect(document).toContain("registry.private-authorization");
    expect(document).toContain("database.encryption-boundaries");
    expect(document).toContain("Do not submit secrets or production row values");
    for (const row of ENGAGEMENT_REQUIREMENTS) {
      expect(document).toContain(row.falsifier);
      expect(document).toContain(row.nextStep);
    }
  });

  // GitLab #3154: the M10 records say what the run examines and where each check's evidence comes from. The sources are read from
  // the evidence module's own output, so a check added there without a record, a record naming a check that is gone, or a record
  // that gives a check the wrong source fails here.
  describe("M10 records against the protection checks the run performs", () => {
    const records = ENGAGEMENT_REQUIREMENTS.filter((r) => r.checks !== undefined);
    const measuredSources = async () => {
      const refusedRead = async (): Promise<never> => { throw new Error("no database"); };
      const { checks } = await loadProtectionEvidence(refusedRead, { schemas: ["public"], classified: [] });
      return new Map(checks.map((c) => [c.id as string, c.source]));
    };
    it("names every check the evidence module runs in exactly one record, and no check it does not run", async () => {
      const sources = await measuredSources();
      expect([...sources.keys()].sort()).toEqual([...PROTECTION_CHECK_IDS].sort());
      const named = records.flatMap((r) => r.checks!);
      expect([...named].sort()).toEqual([...PROTECTION_CHECK_IDS].sort());
      for (const row of records) for (const id of row.checks!) expect(sources.has(id), `${row.id} names ${id}, which the evidence module no longer runs`).toBe(true);
    });
    it("states each check's source and its operator input in the record that names it", async () => {
      const sources = await measuredSources();
      for (const row of records) {
        const text = [row.capability, ...row.metadata, ...row.access, row.limitation, row.nextStep].join(" ");
        for (const id of row.checks!) {
          const label = PROTECTION_CHECK_LABELS[id as keyof typeof PROTECTION_CHECK_LABELS];
          const source = sources.get(id);
          expect(source, `${id} has no measured source`).toBeDefined();
          if (source === "operator-statement") {
            expect(text, `${row.id} must say ${label} comes from the operator statement`).toMatch(/--protection-statement/);
            expect(text).toMatch(/PII_PROTECTION_STATEMENT/);
            expect(text).not.toMatch(/direct, read-only database connection/);
          } else {
            expect(text, `${row.id} must say ${label} is read from the catalog`).toMatch(/read-only database connection/);
            expect(text).not.toMatch(/--protection-statement/);
          }
        }
        expect(new Set(row.checks!.map((id) => sources.get(id))).size, `${row.id} mixes sources`).toBe(1);
      }
    });
    it("tells the client every state a check can read", () => {
      const catalog = ENGAGEMENT_REQUIREMENTS.find((r) => r.id === "database.protection-catalog")!;
      for (const word of ["examined", "not applicable", "partly read", "not run"]) expect(catalog.limitation).toContain(word);
      const statement = ENGAGEMENT_REQUIREMENTS.find((r) => r.id === "database.protection-statement")!;
      for (const word of ["examined", "not requested", "not assessed in this run", "not run"]) expect(statement.limitation).toContain(word);
    });
    it("no longer tells the client views, definer calls or key management sit outside the run", () => {
      const m10 = ENGAGEMENT_REQUIREMENTS.filter((r) => r.modules.includes("M10"));
      const text = m10.flatMap((r) => [r.limitation, r.nextStep]).join(" ");
      expect(text).not.toMatch(/views, definer calls/);
      expect(text).not.toMatch(/request a storage\/key-management attestation separately/);
    });
  });
});

// GitLab #3158: docs/runbooks/engagement-prerequisites.md says it is written by tools/render-engagement-requirements.mjs
// from these records, so it must equal renderEngagementRequirements() byte for byte. A hand edit to the document is lost
// at the next regeneration, and a record edit that is not rendered leaves the document stating the old text.
//
// The one reviewed exception below records the difference that exists today: the document is a doctrine-gated path and
// is regenerated only with the operator's approval, which GitLab #3154 owns. It pins the digest of BOTH sides, so any
// further change to the document or to what the records render fails here. It expires with the regeneration: once the
// document equals the render, an exception still present fails, and the way to clear it is to delete it.
describe("the committed prerequisites document equals its renderer's output (GitLab #3158)", () => {
  const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
  interface DriftException { committedSha256: string; renderedSha256: string }
  const KNOWN_DRIFT: DriftException | undefined = {
    committedSha256: "f17f9449f086022bf40bbbd9a431c805229797b35b3fe4d9819999008e9aef54",
    renderedSha256: "9f8c8dc03ac5936d8def13ab6d98b74c2d72dbc58125392198d581dd3fba0589",
  };
  /** Why `committed` and `rendered` are not an accepted pair, or undefined when they are. */
  const driftProblem = (committed: string, rendered: string, exception: DriftException | undefined): string | undefined => {
    if (committed === rendered) return exception ? "the document equals the render, so the reviewed exception is no longer needed: delete KNOWN_DRIFT" : undefined;
    if (!exception) return "the document differs from the render: regenerate it with tools/render-engagement-requirements.mjs (a gated path: operator approval), or move the hand edit into the records";
    return sha256(committed) === exception.committedSha256 && sha256(rendered) === exception.renderedSha256
      ? undefined
      : "the document or the render changed since the reviewed exception was pinned (GitLab #3154 owns the regeneration): regenerate the document, do not re-pin";
  };

  const committed = readFileSync(new URL("../docs/runbooks/engagement-prerequisites.md", import.meta.url), "utf8");
  it("holds for the committed document, apart from the one pinned exception", () => {
    expect(driftProblem(committed, renderEngagementRequirements(), KNOWN_DRIFT)).toBeUndefined();
  });

  describe("fails in each direction", () => {
    const rendered = "# Doc\n\nAccess: a.\n";
    const exception = { committedSha256: sha256("# Doc\n\nAccess: a, hand edit.\n"), renderedSha256: sha256(rendered) };
    it("accepts an equal document with no exception", () => expect(driftProblem(rendered, rendered, undefined)).toBeUndefined());
    it("refuses a differing document with no exception", () => expect(driftProblem("# Doc\n\nAccess: a, hand edit.\n", rendered, undefined)).toMatch(/differs from the render/));
    it("accepts exactly the pinned difference", () => expect(driftProblem("# Doc\n\nAccess: a, hand edit.\n", rendered, exception)).toBeUndefined());
    it("refuses a further hand edit of the document", () => expect(driftProblem("# Doc\n\nAccess: a, hand edit, more.\n", rendered, exception)).toMatch(/changed since the reviewed exception/));
    it("refuses a further change to what the records render", () => expect(driftProblem("# Doc\n\nAccess: a, hand edit.\n", `${rendered}\nMore.\n`, exception)).toMatch(/changed since the reviewed exception/));
    it("refuses an exception that is no longer needed", () => expect(driftProblem(rendered, rendered, exception)).toMatch(/no longer needed/));
  });
});
