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
