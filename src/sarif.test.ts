import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Ajv } from "ajv";
import { afterEach, describe, expect, it } from "vitest";
import type { CoverageRow, Finding } from "./findings.js";
import { parseLocation, reconcileBuiltBundleSarif, toSarif } from "./sarif.js";
import { assembleReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { closeReadinessExecutionV1, createReadinessNotAssessedReceipt, createReadinessReceiptContext, prepareReadinessPlanExportV1 } from "./audit-readiness-receipts.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1 } from "./audit-readiness-delivery.js";
import { diffReadiness } from "./audit-diff.js";

const sarifSchemaPath = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "schemas", "sarif-2.1.0", "sarif-schema-2.1.0.json");
const sarifAjv = new Ajv({ allErrors: true, strict: false, unicodeRegExp: false, validateFormats: false });
const sarif210 = sarifAjv.compile(JSON.parse(readFileSync(sarifSchemaPath, "utf8")) as object);
const validateSarif210 = (value: unknown): { valid: boolean; errors: unknown[] } => {
  const valid = sarif210(value);
  return { valid, errors: valid ? [] : [...(sarif210.errors ?? [])] };
};

function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: "F-01",
    title: "Service-role key in client bundle",
    severity: "Critical",
    confidence: "Confirmed",
    category: "Secret exposure",
    taxonomy: "secret_service_role_client",
    location: "src/lib/client.ts:12",
    status: "Open",
    evidence: "decoded JWT role=service_role",
    impact: "bypasses all RLS",
    fix: "move the key server-side",
    value: 5, ease: 4, safety: 5,
    assessment: { disposition: "confirmed", evidenceKind: "runtime", reviewStatus: "reviewed", sourceScope: "current", reason: "Independent fixture reproduction", review: { reviewer: "fixture-reviewer", evidence: ["fixture/reproduction"] } },
    ...over,
  };
}

const RAN: CoverageRow[] = [{ module: "M1", name: "Multi-tenant security", status: "ran" }];

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is emitted as plain JSON; the tests read it the way a consumer would.
const run = (log: object): any => (log as any).runs[0];

describe("built-bundle SARIF disclosure contract (#2140)", () => {
  it.each(["source-only", "companion-absent", "companion-withheld"] as const)("preserves %s as an explicit separate sideband with twelve zero populations", (reasonCode) => {
    const builtBundle = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode });
    const log = JSON.parse(JSON.stringify(toSarif([finding()], { coverage: RAN }, { builtBundle, validationContext: { expectedBuiltBundle: builtBundle } })));
    const result = run(log);
    expect(validateSarif210(log)).toEqual({ valid: true, errors: [] });
    expect(result.properties.harveyBuiltBundle).toEqual(builtBundle.delivery);
    expect(result.properties.harveyBuiltBundleSource).toEqual(builtBundle.source);
    expect(result.properties.harveyBuiltBundleConfiguredBounds.availability).toBe("not-assessed");
    expect(result.properties.harveyBuiltBundleConfiguredBounds).not.toHaveProperty("capture");
    expect(result.properties.harveyBuiltBundleConfiguredBounds).not.toHaveProperty("scanner");
    expect(result.properties.harveyBuiltBundle.ledger).toHaveLength(12);
    expect(result.properties.harveyBuiltBundle.ledger.every((row: { produced: number; delivered: number }) => row.produced === 0 && row.delivered === 0)).toBe(true);
    expect(result.results).toHaveLength(1);
    expect(result.properties.harveyCoverage).toEqual(RAN);
    expect(reconcileBuiltBundleSarif(builtBundle, undefined, [finding()], log)).toEqual({ ok: true, errors: [] });
    const notes = result.invocations[0].toolExecutionNotifications.filter((note: { descriptor: { id: string } }) => note.descriptor.id.startsWith("harvey/built-bundle/"));
    expect(notes.map((note: { descriptor: { id: string } }) => note.descriptor.id)).toEqual(["harvey/built-bundle/scope", "harvey/built-bundle/gap"]);
    for (const note of notes) {
      expect(note.message.text).toContain("Provenance:");
      expect(note.message.text).toContain("Falsifier:");
    }
    delete result.properties.harveyBuiltBundleSource;
    expect(reconcileBuiltBundleSarif(builtBundle, undefined, [finding()], log).ok).toBe(false);
  });

  it("distinguishes historical absence from an incomplete or disappeared expected member", () => {
    const legacy = run(toSarif([], { coverage: RAN }));
    expect(legacy.properties.harveyBuiltBundle.reasonCode).toBe("companion-absent");
    const original = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "source-only" });
    expect(() => toSarif([], { coverage: RAN }, { validationContext: { expectedBuiltBundle: original } })).toThrow();
    for (const builtBundle of [undefined, null, {}, { delivery: original.delivery }, { source: original.source }]) {
      expect(() => toSarif([], { coverage: RAN }, { builtBundle: builtBundle as unknown as ReadinessBuiltBundleDocumentV1 })).toThrow();
    }
  });
});

describe("result mapping", () => {
  it("exports pending, inventory, false-positive and superseded populations without asserting defects", () => {
    const inventory = finding({ assessment: undefined, category: "Data classification", taxonomy: "M10 — Data classification" });
    const pending = finding({ id: "pending", assessment: undefined });
    const rejected = finding({ id: "rejected", assessment: { ...finding().assessment!, disposition: "false-positive" } });
    const historical = finding({ id: "historical", assessment: { ...finding().assessment!, disposition: "superseded", sourceScope: "historical", evidenceKind: "historical", supersededBy: { artifact: "current.json", reason: "New complete measurement" } } });
    const health = finding({ id: "M4", assessment: undefined, category: "Maintainability", taxonomy: "M4 — Duplication" });
    const r = run(toSarif([pending, inventory, rejected, historical, health], { coverage: RAN }));
    expect(r.results.map((x: { kind: string; level: string }) => [x.kind, x.level])).toEqual([["review", "none"], ["informational", "none"], ["informational", "none"], ["informational", "none"], ["fail", "error"]]);
    expect(r.results.map((x: { properties: { severity: string } }) => x.properties.severity)).toEqual(Array(5).fill("Critical"));
    expect(r.properties.harveyPopulations.counts).toMatchObject({ confirmed: 0, actionable: 1, inventory: 1, "pending-review": 1, superseded: 1, "false-positive": 1 });
    expect(r.results[2].properties.assessment.review.reviewer).toBe("fixture-reviewer");
    expect(r.results[3].properties.assessment.supersededBy.artifact).toBe("current.json");
  });
  it("distinguishes same-rule same-location evidence and preserves duplicate occurrences after rekey/reorder", () => {
    const a = finding({ id: "collision", evidence: "A" });
    const b = finding({ id: "collision", evidence: "B" });
    const rows = [a, b, { ...a, id: "duplicate" }];
    const exportKeys = (rows: Finding[]) => run(toSarif(rows, { coverage: RAN })).results.map((x: { partialFingerprints: Record<string, string> }) => x.partialFingerprints["harveyOccurrence/v3"]).sort();
    expect(new Set(exportKeys(rows)).size).toBe(3);
    expect(exportKeys(rows)).toEqual(exportKeys(rows.reverse().map((f, i) => ({ ...f, id: `new-${i}` }))));
  });
  it("uses the taxonomy as the rule id and severity as the level", () => {
    const r = run(toSarif([finding(), finding({ severity: "Medium", taxonomy: "perf_n_plus_one" })], { coverage: RAN }));
    expect(r.results.map((x: { ruleId: string; level: string }) => [x.ruleId, x.level])).toEqual([
      ["secret_service_role_client", "error"],
      ["perf_n_plus_one", "warning"],
    ]);
    expect(r.tool.driver.rules.map((x: { id: string }) => x.id)).toEqual(["secret_service_role_client", "perf_n_plus_one"]);
  });

  it("declares each rule once even when many findings share it", () => {
    const r = run(toSarif([finding(), finding({ id: "F-02", location: "src/other.ts:3" })], { coverage: RAN }));
    expect(r.results).toHaveLength(2);
    expect(r.tool.driver.rules).toHaveLength(1);
  });

  it("preserves each replay note on its own result even when the rule is shared", () => {
    const notes = ["M2 verify: proven; /failed returned 503; victim IDs from /owned", "M2 verify: unproven; /empty had no IDs; victim IDs from /other"];
    const result = run(toSarif(notes.map((note, index) => finding({ id: `IDOR-${index}`, note })), { coverage: RAN }));
    expect(result.tool.driver.rules).toHaveLength(1);
    expect(result.results).toHaveLength(2);
    for (const [index, note] of notes.entries()) {
      expect(result.results[index].message.text).toContain(`Note: ${note}`);
      expect(result.results[index].properties.note).toBe(note);
    }
  });

  it("fingerprints on the same identity audit-diff uses, so a line shift stays one alert", () => {
    const a = run(toSarif([finding({ location: "src/lib/client.ts:12" })], { coverage: RAN }));
    const b = run(toSarif([finding({ location: "src/lib/client.ts:97" })], { coverage: RAN }));
    expect(a.results[0].partialFingerprints).toEqual(b.results[0].partialFingerprints);
  });

  it("fingerprints root, separator, dot, and symlink aliases equally while preserving case policy", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-sarif-identity-"));
    try {
      mkdirSync(join(root, "src"), { recursive: true });
      writeFileSync(join(root, "src", "a.ts"), "export {}\n");
      symlinkSync("src/a.ts", join(root, "alias.ts"));
      const fingerprint = (location: string, caseSensitive = true) => run(toSarif(
        [finding({ location })],
        { coverage: RAN },
        { baseUri: root, caseSensitive },
      )).results[0].partialFingerprints;
      const equivalent = [
        "src/a.ts:7", "./src//a.ts:19",
        join(root, "src", "a.ts") + ":88", "alias.ts:3",
      ];
      expect(new Set(equivalent.map((location) => JSON.stringify(fingerprint(location)))).size).toBe(1);
      expect(fingerprint("src/Foo.ts", true)).not.toEqual(fingerprint("src/foo.ts", true));
      expect(fingerprint("src/Foo.ts", false)).toEqual(fingerprint("src/foo.ts", false));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  // GitLab #1471: version 2 read a backslash as a separator, so these two files shared one fingerprint and differed
  // only in the occurrence counter. Each row holds both files in one export, in one of the two orders.
  it.each([
    ["literal first", ["src/a\\b.ts:1", "src/a/b.ts:2"]],
    ["nested first", ["src/a/b.ts:2", "src/a\\b.ts:1"]],
  ])("fingerprints a literal backslash filename apart from the nested path, and maps the version-2 values (%s)", (_name, locations) => {
    const log = toSarif(locations.map((location) => finding({ location })), { coverage: RAN }, { baseUri: "/target", caseSensitive: true });
    expect(validateSarif210(JSON.parse(JSON.stringify(log)))).toMatchObject({ valid: true, errors: [] });
    const r = run(log);
    const prints = r.results.map((x: { partialFingerprints: Record<string, string> }) => x.partialFingerprints);
    for (const print of prints) expect(Object.keys(print).sort()).toEqual(["harveyOccurrence/v3", "harveySemanticIdentity/v3"]);
    expect(prints[0]["harveySemanticIdentity/v3"]).not.toBe(prints[1]["harveySemanticIdentity/v3"]);
    expect(prints.map((print: Record<string, string>) => print["harveyOccurrence/v3"]!.split(":")[1])).toEqual(["1", "1"]);
    expect(r.properties.harveyIdentitySchema).toBe("semantic-occurrence/v3");

    const map = r.properties.harveyIdentityMigrationMap;
    expect(map).toMatchObject({ from: "semantic-occurrence/v2", to: "semantic-occurrence/v3" });
    const literal = map.changed.find((row: { location: string }) => row.location.includes("\\"));
    const nestedAt = locations.findIndex((location) => !location.includes("\\"));
    // The literal name's version-2 value is the nested path's value, which version 3 keeps for the nested path.
    expect(literal["harveySemanticIdentity/v2"]).toBe(prints[nestedAt]["harveySemanticIdentity/v3"]);
    expect(literal["harveySemanticIdentity/v3"]).toBe(prints[1 - nestedAt]["harveySemanticIdentity/v3"]);
    expect(literal["harveyOccurrence/v3"]).toBe(prints[1 - nestedAt]["harveyOccurrence/v3"]);
    // Version 2 numbered the two as occurrences 1 and 2 of one identity, in export order.
    const supersededOccurrence = (at: number): string => (map.changed.find((row: { location: string }) => row.location === locations[at])?.["harveyOccurrence/v2"] ?? prints[at]["harveyOccurrence/v3"]);
    expect([0, 1].map(supersededOccurrence)).toEqual([1, 2].map((n) => `${prints[nestedAt]["harveySemanticIdentity/v3"]}:${n}`));
  });

  // The location text holds no backslash; the file the link resolves to does, and version 2 folded the resolved name.
  it.skipIf(sep !== "/").each([true, undefined])("maps the version-2 values of a result whose link resolves to a backslash-named file (caseSensitive=%s)", (caseSensitive) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-sarif-identity-"));
    try {
      mkdirSync(join(root, "src"), { recursive: true });
      writeFileSync(join(root, "src", "a\\b.ts"), "export {}\n");
      symlinkSync("src/a\\b.ts", join(root, "alias.ts"));
      const locations = ["alias.ts:1", "src/a\\b.ts:1", "src/a/b.ts:1"];
      const r = run(toSarif(locations.map((location) => finding({ location })), { coverage: RAN }, { baseUri: root, caseSensitive }));
      const prints = r.results.map((x: { partialFingerprints: Record<string, string> }) => x.partialFingerprints);
      // The link and the literal name are one file under version 3; the nested path is another.
      expect(prints[0]["harveySemanticIdentity/v3"]).toBe(prints[1]["harveySemanticIdentity/v3"]);
      expect(prints[0]["harveySemanticIdentity/v3"]).not.toBe(prints[2]["harveySemanticIdentity/v3"]);
      const changed = r.properties.harveyIdentityMigrationMap.changed;
      expect(changed.map((row: { location: string }) => row.location)).toEqual(locations);
      // Version 2 gave all three the nested path's value, numbered in export order.
      expect(changed.map((row: Record<string, string>) => row["harveyOccurrence/v2"])).toEqual([1, 2, 3].map((n) => `${prints[2]["harveySemanticIdentity/v3"]}:${n}`));
      expect(changed.map((row: Record<string, string>) => row["harveyOccurrence/v3"])).toEqual(prints.map((print: Record<string, string>) => print["harveyOccurrence/v3"]));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("lists no changed fingerprint when no location holds a backslash", () => {
    const r = run(toSarif([finding(), finding({ id: "F-02", location: "src/other.ts:3" }), finding({ id: "F-03", location: "(repo-wide)" })], { coverage: RAN }));
    expect(r.properties.harveyIdentityMigrationMap.changed).toEqual([]);
  });

  it("ranks alerts for code scanning by carrying security-severity per rule", () => {
    const r = run(toSarif([finding({ severity: "Critical" }), finding({ id: "F-02", severity: "Low", taxonomy: "t2" })], { coverage: RAN }));
    const sev = r.tool.driver.rules.map((x: { properties: Record<string, string> }) => x.properties["security-severity"]);
    expect(Number(sev[0])).toBeGreaterThan(Number(sev[1]));
  });

  it("exports non-security observations rather than dropping them", () => {
    const r = run(toSarif([finding({ severity: "Info", taxonomy: "dep_cve" })], { coverage: RAN }));
    expect(r.results).toHaveLength(1);
    expect(r.results[0].level).toBe("note");
  });
});

describe("locations", () => {
  it("parses the location shapes the scanners actually emit", () => {
    expect(parseLocation("src/a.ts:42")).toEqual({ uri: "src/a.ts", startLine: 42 });
    expect(parseLocation("[source] .env:9")).toEqual({ uri: ".env", startLine: 9 });
    expect(parseLocation("src/a.ts:42:7")).toEqual({ uri: "src/a.ts", startLine: 42, startColumn: 7 });
    expect(parseLocation("src/a.ts:10-20")).toEqual({ uri: "src/a.ts", startLine: 10, endLine: 20 });
    expect(parseLocation("package-lock.json (lodash@4.17.11)")).toEqual({ uri: "package-lock.json" });
  });

  it("refuses to invent a file URI for a location that is not a file", () => {
    expect(parseLocation("main DB (multiple tables)")).toBeUndefined();
    expect(parseLocation("(repo-wide)")).toBeUndefined();
  });

  it("makes URIs repo-relative so an alert can attach to a file", () => {
    const r = run(toSarif([finding({ location: "/tmp/target/src/a.ts:4" })], { coverage: RAN }, { baseUri: "/tmp/target" }));
    expect(r.results[0].locations[0].physicalLocation.artifactLocation.uri).toBe("src/a.ts");
  });

  it("resolves emitted URI references to each owned file without interpreting path punctuation", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-sarif-paths-"));
    const root = join(dir, "target");
    const sibling = join(dir, "target-sibling", "src", "sibling.ts");
    mkdirSync(join(root, "src"), { recursive: true });
    mkdirSync(dirname(sibling), { recursive: true });
    const names = ["plain.ts", "hash#name.ts", "query?name.ts", "percent%name.ts", "space name.ts", "unicode-é.ts", "paren(name).ts"];
    const paths = names.map((name) => join(root, "src", name));
    paths.push(sibling);
    try {
      paths.forEach((path, index) => writeFileSync(path, `file identity ${index}`));
      const locations = names.map((name) => `src/${name}:3`);
      locations.push(`${sibling}:3`, `${paths[0]}:3`);
      const value = toSarif(locations.map((location, i) => finding({ id: `path-${i}`, location })), { coverage: RAN }, { baseUri: root });
      const serialized = JSON.parse(JSON.stringify(value));
      expect(validateSarif210(serialized)).toMatchObject({ valid: true, errors: [] });
      const base = pathToFileURL(`${root}/`);
      serialized.runs[0].results.forEach((result: { locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }, index: number) => {
        // GitLab #3536: the sibling is outside the audited tree, so it is neither read as inside it nor printed.
        if (index === names.length) { expect(result.locations).toBeUndefined(); return; }
        const uri = result.locations[0]!.physicalLocation.artifactLocation.uri;
        const expected = index === paths.length ? paths[0]! : paths[index]!;
        expect(fileURLToPath(new URL(uri, base))).toBe(expected);
        expect(readFileSync(new URL(uri, base), "utf8")).toBe(readFileSync(expected, "utf8"));
      });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("keeps a non-file finding as a result and says where it is, loudly", () => {
    const r = run(toSarif([finding({ location: "main DB (multiple tables)" })], { coverage: RAN }));
    expect(r.results).toHaveLength(1);
    expect(r.results[0].locations).toBeUndefined();
    expect(r.results[0].message.text).toContain("main DB (multiple tables)");
    expect(r.results[0].properties.location).toBe("main DB (multiple tables)");
    const notes = r.invocations[0].toolExecutionNotifications;
    expect(notes.some((n: { descriptor: { id: string } }) => n.descriptor.id === "harvey/location/non-file")).toBe(true);
  });
});

// The core of #867: SARIF's failure mode is that "no results" reads as "nothing wrong". A module
// that did not run must be as visible in the export as it is in the report.
describe("coverage ledger — a module that did not run cannot vanish", () => {
  const ledger: CoverageRow[] = [
    { module: "M1", name: "Multi-tenant security", status: "ran" },
    { module: "M2", name: "Local pen-test", status: "requires-live-run", reason: "no local Supabase stack in scope" },
    { module: "M8", name: "Test quality", status: "partial", reason: "Stryker dry run failed", subStatus: "sub-step-blocked" },
  ];

  it("emits one warning notification per module that did not fully run", () => {
    const notes = run(toSarif([], { coverage: ledger })).invocations[0].toolExecutionNotifications;
    const gaps = notes.filter((n: { descriptor: { id: string } }) => n.descriptor.id === "harvey/coverage/not-run");
    expect(gaps).toHaveLength(2);
    expect(gaps.every((n: { level: string }) => n.level === "warning")).toBe(true);
    expect(gaps.map((n: { properties: { module: string } }) => n.properties.module)).toEqual(["M2", "M8"]);
  });

  it("carries the reason, not just the status — a gap without one is a silent skip", () => {
    const notes = run(toSarif([], { coverage: ledger })).invocations[0].toolExecutionNotifications;
    expect(notes[0].message.text).toContain("no local Supabase stack in scope");
    expect(notes[1].message.text).toContain("Stryker dry run failed");
  });

  it("also carries the ledger verbatim for consumers that ignore notifications", () => {
    expect(run(toSarif([], { coverage: ledger })).properties.harveyCoverage).toEqual(ledger);
  });

  it("keeps complete module coverage quiet while disclosing unknown legacy readiness", () => {
    const notes = run(toSarif([], { coverage: RAN })).invocations[0].toolExecutionNotifications;
    expect(notes.filter((note: { descriptor: { id: string } }) => note.descriptor.id.startsWith("harvey/coverage/"))).toEqual([]);
    expect(notes.find((note: { descriptor: { id: string } }) => note.descriptor.id === "harvey/readiness/unavailable").message.text).toContain("Whether readiness was requested or executed is unknown");
  });

  it("a ledgerless export must state its scope — there is no silent path", () => {
    const r = run(toSarif([], { coverageAbsent: "mechanical tier only; nine modules not attempted" }));
    const note = r.invocations[0].toolExecutionNotifications[0];
    expect(note.descriptor.id).toBe("harvey/coverage/absent");
    expect(note.level).toBe("warning");
    expect(note.message.text).toContain("nine modules not attempted");
    expect(r.properties.harveyCoverageAbsent).toContain("mechanical tier only");
  });
});

describe("document shape", () => {
  it("is a SARIF 2.1.0 log with declared notification descriptors", () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- reading the emitted JSON as a consumer would
    const log = toSarif([finding()], { coverage: RAN }) as any;
    expect(log.version).toBe("2.1.0");
    expect(log.$schema).toContain("sarif-schema-2.1.0");
    expect(log.runs[0].tool.driver.name).toBe("Harvey");
    const declared = log.runs[0].tool.driver.notifications.map((n: { id: string }) => n.id);
    expect(declared).toContain("harvey/coverage/not-run");
    expect(declared).toContain("harvey/coverage/absent");
  });
});

describe("#975: CWE tags a CWE-indexed consumer can read", () => {
  it("emits both the machine external/cwe/cwe-NNN tag and the human CWE string", () => {
    const r = run(toSarif([finding({ cwe: ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"], owasp: ["A03:2021 - Injection"] })], { coverage: RAN }));
    const tags = r.tool.driver.rules[0].properties.tags as string[];
    expect(tags).toContain("external/cwe/cwe-89");
    expect(tags).toContain("CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')");
    expect(tags).toContain("A03:2021 - Injection");
  });

  it("emits a machine tag for every CWE when a finding carries several", () => {
    const r = run(toSarif([finding({ cwe: ["CWE-79: XSS", "CWE-116: Improper Encoding or Escaping of Output"] })], { coverage: RAN }));
    const tags = r.tool.driver.rules[0].properties.tags as string[];
    expect(tags).toContain("external/cwe/cwe-79");
    expect(tags).toContain("external/cwe/cwe-116");
  });

  it("omits CWE tags entirely for a finding with no CWE (no empty/garbage tag)", () => {
    const r = run(toSarif([finding({ cwe: undefined })], { coverage: RAN }));
    const tags = r.tool.driver.rules[0].properties.tags as string[];
    expect(tags.some((t) => t.startsWith("external/cwe/"))).toBe(false);
  });

  it("#976: tolerates a bare-STRING cwe/owasp without throwing (registry rules ship both shapes)", () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- Finding.cwe is typed string[] but real inputs can carry a bare string
    const r = run(toSarif([finding({ cwe: "CWE-89: SQL Injection" as any, owasp: "A03:2021 - Injection" as any })], { coverage: RAN }));
    const tags = r.tool.driver.rules[0].properties.tags as string[];
    expect(tags).toContain("external/cwe/cwe-89");
    expect(tags).toContain("CWE-89: SQL Injection");
    expect(tags).toContain("A03:2021 - Injection");
  });
});

describe("SARIF independent export contract (#2100)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- this deliberately consumes serialized, untrusted SARIF before schema validation.
  const consumerErrors = (log: any): string[] => {
    const errors: string[] = [];
    for (const [runIndex, sarifRun] of (log.runs ?? []).entries()) {
      const rules = new Set((sarifRun.tool?.driver?.rules ?? []).map((rule: { id?: unknown }) => rule.id));
      const descriptors = new Set((sarifRun.tool?.driver?.notifications ?? []).map((descriptor: { id?: unknown }) => descriptor.id));
      for (const [resultIndex, result] of (sarifRun.results ?? []).entries()) {
        if (!rules.has(result.ruleId)) errors.push(`runs[${runIndex}].results[${resultIndex}].ruleId -> ${String(result.ruleId)}`);
        for (const [locationIndex, location] of (result.locations ?? []).entries()) {
          const physical = location.physicalLocation;
          if (typeof physical?.artifactLocation?.uri !== "string" || physical.artifactLocation.uri.length === 0) {
            errors.push(`runs[${runIndex}].results[${resultIndex}].locations[${locationIndex}] missing artifact uri`);
          }
          if (physical?.region?.startLine !== undefined && (!Number.isInteger(physical.region.startLine) || physical.region.startLine < 1)) {
            errors.push(`runs[${runIndex}].results[${resultIndex}].locations[${locationIndex}] invalid startLine`);
          }
        }
      }
      for (const [invocationIndex, invocation] of (sarifRun.invocations ?? []).entries()) {
        for (const [notificationIndex, notification] of (invocation.toolExecutionNotifications ?? []).entries()) {
          if (!descriptors.has(notification.descriptor?.id)) {
            errors.push(`runs[${runIndex}].invocations[${invocationIndex}].toolExecutionNotifications[${notificationIndex}] unresolved descriptor`);
          }
        }
      }
    }
    return errors;
  };

  it("validates the actual serialized multi-rule file and resolves repeated rules, descriptors, and locations", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-sarif-contract-"));
    try {
      const file = join(dir, "findings.sarif");
      const value = toSarif([
        finding(),
        finding({ id: "F-02", location: "src/other.ts:3" }),
        finding({ id: "F-03", taxonomy: "perf_n_plus_one", severity: "Perf", location: "main DB (multiple tables)" }),
      ], { coverage: [RAN[0]!, { module: "M2", name: "Local pen-test", status: "requires-live-run", reason: "no local stack" }] });
      writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
      const serialized = JSON.parse(readFileSync(file, "utf8"));
      expect(validateSarif210(serialized)).toMatchObject({ valid: true, errors: [] });
      expect(consumerErrors(serialized)).toEqual([]);
      expect(serialized.runs[0].tool.driver.rules.map((rule: { id: string }) => rule.id)).toEqual(["secret_service_role_client", "perf_n_plus_one"]);
      expect(serialized.runs[0].results.map((result: { ruleId: string }) => result.ruleId)).toEqual([
        "secret_service_role_client", "secret_service_role_client", "perf_n_plus_one",
      ]);
      expect(serialized.runs[0].results[2].locations).toBeUndefined();
      expect(serialized.runs[0].results[2].properties.precisionTier).toBeUndefined();
      expect(serialized.runs[0].results[2].properties.reachability).toBeUndefined();
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("preserves each same-rule impact and remediation after serialization and reordering", () => {
    const rows = [
      finding({ id: "workflow-200", taxonomy: "M2 — Business logic / workflow state-machine bypass", impact: "A successful response persists an unauthorized state transition.", fix: "Validate every transition before persisting it." }),
      finding({ id: "workflow-500", taxonomy: "M2 — Business logic / workflow state-machine bypass", location: "src/workflow.ts:29", impact: "A failed response still persists an unauthorized state transition.", fix: "Rollback the transition when the downstream response fails." }),
    ];
    const expected = new Map(rows.map(({ id, impact, fix }) => [id, { impact, fix }]));
    const consume = (input: Finding[]) => {
      const serialized = JSON.parse(JSON.stringify(toSarif(input, { coverage: RAN })));
      expect(validateSarif210(serialized)).toMatchObject({ valid: true, errors: [] });
      expect(consumerErrors(serialized)).toEqual([]);
      expect(serialized.runs[0].tool.driver.rules).toHaveLength(1);
      expect(serialized.runs[0].results.every((result: { properties: { note?: unknown } }) => result.properties.note === undefined)).toBe(true);
      const details = new Map(serialized.runs[0].results.map((result: { properties: { harveyId: string; impact?: string; fix?: string } }) => [
        result.properties.harveyId,
        { impact: result.properties.impact, fix: result.properties.fix },
      ]));
      expect(details).toEqual(expected);
      return details;
    };

    expect(consume(rows)).toEqual(consume([...rows].reverse()));
  });

  it("validates empty and optional shapes without inventing results or locations", () => {
    const serialized = JSON.parse(JSON.stringify(toSarif([], { coverage: RAN })));
    expect(validateSarif210(serialized)).toMatchObject({ valid: true, errors: [] });
    expect(consumerErrors(serialized)).toEqual([]);
    expect(serialized.runs[0].results).toEqual([]);
  });

  it("rejects required-field, type, rule-reference, and location corruption at the owning consumer", () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- mutations exercise malformed serialized consumer input.
    const good: any = JSON.parse(JSON.stringify(toSarif([finding()], { coverage: RAN })));
    const missingVersion = structuredClone(good);
    delete missingVersion.version;
    expect(validateSarif210(missingVersion).valid).toBe(false);

    const wrongRunsType = structuredClone(good);
    wrongRunsType.runs = {};
    expect(validateSarif210(wrongRunsType).valid).toBe(false);

    const missingMessage = structuredClone(good);
    delete missingMessage.runs[0].results[0].message;
    expect(validateSarif210(missingMessage).valid).toBe(false);

    const missingRule = structuredClone(good);
    missingRule.runs[0].results[0].ruleId = "not-declared";
    expect(consumerErrors(missingRule)).toContain("runs[0].results[0].ruleId -> not-declared");

    const missingUri = structuredClone(good);
    missingUri.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri = "";
    expect(consumerErrors(missingUri)).toContain("runs[0].results[0].locations[0] missing artifact uri");
  });

  it("binds the official schema bytes and validator version to the committed provenance receipt", () => {
    const root = join(process.cwd(), "src", "__fixtures__", "schemas");
    const provenance = JSON.parse(readFileSync(join(root, "provenance.json"), "utf8")) as {
      files: Array<{ path: string; bytes: number; sha256: string }>;
    };
    for (const entry of provenance.files) {
      const bytes = readFileSync(join(root, entry.path));
      expect(bytes.length).toBe(entry.bytes);
      expect(createHash("sha256").update(bytes).digest("hex")).toBe(entry.sha256);
    }
    const require = createRequire(import.meta.url);
    expect((require("ajv/package.json") as { version: string }).version).toBe("8.18.0");
  });
});

const readinessScratch: string[] = [];
afterEach(() => { for (const root of readinessScratch.splice(0)) rmSync(root, { recursive: true, force: true }); });

async function sarifReadinessFixture() {
  const root = mkdtempSync(join(tmpdir(), "harvey-readiness-sarif-")); readinessScratch.push(root);
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "sarif-readiness", packageManager: "npm@10.9.2", workspaces: ["apps/*"] }));
  writeFileSync(join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
  for (const name of ["a", "b"]) {
    mkdirSync(join(root, "apps", name), { recursive: true });
    writeFileSync(join(root, "apps", name, "package.json"), JSON.stringify({ name, scripts: { test: "node test.cjs" } }));
  }
  const plan = discoverReadinessPlan(root);
  const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(root));
  const ctx = createReadinessReceiptContext(plan, { approvedEnvNames: ["READINESS_TOKEN"], environment: { READINESS_TOKEN: "sarif-known-value-1898" } });
  const receipts = plan.stages.map((stage) => createReadinessNotAssessedReceipt(ctx, stage.id, { reasonCode: "sarif-source-fixture", reason: `Original reason for ${stage.id}; sarif-known-value-1898`, provenance: [`original ${stage.id} provenance`], falsifier: `Authorize and retain ${stage.id}`, assessedAt: "2026-09-26T00:00:00.000Z", blockedByStageIds: stage.prerequisiteStageIds }));
  const execution = closeReadinessExecutionV1(ctx, { binding, receipts, cleanup: { status: "not-required", root: null, reason: "Schema fixture created no target processes" } });
  const pair = createReadinessArtifactsV1(ctx, { binding, execution });
  const exported = prepareReadinessPlanExportV1(ctx);
  return assembleReadinessDelivery({ artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson }, bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 }, rawPlanExport: exported.status === "ready" ? { status: "ready" } : exported });
}

describe("readiness SARIF client delivery (#1898)", () => {
  it("preserves every original workspace edge, receipt, reason and full carrier without manufacturing findings", async () => {
    const readiness = await sarifReadinessFixture();
    const log = toSarif([], { coverage: RAN }, { readiness });
    expect(validateSarif210(log).valid).toBe(true);
    const result = run(log);
    expect(result.results).toEqual([]);
    expect(result.properties.harveyReadiness).toEqual(readiness);
    const notices = result.invocations[0].toolExecutionNotifications;
    const workspaces = notices.filter((row: { descriptor: { id: string } }) => row.descriptor.id === "harvey/readiness/workspace");
    const stages = notices.filter((row: { descriptor: { id: string } }) => row.descriptor.id === "harvey/readiness/stage");
    expect(workspaces.map((row: { properties: { workspace: { id: string } } }) => row.properties.workspace.id)).toEqual(readiness.descriptor.workspaces.map((row) => row.id));
    expect(stages.map((row: { properties: { receipt: { stageId: string } } }) => row.properties.receipt.stageId)).toEqual(readiness.execution.stages.map((row) => row.stageId));
    for (const [index, receipt] of readiness.execution.stages.entries()) {
      expect(stages[index].properties.receipt).toEqual(receipt);
      if (receipt.status !== "passed") expect(stages[index].message.text).toContain(receipt.diagnostic.reason);
      expect(stages[index].properties.workspaceIds).toEqual(readiness.descriptor.workspaces.filter((row) => row.stageIds.includes(receipt.stageId)).map((row) => row.id));
      expect(stages[index].properties.artifactReferences).toEqual(readiness.artifactReferences);
    }
    expect(JSON.stringify(log)).not.toContain("sarif-known-value-1898");
    expect(result.properties.harveyReadiness.interpretation).toEqual({ executionAuthenticity: "not-established", executionAuthority: "none", qualityScore: "not-defined", targetTestAssertions: "not-measured" });
  });

  it("exports fresh not-requested and historical absence as distinct warning disclosures", () => {
    const legacy = run(toSarif([], { coverage: RAN }));
    const fresh = run(toSarif([], { coverage: RAN }, { readiness: createReadinessDisclosureV1("not-requested") }));
    expect(legacy.properties.harveyReadiness.reasonCode).toBe("readiness-field-absent");
    const sarifText = JSON.stringify(legacy.properties.harveyReadiness);
    for (const claim of ["fresh audit", "run-audit fresh invocation", "imported historical evidence"]) expect(sarifText).not.toContain(claim);
    expect(legacy.properties.harveyReadiness.reason).toBe(createReadinessDisclosureV1("readiness-field-absent").reason);
    expect(fresh.properties.harveyReadiness.reasonCode).toBe("not-requested");
    for (const result of [legacy, fresh]) expect(result.invocations[0].toolExecutionNotifications[0].level).toBe("warning");
  });

  it("refuses receipt loss, unknown delivery versions and malformed declared comparison", async () => {
    const readiness = await sarifReadinessFixture();
    const lost = structuredClone(readiness); lost.execution.stages.pop();
    expect(() => toSarif([], { coverage: RAN }, { readiness: lost })).toThrow(/readiness/);
    expect(() => toSarif([], { coverage: RAN }, { readiness: { ...readiness, schemaVersion: 999 } as unknown as typeof readiness })).toThrow(/readiness/);
    const diff = diffReadiness(readiness, readiness);
    const log = toSarif([], { coverage: RAN }, { readiness, readinessDiff: diff });
    expect(run(log).properties.harveyReadinessDiff).toEqual(diff);
    expect(validateSarif210(log).valid).toBe(true);
    const changed = structuredClone(diff); changed.entries.pop();
    expect(() => toSarif([], { coverage: RAN }, { readiness, readinessDiff: changed })).toThrow(/Readiness diff/);
  });
});
