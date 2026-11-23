import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { observeDependencyCorpusPairs } from "./calibration/dependency-pairings.js";
import { observeRuntimeCorpusPairs } from "./calibration/runtime-pairings.js";
import { selectFreeFindings, selectGradedFindings } from "../quick-scan.js";
import { parsePackageLock, parsePnpmLock, parseYarnLock } from "../sbom.js";

const provider = vi.hoisted(() => ({ mode: "complete" as "complete" | "missing-source" | "missing-package" | "empty-packages" }));

// Only the external provider is substituted. Package identities come from the unchanged fixture
// bytes, independently of Harvey's parser; inventory, reconciliation and registry emission run.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], options: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, options as never);
    const selected = args.at(-1)!;
    if (!selected.includes("/targets/calibration/") || !args.includes("--all-packages")) {
      throw new Error("Unexpected dependency pairing provider invocation");
    }
    // GitLab #1719: the lockfile-sync positive is the calibration root, whose inventory selects every
    // nested lockfile too. The lockfile-sync producer reads only that inventory, so these are answered
    // from the committed bytes, without the network, and with the resolved versions OSV accepts. The
    // test-quality root below keeps its independent reading.
    if (!selected.endsWith("/targets/calibration/test-quality/package-lock.json")) {
      const text = readFileSync(selected, "utf8");
      const parsed = selected.endsWith("pnpm-lock.yaml") ? parsePnpmLock(text) : selected.endsWith("yarn.lock") ? parseYarnLock(text) : parsePackageLock(text);
      const resolved = parsed.components.filter((component) => /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/.test(component.version) && component.version !== "0.0.0-use.local");
      return JSON.stringify({ results: [{ source: { path: selected }, packages: resolved.map((component) => ({ package: { name: component.name, version: component.version, ecosystem: "npm" } })) }] });
    }
    const lock = JSON.parse(readFileSync(selected, "utf8")) as { packages: Record<string, { name?: string; version?: string; link?: boolean }> };
    const packages = Object.entries(lock.packages).filter(([path, metadata]) => path.includes("node_modules/") && !metadata.link).map(([path, metadata]) => ({
      package: { name: metadata.name ?? path.split("node_modules/").at(-1)!, version: metadata.version!, ecosystem: "npm" },
    }));
    const supplied = provider.mode === "missing-package"
      ? packages.filter((entry) => entry.package.name !== packages[0]!.package.name)
      : provider.mode === "empty-packages" ? [] : packages;
    return JSON.stringify({ results: [{ ...(provider.mode === "missing-source" ? {} : { source: { path: selected } }), packages: supplied }] });
  }) };
});
import { committedScanFindings, freeCountCoverage, freeCountOutsideUnits, harveySemgrepRules, pairUnits, ruleCorpusPairings, stem, twinKey, TWIN_BACKLOG, TWIN_BACKLOG_REASONS, UNSCORED_OUTSIDE_UNITS, type SemgrepRule } from "./rule-corpus-pairing.js";
import { CORPUS } from "./calibration.js";
import type { Finding } from "../findings.js";

describe("#1301 rule ↔ corpus pairing (a rule may not enter the free count unvalidated)", () => {
  it("every harvey-* semgrep rule is claimed by a positive it caught — the half that is fatal", () => {
    const pairings = ruleCorpusPairings();
    expect(pairings.length).toBeGreaterThan(100);
    expect(pairings.filter((p) => p.unpaired).map((p) => `${p.rule}: ${p.unpaired}`)).toEqual([]);
  });

  it("NEGATIVE CONTROL — an unpaired rule fails the check, in each of the three ways a rule can be unpaired", () => {
    const findings = committedScanFindings();
    const real = harveySemgrepRules().find((r) => r.id === "harvey-redos-literal")!;

    // (1) a brand-new rule shipped with no fixture at all.
    const invented: SemgrepRule = { id: "harvey-invented", file: "invented.yml", taxonomy: "src.scan.rules.semgrep.harvey-invented" };
    expect(ruleCorpusPairings([invented], findings)[0]?.unpaired).toMatch(/fires on nothing/);

    // (2) a rule that fires, but no positive entry scores it — the corpus would not notice it dying.
    const orphan: Finding = { ...findings[0]!, taxonomy: invented.taxonomy, location: "src/nowhere/orphan.ts:1" };
    expect(ruleCorpusPairings([invented], [...findings, orphan])[0]?.unpaired).toMatch(/no POSITIVE corpus entry/);

    // (3) a paired rule that starts firing on the only benign twin it has.
    const clean = ruleCorpusPairings([real], findings)[0]!;
    expect(clean.unpaired).toBeUndefined();
    expect(clean.twinless).toBeUndefined();
    const soleTwin = CORPUS.filter((e) => e.kind === "positive" || e.id === clean.twin!.entry);
    expect(ruleCorpusPairings([real], findings, soleTwin)[0]?.twinless).toBeUndefined();
    const onTwin: Finding = { ...findings[0]!, taxonomy: real.taxonomy, location: `${clean.twin!.fixture}:1` };
    expect(ruleCorpusPairings([real], [...findings, onTwin], soleTwin)[0]?.twinless).toMatch(/also carries a hit from this rule/);
  });

  it("resolves a rule that renames its taxonomy via metadata.harveyTaxonomy, which keying on the id alone would score as never firing", () => {
    const overridden = harveySemgrepRules().filter((r) => r.taxonomy !== `src.scan.rules.semgrep.${r.id}`);
    expect(overridden.length).toBeGreaterThan(0);
    for (const r of overridden) expect(ruleCorpusPairings([r], committedScanFindings(), CORPUS)[0]?.positives.length).toBeGreaterThan(0);
  });
});

// #1414 — the gate above covers `harvey-*` semgrep rules. `precisionTier: "high"` does not. These
// hold the difference to a MEASURED number, and prove the per-rule prototype can actually withhold
// something, so "it drops zero today" reads as a measurement rather than as dead code.
describe("#1414 free-count coverage of the pairing gate, and the per-rule gate prototype", () => {
  it("MEASURES the share of the free count the pairing gate does not reach — it is not 100%", () => {
    const c = freeCountCoverage();
    expect(c.highTier).toBeGreaterThan(100);
    expect(c.coveredByPairingGate + c.outsidePairingGate).toBe(c.highTier);
    // The claim #1301 shipped — that an unvalidated rule never reaches a client's grade — is false for a
    // third of this population, and this is the assertion that keeps that fact from being
    // re-forgotten. It fails the day someone widens the gate to cover everything — which would be
    // good news, and should be a deliberate edit here rather than a silent one.
    expect(c.outsidePairingGate).toBeGreaterThan(0);
    expect(c.outsideTaxonomies).toContain("Committed credential");
    // A secret scanner, an AST detector and a dependency check are all in the uncovered set, so the
    // gap is structural (several engines), not one stray taxonomy.
    expect(c.outsideTaxonomies.length).toBeGreaterThan(5);
  });

  it("the per-rule gate withholds nothing today, because the build gate keeps the unpaired set empty", () => {
    expect(ruleCorpusPairings().filter((p) => p.unpaired)).toEqual([]);
    expect(freeCountCoverage().droppedByPerRuleGate).toEqual([]);
  });

  // #1676: the total was already measured; the SPLIT is what makes it actionable, and what makes a
  // brand-new engine entering the free count visible instead of absorbed into one percentage.
  it("names WHICH engines the uncovered share comes from, not just how big it is", () => {
    const byEngine = freeCountCoverage().byEngine;
    expect(byEngine.length).toBeGreaterThan(2);
    expect(byEngine.reduce((n, e) => n + e.findings, 0)).toBe(freeCountCoverage().outsidePairingGate);
    expect(byEngine.map((e) => e.engine)).toContain("secret scanners (gitleaks/trufflehog)");
    expect(byEngine.map((e) => e.engine)).toContain("dependency / supply-chain / licence checks");
  });

  // #1676 — the sum above holds over the committed artifact for a reason that is an accident: ids
  // are unique there. The accumulator used to key on `f.id`, so on a LIVE run 78 findings outside
  // the gate rendered as engine rows summing to 71. This asserts the arithmetic on an input where
  // ids repeat, which is the only place the two implementations differ.
  it("the engine rows still sum to the headline when two findings share an id", () => {
    const findings = committedScanFindings();
    const base = freeCountCoverage(findings);
    const outsideTaxa = new Set(base.outsideTaxonomies);
    const twin = findings.find((f) => f.precisionTier === "high" && outsideTaxa.has(f.taxonomy))!;
    const c = freeCountCoverage([...findings, { ...twin, location: "src/elsewhere/same-id.ts:1" }]);
    expect(c.outsidePairingGate).toBe(base.outsidePairingGate + 1);
    expect(c.byEngine.reduce((n, e) => n + e.findings, 0)).toBe(c.outsidePairingGate);
  });

  it("NEGATIVE CONTROL — the per-rule gate DOES withhold an unpaired rule's findings", () => {
    // Without this, "drops 0" is indistinguishable from a filter that drops nothing ever.
    const findings = committedScanFindings();
    const invented: SemgrepRule = { id: "harvey-invented-1414", file: "invented.yml", taxonomy: "src.scan.rules.semgrep.harvey-invented-1414" };
    // #1676: the location matters. This used to reuse the first high-tier finding's location
    // (`[source] .env:9`), which IS scored by P-ENV-COMMITTED — so the rule read as unpaired only
    // because the old empty-string `stem` made its own fixture its only twin candidate. Once that
    // collision was fixed the rule reads as twinless-but-positively-claimed, a DIFFERENT state that
    // is correctly not withheld. Plant it where no corpus positive scores it, which is what
    // "unvalidated" is meant to mean.
    const hit: Finding = { ...findings.find((f) => f.precisionTier === "high")!, id: "INVENTED-1", taxonomy: invented.taxonomy, location: "src/nowhere/orphan-1414.ts:1" };
    const rules = [...harveySemgrepRules(), invented];
    const withHit = [...findings, hit];
    const c = freeCountCoverage(withHit, rules, ruleCorpusPairings(rules, withHit));
    expect(c.droppedByPerRuleGate).toEqual(["INVENTED-1"]);
    // ...and the same finding is NOT in the uncovered set, because its rule IS enumerated — the two
    // measurements answer different questions and must not collapse into one.
    expect(c.outsideTaxonomies).not.toContain(invented.taxonomy);
  });
});

// #1676 — the pairing-equivalent gate for the engines OUTSIDE `harvey-*`, and the ratchet over the
// negative half that fixing `.npmrc` exposed.
//
// #1414's stated reason for stopping at a measurement was that these engines have "different notions
// of positive and benign twin, and none of them is a rule id you can pair against a corpus row".
// Re-tested: false of the predicate as written. `pairUnits` keys on taxonomy and derives twins from
// fixture names; only the ENUMERATION was semgrep-shaped.
describe("#1676 outside-engine pairing, and the twin ratchet", () => {
  const targetDir = fileURLToPath(new URL("../../targets/calibration/", import.meta.url));
  let executedPairs: Awaited<ReturnType<typeof observeDependencyCorpusPairs>>;
  let runtimePairs: ReturnType<typeof observeRuntimeCorpusPairs>;
  beforeAll(async () => {
    executedPairs = await observeDependencyCorpusPairs(targetDir);
    runtimePairs = observeRuntimeCorpusPairs(targetDir);
  });
  const outside = (): ReturnType<typeof pairUnits> => pairUnits(freeCountOutsideUnits(), committedScanFindings(), CORPUS, [...executedPairs, ...runtimePairs]);

  it("proves dependency disclosure and missing-lockfile presence against executed existing roots", () => {
    const rows = outside();
    expect(executedPairs.map((pair) => pair.detector).sort()).toEqual(["dependency-license", "dependency-pinning", "lockfile-presence", "lockfile-sync", "manifest-osv-advisories", "osv-advisories"]);
    for (const pair of executedPairs.filter((candidate) => candidate.detector === "lockfile-presence" || candidate.detector === "osv-advisories")) {
      expect(freeCountOutsideUnits().some((unit) => unit.id === pair.unit), pair.unit).toBe(true);
      expect(rows.find((row) => row.rule === pair.unit)?.twin?.fixture).toBe("test-quality");
      expect(pair.negative.receipt.status).toBe("ran");
      expect(pair.negative.receipt.unitsExamined).toBeGreaterThan(0);
      expect(pair.positive.assessment.inventory.inputs).toContainEqual(expect.objectContaining({ path: "package.json", disposition: "missing-input" }));
      const lockHash = createHash("sha256").update(readFileSync(`${targetDir}/test-quality/package-lock.json`)).digest("hex");
      expect(pair.negative.execution.inventorySha256).toBe(pair.negative.assessment.inventory.sha256);
      expect(pair.negative.execution.inputs).toEqual([{ path: "package-lock.json", sha256: lockHash, status: "completed" }]);
      expect(pair.negative.assessment.status).toBe("assessed");
      expect(pair.negative.assessment.invocations).toEqual([expect.objectContaining({ path: "package-lock.json", sha256: lockHash, status: "assessed" })]);
      expect(pair.negative.assessment.invocations[0]!.examinedPackages.length).toBeGreaterThan(0);
    }
    const disclosure = executedPairs.flatMap((pair) => pair.positive.findings).find((finding) => finding.id === "DEP-OSV-00")!;
    expect(disclosure.precisionTier).toBe("high");
    expect(disclosure.severity).toBe("Info");
    expect(selectFreeFindings([disclosure])).toEqual([disclosure]);
    expect(selectGradedFindings([disclosure])).toEqual([]);
  });

  // GitLab #1719: the calibration root's manifest declares dependencies its package-lock.json does not
  // record (positive); test-quality's lockfile records every one its manifest declares (twin).
  it("proves the lockfile-sync unit against the executed calibration root and the in-sync test-quality root", () => {
    const pair = executedPairs.find((candidate) => candidate.detector === "lockfile-sync")!;
    expect(pair.unit).toBe("Lockfile out of sync with manifest");
    expect(pair.positive.findings.map((finding) => finding.id).sort()).toEqual([
      "SUP-LOCKFILE-DRIFT-package.json#expres", "SUP-LOCKFILE-DRIFT-package.json#jsonwebtoken",
      "SUP-LOCKFILE-DRIFT-package.json#next-auth", "SUP-LOCKFILE-DRIFT-package.json#react-supabase-helpers",
    ]);
    expect(pair.negative.findings).toEqual([]);
    expect(pair.negative.receipt.status).toBe("ran");
    expect(pair.negative.receipt.unitsExamined).toBeGreaterThan(0);
  });

  // GitLab #1503: the declared-range disclosure twins two lockfile-less roots replaying the committed
  // OSV snapshot — one with a dist-tag the check has no range for, one fully assessable.
  it("proves the declared-range disclosure against an executed fully-assessed lockfile-less root", () => {
    const pair = executedPairs.find((candidate) => candidate.detector === "manifest-osv-advisories")!;
    expect(pair.unit).toBe("Known-vulnerable dependency — declared range not assessed");
    expect(freeCountOutsideUnits().some((unit) => unit.id === pair.unit)).toBe(true);
    expect(outside().find((row) => row.rule === pair.unit)?.twin?.fixture).toBe("fixtures/b29-next-patched-transitive");
    expect(pair.positive.receipt).toMatchObject({ detector: "manifest-osv-advisories", status: "ran" });
    expect(pair.positive.findings.find((finding) => finding.id === "DEP-OSVQ-00")?.evidence).toContain("package.json#next: \"latest\" is not a semver range");
    expect(pair.negative.receipt).toMatchObject({ detector: "manifest-osv-advisories", status: "ran" });
    expect(pair.negative.receipt.examinedUnitIdentities.map((unit) => unit.identity)).toEqual(["package.json#next"]);
    expect(pair.negative.findings.some((finding) => finding.taxonomy === pair.unit)).toBe(false);
  });

  // GitLab #1768: "Copyleft license conflict" findings sit at a manifest coordinate, so it twins through an
  // executed pair: the calibration root (its lockfile resolves an LGPL package no manifest declares) is the
  // positive and test-quality (every resolved package records a permissive license) is the benign twin.
  it("proves the copyleft-license unit against the executed calibration root and a permissive-only lockfile root", () => {
    const pair = executedPairs.find((candidate) => candidate.detector === "dependency-license")!;
    expect(pair.unit).toBe("Copyleft license conflict");
    expect(freeCountOutsideUnits().some((unit) => unit.id === pair.unit)).toBe(true);
    expect(outside().find((row) => row.rule === pair.unit)?.twin?.fixture).toBe("test-quality");
    expect(pair.positive.fixture).toBe("package.json");
    expect(pair.positive.receipt).toMatchObject({ detector: "dependency-license", status: "ran" });
    const copyleft = pair.positive.findings.filter((finding) => finding.taxonomy === pair.unit);
    expect(copyleft.length).toBeGreaterThan(0);
    expect(copyleft.map((finding) => finding.evidence).join("\n")).toContain("LGPL-3.0-or-later");
    expect(pair.negative.receipt).toMatchObject({ detector: "dependency-license", status: "ran" });
    expect(pair.negative.receipt.unitsExamined).toBeGreaterThan(0);
    expect(pair.negative.findings.some((finding) => finding.taxonomy === pair.unit)).toBe(false);
  });

  // GitLab #1090: "Unpinned dependency" findings sit at manifest coordinates, so it twins through
  // an executed exact-pin root; the caret-ranged test-quality root is the executed positive.
  it("proves the unpinned-range unit against an executed caret-ranged root and an executed exact-pin root", () => {
    const pair = executedPairs.find((candidate) => candidate.detector === "dependency-pinning")!;
    expect(pair.unit).toBe("Unpinned dependency");
    expect(freeCountOutsideUnits().some((unit) => unit.id === pair.unit)).toBe(true);
    expect(outside().find((row) => row.rule === pair.unit)?.twin?.fixture).toBe("fixtures/b29-next-patched-transitive");
    expect(pair.positive.fixture).toBe("test-quality");
    expect(pair.positive.receipt).toMatchObject({ detector: "dependency-pinning", status: "ran" });
    expect(pair.positive.findings.some((finding) => finding.taxonomy === pair.unit && finding.precisionTier === "high")).toBe(true);
    expect(pair.negative.receipt).toMatchObject({ detector: "dependency-pinning", status: "ran", findings: 0 });
    expect(pair.negative.receipt.unitsExamined).toBe(1);
    expect(pair.negative.findings.some((finding) => finding.taxonomy === pair.unit)).toBe(false);
  });

  // GitLab #1498: the runtime producer's three taxonomies twin against executed fixture roots too.
  it("proves the runtime-interpreter units against executed positive and benign roots", () => {
    const rows = outside();
    expect(runtimePairs.map((pair) => pair.unit).sort()).toEqual(["Coverage — runtime interpreter version not assessed", "EOL runtime interpreter", "Known-vulnerable runtime interpreter"]);
    for (const pair of runtimePairs) {
      expect(freeCountOutsideUnits().some((unit) => unit.id === pair.unit), pair.unit).toBe(true);
      expect(rows.find((row) => row.rule === pair.unit)?.twin?.fixture, pair.unit).toBe(pair.negative.fixture);
      expect(pair.positive.receipt).toMatchObject({ detector: "runtime-interpreter-version", status: "ran" });
      expect(pair.negative.receipt).toMatchObject({ detector: "runtime-interpreter-version", status: "ran", findings: 0 });
      expect(pair.negative.receipt.unitsExamined).toBeGreaterThan(0);
    }
  });

  // #1781: one test per paired unit. Looping all pairs in one test blocked the worker for 15.8 s on
  // a quiet host (MEASURED 2026-11-08, about 2 s a pair) and 45.8 s under load 60-82, past the 30 s
  // budget; each test's budget now covers one pair's eight pairUnits calls.
  const PAIRED_UNITS: ReadonlyArray<readonly ["executed" | "runtime", number]> = [
    ["executed", 0], ["executed", 1], ["executed", 2], ["executed", 3], ["executed", 4], ["executed", 5], ["runtime", 0], ["runtime", 1], ["runtime", 2],
  ];
  it("pairs the nine units the split tests below cover, so a new pair cannot escape them", () => {
    expect(executedPairs).toHaveLength(PAIRED_UNITS.filter(([venue]) => venue === "executed").length);
    expect(runtimePairs).toHaveLength(PAIRED_UNITS.filter(([venue]) => venue === "runtime").length);
  });

  it.each(PAIRED_UNITS)("rejects a vanished production positive, a false fire on the benign root, and an unexamined negative: %s pair %i", (venue, index) => {
    const findings = committedScanFindings();
    const units = freeCountOutsideUnits(findings);
    for (const original of [(venue === "executed" ? executedPairs : runtimePairs)[index]!]) {
      const omitted = structuredClone(original);
      omitted.positive.findings = omitted.positive.findings.filter((finding) => finding.taxonomy !== omitted.unit);
      omitted.positive.receipt.findings = omitted.positive.findings.length;
      expect(pairUnits(units, findings, CORPUS, [omitted]).find((row) => row.rule === original.unit)?.unpaired).toBeDefined();
      for (const location of [original.negative.entry.location, "(repo-wide)", "unexpected/outside-selected-input.js:99"]) {
        for (const precisionTier of ["high", "review"] as const) {
          const falseFire = structuredClone(original);
          falseFire.negative.findings.push({ ...original.positive.findings.find((finding) => finding.taxonomy === original.unit)!, location, precisionTier });
          falseFire.negative.receipt.findings = falseFire.negative.findings.length;
          expect(pairUnits(units, findings, CORPUS, [falseFire]).find((row) => row.rule === original.unit)?.twinless, `${original.unit}: ${precisionTier} at ${location}`).toMatch(/also fires/);
        }
      }
      const unexamined = structuredClone(original);
      unexamined.negative.receipt.unitsExamined = 0;
      unexamined.negative.receipt.examinedUnitIdentities = [];
      expect(pairUnits(units, findings, CORPUS, [unexamined]).find((row) => row.rule === original.unit)?.twinless).toBeDefined();
    }
  });

  it("rejects the disclosure pair when its artifact row or its answer-key row is removed", () => {
    const findings = committedScanFindings();
    const units = freeCountOutsideUnits(findings);
    const disclosure = executedPairs.find((pair) => pair.detector === "osv-advisories")!;
    const withoutArtifactRow = findings.filter((finding) => finding.taxonomy !== disclosure.unit);
    expect(pairUnits(units, withoutArtifactRow, CORPUS, executedPairs).find((row) => row.rule === disclosure.unit)?.unpaired).toBeDefined();
    const withoutAnswer = CORPUS.filter((entry) => entry.id !== disclosure.positive.entry);
    expect(pairUnits(units, findings, withoutAnswer, executedPairs).find((row) => row.rule === disclosure.unit)?.unpaired).toBeDefined();
  });

  it.each(["missing-source", "missing-package", "empty-packages"] as const)("rejects %s from the actual selected provider input before scoring a clean root", async (mode) => {
    provider.mode = mode;
    try {
      await expect(observeDependencyCorpusPairs(targetDir)).rejects.toThrow(/OSV required live execution/);
    } finally {
      provider.mode = "complete";
    }
  });

  it("pairs the outside engines with the SAME predicate, and every one of them is either paired or disclosed", () => {
    const rows = outside();
    expect(rows.length).toBeGreaterThan(10);
    // Nothing is silently unaccounted: a row is paired, on the twin backlog, or on the unscored list.
    const unscored = new Set(UNSCORED_OUTSIDE_UNITS.map((u) => u.unit));
    const backlog = new Set(TWIN_BACKLOG);
    const unaccounted = rows.filter((r) => (r.unpaired && !unscored.has(r.rule)) || (r.twinless && !backlog.has(r.rule)));
    expect(unaccounted.map((r) => `${r.rule}: ${r.unpaired ?? r.twinless}`)).toEqual([]);
    // ...and the gate is not vacuous: some outside units genuinely pair on both halves today.
    expect(rows.filter((r) => r.twin !== undefined).length).toBeGreaterThan(0);
  });

  it("holds every UNSCORED_OUTSIDE_UNITS row to a real reason, and a row that gained a positive fails as STALE", () => {
    const rows = outside();
    for (const u of UNSCORED_OUTSIDE_UNITS) {
      expect(u.reason, u.unit).toMatch(/MEASURED \d{4}-\d{2}-\d{2}/);
      // The stale direction: an entry here claims nothing scores this taxonomy. If something does
      // now, the disclosure is a lie and must be deleted rather than left standing.
      expect(rows.find((r) => r.rule === u.unit)?.unpaired, `${u.unit} now HAS a scoring positive`).toBeDefined();
    }
  });

  // The ratchet, in both directions. A green list that can only ever be read is not a gate.
  it("TWIN_BACKLOG can only shrink — every id on it is still twinless, and nothing twinless is off it", () => {
    const rows = [...ruleCorpusPairings(), ...outside()];
    const twinless = new Set(rows.filter((r) => r.twinless).map((r) => r.rule));
    expect([...twinless].filter((id) => !TWIN_BACKLOG.includes(id)).sort()).toEqual([]);
    expect(TWIN_BACKLOG.filter((id) => !twinless.has(id)).sort()).toEqual([]);
    // The population, stated beside the list so its size is part of the assertion.
    expect(TWIN_BACKLOG.length).toBe(twinless.size);
  });

  // GitLab #1090: a backlog row is legitimate only with a structured reason, and a reason is
  // legitimate only while its row is still twinless. Held in lockstep, both directions.
  it("every TWIN_BACKLOG row carries a MEASURED reason with a falsifier, and no reason outlives its row", () => {
    expect(TWIN_BACKLOG_REASONS.map((r) => r.unit).sort()).toEqual([...TWIN_BACKLOG].sort());
    for (const r of TWIN_BACKLOG_REASONS) {
      expect(r.reason, r.unit).toMatch(/MEASURED \d{4}-\d{2}-\d{2}/);
      expect(r.falsifier, r.unit).toMatch(/exit 127/);
    }
  });

  // GitLab #1090: the identity the derivation compares reads through three framework conventions
  // and nothing else. The first three assertions are the benign twins that existed and were
  // invisible; the last two are the shapes a broader collapse would wrongly merge.
  it("twinKey reads through App Router handlers, edge-function index files and migration versions only", () => {
    expect(twinKey("app/api/ar-debug-env/route.ts")).toBe("app/api/ar-debug-env");
    expect(twinKey("src/owasp-nextjs/app/api/revalidate-open-guarded/route.ts")).toBe("src/owasp-nextjs/app/api/revalidate-open-guarded");
    expect(twinKey("lib/app/route.ts")).toBe("lib/app/route");
    expect(twinKey("supabase/functions/send-email-safe/index.ts")).toBe("supabase/functions/send-email-safe");
    expect(twinKey("supabase/migrations/20260726000003_owasp_mt_isolation-safe.sql")).toBe("supabase/migrations/owasp_mt_isolation-safe");
    expect(twinKey("dead/index.ts")).toBe("dead/index");
    expect(twinKey("pages/api/order/get-scoped.js")).toBe("pages/api/order/get-scoped");
    // The derivation itself: a sibling directory's route.ts pairs; a route-safe.ts in the same
    // directory, which Next.js would not serve, does not.
    const real = harveySemgrepRules().find((r) => r.id === "harvey-internal-state-response")!;
    const findings = committedScanFindings();
    expect(ruleCorpusPairings([real], findings)[0]?.twin?.fixture).toBe("app/api/ar-debug-env-safe/route.ts");
    const corpusWithFlatTwin = CORPUS.map((e) => (e.id === "N-VERBOSE-ERROR-LOGGED-NOT-RETURNED" ? { ...e, location: "app/api/ar-debug-env/route-safe.ts" } : e));
    expect(ruleCorpusPairings([real], findings, corpusWithFlatTwin)[0]?.twinless).toMatch(/no benign twin fixture/);
  });

  // GitLab #1090: the `-` boundary. Before it, `supabase/migrations/<v>_rls.sql` answered as the
  // twin of every rls_disable_* migration because `rls` is a bare prefix of `rls_disable_hotfix`.
  it("a bare prefix is not a twin — the fired name must extend the candidate's base at a `-`", () => {
    const findings = committedScanFindings();
    const unit = [{ id: "Migration disables RLS on a public table (static)", engine: "static-RLS migration checks", taxonomy: "Migration disables RLS on a public table (static)" }];
    const twin = pairUnits(unit, findings, CORPUS)[0]?.twin;
    expect(twin?.fixture).toBe("supabase/migrations/20260728000005_rls_disable_hotfix-safe.sql");
    // The control: with no negative entry covering that path, the unit is twinless again — it does
    // NOT fall back to `<v>_rls.sql`, which is what the bare-prefix derivation used to answer.
    const uncovered = CORPUS.filter((e) => e.kind === "positive" || !twin!.fixture.toLowerCase().includes(e.location.toLowerCase()));
    expect(pairUnits(unit, findings, uncovered)[0]?.twinless).toMatch(/no benign twin fixture/);
  });

  // #1676's core finding, re-derived rather than asserted from a comment: the OLD `stem` mapped a
  // bare dotfile to "", and "" is a prefix of every string, so `.npmrc` was a candidate twin for
  // every rule and passed the silence half for all of them. This is the guard against reintroducing
  // that — it fails if any tracked calibration fixture reduces to an empty stem under the shipped
  // regex.
  //
  // It imports `stem` rather than restating the regex, and that is load-bearing: the version that
  // declared its own `const shippedStem = ...` copy was a duplicate of the thing it guarded, and
  // reverting the production line left it GREEN (MEASURED 2026-08-01, 1 failed / 10 passed — the
  // failure was `TWIN_BACKLOG can only shrink`, catching it by accident). A guard that restates its
  // subject tests the restatement.
  it("EMPTY_STEM_IS_A_UNIVERSAL_TWIN — no calibration fixture reduces to the empty string", () => {
    const tracked = execFileSync("git", ["ls-files", "targets/calibration"], { encoding: "utf8" }).trim().split("\n");
    expect(tracked.length).toBeGreaterThan(100);
    expect(tracked.filter((f) => stem(f.replace(/^targets\/calibration\//, "")) === "")).toEqual([]);
    // ...and the OLD regex DID produce one, so this guard has a subject rather than a population of zero.
    const oldStem = (p: string): string => p.replace(/\.[a-z]+$/i, "");
    const oldEmpty = tracked.filter((f) => oldStem(f.replace(/^targets\/calibration\//, "")) === "");
    // `.npmrc` is the one that mattered: the only empty-stem file tracked under a NEGATIVE entry's
    // location (N-NPM-TOKEN-ENV), which is what made it a candidate twin for every rule at all.
    expect(oldEmpty).toContain("targets/calibration/.npmrc");
  });
});
