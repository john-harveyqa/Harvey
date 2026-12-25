// GitLab #3420 — every registered detector is scored or named with its own reason, "scored" is derived from the
// findings that satisfied planted examples, and an exemption the tree contradicts fails.

import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { cellCoverage, coverageProblems, exemptionProblems, familyCredits, findingAttributor, scoredProducerVerdict } from "./effectiveness-coverage.js";
import { buildExemptions, effectivenessProducerBindings, exemptionCadenceProblems, familyIdentity, patternMatches } from "./effectiveness-registry.js";
import { isPlainClientText } from "./effectiveness-report.js";
import { buildEffectivenessResult, validateEffectivenessResult, type EffectivenessResult } from "./effectiveness-result.js";
import type { EffectivenessExemption, ProducerTier, ProductionProducerBinding } from "./effectiveness-schema.js";
import { UNSCORED_PRODUCERS, unscoredFalsifier, type UnscoredProducer } from "./effectiveness-unscored.js";
import { CORPUS } from "./scan/calibration.js";

const ROOT = process.cwd();
let bindings: readonly ProductionProducerBinding[];
let clean: EffectivenessResult;
// In a hook, not at collection: a throw while collecting would leave no test to fail (#1490). Built once.
beforeEach(() => {
  bindings ??= effectivenessProducerBindings();
  clean ??= buildEffectivenessResult({ bindings });
});
const cellAt = (r: EffectivenessResult, module: AuditModule, tier: ProducerTier) => r.cells.find((c) => c.module === module && c.tier === tier)!;
const familyIds = (id: string): string[] => bindings.filter((b) => b.id === id).flatMap((b) => b.findingFamilies.filter((f) => f.kind === "finding").map((f) => familyIdentity(id, f)));

const newcomer = (module: AuditModule, tier: ProducerTier, id = `detector:newcomer-${module.toLowerCase()}`): ProductionProducerBinding => ({
  id, modules: [module], tiers: [tier], populationClass: "true-finding-producer", deliveryKind: "semantic-call",
  implementations: [{ file: "src/detectors/perf-code.ts", symbol: "detectPerfCodeFindings", kind: "function" }],
  findingFamilies: [{ module, idPattern: "@runtime-id", taxonomyPattern: `${module} — Newcomer`, kind: "finding" }],
});
const reasonFor = (producerId: string, over: Partial<UnscoredProducer> = {}): UnscoredProducer => ({ producerId, name: "A new check", why: "No planted example exists yet.", kind: "empirical", claim: "seeded", provenance: "MEASURED 2026-12-24 — seeded", issue: 3420, ...over });

describe("every registered detector is scored or explained", () => {
  it("closes at every module and tier of the committed tree: scored plus named is registered", () => {
    expect(clean.problems).toEqual([]);
    for (const cell of clean.cells) {
      const at = `${cell.module}/${cell.tier}`;
      const whole = cell.coverage.unscored.filter((entry) => entry.whole);
      expect(cell.coverage.registered, at).toBe(cell.producers);
      expect(cell.coverage.scored + whole.length, at).toBe(cell.producers);
      expect(new Set(cell.coverage.unscored.filter((entry) => !entry.whole).map((entry) => entry.producerId)).size, at).toBe(cell.coverage.inPart);
      for (const entry of cell.coverage.unscored) expect(entry.reason.claim && entry.reason.falsifier && entry.name && entry.why, `${at} ${entry.producerId}`).toBeTruthy();
    }
  });

  it("calls no cell scored while a detector registered there is not", () => {
    const gaps = clean.cells.filter((cell) => cell.coverage.unscored.length > 0);
    expect(gaps.length).toBeGreaterThan(0);
    expect(gaps.filter((cell) => cell.state === "scored" || cell.state === "scored-by-venue").map((cell) => `${cell.module}/${cell.tier}`)).toEqual([]);
    // The other direction: a fully scored cell is not marked down.
    expect(clean.cells.filter((cell) => cell.state === "scored").every((cell) => cell.coverage.scored === cell.producers)).toBe(true);
    expect(clean.cells.some((cell) => cell.state === "scored")).toBe(true);
  });

  it("fails, naming the detector, when one is registered with no planted example and no reason: M7, M8 and every other module, together in one run", () => {
    const tierOf = (module: AuditModule): ProducerTier => (module === "M2" ? "dynamic" : "free");
    const added = [...AUDIT_MODULES].reverse().map((module) => newcomer(module, tierOf(module)));
    const result = buildEffectivenessResult({ bindings: [...added, ...bindings] });
    expect(result.ok).toBe(false);
    for (const module of AUDIT_MODULES) {
      const named = result.problems.filter((p) => p.startsWith(`${module}/${tierOf(module)}: detector:newcomer-${module.toLowerCase()} is a registered detector that no passing answer-key row scores and nobody has explained`));
      expect(named, module).toHaveLength(1);
    }
    expect(cellAt(result, "M6", "free").state).toBe("partially-scored");
    // With a reason written for each, the same registrations pass.
    expect(coverageProblems([...added, ...bindings], result.observations, [...UNSCORED_PRODUCERS, ...added.map((b) => reasonFor(b.id))])).toEqual([]);
  });

  it("fails when a scored detector registers a finding family nothing scores", () => {
    const grown = bindings.map((b) => (b.id === "analytics:m3-facts" ? { ...b, findingFamilies: [...b.findingFamilies, { module: "M3" as const, idPattern: "M3-NEW-*", taxonomyPattern: "Newly registered signal", kind: "finding" as const }] } : b));
    expect(coverageProblems(grown, clean.observations)).toEqual([expect.stringContaining('M3/free: analytics:m3-facts is a registered detector that no passing answer-key row scores and nobody has explained ("Newly registered signal")')]);
  });

  it("fails when a written reason is deleted, and names each detector it spoke for", () => {
    for (const id of ["detector:hook-deps", "mutation:no-coverage", "analytics:m3-facts", "quality:diverged-whole-repo", "detector:slop"]) {
      const problems = coverageProblems(bindings, clean.observations, UNSCORED_PRODUCERS.filter((entry) => entry.producerId !== id));
      expect(problems.length, id).toBeGreaterThan(0);
      expect(problems.every((p) => p.includes(`: ${id} is a registered detector`)), problems.join("\n")).toBe(true);
    }
  });

  it("fails on a reason that is no longer true, twice written, or about nothing registered", () => {
    const withReason = (entry: UnscoredProducer) => coverageProblems(bindings, clean.observations, [...UNSCORED_PRODUCERS, entry]);
    expect(withReason(reasonFor("quality:jscpd"))).toEqual([expect.stringMatching(/^M4\/free: quality:jscpd is recorded as not scored .* and a planted example scores it: retire the entry/)]);
    expect(withReason(reasonFor("detector:hook-deps"))).toContainEqual(expect.stringContaining("detector:hook-deps has 2 reasons"));
    expect(withReason(reasonFor("detector:retired"))).toEqual(["src/effectiveness-unscored.ts: detector:retired is not a registered detector"]);
    expect(withReason(reasonFor("detector:lighthouse", { tiers: ["free"] }))).toEqual(["src/effectiveness-unscored.ts: detector:lighthouse registers nothing at the free tier"]);
    expect(withReason(reasonFor("detector:lighthouse", { families: ["Nothing"] }))).toEqual(['src/effectiveness-unscored.ts: detector:lighthouse registers no finding family "Nothing" at the connected tier']);
  });

  it("refuses a result whose cell drops a detector from its list, or claims to be scored over one", () => {
    const edit = (change: (cell: EffectivenessResult["cells"][number]) => EffectivenessResult["cells"][number]) => validateEffectivenessResult({ ...clean, cells: clean.cells.map((cell) => (cell.module === "M7" && cell.tier === "free" ? change(cell) : cell)) }, { bindings });
    expect(edit((cell) => ({ ...cell, coverage: { ...cell.coverage, unscored: cell.coverage.unscored.slice(1) } }))).toEqual([expect.stringMatching(/^M7\/free: the cell says \d+ of \d+ detectors are scored and lists \d+ not scored/)]);
    expect(edit((cell) => ({ ...cell, state: "scored" }))).toEqual([expect.stringContaining("M7/free: cell state scored does not follow from its observations and detectors (partially-scored)")]);
    expect(edit((cell) => cell)).toEqual([]);
  });

  // GitLab #3462: a reason that counts other detectors is held to the registrations and to the scores.
  it("counts the other detectors of a finding family as the reason does", () => {
    const own = "mechanical:dependency-advisory:next-curated-cves", family = "Known-vulnerable dependency";
    const others = (registered: readonly ProductionProducerBinding[]) => registered
      .filter((b) => b.id !== own && b.populationClass === "true-finding-producer" && b.findingFamilies.some((f) => f.kind === "finding" && f.taxonomyPattern === family));
    const said = (registered: readonly ProductionProducerBinding[]) => others(registered).length === 3
      && others(registered).every((b) => cellAt(clean, "M1", "free").coverage.unscored.every((entry) => entry.producerId !== b.id || !entry.families.includes(family)));
    expect(UNSCORED_PRODUCERS.find((entry) => entry.producerId === own)!.why).toContain("Three other dependency detectors do, and all three are scored.");
    expect(said(bindings)).toBe(true);
    const [first] = others(bindings);
    expect(said(bindings.filter((b) => b !== first))).toBe(false);
    expect(said([...bindings, { ...first!, id: "mechanical:dependency-advisory:newcomer" }])).toBe(false);
  });

  it("gives each detector a reason of its own, in the client's plain words, once per cell", () => {
    for (const key of ["name", "why", "claim"] as const) expect(new Set(UNSCORED_PRODUCERS.map((entry) => entry[key])).size, key).toBe(UNSCORED_PRODUCERS.length);
    for (const entry of UNSCORED_PRODUCERS) for (const text of [entry.name, entry.why]) expect(isPlainClientText(text), `${entry.producerId}: ${text}`).toBe(true);
    for (const cell of clean.cells) {
      const names = cell.coverage.unscored.map((entry) => entry.name);
      expect(new Set(names).size, `${cell.module}/${cell.tier}`).toBe(names.length);
    }
  });
});

describe("scored is derived from the findings that satisfied planted examples", () => {
  it("a module whose planted defects are gone names its detector, whatever else is scored in the run", () => {
    const dark = buildEffectivenessResult({ bindings, corpus: CORPUS.filter((e) => e.module !== "M3" || e.kind === "negative") });
    expect(cellAt(clean, "M3", "free").coverage).toMatchObject({ registered: 1, scored: 1 });
    expect(cellAt(dark, "M3", "free").coverage).toMatchObject({ registered: 1, scored: 0 });
    expect(dark.problems.some((p) => p.startsWith("M3/free: analytics:m3-facts is a registered detector that no passing answer-key row scores"))).toBe(true);
    expect(cellAt(dark, "M7", "free").coverage).toEqual(cellAt(clean, "M7", "free").coverage);
  });

  let attribute: ReturnType<typeof findingAttributor>;
  beforeEach(() => { attribute ??= findingAttributor(ROOT, bindings); });
  const copy = { id: "M4-DUPDW-1", taxonomy: "M4 — Duplication" };
  const csrf = { id: "SEM-1", taxonomy: "src.scan.rules.semgrep.harvey-csrf-missing" };
  const noauth = { id: "SEM-2", taxonomy: "src.scan.rules.semgrep.harvey-server-action-noauth" };

  it("a row two detectors satisfy scores neither, in either order, and a row of its own scores each", () => {
    const shared = [{ rowId: "shared", finding: csrf }, { rowId: "shared", finding: noauth }];
    const own = { rowId: "own", finding: noauth };
    for (const evidence of [[...shared, own], [own, ...shared], [...shared].reverse().concat(own)]) {
      expect(familyCredits(evidence, attribute).map((c) => [c.producerId, c.rowIds])).toEqual([["semgrep:local:harvey-server-action-noauth", ["own"]]]);
    }
    expect(familyCredits([shared[0]!, own], attribute).map((c) => c.producerId).sort()).toEqual(["semgrep:local:harvey-csrf-missing", "semgrep:local:harvey-server-action-noauth"]);
  });

  it("a row also satisfied by a finding of no registered detector scores nothing", () => {
    expect(familyCredits([{ rowId: "r", finding: csrf }, { rowId: "r", finding: { id: "X-1", taxonomy: "nothing registers this" } }], attribute)).toEqual([]);
  });

  it("tells detectors that share a taxonomy apart by the finding's id, and credits neither when it cannot", () => {
    expect(attribute(copy)?.producerId).toBe("quality:diverged-whole-repo");
    expect(attribute({ ...copy, id: "NO-SUCH-HEAD" })).toBeUndefined();
  });

  it("a credit speaks for the tier its rows were scored at and for no other", () => {
    const id = "mutation:no-test-suite";
    const credits = familyIds(id).map((familyId) => ({ producerId: id, familyId, rowIds: ["planted"] }));
    const at = (tier: ProducerTier) => cellCoverage(bindings, [{ tier: "free", credits }], "M8", tier).unscored.some((entry) => entry.producerId === id);
    expect([at("free"), at("connected")]).toEqual([false, true]);
  });

  it("answers the falsifier of a written reason: 0 once scored, 1 while not, 127 when it cannot tell", () => {
    const exit = (id: string, tier?: string) => scoredProducerVerdict(clean.cells, id, tier).exitCode;
    expect([exit("detector:hook-deps", "free"), exit("analytics:m3-facts", "free"), exit("quality:jscpd", "free"), exit("detector:hook-deps", "paid"), exit("detector:hook-deps"), exit("detector:retired", "free")]).toEqual([1, 1, 0, 127, 127, 127]);
    for (const entry of UNSCORED_PRODUCERS) {
      for (const tier of entry.tiers ?? bindings.find((b) => b.id === entry.producerId)!.tiers) {
        expect(unscoredFalsifier(entry, tier)).toContain(`--scored-producer ${entry.producerId} --tier ${tier}`);
        expect(exit(entry.producerId, tier), `${entry.producerId} ${tier}`).toBe(1);
      }
    }
  });
});

// PR 282 review, 282-R1-1: reasons said no planted example exists, from one application's answer key, while the sample
// application behind the public report plants several. Its recorded run is evidence no scorer reads, so it can hold the
// reasons to account: where it holds a finding of an unscored detector, the reason's claim says so, and nowhere else.
describe("a reason is held to the sample application as well as to the scored ones", () => {
  type Finding = { id: string; taxonomy: string };
  let shown: { finding: Finding; owner: ReturnType<ReturnType<typeof findingAttributor>> }[], key: string;
  beforeEach(() => {
    if (shown) return;
    const attribute = findingAttributor(ROOT, bindings);
    shown = (JSON.parse(readFileSync("report-template/sample-capture.json", "utf8")) as { rows: { finding: Finding }[] }).rows.map(({ finding }) => ({ finding, owner: attribute(finding) }));
    key = readFileSync("targets/sample-app/ANSWER-KEY.md", "utf8");
  });
  const familiesOf = (entry: UnscoredProducer) => bindings.filter((b) => b.id === entry.producerId).flatMap((b) => b.findingFamilies.filter((f) => f.kind === "finding" && (entry.families?.includes(f.taxonomyPattern) ?? true)));
  /** The sample's findings that are this entry's, by attribution or by the id its family registers: a live probe's finding may carry another taxonomy than the registered one. */
  const holds = (entry: UnscoredProducer): Finding[] => {
    const families = familiesOf(entry), ids = new Set(families.map((f) => familyIdentity(entry.producerId, f)));
    return shown.filter(({ finding, owner }) => (owner?.producerId === entry.producerId ? ids.has(owner.familyId) : families.some((f) => patternMatches(f.idPattern, finding.id)))).map(({ finding }) => finding);
  };
  /** An id the sample's answer key spells out, for a probe added after the recorded run. */
  const keyed = (entry: UnscoredProducer): boolean => familiesOf(entry).some((f) => f.idPattern.endsWith("*") && !f.idPattern.includes("|") && key.includes(`\`${f.idPattern.slice(0, -1)}`));
  const problems = (entries: readonly UnscoredProducer[]): string[] => entries.flatMap((entry) => {
    const found = holds(entry), says = entry.claim.includes("targets/sample-app");
    if (found.length > 0 && !says) return [`${entry.producerId}: the sample application's run holds ${found[0]!.id}, and the claim does not say so`];
    return says && found.length === 0 && !keyed(entry) ? [`${entry.producerId}: the claim cites targets/sample-app, and its run and answer key hold no such finding`] : [];
  });

  it("holds for every reason, over detectors the sample shows and detectors it does not", () => {
    expect(problems(UNSCORED_PRODUCERS)).toEqual([]);
    const held = UNSCORED_PRODUCERS.filter((entry) => holds(entry).length > 0).map((entry) => entry.producerId);
    expect(held).toEqual(expect.arrayContaining(["m2:graphql", "m2:powered-by", "m2:auth-and-session-suites", "m2:storage", "detector:hook-deps", "mutation:no-coverage"]));
    expect(held).not.toContain("detector:prisma-app-perf");
  });

  it("fails on the claims the review found, and on one that cites the sample for something it does not hold", () => {
    const old: Record<string, string> = {
      "m2:graphql": "no answer key names a GraphQL defect on a recorded target",
      "m2:powered-by": "no answer-key row names the header and no pass records it",
      "m2:auth-and-session-suites": "no answer-key row names an auth-attack or session class",
      "detector:prisma-app-perf": "targets/sample-app plants one",
    };
    const edited = UNSCORED_PRODUCERS.map((entry) => (old[entry.producerId] ? { ...entry, claim: old[entry.producerId]! } : entry));
    for (const entries of [edited, [...edited].reverse()]) {
      expect(problems(entries).map((p) => p.split(": ")[0]).sort()).toEqual(Object.keys(old).sort());
    }
  });
});

describe("an exemption the tree contradicts fails", () => {
  let exemptions: EffectivenessExemption[];
  beforeEach(() => { exemptions ??= buildExemptions(bindings, new Map()); });
  const claimOf = (id: string) => [...new Set(familyIds(id).map((familyId) => exemptions.find((e) => e.applicableFamilyIds.includes(familyId))?.claim))].sort();

  it("holds on the committed tree, with M3, M4 and M10 exempted for what is true of them", () => {
    expect(exemptionProblems(exemptions, clean.observations)).toEqual([]);
    expect(claimOf("analytics:m3-facts")).toEqual(["scored-outside-gates", "unscored"]);
    expect(claimOf("quality:jscpd")).toEqual(["scored-outside-gates"]);
    expect(claimOf("m10:data-map")).toEqual(["scored-outside-gates"]);
    expect(claimOf("m10:value-sampling")).toEqual(["unscored"]);
  });

  // The three module-wide exemptions the inventory carried, word for word, over the families they covered.
  const blanket = (module: AuditModule): EffectivenessExemption => {
    const covered = bindings.filter((b) => b.populationClass === "true-finding-producer" && b.modules.includes(module));
    return {
      id: `exemption:unscored:${module}`, kind: "structural", claim: "unscored", cadence: "none", applicableProducerIds: covered.map((b) => b.id), applicableFamilyIds: covered.flatMap((b) => familyIds(b.id)),
      provenance: "src/scored-gates.ts", owner: "owner", decision: "Keep this production population explicit.", reason: `No current scored gate directly invokes the ${module} producer population on a labelled positive and benign twin.`, falsifier: "Add a gate.",
    };
  };
  for (const module of ["M3", "M4", "M10"] as const) {
    it(`fails the old ${module} exemption, which called scored families unscored`, () => {
      const problems = validateEffectivenessResult(clean, { bindings, exemptions: [...exemptions, blanket(module)] });
      expect(problems.length).toBeGreaterThan(0);
      expect(problems.every((p) => p.startsWith(`exemption:unscored:${module}: says no planted example scores `)), problems.join("\n")).toBe(true);
    });
  }

  it("fails an exemption that says the result scores a family it does not", () => {
    const wrong = buildExemptions(bindings, new Map(), UNSCORED_PRODUCERS.filter((entry) => entry.producerId !== "detector:hook-deps"));
    expect(exemptionProblems(wrong, clean.observations).filter((p) => p.includes("detector:hook-deps"))).toEqual([`exemption:scored-outside-gates:M7: says the effectiveness result scores ${familyIds("detector:hook-deps")[0]}, and it does not`]);
  });

  it("fails an exemption that says a gate has no cadence when it has one, and passes one that is right", () => {
    // The M2 exemption the inventory carried after validate-connected had gained a daily schedule.
    const stale: EffectivenessExemption = {
      ...blanket("M2"), id: "exemption:m2-live-score", kind: "empirical", provenance: "src/scored-gates.ts#validate-connected; tracked by #1491",
      decision: "Do not publish a producer effectiveness score from an M2 venue that has never run on cadence.",
      reason: "validate-connected is the named M2 scorer, but its live Supabase calibration fixture cannot currently stand up in CI, so the scored gate has cadence none.",
    };
    expect(exemptionCadenceProblems([stale])).toEqual([expect.stringMatching(/^exemption:m2-live-score: says validate-connected has no cadence, and it has one \(/)]);
    const semantic = { ...stale, provenance: "src/scored-gates.ts#validate-semantic", reason: "validate-semantic is the named scorer and has cadence none." };
    expect(exemptionCadenceProblems([semantic])).toEqual([]);
    expect(exemptionCadenceProblems([{ ...stale, decision: "Keep it.", reason: "validate-connected scores it daily." }])).toEqual([]);
  });
});
