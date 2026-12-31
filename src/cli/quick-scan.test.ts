// #933: quick-scan runs the mechanical scan over a scratch copy of the target
// (src/scan/scan-scope.ts's resolveScanScope, #101), so every raw finding location carries that
// run's mkdtemp `harvey-scan-scope-*` prefix. quick-scan is the client-facing FREE report — a
// per-run/per-machine scratch path in front of every location is unreadable and reads as a leaked
// internal path. relativizeScanScope (#285) already existed and already handled this for the SARIF
// export (#910); this proves it's also applied at quick-scan's own render/output boundary, for
// --out/console, --findings-out, and --json alike, not just SARIF.

import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding } from "../findings.js";
import { toSarif } from "../sarif.js";
import { CALIBRATION, CLI, MECHANICAL_BINARIES_PRESENT, QUICK_SCAN_TEST_TIMEOUT_MS, createQuickScanTestHarness } from "./quick-scan-test-support.js";

const { dirs, run, cleanup } = createQuickScanTestHarness();
afterEach(cleanup);
const SCRATCH_PREFIX = /harvey-scan-scope-/;


// Both export-path and prop-spread assertions consume this exact CLI invocation. Retain an
// immutable serialized snapshot after the first run; the separate console-mode test still
// exercises its own output branch. This avoids repeating the entire real calibration scan.
let calibrationExport: Promise<string> | undefined;
function calibrationFindings(): Promise<string> {
  return calibrationExport ??= (async () => {
    const outDir = mkdtempSync(join(tmpdir(), "harvey-quick-calibration-export-"));
    dirs.push(outDir);
    const findingsOutPath = join(outDir, "findings.json");
    await run([CLI, "--dir", CALIBRATION, "--findings-out", findingsOutPath, "--out", join(outDir, "report.txt")]);
    return readFileSync(findingsOutPath, "utf8");
  })();
}

describe("quick-scan SBOM shipping export (#2059)", () => {
  it("delivers unresolved alias identity and incompleteness through --sbom-out", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-quick-sbom-alias-"));
    dirs.push(target);
    writeFileSync(join(target, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
    writeFileSync(join(target, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "": { dependencies: { alias: "npm:@actual/pkg@^2.0.0" } },
      "node_modules/alias": { version: "2.0.0" },
    } }));
    const sbomOut = join(target, "inventory.cdx.json");
    const previousPath = process.env.PATH;
    process.env.PATH = "/nonexistent";
    try {
      await run([CLI, "--dir", target, "--sbom-out", sbomOut, "--out", join(target, "report.txt")]);
    } finally {
      process.env.PATH = previousPath;
    }
    const bom = JSON.parse(readFileSync(sbomOut, "utf8")) as {
      components: Array<{ name: string; purl?: string }>;
      compositions: Array<{ aggregate: string }>;
      metadata: { properties: Array<{ name: string; value: string }> };
    };
    expect(bom.components.some((component) => component.name === "alias" || component.purl?.startsWith("pkg:npm/alias@"))).toBe(false);
    expect(bom.compositions[0]?.aggregate).toBe("incomplete");
    expect(bom.metadata.properties.find((property) => property.name === "harvey:unresolved-alias")?.value).toContain("@actual/pkg");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab #2637 and #2898: the free report over one real scan that produces both findings and coverage rows.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("quick-scan CLI — what the free report counts and says it sent out", () => {
  it("counts no coverage row as a signal, and states that no credential was sent when testing was not agreed", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-quick-trust-"));
    dirs.push(target);
    mkdirSync(join(target, "src"));
    // Assembled from parts so no credential-shaped literal is committed.
    writeFileSync(join(target, "src", "pay.js"), `const k = "${["sk", "live", "4eC39HqLyjWDarjtT1zdp7dc"].join("_")}";\n`);
    // GitLab#4003: an access key ID with no secret beside it, which nothing lists; gitleaks and Semgrep both report it.
    writeFileSync(join(target, "src", "ids.js"), `const id = "${["AK", "IA", "QYLPMN5HNJZQ7XWE"].join("")}";\n`);
    const json = join(target, "report.json");
    const raw = join(target, "raw.json");
    await run([CLI, "--dir", target, "--json", "--out", json, "--findings-out", raw]);
    const report = JSON.parse(readFileSync(json, "utf8")) as { reviewTierExcluded: number; reviewTierRepeats: number; reviewTierRepeatsOfCounted: number; dataSent: string[]; indicators: unknown[] };
    const rows = JSON.parse(readFileSync(raw, "utf8")) as Finding[];
    expect(rows.filter((row) => row.precisionTier === undefined).length).toBeGreaterThan(2);
    // GitLab#3470 and GitLab#3921: gitleaks and Semgrep report the listed key too, and those two rows are the marked ones.
    expect(rows.filter((row) => row.repeatsListedRow).map((row) => row.location).sort()).toEqual(["[source] src/pay.js:1", "src/pay.js:1"]);
    expect(report.reviewTierRepeats).toBe(2);
    expect(rows.filter((row) => row.repeatsCountedRow).map((row) => row.location)).toEqual(["src/ids.js:1"]);
    expect(report.reviewTierRepeatsOfCounted).toBe(1);
    expect(report.reviewTierExcluded).toBe(rows.filter((row) => row.precisionTier === "review" && !row.repeatsListedRow && !row.repeatsCountedRow).length - report.indicators.length);
    expect(report.dataSent[0]).toBe("Credential testing was off: no password, API key or token found in your code was sent anywhere to be tested.");
    expect(rows.find((row) => row.id === "SEC-EGRESS-00")?.evidence).toBe(report.dataSent.join(" "));
    expect(rows.find((row) => row.id === "SEC-SCOPE-00")?.evidence).toContain("ran with --no-verification");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab#3470: stand-in scanners, so the two rows on one line arrive through the real CLI on a machine without them.
describe("quick-scan CLI — one credential that two tools report on one line", () => {
  it("lists it once, counts no signal left out, and keeps the gitleaks row in --findings-out", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-quick-repeat-"));
    dirs.push(root);
    const bin = join(root, "bin");
    const target = join(root, "target");
    mkdirSync(bin);
    mkdirSync(join(target, "src"), { recursive: true });
    writeFileSync(join(target, "src", "pay.js"), "export const one = 1;\n");
    writeFileSync(join(bin, "trufflehog"), `#!${process.execPath}
const argv = process.argv.slice(2);
if (argv.includes("filesystem")) console.log(JSON.stringify({ DetectorName: "Stripe", Raw: ["sk", "live", "x".repeat(24)].join("_"), SourceMetadata: { Data: { Filesystem: { file: argv.at(-1) + "/src/pay.js", line: 1 } } } }));
`, { mode: 0o755 });
    writeFileSync(join(bin, "gitleaks"), `#!${process.execPath}
const argv = process.argv.slice(2);
const after = (flag) => argv[argv.indexOf(flag) + 1];
require("node:fs").writeFileSync(after("--report-path"), JSON.stringify([{ RuleID: "generic-api-key", File: after("-s") + "/src/pay.js", StartLine: 1, Match: "k = ...", Secret: ["sk", "live", "x".repeat(24)].join("_") }]));
`, { mode: 0o755 });
    const json = join(root, "report.json");
    const raw = join(root, "raw.json");
    const previousPath = process.env.PATH;
    process.env.PATH = `${bin}${delimiter}${previousPath}`;
    try {
      await run([CLI, "--dir", target, "--json", "--out", json, "--findings-out", raw]);
    } finally {
      process.env.PATH = previousPath;
    }
    const report = JSON.parse(readFileSync(json, "utf8")) as { reviewTierExcluded: number; findings: { title: string }[] };
    expect(report.findings.map((f) => f.title)).toContain("Credential found, not tested: Stripe");
    const rows = JSON.parse(readFileSync(raw, "utf8")) as Finding[];
    expect(rows.filter((f) => f.id.startsWith("SEC-GL-source-")).map((f) => [f.location, f.precisionTier, f.repeatsListedRow])).toEqual([["[source] src/pay.js:1", "review", true]]);
    expect(readFileSync(raw, "utf8") + readFileSync(json, "utf8")).not.toContain("x".repeat(24));
    expect(report.reviewTierExcluded).toBe(0);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("quick-scan CLI — no scratch-scope path leaks into client-facing output (#933)", () => {
  // Drives the real mechanical scan (semgrep/trufflehog/gitleaks/osv-scanner) as a child process,
  // so vitest's 5s default is far too short. 30s was too short too: #1125 is this file blowing that
  // budget under full-suite parallel load while passing in isolation, reproduced by two sweep
  // executors on unrelated branches. #1120 moved the file into the serialized heavy-CLI run
  // (vitest.config.ts), where MEASURED 2026-07-26 both tests take ~11s each on a load-25 10-core
  // machine — but that measurement is this hardware, and this describe block has never once
  // executed on a CI runner (the `verify` job installs none of these binaries). The child is bounded by
  // its own CPU progress (quick-scan-test-support.ts, #1691) and the test timeout sits above that
  // bound's wall ceiling; the assertion is about path leakage, and nothing about it gets weaker with
  // more headroom.
  it("does not leak the harvey-scan-scope-* mkdtemp prefix into the rendered report", async () => {
    const { stdout } = await run([CLI, "--dir", CALIBRATION]);
    expect(stdout).toMatch(/\d+ hygiene issues?:/); // sanity: the calibration fixture DOES produce findings
    expect(stdout).not.toMatch(SCRATCH_PREFIX);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("does not leak the scratch prefix into --findings-out (the raw mechanical Finding[])", async () => {
    const findings = JSON.parse(await calibrationFindings()) as { location: string }[];
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.some((f) => SCRATCH_PREFIX.test(f.location))).toBe(false);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});
// #1517 — harvey-jsx-prop-allowlist-admits-type, driven through the REAL semgrep run for the same
// reason as the block below: what has to be proven is which fixtures a labelled-taint rule spares
// and reports, and a corpus row is satisfied by any one hit. Counts per fixture file, because
// "fires somewhere in the file" does not distinguish eight spellings from one.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("harvey-jsx-prop-allowlist-admits-type: a `type`-admitting allow-list spread onto an <input> (#1517)", () => {
  type Row = { taxonomy: string; location: string; evidence: string };
  async function byFile(rule: string): Promise<Map<string, number>> {
    const findings = JSON.parse(await calibrationFindings()) as Row[];
    const counts = new Map<string, number>();
    for (const f of findings.filter((row) => row.taxonomy.includes(rule))) {
      const file = (f.location.split("/").pop() ?? f.location).replace(/:\d+(:\d+)?$/, "");
      counts.set(file, (counts.get(file) ?? 0) + 1);
    }
    return counts;
  }

  it("reports each recognised allow-list spelling once, and the order-reversed type override", async () => {
    const hit = await byFile("allowlist-admits-type");
    expect(hit.get("prop-spread-allowlist-input-type.tsx")).toBe(1);
    // Eight spellings, one finding each. A shortfall names the arm that was dropped.
    expect(hit.get("prop-spread-allowlist-input-type-spellings.tsx")).toBe(8);
    // `type` written BEFORE the spread loses to it, so both stay reported: the control that the
    // override exclusion reads order rather than the mere presence of a `type` attribute.
    expect(hit.get("prop-spread-allowlist-input-type-before-spread.tsx")).toBe(2);
    // Seven type checks that do not leave the function, two whose exit itself renders the unchecked
    // value into an <input>, two fixed lists mutated after their declaration, two guards that render
    // the input in the call before their exit, two lists mutated through `?.`, and four round-5
    // shapes (three lists mutated through a `!` non-null assertion, a switch whose case label is read
    // off the request), and three GitLab #1552 shapes (a parameter label, a mutable const member
    // label, a parameter member beside an enum member), and two of the same label shapes (a request
    // call, a parameter) whose default THROWS: the throw-default arms bound the thrown value to the
    // same metavariable as the label exemption's switch subject, which silenced both until the
    // exemption's subject was renamed. The guard sanitizers must require an exit that is not the
    // sink, over a list nothing adds to, and a switch over fixed labels only.
    expect(hit.get("prop-spread-allowlist-input-type-guard-not-exiting.tsx")).toBe(24);
    // ` type =` / ` type:` text where no override is, and a trailing untyped constant spread.
    expect(hit.get("prop-spread-allowlist-input-type-text-decoys.tsx")).toBe(4);
    // GitLab #1547: an object-rest copy that keeps `type`, alone and after another key.
    expect(hit.get("prop-spread-allowlist-input-type-rest.tsx")).toBe(2);
    // GitLab #1550: a fixed-list guard whose list is aliased, handed to a function or mutated by a
    // hoisted function, or whose exit renders the value through a helper or a component (six that
    // cleared before), plus two exits that return an <input> held in a variable (reported before).
    expect(hit.get("prop-spread-allowlist-input-type-list-leaks.tsx")).toBe(8);
    // GitLab #1686 (MR !128 verifier probes p07 and p09): twelve components, one finding each. The exit
    // hands a helper a copy of the object ({...x}, Object.assign({}, x), [x], each as a bare `if` return
    // and as a block with a statement first), or the list is held under a property, an index, a cast
    // property, an object literal, its shorthand or an array. Each of the ten new arms is the only
    // reader of at least one component; a shortfall names the arm that was dropped. Known limits stay
    // silent on purpose (a structuredClone copy, a let or var holder) and are tracked in GitLab #1777.
    expect(hit.get("prop-spread-allowlist-input-type-guard-copy-and-property-alias.tsx")).toBe(12);
    // GitLab #1686 fix round 1: the exit hands a helper a copy that writes a literal `type` AFTER the
    // copied object (the later key wins, so the type is fixed): five benign twins, no findings. A copy
    // that writes it BEFORE does not fix it: four more components, one finding each.
    expect(hit.get("prop-spread-allowlist-input-type-guard-copy-type-fixed.tsx")).toBeUndefined();
    expect(hit.get("prop-spread-allowlist-input-type-guard-copy-type-first.tsx")).toBe(4);
    // Round 2: a literal `type` that another object follows (the caller's own) fixes nothing.
    expect(hit.get("prop-spread-allowlist-input-type-guard-copy-raw-after-literal.tsx")).toBe(4);
    // GitLab #1548: twenty-five look-alikes of the new constraint arms, twenty-seven findings (the
    // if-else and ternary that render the input in both branches count two each).
    expect(hit.get("prop-spread-allowlist-input-type-constraint-shapes-reported.tsx")).toBe(27);
    // GitLab #1548 (MR !128 verifier probes p03 and p19): a later constant spread whose constant is
    // itself mutated is not fixed, so each stays reported. Twenty-six components, one per spelling
    // (property assignment, Object.assign, alias, a function it is passed to, then the verifier's
    // later rounds: index assignment, var, cast and reassigned alias, holder object, array,
    // constructor, both ternary arms, a returned reference, the non-null, satisfies, ||, ??, && and
    // comma wrappers, three deletes, an array callback); every arm of the exclusion is the only
    // reader of at least one of them. Each hoisted-function form lives in its own file, because a
    // function above disqualifies the constant arms for everything below it.
    expect(hit.get("prop-spread-allowlist-input-type-constant-mutated.tsx")).toBe(26);
    for (const hoisted of ["", "-bracket", "-arrow-type", "-arrow-index", "-fnexpr-type", "-fnexpr-index", "-let-type", "-let-index", "-var-type", "-var-index"]) {
      expect(hit.get(`prop-spread-allowlist-input-type-constant-mutated-hoisted${hoisted}.tsx`), hoisted).toBe(1);
    }
    // GitLab #1546: the inline-literal loop copy names `type`, so this rule must carry it.
    expect(hit.get("prop-spread-allowlist-input-type-loop-inline.tsx")).toBe(2);
    // GitLab #1550 planted a list exported here and mutated by another module (it read as fixed);
    // GitLab #1678's cross-file pass (runCrossFileGuardListPass) reports it once, and still spares the
    // twin whose importer only reads the exported list.
    expect(hit.get("prop-spread-allowlist-input-type-exported-list.tsx")).toBe(1);
    expect(hit.get("prop-spread-allowlist-input-type-exported-list-unmutated.tsx")).toBeUndefined();
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #1547: object-rest destructuring carries the source's taint, except where the
  // destructure takes `type` out of the rest object or the rest's type is constrained first.
  it("follows an object-rest copy, and stays silent where the destructure takes type out", async () => {
    expect((await byFile("prop-spread-injection")).get("prop-spread-rest-unfiltered.tsx")).toBe(2);
    // GitLab #1648: a block that declares the rest itself shadows a same-named parameter, so the
    // spread reads the copy (reported); a callback parameter over a static list stays silent.
    expect((await byFile("prop-spread-injection")).get("prop-spread-rest-shadow-block-scoped.tsx")).toBe(2);
    expect((await byFile("allowlist-admits-type")).get("prop-spread-allowlist-input-type-rest-shadow-block-scoped.tsx")).toBe(1);
    expect((await byFile("prop-spread-injection")).get("prop-spread-rest-shadowed.tsx")).toBeUndefined();
    expect((await byFile("allowlist-admits-type")).get("prop-spread-allowlist-input-type-rest-bound.tsx")).toBeUndefined();
    expect((await byFile("prop-spread-injection")).get("prop-spread-allowlist-input-type-rest-bound.tsx")).toBeUndefined();
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("stays silent where the type is fixed, where the list omits type, and on a custom component", async () => {
    const hit = await byFile("allowlist-admits-type");
    expect(hit.get("prop-spread-allowlist-input-type-overridden.tsx")).toBeUndefined();
    // A guard that leaves the function unless the type is in a fixed list (operator ruling: report
    // only where the values are not otherwise constrained).
    expect(hit.get("prop-spread-allowlist-input-type-guarded.tsx")).toBeUndefined();
    // GitLab #1552: a switch whose case labels are enum members or members of an `as const` or
    // frozen object declared in the file is a fixed list too.
    expect(hit.get("prop-spread-allowlist-input-type-switch-fixed-labels.tsx")).toBeUndefined();
    expect(hit.get("prop-spread-allowlist-input-no-type.tsx")).toBeUndefined();
    // A wrapper forwarding its OWN props is not an attacker-controlled object.
    expect(hit.get("prop-spread-allowlist-input-own-props.tsx")).toBeUndefined();
    // prop-spread-allowlisted.tsx and prop-spread-loop-allowlist.tsx both name `type` and spread
    // onto the custom <Field>, where `type` is the component's own prop.
    expect(hit.get("prop-spread-allowlisted.tsx")).toBeUndefined();
    expect(hit.get("prop-spread-loop-allowlist.tsx")).toBeUndefined();
    // GitLab #1548: a later constant spread that sets `type`, a positive guard, an equality chain.
    expect(hit.get("prop-spread-allowlist-input-type-constraint-shapes.tsx")).toBeUndefined();
    // GitLab #1546: inline-literal loops (a type-fixing attribute after one, a list without `type`).
    expect(hit.get("prop-spread-loop-inline-list.tsx")).toBeUndefined();
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // One spread, one finding. Overlap is read off the Finding's own location (file:line), the unit a
  // client reads. The fold itself keys on the reported span (identical, or back-to-back spreads), so
  // two DIFFERENT elements on one line keep both findings and show up here: the merge-shapes test
  // below expects exactly that one line.
  function overlap(findings: Row[]): string[] {
    const first = new Set(findings.filter((f) => f.taxonomy.includes("prop-spread-injection")).map((f) => f.location));
    return findings.filter((f) => f.taxonomy.includes("allowlist-admits-type") && first.has(f.location)).map((f) => f.location);
  }

  it("never reports the same spread as the first prop-spread rule does", async () => {
    const findings = JSON.parse(await calibrationFindings()) as Row[];
    expect(findings.filter((f) => f.taxonomy.includes("allowlist-admits-type")).length).toBeGreaterThan(0); // sanity: an empty set has no overlap either
    expect(overlap(findings)).toEqual([]);
    // ...and the unfiltered spread onto an <input> remains the first rule's.
    expect((await byFile("prop-spread-injection")).get("prop-spread-input-unfiltered.tsx")).toBe(1);
    expect((await byFile("allowlist-admits-type")).get("prop-spread-input-unfiltered.tsx")).toBeUndefined();
    // Six spreads that merge an unfiltered path with a `type`-admitting allow-listed one. Both rules
    // match each line in the raw Semgrep output; the second is folded into the first, and the kept
    // finding names it so the client still reads that it matched.
    expect((await byFile("prop-spread-injection")).get("prop-spread-input-merged.tsx")).toBe(6);
    expect((await byFile("allowlist-admits-type")).get("prop-spread-input-merged.tsx")).toBeUndefined();
    const merged = findings.filter((f) => f.taxonomy.includes("prop-spread-injection") && f.location.includes("prop-spread-input-merged.tsx"));
    expect(merged.filter((f) => !f.evidence.includes("harvey-jsx-prop-allowlist-admits-type also matched"))).toEqual([]);
    // GitLab #1551: and declares the folded result on itself, for the conservation ledger.
    expect(merged.filter((f) => !(f as Row & { absorbed?: { disposition: string }[] }).absorbed?.every((a) => a.disposition === "deduped"))).toEqual([]);
    // The trailing-spread literal the first rule missed until its spread propagator.
    expect((await byFile("prop-spread-injection")).get("prop-spread-literal-trailing-spread.tsx")).toBe(1);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // The acceptance verifier's own shapes, verbatim in substance, scanned on their own so the
  // property is not only a fact about the calibration tree.
  it("keeps one finding per location on the merge shapes outside the calibration tree", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-prop-spread-merge-"));
    dirs.push(target);
    writeFileSync(join(target, "merge.tsx"), [
      'const ALLOWED = new Set(["placeholder", "type"]);',
      "export function Ternary({ search, cond }: { search: URLSearchParams; cond: boolean }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  const x = cond ? safe : raw;",
      "  return <input {...x} />;",
      "}",
      "export function Assign({ search }: { search: URLSearchParams }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  const merged = Object.assign({}, safe, raw);",
      "  return <input {...merged} />;",
      "}",
      "export function Fallback({ search, strict }: { search: URLSearchParams; strict: boolean }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  let props = raw;",
      "  if (strict) props = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return <input {...props} />;",
      "}",
      "export function Both({ search }: { search: URLSearchParams }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return <input {...safe} {...raw} />;",
      "}",
      "export function FilteredOnly({ search }: { search: URLSearchParams }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return <input {...safe} />;",
      "}",
      "export function TwoElementsOneLine({ search }: { search: URLSearchParams }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return <div><input {...raw} /><input {...safe} /></div>;",
      "}",
      "export function BothAcrossLines({ search }: { search: URLSearchParams }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return (",
      "    <input",
      "      {...safe}",
      "      {...raw}",
      "    />",
      "  );",
      "}",
      "",
    ].join("\n"));
    const out = join(target, "findings.json");
    await run([CLI, "--dir", target, "--findings-out", out, "--out", join(target, "report.txt")]);
    const findings = JSON.parse(readFileSync(out, "utf8")) as Row[];
    const lines = (rule: string): number[] =>
      findings.filter((f) => f.taxonomy.includes(rule)).map((f) => Number(f.location.split(":").pop())).sort((a, b) => a - b);
    expect(lines("prop-spread-injection")).toEqual([6, 12, 18, 23, 33, 41]);
    // FilteredOnly is the control that the second rule still runs here. TwoElementsOneLine's
    // filtered <input> is a different element from its unfiltered neighbour, so it keeps its own
    // finding; BothAcrossLines spreads both onto ONE element, so its line-40 spread folds into 41.
    expect(lines("allowlist-admits-type")).toEqual([28, 33]);
    expect(overlap(findings).map((location) => Number(location.split(":").pop()))).toEqual([33]);
    const injectionAt = (line: number): Row | undefined =>
      findings.find((f) => f.taxonomy.includes("prop-spread-injection") && f.location.endsWith(`:${line}`));
    expect(injectionAt(33)?.evidence).not.toContain("harvey-jsx-prop-allowlist-admits-type also matched");
    expect(injectionAt(41)?.evidence).toContain("On this same <input> element (its spread at line 40) harvey-jsx-prop-allowlist-admits-type also matched");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // The round-3 verifier's r01.tsx and f02.tsx: a regex literal between the unfiltered spread and a
  // filtered spread on a DIFFERENT element. A fold that walked the source misread `\/\//` as a line
  // comment and `/'/` as an open string, dropped the filtered element's finding and attached a false
  // "On this same <input> element" note. Every finding must survive, with no note.
  it("never folds a filtered spread on a different element across a regex literal", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-prop-spread-regex-"));
    dirs.push(target);
    writeFileSync(join(target, "regex.tsx"), [
      'const ALLOWED = new Set(["placeholder", "type"]);',
      "export function UrlField({ search, setOk }: { search: URLSearchParams; setOk: (b: boolean) => void }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      String.raw`  return <input {...raw} onBlur={(e) => setOk(/^https?:\/\//.test(e.target.value))} />;`,
      "}",
      "export function ProfileForm({ search }: { search: URLSearchParams }) {",
      '  const raw = JSON.parse(search.get("q") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return <form><input {...safe} /></form>;",
      "}",
      "export function RegexLineComment({ search, setOk }: { search: URLSearchParams; setOk: (b: boolean) => void }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return (",
      "    <div>",
      "      <input",
      "        {...raw}",
      String.raw`        onBlur={(e) => setOk(/^https?:\/\//.test(e.target.value))}`,
      "      />",
      "      <input {...safe} />",
      "    </div>",
      "  );",
      "}",
      "export function RegexQuote({ search, setOk }: { search: URLSearchParams; setOk: (b: boolean) => void }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      "  return <div><input {...raw} onBlur={(e) => setOk(/'/.test(e.target.value))} /><input {...safe} /></div>;",
      "}",
      "export function SameElementNotBackToBack({ search }: { search: URLSearchParams }) {",
      '  const raw = JSON.parse(search.get("p") ?? "{}");',
      "  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));",
      '  return <input {...safe} title="a /> <input b" {...raw} />;',
      "}",
      "",
    ].join("\n"));
    const out = join(target, "findings.json");
    await run([CLI, "--dir", target, "--findings-out", out, "--out", join(target, "report.txt")]);
    const findings = JSON.parse(readFileSync(out, "utf8")) as Row[];
    const lines = (rule: string): number[] =>
      findings.filter((f) => f.taxonomy.includes(rule)).map((f) => Number(f.location.split(":").pop())).sort((a, b) => a - b);
    expect(lines("prop-spread-injection")).toEqual([4, 17, 27, 32]);
    // 9, 20 and 27 are the filtered elements a source walk dropped. 32 is ONE element whose two
    // spreads have an attribute between them: not provably one element, so both findings stay.
    expect(lines("allowlist-admits-type")).toEqual([9, 20, 27, 32]);
    expect(findings.filter((f) => f.evidence.includes("harvey-jsx-prop-allowlist-admits-type also matched"))).toEqual([]);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});
// #1237(a) — the loop-copy allowlist sanitizer, driven through the REAL semgrep run rather than a
// recorded fixture, because what it has to prove is the sanitizer's behaviour and a recording
// does not. It lives here rather than in the calibration entries alone for a measured reason:
// `validate-calibration` scores all three rows correctly, but at the time this landed that gate
// printed a review-tier miss as a tracked NON-FATAL gap and still exited 0. MEASURED 2026-07-31 —
// with the sanitizer's identifier constraint deleted, both adversarial positives went silent, both
// rows read FAIL, and the gate still printed GATE PASS and exited 0. #1628 closed that hole the
// same day: a review-tier miss is a GATE FAIL now, so the corpus rows would bite on their own. This
// block stays because it is not the same test — it drives the sanitizer through a real semgrep run
// and asserts WHICH fixtures it spares, which a recall count leaves unsaid.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("harvey-jsx-prop-spread-injection: the loop-copy allowlist (#1237)", () => {
  const FIXTURES = join(CALIBRATION, "src", "owasp-react");

  async function propSpreadHits(): Promise<string[]> {
    const findings = JSON.parse(await calibrationFindings()) as { taxonomy: string; location: string }[];
    return findings
      .filter((f) => f.taxonomy.includes("prop-spread-injection"))
      .map((f) => f.location.split("/").pop() ?? f.location);
  }

  it("clears the named-allowlist loop and still fires on both shapes that spoof it", async () => {
    const hit = await propSpreadHits();
    // Sanity: the rule ran at all. Without this the three assertions below all pass on an empty set.
    expect(hit.some((l) => l.startsWith("prop-spread-injection.tsx"))).toBe(true);
    expect(FIXTURES).toBeTruthy();

    // The fix: `for (const k of ALLOWED_PROPS) if (k in raw) safe[k] = raw[k]` is the sheet's own
    // remedy written imperatively, and the rule was reporting it at High.
    expect(hit.some((l) => l.startsWith("prop-spread-loop-allowlist.tsx"))).toBe(false);

    // The two shapes a looser version of that sanitizer would clear silently. Neither is a
    // hypothetical: dropping the `$ALLOW` identifier constraint makes both of these go dark.
    expect(hit.some((l) => l.startsWith("prop-spread-loop-own-keys.tsx"))).toBe(true);
    expect(hit.some((l) => l.startsWith("prop-spread-loop-tainted-list.tsx"))).toBe(true);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #1546: the same remedy over an INLINE array literal is cleared, but only when every member
  // is a string literal. Counts per file, because "fires somewhere" does not tell five unsafe
  // spellings from one.
  it("clears an inline string-literal list and reports every inline list with a non-literal member", async () => {
    const hit = await propSpreadHits();
    expect(hit.filter((l) => l.startsWith("prop-spread-loop-inline-list.tsx"))).toEqual([]);
    expect(hit.filter((l) => l.startsWith("prop-spread-loop-inline-list-unsafe.tsx"))).toHaveLength(5);
    // The type-naming inline list moved to the type rule; the first rule no longer reports it.
    expect(hit.filter((l) => l.startsWith("prop-spread-allowlist-input-type-loop-inline.tsx"))).toEqual([]);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab #1628 — Semgrep's directory walk skips .mts/.cts, so these configs reach the scan only through
// runViteConfigExplicitPass. Driven through the real calibration scan: the unit test in
// src/scan/semgrep.test.ts proves the pass, this proves its result survives intake into the delivered
// findings (a miss reads as clean).
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("harvey-vite-config-env-exposure reads .mts and .cts configs (#1628)", () => {
  it("reports both exposures in a .mts and a .cts config, and stays silent on the .mts benign twin", async () => {
    const findings = JSON.parse(await calibrationFindings()) as { taxonomy: string; location: string }[];
    const counts = new Map<string, number>();
    for (const f of findings.filter((row) => row.taxonomy.includes("vite-config-env-exposure"))) {
      const file = (f.location.split("/").pop() ?? f.location).replace(/:\d+(:\d+)?$/, "");
      counts.set(file, (counts.get(file) ?? 0) + 1);
    }
    expect(counts.get("vite.config-esm.mts")).toBe(2);
    expect(counts.get("vite.config-cjs.cts")).toBe(2);
    expect(counts.get("vite.config-esm-public.mts")).toBeUndefined();
    // The directory-scan positive is unchanged.
    expect(counts.get("vite.config.ts")).toBe(2);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab #1746 — harvey-open-redirect reads a path builder another module defines only through
// runCrossFilePathBuilderPass, which re-runs the rule with generated sanitizers. The unit tests in
// src/scan/semgrep.test.ts fake semgrep; this proves the generated rule really clears each benign twin,
// leaves every planted row, and that the clear survives intake into the delivered findings.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("harvey-open-redirect reads cross-file path builders (#1746)", () => {
  it("clears each same-origin builder shape and keeps every planted builder row", async () => {
    const findings = JSON.parse(await calibrationFindings()) as { taxonomy: string; location: string }[];
    const counts = new Map<string, number>();
    for (const f of findings.filter((row) => row.taxonomy.includes("open-redirect"))) {
      const file = (f.location.split("/").pop() ?? f.location).replace(/:\d+(:\d+)?$/, "");
      counts.set(file, (counts.get(file) ?? 0) + 1);
    }
    for (const benign of ["builder-call-negative.ts", "builder-value-concat-negative.ts", "builder-template-negative.ts", "builder-function-negative.ts", "builder-namespace-negative.ts"]) {
      expect(counts.get(benign), benign).toBeUndefined();
    }
    for (const planted of [
      "builder-call-root-join.ts", "builder-call-generatepath-arg.ts", "builder-value-absolute.ts", "builder-template-overmatch.ts",
      "builder-template-unresolved.ts", "builder-function-tainted-head.ts", "builder-namespace-tainted-head.ts", "builder-dynamic-key.ts",
      "builder-through-barrel.ts", "builder-shadowed.ts", "path-builder-tainted-head.ts",
    ]) {
      expect(counts.get(planted), planted).toBe(1);
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab #1708 — the seam: Semgrep's own scan of the calibration tree, through the shipping probe, to the
// validated, rendered and SARIF deliverables. A trace dropped anywhere between fails here.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("Semgrep taint trace and source snippet reach the delivered report (#1708)", () => {
  it("carries a taint-mode finding's trace and excerpt from the real scan into the report HTML, the SARIF and a validated document", async () => {
    const findings = JSON.parse(await calibrationFindings()) as Finding[];
    const hit = findings.find((f) => f.taxonomy.endsWith("harvey-lib-code-injection") && f.location.endsWith("request-formdata-eval.ts:3"));
    expect(hit?.taintTrace).toEqual({
      source: { line: 1, text: "export async function evaluateRequestForm(request: Request) {" },
      intermediates: [{ line: 2, text: "const formData = await request.formData();" }],
      sink: { line: 3, text: expect.stringContaining("eval(") },
    });
    expect(hit?.sourceSnippet).toMatchObject({ highlight: 3 });
    // Every finding that carries a trace carries a snippet. A taint-mode rule's finding, Harvey's or a registry pack's
    // (GitLab #1866), carries the trace; a pattern rule's never does. The registry wiring's own guard is in
    // src/scan/mechanical-semgrep-registry.test.ts (GitLab #2153).
    expect(findings.filter((f) => f.taintTrace && !f.sourceSnippet)).toEqual([]);
    // The whole scan, not the one row: conservation (GitLab #1551) recounts every carrier of the probe's batch.
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, {
      client: "Taint trace seam", subtitle: "Client report", date: "2026-11-09", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 0,
      tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Trace", scope: "calibration", methodology: "real scan to report", outOfScope: "none",
    }, [], {});
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const html = buildHtml(document);
    expect(html).toContain("Taint trace");
    expect(html).toContain("const formData = await request.formData();");
    const sarif = JSON.stringify(toSarif(document.findings, { coverage: [] }, {}));
    expect(sarif).toContain("codeFlows");
    expect(sarif).toContain("intermediate: const formData = await request.formData();");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab #1708 fix round: the excerpt must never quote the secret a finding reports. Real scan of the
// calibration tree (certs/key.pem, lib/sign.js, the Resend key, a bcrypt hash) to the rendered HTML and SARIF.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("Semgrep excerpts never quote the credential a finding reports (#1708)", () => {
  it("keeps a planted PEM body, an HMAC literal, an API key and a bcrypt hash out of the delivered HTML and SARIF", async () => {
    const findings = JSON.parse(await calibrationFindings()) as Finding[];
    const planted = [
      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDZ9Qm2vXcW8rNp",
      "s3cr3t-hmac-signing-key-do-not-share",
      "re_FAKE1234",
      "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
      // lib/jwt-signing.ts:7 `process.env.JWT_SECRET || "notevault-dev-secret"`: a credential finding flags the fallback
      // and harvey-missing-server-only reports the same line, so its excerpt must not quote it either.
      "notevault-dev-secret",
    ];
    // The raw findings document too (findings.json is what the dry-run family commits), not only its renderings.
    expect(JSON.stringify(findings).includes("notevault-dev-secret"), "findings carry the fallback literal").toBe(false);
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, {
      client: "Excerpt redaction seam", subtitle: "Client report", date: "2026-11-09", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 0,
      tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Redaction", scope: "calibration", methodology: "real scan to report", outOfScope: "none",
    }, [], {});
    const html = buildHtml(document);
    const sarif = JSON.stringify(toSarif(document.findings, { coverage: [] }, {}));
    expect(html).toContain("excerpt read at scan time");
    for (const secret of planted) {
      expect(html.includes(secret), `HTML quotes ${secret}`).toBe(false);
      expect(sarif.includes(secret), `SARIF quotes ${secret}`).toBe(false);
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab #2020 / !324 324-R1-1: a MULTI-LINE deeply nested file outside src/gen/ (one term or block per line,
// so the loader's generated-file rule keeps it) made quick-scan exit 1 with "Maximum call stack size exceeded"
// and write no findings.json: the scorecard's perf, App Router and slop walks read the loaded sources
// unscreened. Both the mechanical run and the scorecard now leave it out and name it.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("quick-scan completes beside a deeply nested multi-line file (#2020, 324-R1-1)", () => {
  const route = `import { prisma } from "@/lib/db";\nexport async function GET(_req: Request, { params }: { params: { id: string } }) {\n  return Response.json(await prisma.task.findUnique({ where: { id: params.id } }));\n}\n`;
  const sum = Array.from({ length: 3000 }, () => "  1").join(" +\n");
  // [path, text, does the scan context list it]: the context screens JS/TS inventory files (a JS config
  // included) and, since GitLab #2205, JSON configurations too.
  const deepJson = `{"name":"deep","x":${"{\"a\":".repeat(3000)}1${"}".repeat(3000)}}\n`;
  const rows: Array<[string, string, string, boolean]> = [
    ["a 3000-term sum, one term per line", "src/lib/concat.ts", `export const total =\n${sum};\n`, true],
    ["2500 nested blocks, one per line", "src/lib/concat.ts", `export function deep() {\n${Array.from({ length: 2500 }, () => "{").join("\n")}\nreturn 1;\n${Array.from({ length: 2500 }, () => "}").join("\n")}\n}\n`, true],
    ["a 3000-term sum in next.config.js", "next.config.js", `module.exports = { env: { T: String(${sum}) } };\n`, true],
    ["a 3000-term sum in babel.config.js", "babel.config.js", `module.exports = { env: { T: String(${sum}) } };\n`, true],
    ["a 3000-deep JSON array in .babelrc", ".babelrc", `{"x":${"[".repeat(3000)}${"]".repeat(3000)}}\n`, true],
    // GitLab #2205: each of these ended quick-scan with RangeError before any screen ran (the inventory's
    // tsconfig parse, and the context's deep freeze of the workspace manifests).
    ["a 3000-deep tsconfig.json", "tsconfig.json", deepJson, true],
    ["a 3000-deep package.json", "package.json", deepJson, true],
  ];
  for (const [shape, deep, text, contextLists] of rows) {
    it(`${shape}: exits 0 with the route finding, the deep-nesting row, and the scorecard naming the file`, async () => {
      const target = mkdtempSync(join(tmpdir(), "harvey-quick-deep-"));
      dirs.push(target);
      for (const [path, body] of Object.entries({ "app/api/tasks/[id]/route.ts": route, "lib/db.ts": "export const prisma: any = {};\n", "package.json": "{\"name\":\"deep\"}\n", [deep]: text })) {
        mkdirSync(dirname(join(target, path)), { recursive: true });
        writeFileSync(join(target, path), body);
      }
      const outDir = mkdtempSync(join(tmpdir(), "harvey-quick-deep-out-"));
      dirs.push(outDir);
      const findingsOut = join(outDir, "findings.json");
      const jsonOut = join(outDir, "report.json");
      await run([CLI, "--dir", target, "--findings-out", findingsOut, "--out", jsonOut, "--json"]);
      const findings = JSON.parse(readFileSync(findingsOut, "utf8")) as { id: string; location: string }[];
      if (contextLists) expect(findings.find((f) => f.id === "MECH-DEEP-NESTING-00")?.location).toBe(deep);
      expect(findings.some((f) => f.id.startsWith("AUTH-prisma-tenant-scope-") && f.location.startsWith("app/api/tasks/[id]/route.ts:"))).toBe(true);
      const report = JSON.parse(readFileSync(jsonOut, "utf8")) as { scorecard: { dimensions: { module: string; scope: string }[] } };
      for (const module of ["M5", "M7", "M9"]) expect(report.scorecard.dimensions.find((d) => d.module === module)?.scope, module).toContain(deep);
    }, QUICK_SCAN_TEST_TIMEOUT_MS);
  }
});
