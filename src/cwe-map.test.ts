import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, normalize } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it, vi } from "vitest";
import { classifyFindingCwe, enrichFindingsCwe } from "./cwe-map.js";
import { effectivenessProducerBindings } from "./effectiveness-registry.js";
import type { ProductionProducerBinding } from "./effectiveness-schema.js";
import { buildHtml } from "../report-template/render.mjs";
import { esc } from "../report-template/sections.mjs";
import { verifyResultToFinding } from "./pentest/live-standup.js";
import { AUTOMATED_REPLAY_IDS } from "./pentest/verify.js";
import { readRecursiveSafe } from "./fs-walk.js";
import type { Finding } from "./findings.js";
import { toSarif } from "./sarif.js";
import { runRegisteredNormalizationEngines } from "./scan/mechanical-normalization-registry.js";
import { detectPgResponseExposureFindings } from "./scan/pg-response-exposure.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

/** The scan passes the shared context's admitted-file read here; a test reads the lockfile under its own fixture root. */
function lockfileUnder(root: string): (path: string) => string | undefined {
  return (path) => {
    try {
      return readFileSync(join(root, path), "utf8");
    } catch {
      return undefined;
    }
  };
}

function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: "F-1", title: "t", severity: "High", confidence: "Confirmed", category: "c",
    taxonomy: "SQL injection", location: "a.ts:1", status: "Open", evidence: "", impact: "", fix: "",
    value: 3, ease: 3, safety: 3, ...over,
  };
}

// A detector taxonomy as the shared map classifies it — any id outside a producer-owned policy.
const classifyTaxonomyCwe = (taxonomy: string) => classifyFindingCwe({ id: "F-harvested", taxonomy, category: "c" });

const HOLE = "\u0000";

interface TaxonomySite {
  /** `<repo-relative file>#<initializer source text>` — stable across line moves. */
  key: string;
  /** Resolved values; a template's `${…}` spans are HOLE. `null` = not statically resolvable. */
  shapes: string[] | null;
}

function sourceFiles(dir: string): string[] {
  return readRecursiveSafe(dir)
    .filter((rel) => rel.endsWith(".ts") && !rel.endsWith(".test.ts"))
    .map((rel) => join(dir, rel));
}

const leavesSrc = (f: string): boolean => !f.startsWith("src/") || f.includes("node_modules") || f.includes("..");

// GitLab #1411: the scan root is every registered producer — each implementation file the
// production producer registry binds (AUDIT_RUNNERS + the mechanical registries, via
// effectivenessProducerBindings) plus every non-test source file those reach through relative
// imports, since a producer's taxonomy often lives in a helper it calls (pentestFinding's callers,
// supabase-config's rows). The guard used to read src/detectors + src/scan only, which left the
// M2, M3, M7 and M10 producers outside it. Those two directories stay in as a floor: the closure
// misses a few registry-adjacent files there (supabase-advisors.ts, corpus rows), and widening must
// not narrow what was already guarded.
function producerSourceFiles(bindings: readonly ProductionProducerBinding[] = effectivenessProducerBindings()): string[] {
  const seeds = bindings.flatMap((b) => b.implementations.map((i) => i.file)).filter((f) => f.endsWith(".ts"));
  const closure = new Set<string>();
  const queue = [...seeds];
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (closure.has(file)) continue;
    closure.add(file);
    for (const imported of ts.preProcessFile(readFileSync(file, "utf8"), true, true).importedFiles) {
      if (!imported.fileName.startsWith(".")) continue;
      const target = normalize(join(dirname(file), imported.fileName)).replace(/\.js$/, ".ts");
      if (target.endsWith(".ts") && !target.endsWith(".test.ts") && existsSync(target)) queue.push(target);
    }
  }
  return [...new Set([...closure, ...sourceFiles("src/detectors"), ...sourceFiles("src/scan")])].sort();
}

// #1362: every `taxonomy` property a detector writes, read from the AST rather than grepped as
// `taxonomy: "…"`. The grep saw only a quoted literal assignment, so a taxonomy built from a
// constant, a conditional or a template (pg-response-exposure's per-field text) reached the report
// and SARIF with no CWE decision while the guard stayed green. Same-file `const` string bindings,
// conditionals and parentheses resolve to their values; a template keeps HOLE for each span;
// anything else (a parameter, a property read) is unresolvable and must be registered below.
// Test files are excluded — their fixtures ("t", "stripe") are not detector taxonomies.
function detectorTaxonomySites(files: readonly string[] = producerSourceFiles()): TaxonomySite[] {
  const sites: TaxonomySite[] = [];
  for (const file of files) {
    const sf = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
    const consts = new Map<string, ts.Expression | null>();
    const collect = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer
        && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const)) {
        // A name bound twice in one file is ambiguous without scope analysis: refuse to guess.
        consts.set(node.name.text, consts.has(node.name.text) ? null : node.initializer);
      }
      ts.forEachChild(node, collect);
    };
    collect(sf);
    const resolve = (e: ts.Expression): string[] | null => {
      if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return [e.text];
      if (ts.isParenthesizedExpression(e)) return resolve(e.expression);
      if (ts.isConditionalExpression(e)) {
        const [a, b] = [resolve(e.whenTrue), resolve(e.whenFalse)];
        return a && b ? [...a, ...b] : null;
      }
      if (ts.isTemplateExpression(e)) return [e.head.text + e.templateSpans.map((s) => HOLE + s.literal.text).join("")];
      const bound = ts.isIdentifier(e) ? consts.get(e.text) : undefined;
      return bound ? resolve(bound) : null;
    };
    const visit = (node: ts.Node) => {
      const init = ts.isPropertyAssignment(node) && node.name.getText(sf) === "taxonomy" ? node.initializer
        : ts.isShorthandPropertyAssignment(node) && node.name.text === "taxonomy" ? node.name
        : undefined;
      if (init) sites.push({ key: `${file}#${init.getText(sf)}`, shapes: resolve(init) });
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return sites;
}

// A taxonomy site the resolver does not reduce to classified values on its own. `samples` are the
// concrete taxonomies a template emits (each must match the template and be classified);
// `passThrough` says where the value is decided instead, for a site that only forwards one.
// A registered site that no longer exists fails as stale, so this list does not outlive its code.
const DYNAMIC_TAXONOMY_SITES: Record<string, { samples: string[] } | { passThrough: string }> = {
  // The per-field text makes the set unbounded; the producer's three kinds are the classes.
  "src/scan/pg-response-exposure.ts#`Excessive data exposure: res.json(...) ${label} (pg-resjson-exposure-${hit.kind})`": { samples: [
    'Excessive data exposure: res.json(...) names the curated-sensitive field "passwordHash" as a direct property of the object it returns (pg-resjson-exposure-direct)',
    'Excessive data exposure: res.json(...) spreads a same-function variable ("refreshToken" is one of its literal fields) into the object it returns (pg-resjson-exposure-spread)',
    'Excessive data exposure: res.json(...) hands the result of a same-function "SELECT *" query (result.rows[0]) straight back (pg-resjson-exposure-select-star)',
  ] },
  // `noun` is the framework adapter's `mutationNoun`; "Server Action" is the only adapter today.
  "src/detectors/app-router.ts#`M1 — ${noun} missing authorization check`": { samples: ["M1 — Server Action missing authorization check"] },
  // `taxonomy` is each DATA_LAYER_CHECKS literal, all under the M9 prefix.
  "src/detectors/app-router.ts#`${taxonomy} — not assessed`": { samples: ["M9 — Server→client data leak — not assessed", "M9 — Unsafe/missing cache config — not assessed", "M9 — Data-fetching waterfall — not assessed"] },
  // `boundary` is typed "auth/security" | "billing/payment" | "request".
  "src/detectors/m5-exception-flow.ts#taxonomy": { samples: ["M1 — Swallowed exception at auth/security boundary", "M1 — Swallowed exception at billing/payment boundary", "M1 — Swallowed exception at request boundary"] },
  // `receipt.module` is SourcePopulationModule ("M5" | "M6"); status is partial or not-assessed.
  "src/scan/polyglot-quality.ts#`${receipt.module} — Source coverage ${row.status}: ${row.language}`": { samples: ["M5 — Source coverage partial: python", "M6 — Source coverage not-assessed: go"] },
  "src/detectors/m5-type-escape.ts#names[row.kind].taxonomy": { passThrough: "the `names` record's own `taxonomy:` literals, harvested above" },
  "src/detectors/test-intent.ts#meta.taxonomy": { passThrough: "each caller's `meta` object literal, whose `taxonomy:` is harvested above" },
  "src/scan/common.ts#input.taxonomy": { passThrough: "mechanicalFinding() forwards its caller's taxonomy, harvested at each call site" },
  "src/scan/compose-config.ts#input.taxonomy": { passThrough: "composeFinding() forwards its caller's taxonomy, one of the TAXONOMY_* consts of src/scan/compose-config.ts, harvested at each call site (GitLab #3102)" },
  // GitLab #1411 — the M2 live-probe producers reached by widening the guard to every producer.
  // The injection probe builds its taxonomy from a conditional; its two concrete values are
  // registered as samples (each classified by an exact SECURITY entry).
  // GitLab #1411 round 2: a proven app-route/seam replay ships as its own row with a per-class
  // taxonomy; every REPLAYS class is a sample, so a class added without a CWE fails here.
  "src/pentest/live-standup.ts#`M2 — App-route / ${r.findingId}`": { samples: AUTOMATED_REPLAY_IDS.map((id) => `M2 — App-route / ${id}`) },
  "src/pentest/external-target.ts#`M2 — External-target app-route / ${r.findingId}`": { samples: AUTOMATED_REPLAY_IDS.map((id) => `M2 — External-target app-route / ${id}`) },
  "src/pentest/active-exploit.ts#taxonomy": { samples: ["M2 — Active exploitation / command injection (confirmed)", "M2 — Active exploitation / SQL injection (confirmed)"] },
  // Each probe's result-converter forwards the probe's own `taxonomy`, decided at the const/literal
  // definitions harvested above (ACTIVE-*, AUTH-*, BIZLOGIC-*, UPLOAD-*, race/webhook TAXONOMY).
  "src/pentest/active-exploit.ts#r.taxonomy": { passThrough: "each ActiveExploitResult's own taxonomy (the ACTIVE-* consts and the injection template), harvested above" },
  "src/pentest/auth-attack.ts#RL.taxonomy": { passThrough: "the rate-limit probe's `RL` const taxonomy literal, harvested above" },
  "src/pentest/auth-attack.ts#r.taxonomy": { passThrough: "each AuthProbeResult's own taxonomy (the AUTH-* consts), harvested above" },
  "src/pentest/auth-attack.ts#taxonomy": { passThrough: "each probe helper's `taxonomy` parameter, bound to an AUTH-* const at the call site harvested above" },
  "src/pentest/business-logic.ts#r.taxonomy": { passThrough: "each BusinessLogicResult's own taxonomy (the BIZLOGIC-* consts), harvested above" },
  "src/pentest/business-logic.ts#taxonomy": { passThrough: "each probe helper's `taxonomy` parameter, bound to a BIZLOGIC-* const at the call site harvested above" },
  "src/pentest/upload-attack.ts#r.taxonomy": { passThrough: "each UploadProbeResult's own taxonomy (the UPLOAD-* consts), harvested above" },
  "src/pentest/upload-attack.ts#taxonomy": { passThrough: "each probe helper's `taxonomy` parameter, bound to an UPLOAD-* const at the call site harvested above" },
  "src/pentest/race-toctou.ts#taxonomy": { passThrough: "the local `taxonomy` bound from taxonomyFor(kind), whose template is classified by the M2 race/TOCTOU SECURITY_PATTERN" },
  "src/pentest/race-toctou.ts#result.taxonomy": { passThrough: "each RaceToctouResult's own taxonomy (from taxonomyFor), classified by the M2 race/TOCTOU SECURITY_PATTERN" },
  "src/pentest/race-toctou.ts#taxonomyFor(\"once-only-action\")": { passThrough: "taxonomyFor()'s template, classified by the M2 race/TOCTOU SECURITY_PATTERN" },
  "src/pentest/webhook-replay.ts#result.taxonomy": { passThrough: "the DuplicateEffectResult's taxonomy, the webhook-replay `TAXONOMY` const literal harvested above" },
  "src/pentest/report.ts#input.taxonomy": { passThrough: "pentestFinding()/mechanicalFinding() forwards its caller's taxonomy, harvested at each probe call site" },
  "src/perf-scan.ts#profile.taxonomy": { passThrough: "the LintProfile's taxonomy, one of the perf-advisor literals (or the `Advisor: <name>` fallback) harvested above" },
  "src/review-tier.ts#r.taxonomy": { passThrough: "reviewFinding() forwards its caller's taxonomy, harvested at each review-request call site" },
  "src/scan/leftover-auth.ts#c.taxonomy": { passThrough: "the B14_CHECKS rows' `taxonomy:` literals, harvested above" },
  "src/scan/semgrep.ts#meta?.harveyTaxonomy ?? r.check_id": { passThrough: "semgrep rule metadata, which carries its own `cwe` onto the finding (src/scan/semgrep.ts); enrichment never overwrites it" },
  "src/scan/supabase-advisors.ts#lint.name": { passThrough: "Supabase Advisor lint names are external input, classified by the adapter's own policy (src/scan/supabase-advisor-cwe.ts, #1364), never by this map" },
  "src/scan/corpus-drift-explanation.ts#f.taxonomy": { passThrough: "corpus row snapshot copying an already-emitted finding's taxonomy, not a producer" },
  "src/scan/rule-corpus-pairing.ts#r.taxonomy": { passThrough: "rule/corpus pairing record, not a finding producer" },
  "src/scan/rule-corpus-pairing.ts#f.taxonomy": { passThrough: "rule/corpus pairing record copying an emitted finding's taxonomy, not a producer" },
  "src/scan/rule-corpus-pairing.ts#/harveyTaxonomy:\\s*\"([^\"]+)\"/.exec(block)?.[1] ?? `src.scan.rules.semgrep.${id}`": { passThrough: "rule/corpus pairing record read from rule YAML, not a finding producer" },
};

function templateMatcher(shape: string): RegExp {
  return new RegExp(`^${shape.split(HOLE).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[\\s\\S]+")}$`);
}

// A template whose literal head/tail alone decides its class (a prefix rule like `M9 —`) is
// classified whatever its spans hold; two unrelated fillers must agree before that is believed.
function classifiedWhateverFills(shape: string): boolean {
  const [a, b] = ["x", "M1 — SQL injection"].map((fill) => classifyTaxonomyCwe(shape.replaceAll(HOLE, fill)));
  return a !== undefined && b !== undefined && a.kind === b.kind;
}

function expectClassified(taxonomy: string, where: string): void {
  const c = classifyTaxonomyCwe(taxonomy);
  expect(c, `taxonomy "${taxonomy}" (${where}) is unclassified — add it to SECURITY (with a CWE) or NO_CWE (with a reason) in src/cwe-map.ts`).toBeDefined();
  if (c?.kind === "cwe") {
    expect(c.cwe.length).toBeGreaterThan(0);
    // #1661: every entry, not just the first — the field is a list and a second entry that was
    // never shape-checked would reach the report and SARIF unvalidated.
    for (const id of c.cwe) expect(id).toMatch(/^CWE-\d+:/);
  } else {
    expect(c?.kind).toBe("none");
    expect((c as { reason: string }).reason.length).toBeGreaterThan(0);
  }
}

describe("#975/#1362: every detector taxonomy has a CWE decision (fail loud on an unclassified one)", () => {
  const sites = detectorTaxonomySites();
  const literals = [...new Set(sites.flatMap((s) => s.shapes ?? []).filter((t) => !t.includes(HOLE)))].sort();
  const dynamic = [...new Set(sites.filter((s) => s.shapes === null || s.shapes.some((t) => t.includes(HOLE))).map((s) => s.key))].sort();

  it("harvested a non-trivial set of detector taxonomies, including the dynamic producers", () => {
    // Guards the harvester itself: a zero/tiny count would make the coverage assertion vacuously pass.
    expect(literals.length).toBeGreaterThan(100);
    expect(dynamic).toContain("src/scan/pg-response-exposure.ts#`Excessive data exposure: res.json(...) ${label} (pg-resjson-exposure-${hit.kind})`");
  });

  it.each(literals)("%s is classified (cwe or explicit no-cwe-with-reason)", (taxonomy) => {
    expectClassified(taxonomy, "resolved from detector source");
  });

  it.each(dynamic)("dynamic site %s has a decision", (key) => {
    const site = sites.find((s) => s.key === key)!;
    const registered = DYNAMIC_TAXONOMY_SITES[key];
    if (site.shapes === null) {
      expect(registered, `${key} cannot be resolved statically — register it in DYNAMIC_TAXONOMY_SITES with where its value is decided`).toBeDefined();
      return;
    }
    for (const shape of site.shapes.filter((t) => t.includes(HOLE))) {
      if (classifiedWhateverFills(shape)) continue;
      expect(registered !== undefined && "samples" in registered, `${key} emits a template no single rule classifies — register its concrete samples in DYNAMIC_TAXONOMY_SITES`).toBe(true);
      const samples = (registered as { samples: string[] }).samples.filter((sample) => templateMatcher(shape).test(sample));
      expect(samples.length, `${key}: no registered sample matches the template it emits`).toBeGreaterThan(0);
      for (const sample of samples) expectClassified(sample, key);
    }
  });

  it("every registered dynamic site still exists", () => {
    expect(Object.keys(DYNAMIC_TAXONOMY_SITES).filter((key) => !dynamic.includes(key))).toEqual([]);
  });
});

// GitLab #1411: the scan root is the producer registry, not a directory list, and a new producer
// taxonomy with no decision fails the guard. Both are proven mechanically with a planted producer.
describe("#1411: the guard scans every registered producer and fails loud on a new undecided taxonomy", () => {
  it("derives its scan root from the producer registry — not just src/detectors + src/scan", () => {
    const files = producerSourceFiles();
    // The M2/M7/M10 producers that live outside the two legacy directories are now in scope.
    for (const f of ["src/pentest/auth-attack.ts", "src/perf-scan.ts", "src/hotspot-scan.ts", "src/dynamic-validate.ts"]) {
      expect(files, `${f} must be in the widened scan root`).toContain(f);
    }
    // The legacy floor is preserved: nothing that was already guarded drops out.
    expect(files).toContain("src/detectors/app-router.ts");
    expect(files).toContain("src/scan/pg-response-exposure.ts");
  });

  // GitLab #1762: the scan holds one SourceFile per closure member while it walks, so a closure that
  // escapes src/ (an import resolved into node_modules, a symlink the walk follows) is the memory
  // exposure. Measured population below; the byte ceiling is ~3x it, so growth is noticed, not blocked.
  it("keeps the producer closure inside src/ and bounded in size", () => {
    const files = producerSourceFiles();
    expect(files.filter(leavesSrc)).toEqual([]);
    const bytes = files.reduce((sum, f) => sum + readFileSync(f).length, 0);
    // MEASURED 2026-11-07: 327 files, 7,070,822 bytes.
    expect(files.length).toBeLessThan(1000);
    expect(bytes).toBeLessThan(20_000_000);
    // Both directions: the predicate flags a closure member outside src/.
    expect(leavesSrc("node_modules/x/index.ts")).toBe(true);
    expect(leavesSrc("/tmp/planted-producer.ts")).toBe(true);
    expect(leavesSrc("src/detectors/app-router.ts")).toBe(false);
  });

  it("a planted producer file is reached through the registry and its undecided taxonomy fails", () => {
    const dir = mkdtempSync(join(tmpdir(), "cwe-plant-"));
    try {
      const planted = join(dir, "planted-producer.ts");
      writeFileSync(planted, 'export const f = { taxonomy: "PLANTED — undecided weakness (#1411 planted producer)" };\n');
      // 1) The registry-driven scan root reaches a file a producer binding names, even outside
      //    src/detectors + src/scan — the old directory-list root never would have.
      const fakeBinding = { implementations: [{ file: planted, symbol: "f", kind: "function" }] } as unknown as ProductionProducerBinding;
      expect(producerSourceFiles([fakeBinding])).toContain(planted);
      // 2) The harvester finds the planted taxonomy and it has NO decision, so the it.each assertion
      //    would fail (both directions: a classified taxonomy passes, this one throws).
      const sites = detectorTaxonomySites([planted]);
      const shapes = sites.flatMap((s) => s.shapes ?? []);
      expect(shapes).toContain("PLANTED — undecided weakness (#1411 planted producer)");
      expect(classifyFindingCwe({ id: "x", taxonomy: shapes[0]!, category: "c" })).toBeUndefined();
      expect(() => expectClassified(shapes[0]!, "planted")).toThrow();
      // Control: a real decided taxonomy does not throw.
      expect(() => expectClassified("M2 — Auth attack / JWT signature bypass", "planted-control")).not.toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// GitLab #1411 round 2: a proven app-route/seam replay is a standalone deliverable row (no M1 sibling
// unless --findings-doc is passed), so each class's CWE must reach SARIF and the rendered report from
// the real producer. One class losing its mapping fails its own row here.
describe("#1411: every app-route replay class carries its CWE to SARIF and the rendered report", () => {
  const meta = {
    client: "c", subtitle: "s", date: "2026-10-21", commit: "c", auditor: "a", confidential: true,
    overallHealth: 5, tenantIsolation: "t", authModel: "a", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };

  // OWASP pairs read from MITRE's Memberships section (2026-10-21), pinned so a regression to the
  // earlier hand-recalled category fails here.
  it.each([
    ["M2 — Auth attack / password-reset host-header poisoning", "A04:2021 - Insecure Design"],
    ["M2 — Webhook replay / missing idempotency", "A07:2021 - Identification and Authentication Failures"],
    ["M2 — Non-role identity / service-account credential exposure", "A04:2021 - Insecure Design"],
  ])("%s carries MITRE's OWASP 2021 category", (taxonomy, owasp) => {
    expect(classifyFindingCwe({ id: "x", taxonomy, category: "c" })).toMatchObject({ kind: "cwe", owasp: [owasp] });
  });

  // GitLab #1465: each static/dynamic pair names one OWASP category, MITRE's (re-measured 2026-11-04).
  it.each([
    ["Host header trusted in URL construction", "807"],
    ["M2 — Auth attack / password-reset host-header poisoning", "807"],
    ["Role with BYPASSRLS defeats row-level security (static)", "269"],
    ["RLS enabled without FORCE — owner bypasses policies (static)", "269"],
    ["SECURITY DEFINER granted to anon (static)", "269"],
    ["pg_cron job calls a SECURITY DEFINER function", "269"],
    ["M2 — App-route / ANON-PRIVILEGED-RPC", "269"],
  ])("%s is CWE-%s under A04:2021 like its twin", (taxonomy, cwe) => {
    const c = classifyFindingCwe({ id: "x", taxonomy, category: "c" });
    expect(c).toMatchObject({ kind: "cwe", owasp: ["A04:2021 - Insecure Design"] });
    expect((c as { cwe: string[] }).cwe[0]).toMatch(new RegExp(`^CWE-${cwe}:`));
  });

  it("covers the whole replay registry", () => {
    expect(AUTOMATED_REPLAY_IDS.length).toBeGreaterThanOrEqual(20);
  });

  it.each(AUTOMATED_REPLAY_IDS)("%s: verifyResultToFinding → enrichment → SARIF tag and report CWE line", (findingId) => {
    const produced = verifyResultToFinding({
      findingId, verdict: "proven", severity: "High", evidence: "proven by the replay",
      repro: { request: { method: "GET", url: "http://127.0.0.1:3000/api/x", headers: {} }, expected: "denied", actual: "200" },
    });
    expect(produced.taxonomy).toBe(`M2 — App-route / ${findingId}`);
    const [f] = enrichFindingsCwe([produced]);
    expect(f!.cwe, `${findingId} reached the deliverable with no CWE`).toHaveLength(1);
    const cweNumber = /^CWE-(\d+):/.exec(f!.cwe![0]!)![1];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
    const log = toSarif([f!], { coverage: [{ module: "M2", name: "Dynamic pen-test", status: "ran" }] }) as any;
    const tags = log.runs[0].tool.driver.rules.flatMap((rule: { properties?: { tags?: string[] } }) => rule.properties?.tags ?? []);
    expect(tags).toContain(`external/cwe/cwe-${cweNumber}`);
    const html = buildHtml({ meta, findings: [f!] });
    expect(html).toContain("CWE/OWASP");
    expect(html).toContain(esc(f!.cwe![0]!));
    // The external-target twin shares the class mapping.
    expect(classifyFindingCwe({ id: `M2-EXT-${findingId}`, taxonomy: `M2 — External-target app-route / ${findingId}`, category: "c" })).toEqual(classifyFindingCwe(f!));
  });
});

// #1362: the decision must reach a consumer, not just the classifier. Each producer kind runs
// through the real detector, the registered normalization engine and SARIF.
describe("#1362: pg-response-exposure CWE decision reaches normalization and SARIF", () => {
  // A tree of its own: process.cwd() is the whole checkout, which in the primary one holds every
  // ignored worktree (GitLab #1762).
  const FIXTURE_SCAN_DIR = mkdtempSync(join(tmpdir(), "cwe-scan-"));
  writeFileSync(join(FIXTURE_SCAN_DIR, "users.js"), "export const noop = 1;\n");
  afterAll(() => rmSync(FIXTURE_SCAN_DIR, { recursive: true, force: true }));
  const handlers = {
    direct: `export function getUser(req, res) {\n  const id = req.params.id;\n  res.json({ id, email: "a@example.com", passwordHash: "x" });\n}\n`,
    spread: `export function getUser(req, res) {\n  const user = { id: req.params.id, email: "a@example.com", refreshToken: "x" };\n  res.json({ ...user });\n}\n`,
    "select-star": `export async function getUser(req, res) {\n  const result = await pool.query("SELECT * FROM users WHERE id = $1", [req.params.id]);\n  res.json(result.rows[0]);\n}\n`,
  };
  const inverses = {
    direct: handlers.direct.replace('passwordHash: "x"', 'createdAt: "2026-01-01"'),
    spread: handlers.spread.replace('refreshToken: "x"', 'createdAt: "2026-01-01"'),
    "select-star": handlers["select-star"].replace("SELECT * FROM users", "SELECT id, email FROM users"),
  };
  const kinds = Object.keys(handlers) as (keyof typeof handlers)[];

  it.each(kinds)("%s: one finding, otherwise unchanged, carrying CWE-200 into SARIF", (kind) => {
    const produced = detectPgResponseExposureFindings([{ path: "lib/users.js", text: handlers[kind] }]);
    expect(produced).toHaveLength(1);
    const before = structuredClone(produced[0]!);
    const { findings } = runRegisteredNormalizationEngines({ findings: produced, readLockfile: lockfileUnder(FIXTURE_SCAN_DIR), sources: [], directDeps: new Set() });
    expect(findings).toHaveLength(1);
    const [f] = findings;
    expect(f!.taxonomy).toMatch(new RegExp(`\\(pg-resjson-exposure-${kind}\\)$`));
    const { cwe, owasp, ...rest } = f!;
    expect(rest).toEqual(before);
    expect(f).toMatchObject({ severity: kind === "select-star" ? "Medium" : "High", precisionTier: "review" });
    expect(cwe).toEqual(["CWE-200: Exposure of Sensitive Information to an Unauthorized Actor"]);
    expect(owasp).toEqual(["A01:2021 - Broken Access Control"]);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
    const log = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as any;
    const tags = log.runs[0].tool.driver.rules.flatMap((rule: { properties?: { tags?: string[] } }) => rule.properties?.tags ?? []);
    expect(tags).toContain("external/cwe/cwe-200");
  });

  it.each(kinds)("%s safe inverse emits nothing", (kind) => {
    expect(detectPgResponseExposureFindings([{ path: "lib/users.js", text: inverses[kind] }])).toEqual([]);
  });
});

describe("#975: enrichFindingsCwe", () => {
  it("declares the CWE for a security taxonomy that lacks one", () => {
    const [f] = enrichFindingsCwe([finding({ taxonomy: "Object-level authorization gap: client-supplied owner id scopes the query" })]);
    expect(f!.cwe).toEqual(["CWE-639: Authorization Bypass Through User-Controlled Key"]);
    expect(f!.owasp).toEqual(["A01:2021 - Broken Access Control"]);
  });

  it("carries the CWE without an OWASP category when OWASP does not categorize it", () => {
    const [f] = enrichFindingsCwe([finding({ taxonomy: "Non-atomic read-modify-write race condition" })]);
    expect(f!.cwe).toEqual(["CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')"]);
    expect(f!.owasp).toBeUndefined();
  });

  it("leaves a non-security (quality) taxonomy without a CWE", () => {
    const [f] = enrichFindingsCwe([finding({ taxonomy: "M6 — Indicator: manual date formatting" })]);
    expect(f!.cwe).toBeUndefined();
  });

  it("does not overwrite a CWE the finding already carries (semgrep/OSV-sourced)", () => {
    const [f] = enrichFindingsCwe([finding({ taxonomy: "SQL injection", cwe: ["CWE-943: something else"] })]);
    expect(f!.cwe).toEqual(["CWE-943: something else"]);
  });
});
