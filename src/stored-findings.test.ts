// GitLab #2807: a findings document written before a change to the dependency-source printer (GitHub PR 22, GitLab #2709) is
// printed again where a command loads it. It is admitted only when nothing the current printer removed from a changed value
// is left anywhere in it; otherwise it is refused as main refuses it. A document Harvey writes itself is still held to the
// printer exactly. The command seams themselves are pinned in src/stored-findings-seams.test.ts.

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { admitStoredFindings, quotedDeclaration, redactDependencyRange, reprintBaselineFindings, reprintStoredFindings, validateFindings, type AuditContext, type Finding, type FindingsDocument } from "./findings.js";
import { applyBaseline, diffAgainstBaseline } from "./audit-diff.js";
import { readBaselinePrior } from "./audit-replay-delivery.js";
import { intake } from "./fix/pipeline.js";
import { toSarif } from "./sarif.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { dependencyRangeEdge, licenseScope } from "./sbom.js";
import { checkLicenseCompliance, checkNonRegistryDependencies, type DeclaredDependency } from "./scan/supply-chain.js";
import { admitStoredReport, buildHtml } from "../report-template/render.mjs";
import { populationSummary, prepareFindings } from "../report-template/dispositions.mjs";

// The dry-run report committed before PR 22 (the parent of its merge), cut to six findings: the tarball source it stored
// whole, the other non-registry and range findings around it, and one that carries no range evidence.
const OLDER = JSON.parse(readFileSync(new URL("./__fixtures__/stored-findings-2807/pre-pr22-dry-run-extract.json", import.meta.url), "utf8")) as FindingsDocument;
const OLD_SOURCE = "minimist@https://example.com/forks/minimist-1.2.5-patched.tgz";
const MASKED_SOURCE = "minimist@https://example.com/…/minimist-1.2.5-patched.tgz";

// Tokens built at run time; the shapes are the seam canaries of src/scan/osv-source-credentials.test.ts.
const token = (...parts: string[]): string => parts.join("");
const MIDDLE = token("pathsegment", "tokenvalue");
const HOST = token("zq8lm3xv", "9rt2kp7w", "d4ns6yh1");
const LAST = token("Zq8Lm3Xv", "9Rt2Kp7W", "d4Ns6Yh1");
const TOKENS = [MIDDLE, HOST, LAST];
// Every 8-character piece of every canary, in lower case: what a message or a report must not hold in any spelling.
const PIECES = TOKENS.flatMap((canary) => Array.from({ length: canary.length - 7 }, (_, at) => canary.slice(at, at + 8).toLowerCase()));
const holdsPiece = (text: string): boolean => { const lower = text.toLowerCase(); return PIECES.some((piece) => lower.includes(piece)); };
const percentEncoded = (text: string): string => [...text].map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase()}`).join("");
const context = (revision: string): AuditContext => ({ engagementId: revision, kind: "client-audit", target: { id: "fixture-target", revision }, producerVersions: { scanner: "1" }, schemaVersion: "1", assessedScope: ["source"], scopeComplete: true });

const META = OLDER.meta;
const direct = (name: string, range: string, manifest = "package.json"): DeclaredDependency => ({ manifest, name, range });
const transitive = (name: string, range: string, ownerPath: string): DeclaredDependency => ({ manifest: "package-lock.json", name, range,
  edge: dependencyRangeEdge({ source: "package-lock.json", format: "package-lock", sourceVersion: "3", ownerPath, ownerName: "parent", name, range, section: "dependencies", direct: false }) });
const owner = (d: DeclaredDependency): string => d.edge && !d.edge.direct ? ` (${d.edge.source}#${d.edge.ownerPath}, ${d.edge.section})` : d.manifest === "package.json" ? "" : ` (${d.manifest})`;

/**
 * What the producer wrote before PR 22 for the same declarations: today's producer output with each range as the older printer
 * printed it (each source here is a fixed point of that printer) and the finding text quoting it. MEASURED 2026-12-11 against
 * the producer at the parent of the PR 22 merge for the CDN, pkg/my-pkg and transitive shapes below: equal, byte for byte.
 */
function olderFrom(fresh: Finding, deps: readonly DeclaredDependency[]): Finding {
  let evidence = fresh.evidence;
  for (const d of deps) evidence = evidence.split(quotedDeclaration(`${d.name}@${redactDependencyRange(d.range)}${owner(d)}`)).join(quotedDeclaration(`${d.name}@${d.range}${owner(d)}`));
  const raw = new Map(deps.map((d) => [d.name, d.range]));
  return { ...fresh, evidence, dependencyRangeEvidence: { ...fresh.dependencyRangeEvidence!, edges: fresh.dependencyRangeEvidence!.edges.map((e) => ({ ...e, range: raw.get(e.name)!, redacted: false })) } };
}

const documentOf = (findings: Finding[]): FindingsDocument => ({ meta: META, findings });
const PATH = direct("path-pkg", `https://npm-proxy.fury.io/${MIDDLE}/acme/path-pkg/-/path-pkg-1.0.0.tgz`);
const HOSTED = direct("host-pkg", `https://${HOST}.pkgs.example.com/host-pkg/-/host-pkg-1.0.0.tgz`);
const SEG = direct("seg-pkg", `https://dl.corp.example/download/${LAST}`);
const nonRegistry = (deps: DeclaredDependency[]): Finding[] => checkNonRegistryDependencies(deps).map((finding) => olderFrom(finding, deps));

// Everything the renderer, the SARIF export and the fix intake print from one admitted document.
async function printed(doc: FindingsDocument): Promise<{ html: string; sarif: string; fix: string; json: string; notice?: string }> {
  const admission = await admitStoredReport(doc);
  expect(admission.errors).toEqual([]);
  const data = admission.data!;
  const fix = intake(admission.document as FindingsDocument, { client: "c", baselineCommit: doc.meta.commit, approvedFindingIds: doc.findings.map((f) => f.id), enabledCategories: ["Supply chain"], allowlist: ["package.json"], operator: "o" });
  return { html: buildHtml(data), sarif: JSON.stringify(toSarif(data.findings, { coverage: [] })), fix: JSON.stringify(fix), json: JSON.stringify(admission.document), notice: admission.notice };
}

// A row other than the range finding, written by an older printer: the OSV-query disclosure, a license coordinate, lockfile drift.
const sibling = (id: string, evidence: string): Finding => ({ id, title: "t", severity: "Info", confidence: "N/A", category: "Supply chain", taxonomy: "Dependency coverage", location: "package.json", status: "Open", evidence, impact: "i", fix: "f", value: 1, ease: 1, safety: 1 });

describe("a findings document written before the current source printer (GitLab #2807)", () => {
  it("the committed pre-PR-22 dry-run extract renders, validates and reaches the fix intake with the tarball source masked", async () => {
    const before = JSON.stringify(OLDER);
    expect(before).toContain(OLD_SOURCE);
    const { html, fix, json, notice } = await printed(OLDER);
    expect(notice).toMatch(/^NORMALISED: 1 stored value\(s\) in dependency range evidence were written before the current printing/);
    expect(html).toContain(MASKED_SOURCE);
    for (const text of [html, fix, json]) expect(text).not.toContain("forks/minimist");
    expect(JSON.stringify(OLDER)).toBe(before);
    const once = admitStoredFindings(OLDER);
    const twice = admitStoredFindings(once.document);
    expect([once.changed, twice.changed]).toEqual([1, 0]);
    expect(twice.document).toEqual(once.document);
  });

  // 49-R2-2: an ordinary path word a tarball address drops (`repository`, `artifactory`, `releases`, a repository name equal to
  // the package name) is looked for only in an address naming the same host, so prose and other hosts that hold the same words
  // (as the full older dry-run report does) refuse nothing.
  const REGISTRY_ADDRESSES: [string, string][] = [
    ["Nexus", "https://nexus.example.com/repository/npm-private/left-pad/-/left-pad-1.3.0.tgz"],
    ["Artifactory", "https://acme.jfrog.io/artifactory/api/npm/npm-remote/left-pad/-/left-pad-1.3.0.tgz"],
    ["GitLab package registry", "https://gitlab.example.com/api/v4/projects/1234/packages/npm/left-pad/-/left-pad-1.3.0.tgz"],
    ["GitHub release download", "https://github.com/acme/left-pad/releases/download/v1.3.0/left-pad-1.3.0.tgz"],
    ["GitHub archive", "https://github.com/acme/minimist/archive/refs/tags/v1.2.5.tar.gz"],
    ["Azure Artifacts", "https://pkgs.dev.azure.com/acme/_packaging/npm-feed/npm/registry/left-pad/-/left-pad-1.3.0.tgz"],
    ["Cloudsmith", "https://npm.cloudsmith.io/acme/private-repo/left-pad/-/left-pad-1.3.0.tgz"],
  ];
  const PROSE = sibling("PROSE-2807", "Not run: target directory is not a git repository root; artifact-family.json kept. Advisory https://github.com/advisories, mirror https://artifactory.example.com, registry https://registry.npmjs.org, releases and download pages of minimist, packages and projects listed, npm-private and npm-remote feeds, private-repo and _packaging notes.");
  it.each(REGISTRY_ADDRESSES)("admits the older extract holding a %s tarball address beside prose and other hosts that share its words", async (_name, address) => {
    const document = JSON.parse(JSON.stringify({ ...OLDER, findings: [...OLDER.findings, PROSE] }).split("https://example.com/forks/minimist-1.2.5-patched.tgz").join(address)) as FindingsDocument;
    expect(validateFindings(document).ok).toBe(false);
    const admission = await admitStoredReport(document);
    expect(admission.errors).toEqual([]);
    expect(admission.notice).toMatch(/^NORMALISED: 1 stored value/);
    expect(buildHtml(admission.data!)).toContain(`minimist@${redactDependencyRange(address)}`);
  });

  it("renders the older document as it rendered before PR 22, except the masked source", async () => {
    const findings = prepareFindings(OLDER.findings);
    const asBefore = buildHtml({ ...OLDER, findings, populations: populationSummary(findings) } as FindingsDocument);
    const { html } = await printed(OLDER);
    expect(html.split(MASKED_SOURCE)).toHaveLength(2);
    expect(html.replace(MASKED_SOURCE, OLD_SOURCE)).toBe(asBefore);
  });

  // 49-R1-1 and 49-S1-2: a quote the producer cut at 240 characters is written again from the printed value.
  const CUT_SHAPES: [string, DeclaredDependency[]][] = [
    ["a range holding its own name and at sign, a middle-segment token, past 240 characters", [direct("minimist", `https://cdn.example.com/${MIDDLE}/npm/minimist@1.2.5/${"dist/".repeat(50)}minimist.tgz`)]],
    ["a long stored range whose print is short (no full-value marker after it)", [direct("long-pkg", `https://artifacts.example.com/${MIDDLE}/${"pkgs/".repeat(48)}long-pkg-1.0.0.tgz`)]],
    ["a transitive label cut in its owner path", [transitive("trans", `https://artifacts.example.com/${MIDDLE}/x/trans-1.0.0.tgz`, `node_modules/${"deeply-nested-owner/node_modules/".repeat(6)}parent`)]],
    ["one name ending another, pkg then my-pkg", [direct("pkg", `https://artifacts.example.com/${MIDDLE}/${"pkgs/".repeat(45)}pkg-1.0.0.tgz`), direct("my-pkg", `https://artifacts.example.com/${MIDDLE}/${"pkgs/".repeat(45)}my-pkg-1.0.0.tgz`)]],
    ["one name ending another, my-pkg then pkg, in a workspace manifest", [direct("my-pkg", `https://artifacts.example.com/${MIDDLE}/${"pkgs/".repeat(45)}my-pkg-1.0.0.tgz`, "apps/web/package.json"), direct("pkg", `https://artifacts.example.com/${MIDDLE}/${"pkgs/".repeat(45)}pkg-1.0.0.tgz`, "apps/web/package.json")]],
  ];
  it.each(CUT_SHAPES)("equals what the producer writes today for %s, so a re-audit finds it persistent and SARIF keeps its fingerprint", (_shape, deps) => {
    const fresh = checkNonRegistryDependencies(deps);
    const older = fresh.map((finding) => olderFrom(finding, deps));
    expect(JSON.stringify(older)).toContain(MIDDLE);
    const result = reprintStoredFindings(older);
    expect(result.errors).toEqual([]);
    expect(result.findings).toEqual(fresh);
    const options = { priorContext: context("prior"), currentContext: context("current") };
    const diff = diffAgainstBaseline(result.findings, fresh, options);
    // A transitive (tree) row compared with itself is unresolved on main too, so the bar is what the fresh row gets.
    const control = diffAgainstBaseline(fresh, fresh, options);
    expect(diff.counts).toEqual(control.counts);
    expect(diff.findings.map((f) => f.baselineStatus)).toEqual(control.findings.map((f) => f.baselineStatus));
    if (deps.every((d) => d.edge === undefined)) expect(diff.counts).toEqual({ resolved: 0, persistent: fresh.length, new: 0 });
    const fingerprints = (rows: Finding[]) => (toSarif(rows, { coverage: [] }) as { runs: { results: { partialFingerprints: unknown }[] }[] }).runs[0]!.results.map((r) => r.partialFingerprints);
    expect(fingerprints(result.findings)).toEqual(fingerprints(fresh));
  });

  // The admitted/refused table: each canary alone, all together in two orders, and with an older row elsewhere quoting it.
  const ADMITTED: [string, () => Finding[], string[]][] = [
    ["a middle-segment token", () => nonRegistry([PATH]), ["path-pkg@https://npm-proxy.fury.io/…/path-pkg-1.0.0.tgz"]],
    ["a host-label token", () => nonRegistry([HOSTED]), ["host-pkg@https://redacted.pkgs.example.com/…/host-pkg-1.0.0.tgz"]],
    ["a last-segment token", () => nonRegistry([SEG]), ["seg-pkg@https://dl.corp.example/…/redacted"]],
    ["all three in one finding", () => nonRegistry([PATH, HOSTED, SEG]), ["path-pkg@https://npm-proxy.fury.io/…/path-pkg-1.0.0.tgz", "seg-pkg@https://dl.corp.example/…/redacted"]],
    ["all three in one finding, in the other order", () => nonRegistry([SEG, HOSTED, PATH]), ["host-pkg@https://redacted.pkgs.example.com/…/host-pkg-1.0.0.tgz"]],
    ["a middle-segment token copied whole into a lockfile-drift row", () => [...nonRegistry([PATH]), sibling("SUP-LOCKFILE-DRIFT", `package-lock.json resolves path-pkg to ${PATH.range} while package.json declares it.`)], ["path-pkg@https://npm-proxy.fury.io/…/path-pkg-1.0.0.tgz"]],
  ];
  it.each(ADMITTED)("admits %s and prints no token in the HTML, the SARIF, the fix intake or the admitted document", async (_shape, findings, expected) => {
    for (const ordered of [findings(), [...findings()].reverse()]) {
      const { html, sarif, fix, json, notice } = await printed(documentOf(ordered));
      expect(notice).toMatch(/^NORMALISED: /);
      for (const [surface, text] of Object.entries({ html, sarif, fix, json })) for (const canary of TOKENS) expect(text.includes(canary), `${surface}`).toBe(false);
      for (const text of expected) expect(html).toContain(text);
    }
  });

  // 49-S1-1, 49-S2-1, 49-S2-2: an older row elsewhere still holds a part the printer now hides, in any spelling, so the document
  // is refused as main refuses it; the refusal names rows by position and holds no piece of the token.
  const lowerHost = direct("host-pkg", `https://${LAST}.pkgs.example.com/host-pkg/-/host-pkg-1.0.0.tgz`);
  const REFUSED: [string, () => Finding[]][] = [
    ["a last-segment token in the OSV-query disclosure", () => [...nonRegistry([SEG]), sibling("DEP-OSVQ-00", `1 declaration was not queried: seg-pkg@https://dl.corp.example/…/${LAST} (package.json).`)]],
    ["a host-label token in a license coordinate", () => [...nonRegistry([HOSTED]), sibling("SUP-LICENSE-UNKNOWN", `No license recorded for host-pkg@https://${HOST}.pkgs.example.com/…/host-pkg-1.0.0.tgz.`)]],
    ["a host-label token in metadata coordinates", () => [...nonRegistry([HOSTED]), sibling("SUP-METADATA-00", `coordinates: host-pkg@https://${HOST}.pkgs.example.com/…/host-pkg-1.0.0.tgz`)]],
    ["a middle-segment token in a row that cut the source its own way", () => [...nonRegistry([PATH]), sibling("SUP-LOCKFILE-DRIFT", `drift on ${PATH.range.slice(0, 50)}…`)]],
    ["a mixed-case host label the older strip wrote in lower case", () => [...nonRegistry([lowerHost]), sibling("DEP-OSVQ-00", `host-pkg: "https://${LAST.toLowerCase()}.pkgs.example.com/…/host-pkg-1.0.0.tgz" is not a registry version range`)]],
    ["a percent-encoded copy of a last-segment token", () => [...nonRegistry([SEG]), sibling("DEP-OSVQ-00", `seg-pkg: "https://dl.corp.example/…/${percentEncoded(LAST)}" is not a registry version range`)]],
    ["a license row whose id and title hold the token", () => [...nonRegistry([SEG]), { ...sibling(`SUP-LICENSE-UNKNOWN-seg-pkg@https://dl.corp.example/…/${LAST}`, "no license"), title: `Dependency "seg-pkg@https://dl.corp.example/…/${LAST}" has no license` }]],
  ];
  it.each(REFUSED)("refuses %s, naming the row by position and holding no piece of the token", async (_shape, findings) => {
    const list = findings();
    const orders: [Finding[], number][] = [[list, list.length - 1], [[...list].reverse(), 0]];
    for (const [ordered, sibling] of orders) {
      const document = documentOf(ordered);
      expect(validateFindings(document).ok).toBe(false);
      const admission = await admitStoredReport(document);
      expect(admission.ok).toBe(false);
      expect(admission.data).toBeUndefined();
      expect(admission.notice).toBeUndefined();
      const text = admission.errors.join("\n");
      expect(text).toMatch(new RegExp(`findings\\[${sibling}\\]\\.[a-z]+: still holds a part of findings\\[\\d\\]\\.dependencyRangeEvidence\\.edges\\[0\\]\\.range that the current printer hides; .*run the audit again at that revision`));
      expect(holdsPiece(text)).toBe(false);
    }
  });

  it("binds a finding's content-bound origin to its printed content, so a document run-audit wrote is admitted", () => {
    const [prepared] = prepareFindings(nonRegistry([PATH]));
    const bound: Finding = { ...prepared! };
    delete bound.assessment;
    expect(validateFindings(documentOf([bound])).errors.some((error) => error.includes(".origin"))).toBe(false);
    const admission = admitStoredFindings(documentOf([bound]));
    expect(admission.errors).toEqual([]);
    const origin = (admission.document as FindingsDocument).findings[0]!.origin!;
    expect(origin.contentKey).not.toBe(bound.origin!.contentKey);
    expect(origin.occurrenceKey).toBe(`${origin.contentKey}:1`);
  });

  // GitLab#2773: a git source pinned to a full commit is stored whole by a document written before the 12-character prefix.
  it("admits a document that stores a git source pinned to a full commit, printing the 12-character prefix", () => {
    const commit = "0123456789abcdef0123456789abcdef01234567";
    const doc = documentOf(nonRegistry([direct("pinned-pkg", `git+https://example.invalid/acme/pinned-pkg.git#${commit}`)]));
    expect(JSON.stringify(doc)).toContain(commit);
    expect(validateFindings(doc).ok).toBe(false);
    const admission = admitStoredFindings(doc);
    expect(admission.errors).toEqual([]);
    expect(admission.changed).toBe(1);
    const text = JSON.stringify(admission.document);
    expect(text).not.toContain(commit);
    expect(text).toContain("#0123456789ab…");
  });

  // GitLab#2773: the metadata and licence rows print the same commit in their own wording (no `git+`), which is no exact copy of
  // the stored range. What main wrote then is rebuilt here from today's producers by putting the whole commit back where the
  // prefix now prints, in every row.
  const COMMIT = "4f9c2a7e1b3d8a60c5d9e2f17b3a4c5d6e7f8091";
  const PREFIX = `${COMMIT.slice(0, 12)}…`;
  const PINNED = `git+ssh://git@github.com/acme/x.git#${COMMIT}`;
  const LOCKS: Record<string, Record<string, string>> = {
    "no lockfile": {},
    "npm v1": { "package-lock.json": JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: { x: { version: PINNED, from: PINNED } } }) },
    "npm v3": { "package-lock.json": JSON.stringify({ name: "t", lockfileVersion: 3, packages: { "": { name: "t", dependencies: { x: PINNED } }, "node_modules/x": { version: "1.0.0", resolved: PINNED } } }) },
    "yarn v1": { "yarn.lock": `# yarn lockfile v1\n\n"x@${PINNED}":\n  version "1.0.0"\n  resolved "${PINNED}"\n` },
    "pnpm": { "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      x:\n        specifier: ${PINNED}\n        version: https://codeload.github.com/acme/x/tar.gz/${COMMIT}\n\npackages:\n\n  x@https://codeload.github.com/acme/x/tar.gz/${COMMIT}:\n    resolution: {tarball: https://codeload.github.com/acme/x/tar.gz/${COMMIT}}\n    version: 1.0.0\n\nsnapshots:\n\n  x@https://codeload.github.com/acme/x/tar.gz/${COMMIT}: {}\n` },
  };
  async function commitPinnedDocument(lock: Record<string, string>): Promise<FindingsDocument> {
    const dir = mkdtempSync(join(tmpdir(), "harvey-pinned-commit-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { x: PINNED } }));
      for (const [name, text] of Object.entries(lock)) writeFileSync(join(dir, name), text);
      const declared: DeclaredDependency = { manifest: "package.json", name: "x", range: PINNED,
        edge: dependencyRangeEdge({ source: "package.json", format: "package-json", sourceVersion: "unversioned", ownerPath: "package.json", ownerName: "t", name: "x", range: PINNED, section: "dependencies", direct: true }) };
      const findings = [...checkNonRegistryDependencies([declared]), ...await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true, emitAssessment: true })];
      const fresh = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
      return JSON.parse(JSON.stringify(fresh).split(PREFIX).join(COMMIT)) as FindingsDocument;
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }

  it.each(Object.keys(LOCKS))("admits a stored document of a commit-pinned git dependency (%s) and prints the prefix in every row", async (shape) => {
    const doc = await commitPinnedDocument(LOCKS[shape]!);
    expect(JSON.stringify(doc)).toContain(COMMIT);
    expect(validateFindings(doc).ok).toBe(false);
    const admission = admitStoredFindings(doc);
    expect(admission.errors).toEqual([]);
    const text = JSON.stringify(admission.document);
    expect(text).not.toContain(COMMIT);
    expect(text).toContain(PREFIX);
    expect(validateFindings(admission.document).errors).toEqual([]);
    const baseline = reprintBaselineFindings(doc.findings);
    expect(baseline.withheld).toEqual([]);
    expect(JSON.stringify(baseline.findings)).not.toContain(COMMIT);
  });

  it.each([["a 30-character cut of the commit", COMMIT.slice(5, 35)], ["the last 20 characters of the commit", COMMIT.slice(20)], ["a longer hex run holding it", `${COMMIT}ab`]])("still refuses %s left in a sibling row", async (_label, leftover) => {
    const doc = await commitPinnedDocument(LOCKS["no lockfile"]!);
    const withSibling = { ...doc, findings: [...doc.findings, sibling("SIB-COMMIT", `see ${leftover}`)] };
    expect(admitStoredFindings(withSibling).errors.some((error) => error.includes("still holds a part"))).toBe(true);
    expect(reprintBaselineFindings(withSibling.findings).withheld).toContain(withSibling.findings.length - 1);
  });
});

// 49-R2-1: a re-audit never stops on its baseline. A prior finding that still holds a hidden part is carried reduced to its
// identity, the run says so in one line, and the comparison still finds it persistent when the new audit finds it.
describe("a re-audit's baseline written before the current source printer (GitLab #2807)", () => {
  it("reads the baseline as run-audit does, withholds the unsafe rows' detail, and matches them by taxonomy, location and id", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-baseline-2807-"));
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    try {
      const osv = (evidence: string): Finding => ({ ...sibling("DEP-OSVQ-00", evidence), taxonomy: "Dependency not queried" });
      const prior = [...nonRegistry([SEG]), osv(`seg-pkg@https://dl.corp.example/…/${LAST} is not a registry version range`),
        { ...sibling("SUP-GONE", `seg-pkg@https://dl.corp.example/…/${LAST} was seen`), taxonomy: "Gone row", location: "apps/old/package.json" }];
      const path = join(dir, "baseline.json");
      writeFileSync(path, JSON.stringify({ meta: META, findings: prior, auditContext: context("prior") }));
      const baseline = readBaselinePrior(path);
      expect([...baseline.withheld]).toEqual([1, 2]);
      expect(log.mock.calls.flat().join("\n")).toMatch(/BASELINE: 2 prior finding\(s\) .*baseline findings\[1\], baseline findings\[2\]\./);
      expect(holdsPiece(JSON.stringify(baseline.prior))).toBe(false);
      const current = [...checkNonRegistryDependencies([SEG]), osv("seg-pkg@https://dl.corp.example/…/redacted is not a registry version range")];
      const result = applyBaseline({ meta: META, findings: current, auditContext: context("current") }, baseline.prior, "prior", { withheldPrior: baseline.withheld });
      expect(result.findings.map((f) => f.baselineStatus)).toEqual(["persistent", "persistent"]);
      expect(result.findings[1]!.baselineReason).toMatch(/detail was withheld/);
      expect([...(result.baseline?.resolved ?? []), ...(result.baseline?.unresolved ?? [])].map((f) => [f.taxonomy, f.evidence])).toEqual([["Gone row", expect.stringMatching(/^Baseline detail withheld/)]]);
      expect(holdsPiece(JSON.stringify(result))).toBe(false);
    } finally {
      log.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });
  // 49-R3-1: a location covers a whole package, so taxonomy and location alone would pair a changed advisory with a fixed one.
  it("pairs a withheld advisory only with the same advisory, and leaves one whose id was withheld unresolved", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-baseline-2807-"));
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    try {
      const advisory = (id: string, evidence: string): Finding => ({ ...sibling(id, evidence), taxonomy: "Known-vulnerable dependency", confidence: "Confirmed", severity: "High" });
      const prior = [...nonRegistry([SEG]), advisory("DEP-ADV-1#package.json", `seg-pkg@https://dl.corp.example/…/${LAST} is affected by ADV-1`),
        { ...advisory(`DEP-ADV-3#seg-pkg@https://dl.corp.example/…/${LAST}`, "affected by ADV-3"), taxonomy: "Known-vulnerable source", location: "apps/old/package.json" }];
      const path = join(dir, "baseline.json");
      writeFileSync(path, JSON.stringify({ meta: META, findings: prior, auditContext: context("prior") }));
      const baseline = readBaselinePrior(path);
      expect([...baseline.withheld]).toEqual([1, 2]);
      expect(baseline.prior.findings[2]!.id).toBe("BASELINE-WITHHELD-3");
      // ADV-1 was fixed; ADV-2 is new on the same package, so it is no successor of the withheld ADV-1.
      const current = [...checkNonRegistryDependencies([SEG]), advisory("DEP-ADV-2#package.json", "seg-pkg@https://dl.corp.example/…/redacted is affected by ADV-2")];
      const result = applyBaseline({ meta: META, findings: current, auditContext: context("current") }, baseline.prior, "prior", { withheldPrior: baseline.withheld });
      expect(result.findings.map((f) => [f.id, f.baselineStatus])).toEqual([["SUP-NON-REGISTRY", "persistent"], ["DEP-ADV-2#package.json", "unresolved"]]);
      expect(result.baseline?.resolved).toEqual([]);
      expect(result.baseline?.unresolved?.map((f) => f.id)).toEqual(["DEP-ADV-1#package.json", "BASELINE-WITHHELD-3"]);
      expect(result.baseline?.unresolved?.[1]!.baselineReason).toMatch(/detail and id were withheld/);
      expect(holdsPiece(JSON.stringify(result))).toBe(false);
    } finally {
      log.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a document Harvey writes itself (GitLab #2807)", () => {
  it("still fails validation when a stored range, owner name or owner version is not what the printer prints", () => {
    for (const dependency of [PATH, HOSTED, SEG]) {
      const [finding] = checkNonRegistryDependencies([dependency]).map((f) => olderFrom(f, [dependency]));
      expect(validateFindings(documentOf([finding!])).errors, dependency.name).toEqual(["findings[0].dependencyRangeEvidence.edges[0].range: URL credentials/query values must be redacted"]);
      const edge = finding!.dependencyRangeEvidence!.edges[0]!;
      for (const field of ["ownerName", "ownerVersion"] as const) {
        const owned = { ...finding!, dependencyRangeEvidence: { ...finding!.dependencyRangeEvidence!, edges: [{ ...edge, range: "1.0.0", [field]: dependency.range }] } };
        expect(validateFindings(documentOf([owned])).errors, `${dependency.name} ${field}`).toEqual([`findings[0].dependencyRangeEvidence.edges[0].${field}: URL credentials/query values must be redacted`]);
      }
    }
  });
});

// GitLab #2807, 49-S1 cost: the work per input character stays flat as the document and its count of changed values grow
// together. Counted, not timed (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"): each search and slice is
// charged the characters it touches.
describe("printing a stored document again grows linearly (GitLab #2807)", () => {
  const counted = (run: () => void): number => {
    const saved = { indexOf: String.prototype.indexOf, lastIndexOf: String.prototype.lastIndexOf, slice: String.prototype.slice, startsWith: String.prototype.startsWith, split: String.prototype.split, exec: RegExp.prototype.exec };
    let work = 0;
    String.prototype.indexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, position ?? 0);
      const at = saved.indexOf.call(this, search, position);
      work += 1 + (at >= 0 ? at + search.length - from : this.length - from);
      return at;
    };
    String.prototype.lastIndexOf = function (this: string, search: string, position?: number) {
      const at = saved.lastIndexOf.call(this, search, position);
      work += 1 + Math.max(0, Math.min(position ?? this.length, this.length) - Math.max(at, 0));
      return at;
    };
    String.prototype.slice = function (this: string, start?: number, end?: number) {
      const result = saved.slice.call(this, start, end);
      work += 1 + result.length;
      return result;
    };
    String.prototype.startsWith = function (this: string, search: string, position?: number) {
      work += 1 + search.length;
      return saved.startsWith.call(this, search, position);
    };
    String.prototype.split = function (this: string, ...args: unknown[]) {
      work += 1 + this.length;
      return (saved.split as (...a: unknown[]) => string[]).apply(this, args);
    } as typeof String.prototype.split;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = saved.exec.call(this, text);
      work += 1 + (match ? match.index + match[0].length - from : text.length - from);
      return match;
    };
    try { run(); } finally { Object.assign(String.prototype, { indexOf: saved.indexOf, lastIndexOf: saved.lastIndexOf, slice: saved.slice, startsWith: saved.startsWith, split: saved.split }); RegExp.prototype.exec = saved.exec; }
    return work;
  };
  // n findings, each with one changed range and an older row quoting it whole: the document and its changed values grow together.
  const make = (n: number): FindingsDocument => documentOf(Array.from({ length: n }, (_, i) => {
    const dependency = direct(`pkg${i}`, `https://registry.example.com/team${i}/${MIDDLE}${i}/pkg${i}-1.0.0.tgz`);
    return [olderFrom(checkNonRegistryDependencies([dependency], `#${i}`)[0]!, [dependency]), sibling(`SUP-LOCKFILE-DRIFT#${i}`, `pkg${i} resolves to ${dependency.range} in package-lock.json.`)];
  }).flat());
  const SIZES = [25, 100, 400] as const;
  const growth = (run: (doc: FindingsDocument) => void): { value: number; note: string } => {
    const perCharacter = SIZES.map((n) => { const doc = make(n); return counted(() => run(doc)) / JSON.stringify(doc).length; });
    return { value: Math.max(...perCharacter.slice(1).map((w, i) => w / perCharacter[i]!)), note: perCharacter.map((w) => w.toFixed(2)).join(", ") };
  };

  it("counts a rule that searches the whole document once per changed value as growing (the instrument's own failing direction)", () => {
    const perValue = (doc: FindingsDocument): void => {
      const text = JSON.stringify(doc);
      for (const finding of doc.findings) for (const edge of finding.dependencyRangeEvidence?.edges ?? []) text.split(edge.range);
    };
    const { value, note } = growth(perValue);
    expect(value, note).toBeGreaterThan(3);
  });

  it("does no more work per character at 400 changed values than at 25", () => {
    const doc = make(SIZES[0]);
    expect(admitStoredFindings(doc).changed).toBe(SIZES[0]);
    const { value, note } = growth((d) => { admitStoredFindings(d); });
    expect(value, note).toBeLessThan(1.5);
  });
});
