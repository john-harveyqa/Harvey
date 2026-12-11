// GitLab #2807: a findings document written before a change to the dependency-source printer (GitHub PR 22, GitLab #2709) is
// printed again where a command loads it, so it renders and goes through the fix commands with the current masking, and a
// token the old printer kept in a tarball path never reaches the page, the SARIF or the fix output. A document Harvey writes
// itself is still held to the printer exactly.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { admitStoredFindings, validateFindings, type Finding, type FindingsDocument } from "./findings.js";
import { intake } from "./fix/pipeline.js";
import { toSarif } from "./sarif.js";
import { admitStoredReport, buildHtml } from "../report-template/render.mjs";
import { populationSummary, prepareFindings } from "../report-template/dispositions.mjs";

// The dry-run report committed before PR 22 (the parent of its merge), cut to six findings: the tarball source it stored
// whole, the other non-registry and range findings around it, and one that carries no range evidence.
const OLDER = JSON.parse(readFileSync(new URL("./__fixtures__/stored-findings-2807/pre-pr22-dry-run-extract.json", import.meta.url), "utf8")) as FindingsDocument;
const OLD_SOURCE = "minimist@https://example.com/forks/minimist-1.2.5-patched.tgz";
const MASKED_SOURCE = "minimist@https://example.com/…/minimist-1.2.5-patched.tgz";

// The seam canaries of src/scan/osv-source-credentials.test.ts, each in a source the printer before PR 22 stored whole
// (each is a fixed point of that printer), with what the current printer writes for it.
const token = (...parts: string[]): string => parts.join("");
const CANARIES = [
  { name: "path-pkg", canary: token("pathsegment", "tokenvalue"), printed: "https://npm-proxy.fury.io/…/path-pkg-1.0.0.tgz",
    stored: (t: string) => `https://npm-proxy.fury.io/${t}/acme/path-pkg/-/path-pkg-1.0.0.tgz` },
  { name: "host-pkg", canary: token("zq8lm3xv", "9rt2kp7w", "d4ns6yh1"), printed: "https://redacted.pkgs.example.com/…/host-pkg-1.0.0.tgz",
    stored: (t: string) => `https://${t}.pkgs.example.com/host-pkg/-/host-pkg-1.0.0.tgz` },
  { name: "seg-pkg", canary: token("Zq8Lm3Xv", "9Rt2Kp7W", "d4Ns6Yh1"), printed: "https://dl.corp.example/…/redacted",
    stored: (t: string) => `https://dl.corp.example/download/${t}` },
  // Over 240 characters with its name, so the finding text holds it cut, followed by the producer's marker.
  { name: "long-pkg", canary: token("longpath", "tokenvalue"), printed: "https://artifacts.example.com/…/long-pkg-1.0.0.tgz",
    stored: (t: string) => `https://artifacts.example.com/${t}/${"pkgs/".repeat(48)}long-pkg-1.0.0.tgz` },
] as const;

// How src/scan/supply-chain.ts quotes a declaration in the finding text.
const quoted = (value: string): string => value.length > 240 ? `${value.slice(0, 240)}… (full value in dependencyRangeEvidence)` : value;

// A non-registry finding as the producer wrote it before PR 22: its text quotes each stored range.
function olderFinding(id: string, sources: readonly { name: string; range: string }[]): Finding {
  const edges = sources.map(({ name, range }, index) => ({
    identity: createHash("sha256").update(`${id}:${index}`).digest("hex"), source: "package.json", format: "package-json", sourceVersion: "unversioned",
    ownerPath: "package.json", ownerName: "package.json", name, range, section: "dependencies", direct: true, redacted: false,
  })).sort((a, b) => a.identity < b.identity ? -1 : 1);
  return {
    id, title: `${sources.length} direct dependency declarations use a non-registry source (git/url/file)`, severity: "Medium", confidence: "Review",
    category: "Supply chain", taxonomy: "Non-registry dependency source", location: "package.json", status: "Open",
    evidence: `Non-registry: ${sources.map(({ name, range }) => quoted(`${name}@${range}`)).join(", ")}. ${sources.length} matching declarations in ${sources.length} distinct name/range specifications; showing ${sources.length} specifications. The complete sorted matching-edge artifact, including owner paths and sections, is retained in this finding's dependencyRangeEvidence in findings JSON; URL credentials and query values are redacted.`,
    impact: "i", fix: "f", value: 3, ease: 4, safety: 4, mechanical: true,
    dependencyRangeEvidence: { schemaVersion: 1, examined: sources.length, matched: sources.length, distinctSpecifications: sources.length, displayedSpecifications: sources.length, edges },
  } as Finding;
}

const document = (findings: Finding[]): FindingsDocument => ({ ...OLDER, findings });
const canaryFindings = (): Finding[] => [
  ...CANARIES.map((c) => olderFinding(`SUP-NON-REGISTRY#${c.name}`, [{ name: c.name, range: c.stored(c.canary) }])),
  // Two sources in one finding: the text quoting both is rewritten for each.
  olderFinding("SUP-NON-REGISTRY#pair", CANARIES.slice(0, 2).map((c) => ({ name: `${c.name}-pair`, range: c.stored(c.canary) }))),
];

// Everything the renderer, the SARIF export and the fix intake print from one admitted document.
async function printed(doc: FindingsDocument): Promise<{ html: string; sarif: string; fix: string; notice?: string }> {
  const admission = await admitStoredReport(doc);
  expect(admission.errors).toEqual([]);
  const data = admission.data!;
  const fix = intake(admission.document as FindingsDocument, { client: "c", baselineCommit: doc.meta.commit, approvedFindingIds: doc.findings.map((f) => f.id), enabledCategories: ["Supply chain"], allowlist: ["package.json"], operator: "o" });
  return { html: buildHtml(data), sarif: JSON.stringify(toSarif(data.findings, { coverage: [] })), fix: JSON.stringify(fix), notice: admission.notice };
}

describe("a findings document written before the current source printer (GitLab #2807)", () => {
  it("the committed pre-PR-22 dry-run extract renders, validates and reaches the fix intake with the tarball source masked", async () => {
    const before = JSON.stringify(OLDER);
    expect(JSON.stringify(OLDER)).toContain(OLD_SOURCE);
    const { html, fix, notice } = await printed(OLDER);
    expect(notice).toMatch(/^NORMALISED: 1 stored value\(s\) in dependency range evidence were written before the current printing/);
    expect(html).toContain(MASKED_SOURCE);
    expect(html).not.toContain("forks/minimist");
    expect(fix).not.toContain("forks/minimist");
    // The loaded document is a copy: the input is never changed.
    expect(JSON.stringify(OLDER)).toBe(before);
    // Printing the admitted document again changes nothing.
    const once = admitStoredFindings(OLDER);
    const twice = admitStoredFindings(once.document);
    expect([once.changed, twice.changed]).toEqual([1, 0]);
    expect(twice.document).toEqual(once.document);
  });

  it("renders the older document as it rendered before PR 22, except the masked source", async () => {
    const findings = prepareFindings(OLDER.findings);
    const asBefore = buildHtml({ ...OLDER, findings, populations: populationSummary(findings) } as FindingsDocument);
    const { html } = await printed(OLDER);
    expect(html.split(MASKED_SOURCE)).toHaveLength(2);
    expect(html.replace(MASKED_SOURCE, OLD_SOURCE)).toBe(asBefore);
  });

  it("prints no seam canary from an older stored range, alone or with the others, in either order", async () => {
    const all = canaryFindings();
    for (const findings of [...all.map((f) => [f]), all, [...all].reverse()]) {
      const { html, sarif, fix, notice } = await printed(document(findings));
      expect(notice).toMatch(/^NORMALISED: /);
      for (const c of CANARIES) {
        for (const [surface, text] of Object.entries({ html, sarif, fix })) expect(text.includes(c.canary), `${c.name} canary in ${surface}`).toBe(false);
        if (findings.some((f) => f.id === `SUP-NON-REGISTRY#${c.name}`)) expect(html).toContain(`${c.name}@${c.printed}`);
      }
    }
  });

  it("binds a finding's content-bound origin to its printed content, so a document run-audit wrote is admitted", () => {
    const [prepared] = prepareFindings([canaryFindings()[0]!]);
    const bound: Finding = { ...prepared! };
    delete bound.assessment;
    expect(validateFindings(document([bound])).errors.some((error) => error.includes(".origin"))).toBe(false);
    const admission = admitStoredFindings(document([bound]));
    expect(admission.errors).toEqual([]);
    const origin = (admission.document as FindingsDocument).findings[0]!.origin!;
    expect(origin.contentKey).not.toBe(bound.origin!.contentKey);
    expect(origin.occurrenceKey).toBe(`${origin.contentKey}:1`);
  });
});

describe("a document Harvey writes itself (GitLab #2807)", () => {
  it("still fails validation when a stored range, owner name or owner version is not what the printer prints", () => {
    for (const c of CANARIES) {
      const [finding] = canaryFindings().filter((f) => f.id === `SUP-NON-REGISTRY#${c.name}`);
      const errors = validateFindings(document([finding!])).errors;
      expect(errors, c.name).toEqual([expect.stringMatching(/^findings\[0\]\.dependencyRangeEvidence\.edges\[0\]\.range: URL credentials\/query values must be redacted$/)]);
      const edge = finding!.dependencyRangeEvidence!.edges[0]!;
      for (const field of ["ownerName", "ownerVersion"] as const) {
        const owner = { ...finding!, dependencyRangeEvidence: { ...finding!.dependencyRangeEvidence!, edges: [{ ...edge, range: "1.0.0", [field]: c.stored(c.canary) }] } };
        expect(validateFindings(document([owner])).errors, `${c.name} ${field}`).toEqual([`findings[0].dependencyRangeEvidence.edges[0].${field}: URL credentials/query values must be redacted`]);
      }
    }
  });
});
