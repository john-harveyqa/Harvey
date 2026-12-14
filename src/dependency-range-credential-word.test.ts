// GitLab#2933: a credential the shared redactor knows only by the word in front of it (an assignment, a Bearer word, a colon form)
// printed in a middle path segment of a dependency range, because the per-part check split on `=` and on whitespace before it asked
// the redactor. The rule lives in src/sbom.ts (maskSourceTokens) and reaches the client through redactDependencyRange, the finding,
// the HTML, the SARIF and the stored-range validator. Every credential here is built at run time from parts.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { reprintStoredFindings, redactDependencyRange, validateFindings, type Finding } from "./findings.js";
import { lockfileSourceForReport, maskSourceTokens } from "./sbom.js";
import { checkNonRegistryDependencies } from "./scan/supply-chain.js";
import { toSarif } from "./sarif.js";
import { buildHtml } from "../report-template/render.mjs";

function randomness(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
}
const draw = (next: () => number, length: number, alphabet: string): string => Array.from({ length }, () => alphabet[next() % alphabet.length]!).join("");
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = LOWER.toUpperCase();
const DIGITS = "0123456789";
const MIXED = `${LOWER}${UPPER}${DIGITS}`;

const example = JSON.parse(readFileSync(new URL("../report-template/findings.atc.json", import.meta.url), "utf8"));
const HELPERS = [["range", redactDependencyRange], ["mask", maskSourceTokens], ["lockfile", lockfileSourceForReport]] as const;

// The places a middle segment prints: a repository URL, a file: path, and a URL written as a fragment.
const SOURCES: [string, (segment: string) => string][] = [
  ["git url", (s) => `git+https://example.com/org/${s}/lib.git`],
  ["git url, two deep", (s) => `git+https://example.com/org/${s}/team/lib.git`],
  ["file path", (s) => `file:../${s}/lib`],
  ["url in a fragment", (s) => `github:acme/lib#https://example.com/${s}/lib.git`],
];

// Credential words built from parts, then the joins the redactor reads: `=`, `:`, an encoded space, an encoded `=`, a colon and an encoded space.
const WORDS = [["to", "ken"], ["api", "_key"], ["pass", "word"], ["sec", "ret_key"], ["Bear", "er"]].map((parts) => parts.join(""));
const JOINS = ["=", ":", "%20", "%3D", "%3A", ":%20", "%20%3D%20"];

// The shared redactor itself does not read `secret_key` followed by a bare space (or an encoded one) as an assignment; that form is its call, not this printer's.
const REDACTOR_READS = (word: string, join: string): boolean => !(word === "secret_key" && /^(?:%20| )$/.test(join));

interface Row { label: string; segment: string; value: string }
function assignmentRows(seed: number, perShape: number): Row[] {
  const next = randomness(seed);
  const rows: Row[] = [];
  for (const word of WORDS) for (const join of JOINS) for (let i = 0; i < perShape; i++) {
    if (!REDACTOR_READS(word, join)) continue;
    const value = draw(next, 16 + (i % 3) * 8, MIXED);
    rows.push({ label: `${word}${join}`, segment: `${word}${join}${value}`, value });
  }
  return rows;
}

describe("GitLab#2933: a credential word and its value in a middle path segment never print", () => {
  it("hides distinct assignment, Bearer, colon and encoded-space bodies in every source form and helper, with ordinary segments beside them", () => {
    const rows = assignmentRows(2933, 3);
    expect(rows).toHaveLength((WORDS.length * JOINS.length - 1) * 3);
    expect(new Set(rows.map((row) => row.value)).size).toBe(rows.length);
    const printed: string[] = [];
    let judged = 0;
    for (const row of rows) for (const [source, build] of SOURCES) for (const [helper, print] of HELPERS) {
      // The lockfile strip prints a fragment as a commit or a semver range only, so a URL in a fragment is no row of it.
      if (helper === "lockfile" && source === "url in a fragment") continue;
      judged++;
      if (print(build(row.segment)).includes(row.value)) printed.push(`${helper} ${source} ${row.label}`);
    }
    expect(judged).toBe(rows.length * (SOURCES.length * 3 - 1));
    expect(printed.slice(0, 5)).toEqual([]);
  });

  it("hides a word and value written with literal whitespace, in prose that holds a source, and a double-encoded space", () => {
    const next = randomness(29330);
    for (const word of WORDS) for (const join of [" ", ": ", " = ", "%2520", "%253D"]) {
      if (!REDACTOR_READS(word, join === "%2520" ? "%20" : join)) continue;
      const value = draw(next, 20, MIXED);
      for (const range of [`git+https://example.com/org/${word}${join}${value}/lib.git`, `file:../${word}${join}${value}/lib`, `https://example.com/${word}${join}${value}/x/lib.git`]) {
        for (const [helper, print] of HELPERS) expect(print(range), `${helper} ${range.slice(0, 40)}`).not.toContain(value);
      }
    }
  });

  it("reaches the finding, the SARIF and the HTML hidden, rejects a stored range that holds one, and reprints an older report hidden", () => {
    const rows = assignmentRows(29331, 1).filter((_, i) => i % 3 === 0);
    expect(rows.length).toBeGreaterThanOrEqual(11);
    for (const row of rows) {
      const range = `git+https://example.com/org/${row.segment}/lib.git`;
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      expect(JSON.stringify(finding), row.label).not.toContain(row.value);
      expect(JSON.stringify(toSarif([finding!], { coverage: [] })), row.label).not.toContain(row.value);
      expect(buildHtml({ meta: {}, findings: [finding] } as never), row.label).not.toContain(row.value);
      expect(validateFindings({ ...example, findings: [finding] }).errors).toEqual([]);
      const edge = finding!.dependencyRangeEvidence!.edges[0]!;
      const stored = { ...finding!, evidence: finding!.evidence.split(edge.range).join(range), dependencyRangeEvidence: { ...finding!.dependencyRangeEvidence!, edges: [{ ...edge, range, redacted: false }] } } as Finding;
      const rejected = validateFindings({ ...example, findings: [stored] });
      expect(rejected.ok, row.label).toBe(false);
      expect(rejected.errors.join("\n")).toContain("dependencyRangeEvidence");
      const reprinted = reprintStoredFindings([stored]);
      expect(reprinted.errors).toEqual([]);
      expect(JSON.stringify(reprinted.findings), row.label).not.toContain(row.value);
    }
  });

  it("judges many ranges in one run, in two orders, so one segment's verdict never clears another's", () => {
    const rows = assignmentRows(29332, 1);
    const ordinary = ["lodash", "disk-usage-analyzer-rewrite", "token-bucket-limiter", "password-reset-flow"];
    const mixed = rows.flatMap((row, i) => [{ range: `git+https://example.com/org/${row.segment}/lib.git`, value: row.value }, { range: `git+https://example.com/org/${ordinary[i % ordinary.length]}/lib.git`, value: "" }]);
    for (const ordered of [mixed, [...mixed].reverse()]) {
      const findings = checkNonRegistryDependencies(ordered.map((row, i) => ({ manifest: "package.json", name: `lib${i}`, range: row.range })));
      const text = JSON.stringify(findings);
      expect(ordered.filter((row) => row.value !== "" && text.includes(row.value)).map((row) => row.range).slice(0, 3)).toEqual([]);
      for (const name of ordinary) expect(text).toContain(name);
      expect(validateFindings({ ...example, findings }).errors).toEqual([]);
    }
  });

  it("hides a fixed-prefix key glued onto a letter or digit in a middle segment, and leaves an ordinary name holding a vendor prefix inside a word readable", () => {
    const next = randomness(29333);
    const keys: [string, string, string][] = [
      ["cloud key id", ["AK", "IA"].join(""), draw(next, 16, `${UPPER}${DIGITS}`)], ["cloud key id", ["AK", "IA"].join(""), draw(next, 16, `${UPPER}${DIGITS}`)],
      ["code host token", ["gh", "p_"].join(""), draw(next, 36, MIXED)], ["code host token", ["gh", "p_"].join(""), draw(next, 36, MIXED)],
      ["model key", ["sk", "-"].join(""), draw(next, 24, MIXED)], ["chat bot token", ["xo", "xb-"].join(""), `${draw(next, 10, DIGITS)}-${draw(next, 24, MIXED)}`],
      ["chat app token", ["xa", "pp-"].join(""), draw(next, 24, `${LOWER}${DIGITS}`)],
      ["web token", ["ey", "J"].join(""), `${draw(next, 14, MIXED)}.${["ey", "J"].join("")}${draw(next, 14, MIXED)}.${draw(next, 14, MIXED)}`],
    ];
    // The redactor starts its `sk_live_`, `glpat-`, `AIza`, `whsec_` and `SG.` patterns at a word only, so a key of those families glued onto a letter is its call, not this printer's.
    const printed: string[] = [];
    let rows = 0;
    for (const [label, prefix, body] of keys) for (const glue of ["x", "9", "Q", "disk"]) {
      const key = `${glue}${prefix}${body}`;
      for (const [source, build] of SOURCES) {
        rows++;
        if (redactDependencyRange(build(key)).includes(body.slice(0, 12))) printed.push(`${label} glued to ${glue} in ${source}`);
      }
    }
    expect(rows).toBe(keys.length * 4 * SOURCES.length);
    expect(printed.slice(0, 5)).toEqual([]);
    // A prefix inside an ordinary word, with an ordinary tail, still prints.
    const unread: string[] = [];
    for (const name of ["inboxapp-dashboard-frontend-client", "diskconfigurationmanager", "task-managementsystem", "flask-sqlalchemy-migration", "risk-assessment-dashboard", "desk-integration-workstream", "ask-questions-before-delete", "diskxoxb-dashboard-frontend-client"]) {
      for (const [source, build] of SOURCES) if (redactDependencyRange(build(name)) !== build(name)) unread.push(`${source} ${name}`);
    }
    expect(unread).toEqual([]);
  });

  // The names a repository holds: every package name of its lockfiles, written as a middle segment. A name is ordinary, and prints.
  it("prints every ordinary name of the repository's lockfiles in a middle segment, as it printed before (counted)", () => {
    const names = new Set<string>(["token-bucket-limiter", "password-reset-flow", "api-key-rotation-service", "secret-santa-organizer", "bearer-auth-middleware", "oauth-token-refresh-helper", "reset-password-form"]);
    for (const file of ["pnpm-lock.yaml", "epic-builder-web/pnpm-lock.yaml"]) {
      for (const match of readFileSync(new URL(`../${file}`, import.meta.url), "utf8").matchAll(/^ {2}'?(@?[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?)@[^\s:']+'?:/gm)) names.add(match[1]!);
    }
    for (const match of readFileSync(new URL("../targets/calibration/package-lock.json", import.meta.url), "utf8").matchAll(/node_modules\/((?:@[^/"]+\/)?[^/"]+)"/g)) names.add(match[1]!);
    expect(names.size).toBeGreaterThanOrEqual(500);
    let rows = 0;
    const hidden: string[] = [];
    for (const name of names) for (const [source, build] of SOURCES.slice(0, 3)) {
      rows++;
      if (!redactDependencyRange(build(name)).includes(name)) hidden.push(`${source} ${name}`);
    }
    expect(rows).toBe(names.size * 3);
    expect(hidden.slice(0, 5)).toEqual([]);
  });
});
