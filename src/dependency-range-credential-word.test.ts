// GitLab#2933: a credential the shared redactor knows only by the word in front of it (an assignment, a Bearer word, a colon form)
// printed in a middle path segment of a dependency range, because the per-part check split on `=` and on whitespace before it asked
// the redactor. The rule lives in src/sbom.ts (maskSourceTokens) and reaches the client through redactDependencyRange, the finding,
// the HTML, the SARIF and the stored-range validator. Every credential here is built at run time from parts.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { admitStoredFindings, reprintStoredFindings, redactDependencyRange, validateFindings, type Finding } from "./findings.js";
import { redactSecrets } from "./secret-redact.js";
import { aliasForReport, declaredSpecForReport, dependencyRangeEdge, lockfileSourceForReport, maskSourceTokens } from "./sbom.js";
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

// Ordinary names with a boundaryless vendor prefix inside a word (the chat-app prefix after `bo`, the model-key prefix after `ta`, `di` or `de`), each with a 4-digit number, a word with digits, or a short a-to-f word. The redactor changes each one (asserted below), main prints each one, and the last-segment rule prints each one.
const GLUED_NAMES = [
  "inboxapp-service-2024", "sandboxapp-node18-runtime", "sandboxapp-api-v2-2023", "inboxapp-web3-wallet", "sandboxapp-es2015-preset", "dropboxapp-a-b-testing",
  "taskmanagementsystemrewrite2024", "disk-usageanalyzerrewrite-v2", "desk-integrationworkstream-node18", "task-managementsystem-a-b-test", "risk-assessmentdashboard-2023",
];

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
    const bearerValue = draw(randomness(29334), 24, MIXED);
    const rows = [...assignmentRows(29331, 1).filter((_, i) => i % 3 === 0), { label: "Bearer and an encoded space", segment: `${["Bear", "er"].join("")}%20${bearerValue}`, value: bearerValue }];
    expect(rows.length).toBeGreaterThanOrEqual(12);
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
    for (const name of ["inboxapp-dashboard-frontend-client", "diskconfigurationmanager", "task-managementsystem", "flask-sqlalchemy-migration", "risk-assessment-dashboard", "desk-integration-workstream", "ask-questions-before-delete", "diskxoxb-dashboard-frontend-client", ...GLUED_NAMES]) {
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
    // Rows the redactor itself changes, so the guard has a failing direction: a rule that hid these would fail it.
    for (const name of GLUED_NAMES) names.add(name);
    const changed = [...names].filter((name) => redactSecrets(name) !== name);
    expect(changed.length).toBeGreaterThanOrEqual(6);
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

describe("GitLab#2933 fix round 1: decoding never gives up, and a whitespace body prints as one fixed mask", () => {
  const BEARER = ["Bear", "er"].join("");
  const TOKEN = ["to", "ken"].join("");
  // A malformed escape, a triple encoding and a form that never settles, each beside an encoded separator.
  const SHAPES: [string, (value: string) => string][] = [
    ["encoded separator and a stray percent sign", (v) => `%zz${TOKEN}%3D${v}`],
    ["encoded separator and a truncated escape", (v) => `${TOKEN}%3D${v}%4`],
    ["Bearer, encoded space and a trailing percent sign", (v) => `${BEARER}%20${v}%`],
    ["double encoding and a stray percent sign", (v) => `%${TOKEN}%253D${v}`],
    ["triple encoding", (v) => `${TOKEN}%25253D${v}`],
    ["Bearer, triple-encoded space", (v) => `${BEARER}%252520${v}`],
    ["encoded separator and a byte that is no text", (v) => `%ff${TOKEN}%3D${v}`],
  ];

  it("hides an encoded separator beside a malformed escape, and a triple encoding, as a middle segment of every source form", () => {
    const next = randomness(29335);
    const printed: string[] = [];
    let rows = 0;
    for (const [label, build] of SHAPES) for (let i = 0; i < 6; i++) {
      const value = draw(next, 18 + i, MIXED);
      for (const [source, make] of SOURCES) for (const [helper, print] of HELPERS) {
        if (helper === "lockfile" && source === "url in a fragment") continue;
        rows++;
        if (print(make(build(value))).includes(value)) printed.push(`${helper} ${source} ${label}`);
      }
    }
    expect(rows).toBe(SHAPES.length * 6 * (SOURCES.length * 3 - 1));
    expect(printed.slice(0, 5)).toEqual([]);
  });

  it("hides a whitespace body that holds an encoded separator, and a malformed escape beside one, in every helper", () => {
    const next = randomness(29336);
    for (const [label, build] of SHAPES) {
      const value = draw(next, 20, MIXED);
      for (const range of [`git+https://example.com/org/${build(value)}/lib.git and more`, `file:../${build(value)}/lib x`, `git+https://example.com/a b/${build(value)}/lib.git`]) {
        for (const [helper, print] of HELPERS) expect(print(range), `${helper} ${label}`).not.toContain(value);
      }
    }
  });

  // Every source form times every whitespace character, the credential word and value in the owner or the path: the finding the scanner produces validates, and printing the printed text again changes nothing.
  const WHITESPACE: [string, string][] = [["space", " "], ["tab", "\t"], ["carriage return", "\r"], ["line feed", "\n"]];
  const FORMS: [string, (credential: string) => string][] = [
    ["git url", (c) => `git+https://example.com/org/${c}/lib.git`], ["ssh", (c) => `git+ssh://git@example.com/org/${c}/lib.git`], ["https with a user", (c) => `git+https://git@example.com/org/${c}/lib.git`], ["https with a query", (c) => `git+https://example.com/org/${c}/lib.git?ref=main`], ["https with a keyed fragment", (c) => `git+https://example.com/org/${c}/lib.git#path=a&b`],
    ["file", (c) => `file:../${c}/lib`], ["tarball", (c) => `https://example.com/${c}/x/lib.tgz`],
    ...["github", "gitlab", "bitbucket"].flatMap((host): [string, (credential: string) => string][] => [[`${host} owner`, (c) => `${host}:${c}/lib`], [`${host} repo`, (c) => `${host}:acme/${c}`], [`${host} owner with a fragment`, (c) => `${host}:${c}/lib#main`]]),
  ];

  it("validates the finding and prints twice to the same text, for every source form and whitespace character", () => {
    const next = randomness(29337);
    let rows = 0;
    for (const [formLabel, form] of FORMS) for (const [wsLabel, ws] of WHITESPACE) for (const word of [TOKEN, BEARER, ["pass", "word"].join("")]) {
      const value = draw(next, 20, MIXED);
      const range = form(`${word}${ws}${value}`);
      rows++;
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      const label = `${formLabel} ${wsLabel} ${word}`;
      expect(finding, label).toBeDefined();
      expect(JSON.stringify(finding), label).not.toContain(value);
      expect(validateFindings({ ...example, findings: [finding] }).errors, label).toEqual([]);
      const once = redactDependencyRange(range);
      expect(redactDependencyRange(once), `twice ${label}`).toBe(once);
      expect(maskSourceTokens(maskSourceTokens(range)), `mask twice ${label}`).toBe(maskSourceTokens(range));
    }
    expect(rows).toBe(FORMS.length * WHITESPACE.length * 3);
  });

  it("prints an ordinary glued name unchanged, and stable, in a source whose body also holds a space", () => {
    const bodies: [string, (name: string) => string][] = [
      ["file path through a folder with a space", (n) => `file:../my folder/${n}/lib`], ["git url with a space in the organisation", (n) => `git+https://example.com/my org/${n}/lib.git`],
      ["file path, name before the space", (n) => `file:../${n}/my folder/lib`], ["tarball with a space", (n) => `https://example.com/my dir/${n}/x/lib.tgz`],
    ];
    const unread: string[] = [];
    let rows = 0;
    for (const name of GLUED_NAMES) for (const [label, build] of bodies) {
      const range = build(name);
      rows++;
      const once = redactDependencyRange(range);
      if (label !== "tarball with a space" && once !== range) unread.push(`${label} ${name} -> ${once}`);
      if (redactDependencyRange(once) !== once) unread.push(`twice ${label} ${name}`);
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      if (finding === undefined || validateFindings({ ...example, findings: [finding] }).errors.length > 0) unread.push(`finding ${label} ${name}`);
      else if (label !== "tarball with a space" && !JSON.stringify(finding).includes(name)) unread.push(`name hidden in finding ${label} ${name}`);
    }
    expect(rows).toBe(GLUED_NAMES.length * bodies.length);
    expect(unread.slice(0, 5)).toEqual([]);
  });

  it("prints twice to the same text over a seeded fuzz of credential-shaped ranges", () => {
    const next = randomness(29338);
    const pick = <T,>(items: readonly T[]): T => items[next() % items.length]!;
    const joins = [" ", "\t", "\r", "\n", "=", ":", "%20", "%3D", "%0A", "%09", "%2520", "%", "%zz", ": ", " = "];
    const words = [TOKEN, BEARER, "api_key", ["pass", "word"].join(""), "secret_key", "name", "lib"];
    const unstable: string[] = [];
    let rows = 0;
    for (let i = 0; i < 600; i++) {
      const [, form] = pick(FORMS);
      const credential = `${pick(words)}${pick(joins)}${draw(next, 8 + (next() % 20), MIXED)}${next() % 3 === 0 ? pick(joins) : ""}`;
      const range = form(credential);
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      rows++;
      const once = redactDependencyRange(range);
      if (redactDependencyRange(once) !== once) unstable.push(`range ${JSON.stringify(range.slice(0, 40))}`);
      if (finding !== undefined && validateFindings({ ...example, findings: [finding] }).errors.length > 0) unstable.push(`finding ${JSON.stringify(range.slice(0, 40))}`);
    }
    expect(rows).toBe(600);
    expect(unstable.slice(0, 5)).toEqual([]);
  });
});

describe("GitLab#2971: a tab or line break the URL parser deletes never joins a credential word to its value in print", () => {
  const TOKEN = ["to", "ken"].join("");
  const WHITESPACE: [string, string][] = [["space", " "], ["tab", "\t"], ["carriage return", "\r"], ["line feed", "\n"], ["carriage return and line feed", "\r\n"]];
  // Every form here is serialized from the parsed URL before a segment is judged.
  const SERIALIZED: [string, (credential: string) => string][] = [
    ["ssh with a user", (c) => `git+ssh://git@example.com/org/${c}/lib.git`], ["https with a query", (c) => `git+https://example.com/org/${c}/lib.git?ref=main`],
    ["https with a user", (c) => `git+https://git@example.com/org/${c}/lib.git`], ["https with a keyed fragment", (c) => `git+https://example.com/org/${c}/lib.git#path=a&b`],
    ["protocol-relative with a query", (c) => `//example.com/org/${c}/lib.git?ref=main`], ["an scp-style address", (c) => `git@example.com:org/${c}/lib.git`],
    ["an organisation that holds a space", (c) => `git+https://git@example.com/my org/${c}/lib.git`],
  ];
  interface BrokenRow { label: string; range: string; value: string }
  function brokenRows(seed: number, perShape: number): BrokenRow[] {
    const next = randomness(seed);
    return SERIALIZED.flatMap(([form, build]) => WHITESPACE.flatMap(([whitespace, ws]) => [TOKEN, ["Bear", "er"].join(""), ["pass", "word"].join("")].flatMap((word) => Array.from({ length: perShape }, (_, i) => {
      const value = draw(next, 12 + i * 6, MIXED);
      return { label: `${form}, ${whitespace}, ${word}`, range: build(`${word}${ws}${value}`), value };
    }))));
  }

  // Credential-free http and https sources with a branch, tag, semver-range or commit fragment, the character in the path or at the hash mark; `version` is what the lockfile helper keeps of the fragment.
  function plainFragmentRows(next: () => number): { range: string; clean: string; version: string }[] {
    const commit = draw(next, 40, `${DIGITS}abcdef`);
    const release = `${next() % 9}.${next() % 20}.${next() % 20}`;
    const fragments = [[`topic/${draw(next, 6, LOWER)}`, ""], [`v${release}`, ""], [`semver:^${release}`, `#semver:^${release}`], [`semver:~${release}`, `#semver:~${release}`], [commit, `#${commit.slice(0, 12)}…`], [commit.slice(0, 7), `#${commit.slice(0, 7)}`]] as const;
    return ["git+https", "https", "git+http", "http"].flatMap((scheme) => WHITESPACE.slice(1).flatMap(([, ws]) => fragments.flatMap(([fragment, version]) => [[`na${ws}me/lib.git`, "name/lib.git"], [`name/lib.git${ws}`, "name/lib.git"], [`name${ws}/lib`, "name/lib"]].map(([path, plain]) => ({
      range: `${scheme}://example.com/org/${path}#${fragment}`, clean: `${scheme}://example.com/org/${plain}#${fragment}`, version })))));
  }

  // GitLab#3756: a full commit after the hash mark prints as its prefix, as it does in a source without the character.
  const commitShortened = (range: string): string => range.replace(/#([0-9a-f]{12})[0-9a-f]{28}$/, "#$1…");

  it("reloads a document that stored such a source beside a row naming the same repository, unchanged", () => {
    for (const { range, clean } of plainFragmentRows(randomness(29715))) {
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: clean }]);
      const evidence = finding!.dependencyRangeEvidence!;
      // The printer before GitLab#2971 stored the source as it was written.
      const stored = { ...finding!, evidence: `Non-registry: lib@${range}.`, dependencyRangeEvidence: { ...evidence, edges: [{ ...evidence.edges[0]!, range, redacted: false }] } } as Finding;
      const sibling = { ...finding!, id: "SIBLING-01", evidence: `The repository ${clean.split("#")[0]!.replace(/^git\+/, "")} has no release.`, dependencyRangeEvidence: undefined } as Finding;
      const now = commitShortened(range);
      for (const findings of [[stored, sibling], [sibling, stored]]) {
        const reprinted = reprintStoredFindings(findings);
        if (now === range) expect(reprinted, JSON.stringify(range)).toEqual({ findings, changed: 0, errors: [] });
        else {
          // GitLab#3756: the stored full commit is reprinted as its prefix, and nothing else of the document changes.
          expect(reprinted.errors, JSON.stringify(range)).toEqual([]);
          expect(reprinted.changed, JSON.stringify(range)).toBe(1);
          expect(JSON.stringify(reprinted.findings)).toBe(JSON.stringify(findings).split(JSON.stringify(range).slice(1, -1)).join(JSON.stringify(now).slice(1, -1)).replace('"redacted":false', '"redacted":true'));
        }
        const admitted = admitStoredFindings({ ...example, findings });
        expect(admitted.errors, JSON.stringify(range)).toEqual([]);
        expect(admitted.changed).toBe(now === range ? 0 : 1);
      }
    }
  });

  it("prints a source that keeps the character and drops a keyed fragment to a text the validator admits", () => {
    const next = randomness(29716);
    const failed: string[] = [];
    let rows = 0;
    for (const [whitespace, ws] of WHITESPACE.slice(1)) for (const ending of ["#path=a&b", `#x=${draw(next, 8, MIXED)}`, `?ref=${draw(next, 8, MIXED)}#path=a&b`]) {
      const address = `https://example.com/org/na${ws}me/lib${ending}`;
      const prose = `my package ${address}`;
      const expected = `https://example.com/org/na${ws}me/lib${ending.startsWith("?") ? "?[redacted]" : ""}#[redacted]`;
      const edge = (parts: { range?: string; ownerName?: string; ownerVersion?: string }): Finding => {
        const range = parts.range ?? "github:acme/lib";
        return checkNonRegistryDependencies([{ manifest: "package-lock.json", name: "lib", range, edge: dependencyRangeEdge({ source: "package-lock.json", format: "package-lock", sourceVersion: "3",
          ownerPath: "node_modules/owner", ownerName: "owner", name: "lib", section: "dependencies", direct: false, ...parts, range }) }])[0]!;
      };
      for (const [form, text, printed, finding] of [
        ...["github", "gitlab", "bitbucket"].map((host) => [host, `${host}:${address}`, `${host}:${expected}`, edge({ range: `${host}:${address}` })] as const),
        ["owner name", prose, `my package ${expected}`, edge({ ownerName: prose })] as const, ["owner version", prose, `my package ${expected}`, edge({ ownerVersion: prose })] as const,
      ]) {
        rows++;
        expect(redactDependencyRange(text), `${form} ${whitespace}`).toBe(printed);
        if (redactDependencyRange(printed) !== printed) failed.push(`twice ${form} ${whitespace} ${ending.slice(0, 3)}`);
        const { errors } = validateFindings({ ...example, findings: [finding] });
        if (errors.length > 0) failed.push(`${form} ${whitespace} ${ending.slice(0, 3)}: ${errors[0]}`);
      }
    }
    expect(rows).toBe(4 * 3 * 5);
    // A repository name that ends in a credential word: the printer's own marker after it is no value.
    expect(redactDependencyRange(`github:https://example.com/org/design-${TOKEN}\t#path=a&b`)).toBe(`github:https://example.com/org/design-${TOKEN}\t#[redacted]`);
    expect(failed.slice(0, 5)).toEqual([]);
  });

  it("prints any mix of sources twice to the same text, hiding every value a deleted character joins to its word", () => {
    const next = randomness(29717);
    const pick = <T,>(items: readonly T[]): T => items[next() % items.length]!;
    const breaks = WHITESPACE.slice(1).map(([, ws]) => ws);
    const starts = ["git+https://example.com/o/", "http://example.com/o/p/", "git+ssh://git@example.com/", "github:https://example.com/o/", "bitbucket:http://example.com/", "see https://example.com/o/", "file:../", "//example.com/", "git@example.com:o/", "acme/lib#", ""];
    const unstable: string[] = [];
    for (let i = 0; i < 4000; i++) {
      const range = pick(starts) + Array.from({ length: 1 + (next() % 9) }, () => pick([...breaks, " ", "?", "?ref=main", "#", "#", "#main", "=", "&", "@", ":", "/", "//", "%20", "%23", "%3F", "https://", "gitlab:", "semver:", "lib.git", "lib", "[redacted]", "…", TOKEN, draw(next, 14, MIXED)])).join("");
      const once = redactDependencyRange(range);
      if (redactDependencyRange(once) !== once) unstable.push(JSON.stringify(range));
    }
    expect(unstable.slice(0, 5)).toEqual([]);
    const printed: string[] = [];
    for (let i = 0; i < 1000; i++) {
      const value = draw(next, 12 + (next() % 12), MIXED);
      if (!/\d/.test(value)) continue;
      const joined = `${TOKEN}${pick(breaks)}${value}`;
      const start = pick(["git+https://example.com/o/", "https://example.com/o/", "github:https://example.com/o/", "git+ssh://git@example.com/o/"]);
      const range = start + pick([`${joined}/lib.git#main`, `lib.git#${joined}`, `lib/${TOKEN}${pick(breaks)}#${value}`, `lib.git#semver:${joined}`, `${joined}/lib.git?ref=main#v1.2.3`]);
      if (redactDependencyRange(range).includes(value) || lockfileSourceForReport(range).includes(value)) printed.push(JSON.stringify(range));
    }
    expect(printed.slice(0, 5)).toEqual([]);
  });

  it("hides distinct bodies in the finding, the HTML and the SARIF for every serialized form and whitespace character", () => {
    const rows = brokenRows(2971, 3);
    expect(rows).toHaveLength(SERIALIZED.length * WHITESPACE.length * 3 * 3);
    expect(new Set(rows.map((row) => row.value)).size).toBe(rows.length);
    const printed: string[] = [];
    for (const { label, range, value } of rows) {
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      expect(finding, label).toBeDefined();
      for (const [where, text] of [["finding", JSON.stringify(finding)], ["SARIF", JSON.stringify(toSarif([finding!], { coverage: [] }))], ["HTML", buildHtml({ meta: {}, findings: [finding] } as never)]] as const) {
        if (text.includes(value)) printed.push(`${where} ${label}`);
      }
      const once = redactDependencyRange(range);
      expect(redactDependencyRange(once), `twice ${label}`).toBe(once);
    }
    expect(printed.slice(0, 5)).toEqual([]);
  });

  it("judges the rows in one run, in two orders, beside sources with a deleted character and no credential", () => {
    const rows = brokenRows(29710, 1);
    const mixed = rows.flatMap((row, i) => [row, { label: "ordinary", range: `git+ssh://git@example.com/org/ordinary${i}\t-name/lib.git`, value: "" }]);
    for (const ordered of [mixed, [...mixed].reverse()]) {
      const findings = checkNonRegistryDependencies(ordered.map((row, i) => ({ manifest: "package.json", name: `lib${i}`, range: row.range })));
      const text = JSON.stringify(findings);
      expect(ordered.filter((row) => row.value !== "" && text.includes(row.value)).map((row) => row.label).slice(0, 5)).toEqual([]);
      for (let i = 0; i < rows.length; i++) expect(text).toContain(`/org/ordinary${i}-name/lib.git`);
      expect(validateFindings({ ...example, findings }).errors).toEqual([]);
    }
  });

  it("hides them from the lockfile helper, which prints the source's kind, and prints twice to the same text", () => {
    const next = randomness(29711);
    for (const [whitespace, ws] of WHITESPACE.slice(1)) for (const [form, build] of [...SERIALIZED.filter(([name]) => !name.startsWith("protocol-relative")), ["no user, organisation with a space", (c: string) => `git+https://example.com/my org/${c}/lib.git`] as const]) {
      const value = draw(next, 20, MIXED);
      const printed = lockfileSourceForReport(build(`${TOKEN}${ws}${value}`));
      expect(printed, `${form} ${whitespace}`).toBe("a git source");
      expect(lockfileSourceForReport(printed)).toBe(printed);
    }
  });

  it("hides a value whose credential word the character itself splits", () => {
    const next = randomness(29712);
    for (const [whitespace, ws] of WHITESPACE.slice(1)) for (const build of [(c: string) => `git+https://example.com/org/${c}/lib.git`, (c: string) => `file:../${c}/lib`]) {
      const value = draw(next, 20, MIXED);
      const range = build(`${TOKEN.slice(0, 2)}${ws}${TOKEN.slice(2)}=${value}`);
      for (const [helper, print] of HELPERS.filter(([name]) => name !== "mask")) expect(print(range), `${helper} ${whitespace}`).not.toContain(value);
    }
  });

  it("judges the text before an at sign that is a file path, and reads a local address without the deleted character", () => {
    const next = randomness(29713);
    for (const [whitespace, ws] of WHITESPACE.slice(1)) {
      const value = draw(next, 20, MIXED);
      expect(redactDependencyRange(`file:///${TOKEN}${ws}${value}@example/lib?ref=main`), whitespace).not.toContain(value);
      expect(lockfileSourceForReport(`link:${ws}//user:pw@example.com/lib`), whitespace).toBe("an absolute path outside the project");
    }
  });

  it("prints a source with a deleted character and no credential as it printed before", () => {
    for (const [, ws] of WHITESPACE.slice(1)) {
      expect(redactDependencyRange(`git+ssh://git@example.com/org/${TOKEN}-buc${ws}ket/lib.git`)).toBe(`git+ssh://[redacted]@example.com/org/${TOKEN}-bucket/lib.git`);
      expect(lockfileSourceForReport(`git+https://example.com/org/na${ws}me/lib.git`)).toBe("https://example.com/org/name/lib.git");
      // A credential only in the parts the print drops leaves the host and path readable.
      expect(redactDependencyRange(`git+https://${TOKEN}:value@example.com/org/na${ws}me/lib.git?${TOKEN}${ws}=value`)).toBe("git+https://[redacted]@example.com/org/name/lib.git?[redacted]");
      expect(redactDependencyRange(`git+https://example.com/org/name/lib.git?ref=main${ws}`)).toBe("git+https://example.com/org/name/lib.git?[redacted]");
    }
    // The shared redactor rewrites whatever follows the hash mark of an http address, so a plain fragment was read as a credential.
    const next = randomness(29714);
    for (const { range, clean, version } of plainFragmentRows(next)) {
      expect(redactDependencyRange(range)).toBe(commitShortened(range));
      const printed = lockfileSourceForReport(range);
      expect(printed, JSON.stringify(range)).toBe(lockfileSourceForReport(clean));
      expect(printed, JSON.stringify(range)).toContain(version);
      expect(printed).toContain("example.com/");
    }
  });
});

describe("GitLab#3606: a semver fragment that holds a credential assignment is not printed by the lockfile and manifest helpers", () => {
  const PRINTERS: [string, (source: string) => string][] = [["lockfile", lockfileSourceForReport], ["declared", declaredSpecForReport], ["alias", (source) => aliasForReport(`npm:lib@${source}`)]];
  const SOURCES_WITH_FRAGMENT = ["git+https://example.com/org/lib.git", "https://example.com/org/lib.git", "git+ssh://git@example.com/org/lib.git", "github:acme/lib", "acme/lib"];

  it("hides the value with and without a tab or line break", () => {
    const next = randomness(3606);
    const printed: string[] = [];
    let rows = 0;
    for (const word of [["to", "ken"].join(""), ["pass", "word"].join(""), "api_key"]) for (const source of SOURCES_WITH_FRAGMENT) for (const [helper, print] of PRINTERS) {
      for (const [join, end] of [["=", ""], ["=\t", ""], ["\t=", ""], ["\r\n", ""], ["\t", "=1"], ["\n", "=1"], [" ", ""]] as const) {
        const value = `${draw(next, 9, MIXED)}7`;
        rows++;
        if (print(`${source}#semver:${word}${join}${value}${end}`).includes(value)) printed.push(`${helper} ${source} ${JSON.stringify(join)}${end}`);
      }
      const plain = `${source}#semver:${word}=${draw(next, 9, MIXED)}7`;
      expect(print(plain)).toMatch(/#semver:redacted$/);
    }
    expect(rows).toBe(3 * 5 * 3 * 7);
    expect(printed.slice(0, 5)).toEqual([]);
  });

  it("prints an ordinary range as before", () => {
    const next = randomness(36060);
    for (const operator of ["=", ">=", "<=", "^", "~", "<"]) {
      const range = `${operator}${next() % 20}.${next() % 20}.${next() % 20}`;
      expect(declaredSpecForReport(`github:acme/lib#semver:${range}`)).toBe(`github:acme/lib#semver:${range}`);
      expect(aliasForReport(`npm:lib@acme/lib#semver:${range}`)).toBe(`npm:lib@acme/lib#semver:${range}`);
      // A URL parser writes an angle bracket in percent form, and the strip has always dropped such a fragment.
      if (/[<>]/.test(operator)) continue;
      expect(lockfileSourceForReport(`git+https://example.com/org/lib.git#semver:${range}`)).toBe(`https://example.com/org/lib.git#semver:${range}`);
      expect(aliasForReport(`npm:lib@git+https://example.com/org/lib.git#semver:${range}`)).toBe(`npm:lib@https://example.com/org/lib.git#semver:${range}`);
      expect(lockfileSourceForReport(`git+https://example.com/org/na\tme/lib.git#semver:${range}`)).toBe(`https://example.com/org/name/lib.git#semver:${range}`);
    }
  });
});
