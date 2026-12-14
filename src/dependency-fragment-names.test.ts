// GitLab#2843 (an ordinary camel-case branch after a slash prints in a dependency fragment) and GitLab#2844 (a vendor-shaped
// key prints in a fragment or a path segment). Both rules live in src/sbom.ts (maskSourceTokens) and reach the client through
// redactDependencyRange, the lockfile and manifest strips, a stored report's admission, and the rendered report.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { reprintStoredFindings, redactDependencyRange, validateFindings, type Finding } from "./findings.js";
import { declaredSpecForReport, lockfileSourceForReport, maskSourceTokens } from "./sbom.js";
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
const ngrams = (text: string, size: number): string[] => Array.from({ length: Math.max(0, text.length - size + 1) }, (_, i) => text.slice(i, i + size));
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = LOWER.toUpperCase();
const DIGITS = "0123456789";
const ALPHABETS = [`${LOWER}${UPPER}${DIGITS}`, `${LOWER}${UPPER}${DIGITS}-_`, `${LOWER}${DIGITS}`, `${UPPER}${DIGITS}`, `${LOWER}${UPPER}`];
const BASE32 = `${UPPER}234567`;

const REPO = "github:acme/lib";
const GIT = "git+" + "https://example.com/acme/lib.git";
const HELPERS = [["range", redactDependencyRange], ["lockfile", lockfileSourceForReport], ["manifest", declaredSpecForReport], ["mask", maskSourceTokens]] as const;

// The names GitLab#2843 lists, with the one at the boundary, and others of the same three shapes.
const ORDINARY = [
  "feature/addOAuthProviderSupport", "fix/parseJSONResponse", "feature/useHTTPClient", "feature/iOSSupportBranch", "feature/supportIPv6Addresses", "feature/add2FASupport", "feature/addGraphQLSubscriptions",
  "feature/refactorAuthenticationMiddleware", "feature/addMultiTenantSupportForAdmins", "fix/handleNullPointerExceptionInParser", "feature/AddNewFeatureFlagForBilling", "feature/addSsoLoginToTheAdminPanel", "fix/handleNullPointerExceptionIn",
  "feature/v2ApiMigration", "feature/apiV2Migration", "fix/a11yImprovements", "feature/addNext14Support", "feature/migrateToNextjs14AppRouter",
  "users/jdoe/fixOAuthTokenRefreshLogic", "feature/enableSSOForTeams", "fix/handleUTF8Filenames", "feature/improveCICDPipeline",
];

describe("GitLab#2843: an ordinary camel-case branch after a slash prints as written", () => {
  it("prints each name in every repository form and every helper", () => {
    const hidden: string[] = [];
    for (const name of ORDINARY) for (const repo of [REPO, GIT, "acme/lib"]) {
      const body = `${repo}#${name}`;
      const printed = redactDependencyRange(body);
      if (printed !== body) hidden.push(`${body} -> ${printed}`);
      expect(maskSourceTokens(body), body).toBe(body);
    }
    expect(hidden).toEqual([]);
    expect(ORDINARY.length).toBeGreaterThanOrEqual(20);
  });

  it("prints the name in the document row of a non-registry finding and in its HTML and SARIF", () => {
    const name = "feature/addOAuthProviderSupport";
    const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: `${REPO}#${name}` }]);
    const text = JSON.stringify(finding);
    expect(text).toContain(name);
    expect(text).not.toContain("#redacted");
    expect(JSON.stringify(toSarif([finding!], { coverage: [] }))).toContain(name);
    expect(buildHtml({ meta: {}, findings: [finding] } as never)).toContain(name);
  });

  it("still hides a random token of the shapes of GitLab#2789, bare and after a slash, in 5 alphabets and 4 lengths (counted)", () => {
    const next = randomness(2843);
    let rows = 0;
    const printed: string[] = [];
    for (const length of [32, 40, 43, 64]) {
      for (const alphabet of ALPHABETS) {
        for (let i = 0; i < 40; i++) {
          const token = draw(next, length, alphabet);
          if (/^[0-9a-f]+$/i.test(token)) continue;
          const chunked = `${token.slice(0, 16)}-${token.slice(16)}`;
          const slashed = `${token.slice(0, 16)}/${token.slice(16)}`;
          for (const prefix of ["", "ghp_", "glpat-", "npm_", "github_pat_", "xoxb-"]) {
            // Main prints a body of two short lower-case words (each 24 letters or fewer, or 16 with digits), so a chunked lower-case body is no case of this change.
            for (const body of [token, ...(alphabet === ALPHABETS[2] ? [] : [chunked, slashed]), `${token}-`, `-${token}`, `${token}/`, `/${token}`]) {
              for (const lead of ["", "feature/", "fix/team/", "semver:"]) {
                rows++;
                const fragment = `${REPO}#${lead}${prefix}${body}`;
                const out = redactDependencyRange(fragment);
                if (out.includes(token) || ngrams(token, 12).some((gram) => out.includes(gram))) printed.push(fragment);
              }
            }
          }
        }
      }
    }
    expect(rows).toBeGreaterThan(100_000);
    expect(printed.slice(0, 3)).toEqual([]);
  });

  it("hides a word that is not built of humps however it is capitalised, over words of mixed runs in more than one order", () => {
    const next = randomness(28430);
    let rows = 0;
    const printed: string[] = [];
    for (let i = 0; i < 40_000; i++) {
      // Runs of one to two letters of alternating case with digits between: short runs, the shape of a random token.
      let word = "";
      for (let run = 0, runs = 8 + (next() % 10); run < runs; run++) word += draw(next, 1 + (next() % 2), [LOWER, UPPER, DIGITS][run % 3]!);
      for (const lead of ["feature/", "fix/team/"]) {
        rows++;
        const body = `${REPO}#${lead}${word}`;
        if (word.length >= 20 && redactDependencyRange(body) !== `${REPO}#redacted`) printed.push(body);
      }
    }
    expect(rows).toBe(80_000);
    expect(printed.slice(0, 3)).toEqual([]);
  });

  it("hides a salad of humps and capital runs that are no acronym of the list, in more than one order, so the list cannot be widened to any run of capitals", () => {
    const next = randomness(28431);
    const listed = new Set(["JSON", "HTTP", "HTTPS", "CICD"]);
    let rows = 0;
    const printed: string[] = [];
    for (let i = 0; i < 3000; i++) {
      let word = draw(next, 3 + (next() % 4), LOWER);
      for (let part = 0, parts = 3 + (next() % 4); part < parts; part++) {
        const capitals = draw(next, 4 + (next() % 2), UPPER);
        if (listed.has(capitals)) continue;
        word += `${capitals}${draw(next, 1, LOWER).toUpperCase()}${draw(next, 2 + (next() % 4), LOWER)}`;
      }
      if (word.length > 48) continue;
      for (const lead of ["feature/", "fix/team/"]) {
        rows++;
        const body = `${REPO}#${lead}${word}`;
        if (redactDependencyRange(body) !== `${REPO}#redacted`) printed.push(body);
      }
    }
    expect(rows).toBeGreaterThan(3000);
    expect(printed.slice(0, 3)).toEqual([]);
  });

  it("leaves a path segment and a host label to the rule they had", () => {
    const camel = "addOAuthProviderSupportForTeams";
    expect(redactDependencyRange(`https://example.com/acme/${camel}`)).toBe("https://example.com/…/redacted");
    expect(redactDependencyRange(`https://${camel.toLowerCase()}.example.com/acme/lib.git`)).toBe("https://redacted.example.com/acme/lib.git");
  });
});

describe("GitLab#2844: a vendor-shaped key never prints in a fragment or a path segment", () => {
  const keys = (): string[] => {
    const next = randomness(2844);
    return Array.from({ length: 40 }, () => `${["AK", "IA"].join("")}${draw(next, 16, BASE32)}`);
  };

  it("hides an AWS access-key id in a fragment, after a slash, in a path segment and a last segment, in every helper", () => {
    let rows = 0;
    const printed: string[] = [];
    for (const key of keys()) {
      for (const source of [`${REPO}#${key}`, `${REPO}#feature/${key}`, `${REPO}#fix/team/${key}`, `${REPO}#semver:${key}`, `${GIT}#${key}`, `https://example.com/acme/${key}/lib.git`, `https://example.com/acme/${key}`, `https://example.com/${key}/lib.git`, `file:../${key}`]) {
        for (const [helper, print] of HELPERS) {
          rows++;
          if (print(source).includes(key)) printed.push(`${helper} ${source}`);
        }
      }
    }
    expect(rows).toBe(40 * 9 * 4);
    expect(printed.slice(0, 3)).toEqual([]);
  });

  it("hides the other fixed-prefix shapes the shared redactor knows, bare and after a slash", () => {
    const next = randomness(28440);
    const alnum = `${LOWER}${UPPER}${DIGITS}`;
    const shapes = [
      `${["gh", "p_"].join("")}${draw(next, 36, alnum)}`, `${["sk_", "live_"].join("")}${draw(next, 24, alnum)}`, `${["xo", "xb-"].join("")}${draw(next, 10, DIGITS)}-${draw(next, 24, alnum)}`,
      `${["AI", "za"].join("")}${draw(next, 35, alnum)}`, `${["gl", "pat-"].join("")}${draw(next, 20, alnum)}`, `${["github", "_pat_"].join("")}${draw(next, 30, alnum)}`,
    ];
    for (const key of shapes) for (const source of [`${REPO}#${key}`, `${REPO}#feature/${key}`, `https://example.com/acme/${key}/lib.git`]) {
      for (const [helper, print] of HELPERS) expect(print(source), `${helper} ${source}`).not.toContain(key.slice(6));
    }
  });

  it("hides several keys in one range in either order, and leaves a name beside a key readable", () => {
    const [a, b] = keys() as [string, string];
    for (const [first, second] of [[a, b], [b, a]] as const) {
      const out = redactDependencyRange(`${REPO}#${first} ${second}`);
      expect(out).not.toContain(first);
      expect(out).not.toContain(second);
    }
    expect(redactDependencyRange(`${REPO}#feature/addOAuthProviderSupport ${a}`)).toBe(`${REPO}#feature/addOAuthProviderSupport redacted`);
  });

  it("reaches the finding, the SARIF and the HTML hidden, rejects a stored range that holds one, and reprints an older report hidden", () => {
    const example = JSON.parse(readFileSync(new URL("../report-template/findings.atc.json", import.meta.url), "utf8"));
    // Bare in a fragment, and as a path segment of a repository URL: the places main printed a key whole.
    const cases = keys().slice(0, 4).flatMap((key) => [`${REPO}#${key}`, `https://example.com/acme/${key}/lib.git`].map((range) => [key, range] as const));
    expect(cases).toHaveLength(8);
    for (const [key, range] of cases) {
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      expect(JSON.stringify(finding)).not.toContain(key);
      expect(JSON.stringify(toSarif([finding!], { coverage: [] }))).not.toContain(key);
      expect(buildHtml({ meta: {}, findings: [finding] } as never)).not.toContain(key);
      expect(validateFindings({ ...example, findings: [finding] }).errors).toEqual([]);
      const edge = finding!.dependencyRangeEvidence!.edges[0]!;
      const stored = { ...finding!, evidence: finding!.evidence.split(edge.range).join(range), dependencyRangeEvidence: { ...finding!.dependencyRangeEvidence!, edges: [{ ...edge, range, redacted: false }] } } as Finding;
      const rejected = validateFindings({ ...example, findings: [stored] });
      expect(rejected.ok, key).toBe(false);
      expect(rejected.errors.join("\n")).toContain("dependencyRangeEvidence");
      const reprinted = reprintStoredFindings([stored]);
      expect(reprinted.errors).toEqual([]);
      expect(JSON.stringify(reprinted.findings)).not.toContain(key);
    }
  });
});

describe("fix round 1 (GitLab#2843, GitLab#2844): a composed word beside a secret, a long middle segment, a word that ends in `sk`", () => {
  const example = JSON.parse(readFileSync(new URL("../report-template/findings.atc.json", import.meta.url), "utf8"));
  const hex = (seed: number, length: number): string => Array.from({ length }, (_, i) => "0123456789abcdef"[(seed * 31 + i * 7 + (i >> 2)) % 16]).join("");
  const SECRETS: [string, string][] = [
    ["hex40", hex(1, 40)], ["hex64", hex(2, 64)], ["uuid", "3f9a1c0e-7b2d-4f6a-8c1e-3b5d7f9a0c2e"], ["hex groups", "3f9a1c0e-7b2d4f6a-8c1e3b5d-7f9a0c2e"], ["grouped key", "ABCD-EFGH-IJKL-MNOP-QRST"],
  ];
  const WORDS = ["addOAuth", "parseJSONResponse", "useHTTPClient", "v2ApiMigration"];
  // The three orders of a word and a secret, as a fragment: word/secret and word-secret after a lead, and secret/word.
  const ORDERS: [string, (word: string, secret: string) => string][] = [["lead/word/secret", (w, x) => `feature/${w}/${x}`], ["lead/word-secret", (w, x) => `feature/${w}-${x}`], ["lead/secret/word", (w, x) => `feature/${x}/${w}`], ["lead/secret-word", (w, x) => `feature/${x}-${w}`]];

  const rows = (): { label: string; range: string; secret: string }[] => SECRETS.flatMap(([kind, secret]) => WORDS.flatMap((word) => ORDERS.map(([order, build]) => ({ label: `${kind} ${order} ${word}`, range: `${REPO}#${build(word, secret)}`, secret }))));

  it("hides a secret beside a composed word in every order, through the finding and the stored-range validator, with all rows in one run in two orders", () => {
    const all = rows();
    expect(all).toHaveLength(5 * 4 * 4);
    for (const ordered of [all, [...all].reverse()]) {
      const findings = checkNonRegistryDependencies(ordered.map((row, i) => ({ manifest: "package.json", name: `lib${i}`, range: row.range })));
      const text = JSON.stringify(findings);
      const leaked = ordered.filter((row) => text.includes(row.secret.slice(0, 8)) || text.toLowerCase().includes(row.secret.slice(0, 8).toLowerCase()));
      expect(leaked.map((row) => row.label).slice(0, 3)).toEqual([]);
      expect(validateFindings({ ...example, findings }).errors).toEqual([]);
    }
    for (const row of all) {
      expect(redactDependencyRange(row.range).toLowerCase(), row.label).not.toContain(row.secret.slice(0, 12).toLowerCase());
      expect(maskSourceTokens(row.range).toLowerCase(), row.label).not.toContain(row.secret.slice(0, 12).toLowerCase());
    }
  });

  it("rejects a stored range that holds a secret beside a composed word", () => {
    const [fresh] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: `${REPO}#feature/addOAuth/${SECRETS[0]![1]}` }]);
    const edge = fresh!.dependencyRangeEvidence!.edges[0]!;
    const range = `${REPO}#feature/addOAuth/${SECRETS[0]![1]}`;
    const stored = { ...fresh!, evidence: fresh!.evidence.split(edge.range).join(range), dependencyRangeEvidence: { ...fresh!.dependencyRangeEvidence!, edges: [{ ...edge, range, redacted: false }] } } as Finding;
    expect(validateFindings({ ...example, findings: [stored] }).ok).toBe(false);
    expect(JSON.stringify(reprintStoredFindings([stored]).findings)).not.toContain(SECRETS[0]![1].slice(0, 12));
  });

  // Built at run time from split prefixes: no scanner takes these for a live credential.
  const JWT = `${["ey", "J"].join("")}hbGciOiJIUzI1NiJ9${"a".repeat(100)}.${["ey", "J"].join("")}zdWIiOiIxMjM0${"b".repeat(40)}.${"c".repeat(43)}`;
  const LONG_KEY = `${["gh", "p_"].join("")}${"A1b2C3d4E5".repeat(14)}`;
  const INSIDE = `${"x".repeat(60)}-${["gh", "p_"].join("")}${"Zq8Lm3Xv9R".repeat(4)}${"y".repeat(40)}`;

  it("hides a vendor-shaped value that is a whole middle segment, or sits inside a segment over 128 characters, in a repository URL, a file: path and a URL inside a fragment", () => {
    expect(JWT.length).toBeGreaterThan(128);
    expect(INSIDE.length).toBeGreaterThan(128);
    const cases: [string, string, string][] = [];
    for (const [kind, value, probe] of [["JWT", JWT, JWT.slice(6, 30)], ["long key", LONG_KEY, LONG_KEY.slice(6, 30)], ["key inside", INSIDE, INSIDE.slice(67, 91)]] as const) {
      cases.push([`git url ${kind}`, `git+https://example.com/acme/${value}/lib.git`, probe], [`file ${kind}`, `file:../${value}/lib`, probe], [`url in fragment ${kind}`, `${REPO}#https://example.com/${value}/lib.git`, probe]);
    }
    const findings = checkNonRegistryDependencies(cases.map(([, range], i) => ({ manifest: "package.json", name: `lib${i}`, range })));
    const text = JSON.stringify(findings);
    expect(cases.filter(([, , probe]) => text.includes(probe)).map(([label]) => label)).toEqual([]);
    expect(validateFindings({ ...example, findings }).errors).toEqual([]);
    for (const [label, range, probe] of cases) for (const [helper, print] of HELPERS) expect(print(range), `${helper} ${label}`).not.toContain(probe);
  });

  it("keeps an ordinary name that ends in sk, ask, isk or esk and has a long word after a hyphen readable in a fragment, a path segment and a file: path", () => {
    // Lower case names print whole on main in every position; a camel case word is read after a lead only (GitLab#2843).
    const plain = ["task-managementsystem", "disk-usage-analyzer-rewrite", "ask-questions-before-delete", "flask-sqlalchemy-migration", "desk-integration-workstream", "risk-assessment-dashboard"];
    const camel = ["task-addProviderSupport", "disk-usageAnalyzerRewrite", "ask-questionsBeforeDelete", "flask-sqlalchemyMigration", "desk-integrationWorkstream", "risk-assessmentDashboardV2"];
    const unread: string[] = [];
    for (const name of plain) {
      for (const body of [`${REPO}#feature/${name}`, `${REPO}#${name}`, `https://github.com/org/${name}.git`, `https://example.com/org/${name}/lib.git`, `file:../${name}`]) {
        if (redactDependencyRange(body) !== body) unread.push(`${body} -> ${redactDependencyRange(body)}`);
        if (maskSourceTokens(body) !== maskSourceTokens(maskSourceTokens(body))) unread.push(`not a fixed point ${body}`);
      }
    }
    for (const name of camel) if (redactDependencyRange(`${REPO}#feature/${name}`) !== `${REPO}#feature/${name}`) unread.push(name);
    expect(unread).toEqual([]);
    const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: `${REPO}#feature/task-addProviderSupport` }]);
    expect(JSON.stringify(finding)).toContain("feature/task-addProviderSupport");
    // A key that starts after a separator is still hidden.
    const key = `${["sk", "-"].join("")}${"A1b2C3d4E5".repeat(2)}`;
    for (const body of [`${REPO}#feature/${key}`, `${REPO}#feature/task-${key}`, `https://example.com/org/${key}/lib.git`]) expect(redactDependencyRange(body), body).not.toContain(key.slice(4));
  });
});

describe("fix round 2 (GitLab#2843, GitLab#2844): no enumeration of secret shapes, and one start rule for every vendor pattern", () => {
  const example = JSON.parse(readFileSync(new URL("../report-template/findings.atc.json", import.meta.url), "utf8"));
  const ALPHABETS_BY_NAME: [string, string][] = [["lower hex", "0123456789abcdef"], ["mixed hex", "0123456789abcdefABCDEF"], ["upper and digits", `${UPPER}${DIGITS}`], ["base32", `${UPPER}234567`], ["licence key", `${UPPER}${DIGITS}`]];
  const COMPOSED = ["addOAuth", "parseJSONResponse", "useHTTPClient", "v2ApiMigration"];
  const SEPARATORS = [".", "+", "/", "-", "_"];
  const compact = (text: string): string => text.replace(/[^A-Za-z0-9]/g, "").toLowerCase();

  it("hides every secret-shaped neighbour of a composed word: five alphabets, five separators, four group sizes, two group counts, both orders", () => {
    const next = randomness(28432);
    let rows = 0;
    const printed: string[] = [];
    const bodies: { body: string; probe: string; label: string }[] = [];
    for (const [alphabetName, alphabet] of ALPHABETS_BY_NAME) for (const separator of SEPARATORS) for (const size of [3, 5, 8, 12]) for (const count of [2, 4]) {
      let groups: string[];
      // A secret made only of numbers of up to three digits is a version number by the rule, so it is drawn again.
      do groups = Array.from({ length: count }, () => draw(next, size, alphabet)); while (groups.every((group) => size <= 3 && /^\d+$/.test(group)));
      const secret = groups.join(separator);
      for (const word of COMPOSED) for (const joiner of SEPARATORS) for (const body of [`feature/${word}${joiner}${secret}`, `feature/${secret}${joiner}${word}`]) {
        rows++;
        bodies.push({ body: `${REPO}#${body}`, probe: compact(secret).slice(0, 6), label: `${alphabetName} ${JSON.stringify(separator)} ${size}x${count} ${body}` });
      }
    }
    for (const { body, probe, label } of bodies) if (compact(redactDependencyRange(body)).includes(probe)) printed.push(label);
    expect(rows).toBe(5 * 5 * 4 * 2 * 4 * 5 * 2);
    expect(printed.slice(0, 3)).toEqual([]);
    // The same bodies in one run, in two orders, through the finding and the validator.
    const unique = bodies.filter((_, i) => i % 40 === 0);
    for (const ordered of [unique, [...unique].reverse()]) {
      const findings = checkNonRegistryDependencies(ordered.map((row, i) => ({ manifest: "package.json", name: `lib${i}`, range: row.body })));
      const text = compact(JSON.stringify(findings));
      expect(ordered.filter((row) => text.includes(row.probe)).map((row) => row.label).slice(0, 3)).toEqual([]);
      expect(validateFindings({ ...example, findings }).errors).toEqual([]);
    }
  });

  it("still prints the composed names that stand beside plain words, a number or a version", () => {
    for (const name of ["feature/addOAuthProviderSupport", "feature/addOAuth/login-flow", "feature/parseJSONResponse-fix", "feature/team/useHTTPClient/v2", "fix/v2ApiMigration/Dashboard", "feature/addOAuth.login.flow", "release/addGraphQLSubscriptions-14"]) {
      expect(redactDependencyRange(`${REPO}#${name}`), name).toBe(`${REPO}#${name}`);
    }
  });

  // Each vendor shape of the redactor's older patterns without a left boundary, built at run time: its prefix, and a body that makes it a key.
  const next = randomness(28433);
  const KEYS: [string, string, (n: () => number) => string][] = [
    ["chat app token", ["xa", "pp-"].join(""), (n) => draw(n, 24, `${LOWER}${DIGITS}-`)], ["chat bot token", ["xo", "xb-"].join(""), (n) => draw(n, 24, `${DIGITS}-${LOWER}`)],
    ["code host token", ["gh", "p_"].join(""), (n) => draw(n, 36, `${LOWER}${UPPER}${DIGITS}`)], ["code host user token", ["gh", "u_"].join(""), (n) => draw(n, 36, `${LOWER}${UPPER}${DIGITS}`)],
    ["cloud key id", ["AK", "IA"].join(""), (n) => draw(n, 16, `${UPPER}${DIGITS}`)], ["web token", ["ey", "J"].join(""), (n) => `${draw(n, 14, `${LOWER}${UPPER}${DIGITS}`)}.${["ey", "J"].join("")}${draw(n, 14, `${LOWER}${DIGITS}`)}.${draw(n, 14, `${LOWER}${DIGITS}`)}`],
    ["model key", ["sk", "-"].join(""), (n) => draw(n, 24, `${LOWER}${UPPER}${DIGITS}`)],
  ];

  it("keeps an ordinary kebab-case name readable that holds a vendor prefix inside a word, in a fragment, a last segment and a middle segment", () => {
    const unread: string[] = [];
    let rows = 0;
    for (const [label, prefix] of KEYS) {
      // Only prefixes whose key body can be a lower-case word are written into a lower-case name (main hides a long capital run whatever is in it).
      if (/[A-Z]/.test(prefix) || prefix.startsWith("ey")) continue;
      const tail = prefix.endsWith("_") ? "dashboardfrontendclient" : "dashboard-frontend-client";
      for (const stem of ["inbo", "flu", "ta", "di"]) {
        const name = `${stem}${prefix}${tail}`;
        for (const body of [`${REPO}#feature/${name}`, `${REPO}#${name}`, `https://github.com/org/${name}.git`, `https://example.com/org/${name}/lib.git`, `file:../${name}`]) {
          rows++;
          if (redactDependencyRange(body) !== body) unread.push(`${label}: ${body} -> ${redactDependencyRange(body)}`);
        }
      }
    }
    expect(rows).toBe(5 * 4 * 5);
    expect(unread).toEqual([]);
  });

  it("hides the same prefix after a separator with a key-shaped tail, in a fragment, a last segment and a middle segment, and a key glued onto a letter prints as on main", () => {
    const leaked: string[] = [];
    let rows = 0;
    for (const [label, prefix, body] of KEYS) for (const separator of ["-", "_", ".", "/"]) {
      const key = `${prefix}${body(next)}`;
      const probe = key.slice(prefix.length + 3, prefix.length + 13);
      for (const range of [`${REPO}#feature${separator}${key}`, `https://github.com/org/team${separator}${key}.git`, `https://example.com/org/team${separator}${key}/lib.git`]) {
        rows++;
        if (redactDependencyRange(range).includes(probe)) leaked.push(`${label} ${separator} ${range.slice(0, 48)}`);
      }
    }
    expect(rows).toBe(7 * 4 * 3);
    expect(leaked).toEqual([]);
  });

  it("hides a vendor-shaped value of 15 characters, the redactor's shortest fixed-prefix match, bare, after a slash and as a repository path segment", () => {
    const next2 = randomness(28434);
    for (const prefix of [["xo", "xb-"].join(""), ["xa", "pp-"].join("")]) for (let i = 0; i < 20; i++) {
      const key = `${prefix}${draw(next2, 10, DIGITS)}`;
      expect(key).toHaveLength(15);
      for (const body of [`${REPO}#${key}`, `${REPO}#feature/${key}`, `https://example.com/org/${key}/lib.git`, `https://example.com/org/team/${key}`]) expect(redactDependencyRange(body), body).not.toContain(key.slice(5));
    }
  });
});

