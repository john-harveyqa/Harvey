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
