// GitLab #2708 and #2709 (operator ruling 2026-12-08): a token that is a URL's last path segment or a host label is masked in
// every helper that prints a source (lockfileSourceForReport, declaredSpecForReport, redactDependencyRange), by one rule
// (src/sbom.ts, maskSourceTokens), judged per whole part. Main's redaction runs first and this only hides more.
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { redactDependencyRange, validateFindings } from "./findings.js";
import { checkNonRegistryDependencies } from "./scan/supply-chain.js";
import { declaredSpecForReport, lockfileSourceForReport, maskSourceTokens } from "./sbom.js";
import { redactSecrets } from "./secret-redact.js";

// ---- Main's lockfile strip, frozen here as the reference: what main hid, this change must still hide. ----
const REF_COMMIT_ISH = /^(?:commit=)?[0-9a-f]{7,40}$/i;
const REF_SEMVER_RANGE = /^semver:[\w.^~<>=*| -]{1,64}$/;
const refSafeFragment = (fragment: string): string => (REF_COMMIT_ISH.test(fragment) || REF_SEMVER_RANGE.test(fragment) ? `#${fragment}` : "");
const REF_ABSOLUTE_PATH = /^(?:[\\/]|~|[A-Za-z]:)/;
function refLocalSource(scheme: string, rest: string): string {
  const path = rest.replace(/[?#][\s\S]*$/, "");
  return path.startsWith("//") || REF_ABSOLUTE_PATH.test(path) ? "an absolute path outside the project" : `${scheme}:${path}`;
}
function refSourceKind(raw: string): string {
  if (/^git\+|^(?:ssh|git):/i.test(raw) || /\.git(?:[#?]|$)/i.test(raw) || /^[^\s/:@]+@[^\s/:@]+:/.test(raw)) return "a git source";
  if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.includes("/")) return "a URL source";
  return "a source that is not a URL";
}
function refStripped(raw: string): string {
  const local = /^(file|link|portal|workspace):([\s\S]*)$/i.exec(raw);
  if (local) return refLocalSource(local[1]!.toLowerCase(), local[2]!);
  if (REF_ABSOLUTE_PATH.test(raw)) return "an absolute path outside the project";
  if (/^\.\.?\//.test(raw)) return refLocalSource("file", raw);
  const shorthand = /^(github|gitlab|bitbucket|gist):([\w.-]+(?:\/[\w.-]+)?)(?:#([\s\S]*))?$/i.exec(raw);
  if (shorthand) return `${shorthand[1]!.toLowerCase()}:${shorthand[2]}${refSafeFragment(shorthand[3] ?? "")}`;
  const alias = /^npm:((?:@[\w.-]+\/)?[\w.-]+)(?:@([\w.^~<>=*| -]{0,64}))?$/.exec(raw);
  if (alias) return `npm:${alias[1]}${alias[2] === undefined ? "" : `@${alias[2]}`}`;
  const bare = /^([\w.-]+\/[\w.-]+)(?:#([\s\S]*))?$/.exec(raw);
  if (bare) return `${bare[1]}${refSafeFragment(bare[2] ?? "")}`;
  const gitPrefixed = /^git\+/i.test(raw);
  let url: URL;
  try { url = new URL(raw.replace(/^git\+/i, "")); } catch { return refSourceKind(raw); }
  const scheme = url.protocol.toLowerCase();
  if (!["http:", "https:", "ssh:", "git:"].includes(scheme) || url.host === "") return refSourceKind(raw);
  const fragment = refSafeFragment(url.hash.slice(1));
  if (gitPrefixed || scheme === "ssh:" || scheme === "git:" || /\.git$/i.test(url.pathname)) return `${scheme}//${url.host}${url.pathname}${fragment}`;
  const file = url.pathname.split("/").filter((segment) => segment !== "").at(-1);
  return `${scheme}//${url.host}/…/${file ?? ""}${fragment}`;
}
function mainLockfileSource(source: string): string {
  const stripped = refStripped(source.trim());
  const hash = stripped.indexOf("#");
  const [head, fragment] = hash === -1 ? [stripped, ""] : [stripped.slice(0, hash), stripped.slice(hash)];
  return `${redactSecrets(head)}${fragment}`.replace(/[^\x20-\x7e…]/g, "").slice(0, 160);
}

// ---- Obviously fake values; vendor-shaped keys are put together here, never written whole. ----
const T1 = "Zq8Lm3Xv9Rt2Kp7Wd4Ns6Yh1";
const T2 = "zq8lm3xv9rt2kp7wd4ns6yh1";
const SHA = "0123456789abcdef0123456789abcdef01234567";
const SHA64 = `${SHA}0123456789abcdef01234567`;
const SHORT = `${SHA.slice(0, 12)}…`;
// GitLab#2773 (operator ruling 2026-12-10): main printed a commit whole; a hex value of 13 or more characters after a hash mark,
// a commit route or a version folder now prints as its first 12 characters and an ellipsis, and nothing else about a row changes.
const ruled = (text: string): string => text.replace(/(#(?:commit=)?|\/)([0-9a-f]{13,64})(?=(?:\.(?:tar\.gz|zip|tgz))?$)/gi, (_all, lead: string, hex: string) => `${lead}${hex.slice(0, 12)}…`);
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const URLSAFE = `${ALNUM}-_`;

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
const compact = (text: string): string => text.toLowerCase().replace(/[^a-z0-9]/g, "");

const HELPERS = [["lockfile", lockfileSourceForReport], ["manifest", declaredSpecForReport], ["range", redactDependencyRange]] as const;

function vendorKeys(next: () => number): [string, string][] {
  return [
    ["SendGrid", `${["S", "G"].join("")}.${draw(next, 22, URLSAFE)}.${draw(next, 43, URLSAFE)}`],
    ["JWT", `${["ey", "J"].join("")}${draw(next, 20, ALNUM)}.${["ey", "J"].join("")}${draw(next, 20, ALNUM)}.${draw(next, 43, URLSAFE)}`],
    ["Google", `${["AI", "za"].join("")}${draw(next, 35, URLSAFE)}`],
    ["GitHub", `${["gh", "p_"].join("")}${draw(next, 36, ALNUM)}`],
    ["Stripe", `${["sk_", "live_"].join("")}${draw(next, 24, ALNUM)}`],
    ["Slack", `${["xo", "xb-"].join("")}${draw(next, 10, "0123456789")}-${draw(next, 24, ALNUM)}`],
    ["AWS", `${["AK", "IA"].join("")}${draw(next, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")}`],
  ];
}

describe("INVARIANT 1: what main hid, this change still hides (GitLab #2709, 22-S1-1)", () => {
  it("prints no part of a vendor-shaped key in a last segment, repository path, file path, shorthand or host label, in every helper", () => {
    const next = randomness(2709);
    let rows = 0;
    for (let round = 0; round < 20; round++) {
      for (const [format, key] of vendorKeys(next)) {
        const flat = compact(key);
        // A key as a host label is not a row here: URL parsing lower-cases it, which is the case main's patterns need.
        const bodies = [`https://reg.example/dl/${key}`, `https://reg.example/dl/${key}.tgz`, `git+https://example.com/acme/${key}.git`, `file:./vendor/${key}`, `github:acme/${key}`, `acme/${key}`,
          `https://reg.example/${key}/acme/x/-/x-1.0.0.tgz`];
        for (const body of bodies) {
          for (const [helper, print] of HELPERS) {
            rows++;
            const printed = compact(print(body));
            expect(ngrams(flat, 8).filter((gram) => printed.includes(gram)), `${format} key printed by ${helper} for ${body.slice(0, 60)}`).toEqual([]);
          }
        }
      }
    }
    expect(rows).toBeGreaterThan(2500);
  });

  it("hides, over a grid of generated sources, every run of 8 characters that the main strip hid", () => {
    const next = randomness(8216);
    const [, sendgrid] = vendorKeys(next)[0]!;
    const schemes = ["https://", "http://", "ssh://", "git://", "file:", "github:", "link:", "workspace:", "//", "HTTPS://"];
    const prefixes = ["", "git+"];
    const auths = ["", "user@", `user:${T1}@`, `${T1}@`];
    const hosts = ["h.example", "H.EXAMPLE", `${T2}.example.com`, `${T1}.example.com`, "h.example:8443", "[::1]", ""];
    const paths = ["", "/", "/a/b", "/a/b.git", `/${T1}`, `/${T1}.git`, `/a/${T1}/b.tgz`, `/tar.gz/${SHA}`, "/%41%42", `/${sendgrid}`, `/dl/${sendgrid}.tgz`];
    const queries = ["", "?token=abc", `?${T1}`];
    const fragments = ["", "#0123456", `#${T1}`, "#semver:^1.2.0", "#v1.2.3"];
    let index = 0;
    let rows = 0;
    for (const prefix of prefixes) for (const scheme of schemes) for (const auth of auths) for (const host of hosts) for (const path of paths) for (const query of queries) for (const fragment of fragments) {
      if (index++ % 17 !== 0) continue;
      const body = `${prefix}${scheme}${auth}${host}${path}${query}${fragment}`;
      const main = mainLockfileSource(body);
      const printed = lockfileSourceForReport(body);
      for (const run of body.match(/[A-Za-z0-9]{8,}/g) ?? []) {
        if (!main.includes(run)) expect(printed.includes(run), `${JSON.stringify(body)}: main hid ${run}, this printed ${JSON.stringify(printed)}`).toBe(false);
      }
      rows++;
    }
    expect(rows).toBeGreaterThan(1500);
  });

  it("prints a value that merely starts like a helper's own wording as main did (22-S1-3)", () => {
    const bodies = [`a Yarn patch of FAKE${T1}FAKE`, `a Yarn patch of @${T1}/x`, `a specifier with the ${T1}: protocol`, `a pnpm catalog reference ${T1}`, `a git source ${T1}`, `no source recorded ${T1}`, `a Yarn patch of lodash`];
    for (const body of bodies) expect(lockfileSourceForReport(body), body).toBe(mainLockfileSource(body));
    for (const phrase of ["no source recorded", "an absolute path outside the project", "a git source", "a URL source", "a source that is not a URL", "a pnpm catalog reference", "a Yarn patch", "a specifier with the yarn: protocol", "a specifier with another protocol"]) {
      expect(lockfileSourceForReport(phrase), phrase).toBe(phrase);
      expect(declaredSpecForReport(phrase), phrase).toBe(phrase);
    }
    expect(declaredSpecForReport("a Yarn patch of @scope/name")).toBe("a URL source");
    expect(declaredSpecForReport(`a Yarn patch of @${T1}/x`)).not.toContain(T1);
  });
});

describe("the ruled positions: a token as the last path segment or a host label is hidden whole, never in part (22-S1-2)", () => {
  for (const length of [32, 40, 43]) {
    for (const position of ["last path segment", "host label"] as const) {
      it(`hides 2000 random url-safe tokens of ${length} characters as a ${position} in every helper: none whole, none in part`, () => {
        const next = randomness(length * 7 + (position === "host label" ? 1 : 0));
        let whole = 0;
        let partial = 0;
        for (let i = 0; i < 2000; i++) {
          const token = draw(next, length, URLSAFE);
          const body = position === "last path segment" ? `https://reg.example/dl/${token}` : `https://${token}.pkgs.example.com/x/y-1.0.0.tgz`;
          for (const [, print] of HELPERS) {
            const printed = print(body);
            if (compact(printed).includes(compact(token))) whole++;
            else if (ngrams(compact(token), 6).some((gram) => compact(printed).includes(gram))) partial++;
          }
        }
        expect({ whole, partial }).toEqual({ whole: 0, partial: 0 });
      });
    }
    it(`hides 300 random tokens of ${length} characters as the last segment of a repository path, a file: path, a shorthand, a bare owner/repo or a named tarball, and as a middle segment of a tarball path (range)`, () => {
      const next = randomness(length * 13);
      let printedGrams = 0;
      for (let i = 0; i < 300; i++) {
        const token = draw(next, length, URLSAFE);
        const bodies = [`git+https://github.com/acme/${token}.git`, `file:./vendor/${token}`, `github:acme/${token}`, `acme/${token}`, `https://reg.example/dl/${token}.tgz`, `https://reg.example/${token}/acme/x/-/x-1.0.0.tgz`];
        for (const body of bodies) {
          for (const [, print] of HELPERS) {
            // Printed once per row, not once per 6-character window: GitLab#4099.
            const printed = print(body);
            if (ngrams(token, 6).some((gram) => printed.includes(gram))) printedGrams++;
          }
        }
      }
      expect(printedGrams).toBe(0);
    });
  }

  it("masks whole and keeps only a known archive extension, so a printed source reads the same twice", () => {
    expect(lockfileSourceForReport(`https://reg.example/dl/${T1}.tgz`)).toBe("https://reg.example/…/redacted.tgz");
    expect(lockfileSourceForReport(`https://reg.example/dl/${T1}-${T1}`)).toBe("https://reg.example/…/redacted");
    expect(lockfileSourceForReport(`https://reg.example/dl/${T1.toLowerCase()}~${T1.toLowerCase()}+${T1.toLowerCase()}==`)).toBe("https://reg.example/…/redacted");
    expect(lockfileSourceForReport(`https://reg.example/dl/%5A%71%38Lm3Xv9Rt2Kp7Wd4Ns6Yh1`)).toBe("https://reg.example/…/redacted");
    expect(lockfileSourceForReport(`https://${T1}.pkgs.example.com/x.tgz`)).toBe("https://redacted.pkgs.example.com/…/x.tgz");
    expect(lockfileSourceForReport(`https://fake_${T2}_tok.pkgs.example.com/x.tgz`)).toBe("https://redacted.pkgs.example.com/…/x.tgz");
    expect(lockfileSourceForReport(`https://reg.example/dl/123e4567-e89b-12d3-a456-426614174000`)).toBe("https://reg.example/…/redacted");
  });
});

describe("what a client needs prints as on main: a name, a commit, a tag, a host (22-R1-1, 22-R1-2)", () => {
  it("prints a tag or a branch after the hash mark exactly as main does in the range of the non-registry finding, and a hexadecimal fragment as its first 12 characters (GitLab#2773)", () => {
    const rows: [string, string][] = [
      ["github:lodash/lodash#main", "github:lodash/lodash#main"],
      ["github:lodash/lodash#4.17.11", "github:lodash/lodash#4.17.11"],
      ["github:lodash/lodash#v4.17.11", "github:lodash/lodash#v4.17.11"],
      ["gitlab:acme/lib#v1.0.0", "gitlab:acme/lib#v1.0.0"],
      ["git+https://github.com/acme/lib.git#v1.0.0", "git+https://github.com/acme/lib.git#v1.0.0"],
      ["https://github.com/acme/lib.git#v1.0.0", "https://github.com/acme/lib.git#v1.0.0"],
      ["git+https://gitlab.com/acme-group/ci-infrastructure.git#v1.0.1", "git+https://gitlab.com/acme-group/ci-infrastructure.git#v1.0.1"],
      ["github:lodash/lodash", "github:lodash/lodash"],
      [`github:acme/x#${SHA}`, `github:acme/x#${SHORT}`],
      ["github:acme/x#0123456", "github:acme/x#0123456"],
    ];
    for (const [body, printed] of rows) expect(redactDependencyRange(body), body).toBe(printed);
  });

  it("prints the scp-style repository form as main does in the range, and as a kind in the lockfile strip as main does", () => {
    expect(redactDependencyRange("git@github.com:acme/lib.git")).toBe("ssh://[redacted]@github.com/acme/lib.git");
    expect(redactDependencyRange("git@github.com:acme/lib.git#v2")).toBe("ssh://[redacted]@github.com/acme/lib.git#v2");
    expect(lockfileSourceForReport("git@github.com:acme/lib.git")).toBe("a git source");
  });

  // Public shapes of a registry, forge, storage and package host, each with 14 packages: names with a digit, a scope, camel case, a hex-named asset.
  const PACKAGES: [string, string][] = [["lodash", "4.17.21"], ["@babel/plugin-transform-modules-commonjs", "7.24.0"], ["left-pad", "1.3.0"], ["@esbuild/linux-mips64el", "0.28.2"], ["eventemitter3", "5.0.4"],
    ["systeminformation", "5.33.19"], ["@types/sinonjs__fake-timers", "8.1.1"], ["babel-plugin-transform-runtime-and-more-things", "1.0.0"], ["internationalization", "2.0.0"],
    ["WebGLRenderingPipelineUtilsXYZ", "3.1.4"], ["es5-ext", "0.10.64"], ["@scope/some-extremely-long-package-name-here", "1.2.3"], ["react-dom", "18.3.1"], ["typescript", "5.6.3"]];
  const PUBLIC: string[] = [];
  for (const [name, version] of PACKAGES) {
    const base = name.split("/").at(-1)!;
    PUBLIC.push(`https://registry.npmjs.org/${name}/-/${base}-${version}.tgz`, `https://registry.yarnpkg.com/${name}/-/${base}-${version}.tgz#${SHA}`, `https://npm.pkg.github.com/download/${name}/${version}/${SHA}`,
      `https://pkgs.dev.azure.com/org/project/_packaging/feed/npm/registry/${name}/-/${base}-${version}.tgz`, `https://artifactory.example.com/artifactory/api/npm/npm-local/${name}/-/${base}-${version}.tgz`,
      `https://nexus.example.com/repository/npm-group/${name}/-/${base}-${version}.tgz`, `https://my-bucket-123456789012.s3.amazonaws.com/packages/${base}-${version}.tgz`,
      `https://contosobuildartifacts01.blob.core.windows.net/npm/${base}-${version}.tgz`, `https://cdn.example.com/dist/${base}.${SHA}.tgz`, `https://github.com/acme/${base}/archive/${SHA}.tar.gz`,
      `https://codeload.github.com/acme/${base}/tar.gz/${SHA}`, `https://gitlab.com/acme/${base}/-/archive/${SHA}/${base}-${SHA}.tar.gz`, `https://bitbucket.org/acme/${base}/get/${SHA.slice(0, 12)}.tar.gz`,
      `git+https://github.com/acme/${base}.git#${SHA}`, `git+ssh://git@github.com/acme/${base}.git#v${version}`, `git+https://gitlab.com/acme-group/sub-group/${base}.git`, `github:acme/${base}#${SHA}`,
      `gitlab:acme/${base}`, `bitbucket:acme/${base}#semver:^${version}`, `acme/${base}`, `file:../packages/${base}`, `file:./vendor/${base}-${version}.tgz`, `link:../shared/${base}`,
      `https://registry.npmjs.org/${name}/-/${base}-${version}.tgz?cache=1`, ...(/^[a-z0-9-]+$/.test(base) ? [`https://${base}.example.com/${base}-${version}.tgz`] : []),
      `https://dl.example.com/${base}/${version}/${base}-${version}-linux-x64.tar.gz`, `https://downloads.example.org/${base}/${base}_${version}_amd64.deb`, `https://github.com/acme/${base}/releases/download/v${version}/${base}-${SHA64}.zip`);
  }
  PUBLIC.push("https://my-company-private-registry.example.com/npm/pkg/-/pkg-1.0.0.tgz", "https://xn--bcher-kva.example/x/y-1.0.0.tgz", "https://registry.npmjs.org/@scope%2fname/-/name-1.0.0.tgz");

  // The repository's own lockfile and manifest sources, read from the files the tree holds.
  const OWN_FILES = ["pnpm-lock.yaml", "epic-builder-web/pnpm-lock.yaml", "targets/calibration/package-lock.json", "package.json"];
  const ownSources = (): string[] => {
    const found = new Set<string>();
    for (const file of OWN_FILES) {
      const text = readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
      for (const match of text.matchAll(/(?:https?|git\+https?|git\+ssh|ssh|git|github|file):[^\s"',}\]]+/g)) found.add(match[0]);
      for (const match of text.matchAll(/resolution: *\{?(?:tarball: *)?([^\s,}]+)/g)) found.add(match[1]!);
    }
    return [...found].filter((source) => /^(?:https?|git\+https?|git\+ssh|ssh|git|github|file):/.test(source));
  };

  it("prints at least 300 public sources and every source of this repository's lockfiles as main did: zero false hides", () => {
    const corpus = [...PUBLIC, ...ownSources()];
    expect(PUBLIC.length).toBeGreaterThanOrEqual(300);
    expect(corpus.length).toBeGreaterThan(PUBLIC.length + 100);
    const different: string[] = [];
    for (const body of corpus) {
      const printed = lockfileSourceForReport(body);
      const main = ruled(mainLockfileSource(body));
      // The one change to an ordinary row: a URL with no path printed `/…/` after its host and now prints `/`.
      if (printed !== main && !(/^https?:\/\/[^/?#]*\/?(?:[?#]|$)/.test(body) && printed === `${main.replace(/\/…\/$/, "/")}`)) different.push(`${body} main ${main} head ${printed}`);
      expect(declaredSpecForReport(body), body).toBe(lockfileSourceForReport(body));
      expect(printed.includes("redacted"), `${body} was masked: ${printed}`).toBe(false);
    }
    expect(different).toEqual([]);
  });

  it("prints a public source in the range as main does, with an http(s) tarball address in the strip's form (host, ellipsis, file name), in every public row", () => {
    for (const body of PUBLIC) {
      // Main's credential projection hides a user name (`git@`) and a query value; a tarball of two or more segments drops its middle.
      const projected = body.replace(/\?[^#]*/, "?[redacted]").replace("//git@", "//[redacted]@");
      const tarball = /^(https?:\/\/[^/?#]+)(\/[^?#]*)(.*)$/.exec(projected);
      const segments = tarball?.[2]!.split("/").filter((segment) => segment !== "") ?? [];
      const expected = tarball && !/\.git(?:[#?]|$)/.test(projected) && segments.length >= 2 ? `${tarball[1]}/…/${segments.at(-1)}${tarball[3]}` : projected;
      expect(redactDependencyRange(body), body).toBe(ruled(expected));
    }
  });

  it("keeps a commit inside an archive name, hex asset names, a storage host with a digit, a camel-case repository, a GitLab archive and a GitHub Packages hash", () => {
    const rows: [string, string][] = [
      [`https://gitlab.com/acme/lib/-/archive/${SHA}/lib-${SHA}.tar.gz`, `https://gitlab.com/…/lib-${SHA}.tar.gz`],
      [`https://cdn.example.com/dist/app.${SHA}.tgz`, `https://cdn.example.com/…/app.${SHA}.tgz`],
      [`https://github.com/acme/lib/archive/${SHA}.tar.gz`, `https://github.com/…/${SHORT}.tar.gz`],
      [`https://npm.pkg.github.com/download/@acme/lib/1.0.0/${SHA}`, `https://npm.pkg.github.com/…/${SHORT}`],
      ["https://contosobuildartifacts01.blob.core.windows.net/npm/lib-1.0.0.tgz", "https://contosobuildartifacts01.blob.core.windows.net/…/lib-1.0.0.tgz"],
      ["https://my-domain-123456789012.d.codeartifact.us-east-1.amazonaws.com/npm/x/lib-1.0.0.tgz", "https://my-domain-123456789012.d.codeartifact.us-east-1.amazonaws.com/…/lib-1.0.0.tgz"],
      ["https://github.com/acme/WebGLRenderingPipelineUtilsXYZ.git", "https://github.com/acme/WebGLRenderingPipelineUtilsXYZ.git"],
      ["git+https://github.com/MicrosoftDocs/azure-docs-sdk-node", "git+https://github.com/MicrosoftDocs/azure-docs-sdk-node"],
    ];
    for (const [body, printed] of rows) {
      expect(lockfileSourceForReport(body), body).toBe(printed);
      expect(declaredSpecForReport(body), body).toBe(printed);
    }
  });

  it("hides a bare 40-hex last segment that follows no commit route, a long unnamed run and a mixed-case run of 32 characters, as the fail-safe side", () => {
    expect(lockfileSourceForReport(`https://reg.example/dl/${SHA}`)).toBe("https://reg.example/…/redacted");
    expect(lockfileSourceForReport(`https://reg.example/dl/${"abcdefghij".repeat(5)}`)).toBe("https://reg.example/…/redacted");
    expect(lockfileSourceForReport(`https://reg.example/dl/${"aBcDeFgHiJ".repeat(3)}xy`)).toBe("https://reg.example/…/redacted");
  });
});

describe("round 2: the tarball address prints in the strip's form, a helper's wording passes only by equality, token formats read as names are hidden", () => {
  it("prints the issue's own canaries, 19, 21 and 17 characters and a lower-case one, as host, ellipsis and file name in the range, because of where they sit", () => {
    const rows = ["pathsegmentcanarygg", "pathsegmenttokenvalue", "hiddenrangepath14", "Ab3dE6gH9jK2mN5pQ8", "ab12cd34ef56gh78", "abcdefghij"];
    for (const token of rows) {
      const body = `https://npm-proxy.fury.io/${token}/acme/path-dep/-/path-dep-1.0.0.tgz`;
      expect(redactDependencyRange(body), token).toBe("https://npm-proxy.fury.io/…/path-dep-1.0.0.tgz");
      expect(redactDependencyRange(body), token).toBe(lockfileSourceForReport(body));
    }
  });

  it("returns a helper's own wording only when the whole value equals one, and main's reduced answer otherwise (22-S2-2)", () => {
    const next = randomness(2742);
    const fake = draw(next, 12, "abcdefghijklmnopqrstuvwxyz");
    expect(declaredSpecForReport(`a Yarn patch of @${fake}/x`)).toBe("a URL source");
    expect(lockfileSourceForReport(`a specifier with the ${fake}: protocol`)).toBe("a source that is not a URL");
    expect(lockfileSourceForReport("a specifier with the yarn: protocol")).toBe("a specifier with the yarn: protocol");
    expect(declaredSpecForReport("patch:@scope/name@npm%3A1.0.0#./p.patch")).toBe("a Yarn patch of @scope/name");
    expect(declaredSpecForReport("patch:name@npm%3A1.0.0#./p.patch")).toBe("a Yarn patch of name");
    expect(declaredSpecForReport(`${fake}:something`)).toBe("a specifier with another protocol");
    for (const body of ["patch:name@npm%3A1.0.0", "yarn:thing", `${fake}:thing`, "catalog:", "jsr:@std/path"]) {
      const once = declaredSpecForReport(body);
      expect(declaredSpecForReport(once), body).toBe(once);
    }
  });

  it("hides a hex stem of 32 or more characters or a digit stem of 20 or more in an archive name, outside a commit route or a version folder, and grouped keys", () => {
    const next = randomness(2743);
    const hex = (length: number): string => draw(next, length, "0123456789abcdef");
    for (const length of [32, 40, 64]) {
      expect(lockfileSourceForReport(`https://reg.example/dl/${hex(length)}.tgz`)).toBe("https://reg.example/…/redacted.tgz");
      expect(lockfileSourceForReport(`https://reg.example/dl/${hex(length)}.tar.gz`)).toBe("https://reg.example/…/redacted.tar.gz");
    }
    expect(lockfileSourceForReport(`https://reg.example/dl/${draw(next, 24, "0123456789")}.tgz`)).toBe("https://reg.example/…/redacted.tgz");
    const caps = (): string => draw(next, 5, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789");
    for (let i = 0; i < 200; i++) {
      expect(lockfileSourceForReport(`https://reg.example/dl/${hex(8)}-${hex(8)}-${hex(8)}-${hex(8)}`)).toBe("https://reg.example/…/redacted");
      expect(lockfileSourceForReport(`https://reg.example/dl/${caps()}-${caps()}-${caps()}-${caps()}-${caps()}`)).toBe("https://reg.example/…/redacted");
    }
    // After a commit route or a version folder a hex archive stem is a hash the client needs.
    expect(lockfileSourceForReport(`https://github.com/acme/lib/archive/${SHA}.tar.gz`)).toBe(`https://github.com/…/${SHORT}.tar.gz`);
    expect(lockfileSourceForReport(`https://reg.example/lib/1.2.3/${SHA64}.tgz`)).toBe(`https://reg.example/…/${SHORT}.tgz`);
  });

  it("prints a commit as its first 12 characters after each documented commit or archive route word, and a vendored file: archive named by its commit whole (22-R3-1, GitLab#2773)", () => {
    const rows: [string, string][] = [
      [`https://github.com/acme/lib/archive/${SHA}.tar.gz`, `https://github.com/…/${SHORT}.tar.gz`],
      [`https://codeload.github.com/acme/lib/tar.gz/${SHA}`, `https://codeload.github.com/…/${SHORT}`],
      [`https://codeload.github.com/acme/lib/zip/${SHA}`, `https://codeload.github.com/…/${SHORT}`],
      [`https://bitbucket.org/acme/lib/get/${SHA}.tar.gz`, `https://bitbucket.org/…/${SHORT}.tar.gz`],
      [`https://bitbucket.org/acme/lib/get/${SHA}.zip`, `https://bitbucket.org/…/${SHORT}.zip`],
      [`https://gitea.example.com/acme/lib/archive/${SHA}.tar.gz`, `https://gitea.example.com/…/${SHORT}.tar.gz`],
      [`https://git.sr.ht/~acme/lib/archive/${SHA}.tar.gz`, `https://git.sr.ht/…/${SHORT}.tar.gz`],
      [`file:./vendor/${SHA}.tgz`, `file:./vendor/${SHA}.tgz`],
      [`link:../shared/${SHA}.tar.gz`, `link:../shared/${SHA}.tar.gz`],
    ];
    for (const [body, printed] of rows) {
      expect(lockfileSourceForReport(body), body).toBe(printed);
      expect(declaredSpecForReport(body), body).toBe(printed);
    }
    // The round-2 hides hold: the same archive outside any route, in a repository path or as a bare file: hash, stays hidden.
    expect(lockfileSourceForReport(`https://reg.example/dl/${SHA}.tar.gz`)).toBe("https://reg.example/…/redacted.tar.gz");
    expect(lockfileSourceForReport(`https://reg.example/files/${SHA}.zip`)).toBe("https://reg.example/…/redacted.zip");
    expect(lockfileSourceForReport(`file:./vendor/${SHA}`)).toBe("file:./vendor/redacted");
  });

  it("prints a run of 20 to 40 lower-case letters as a last segment whole (GitLab#2773 ruling 2), and a long hex value as its prefix only", () => {
    expect(lockfileSourceForReport(`https://codeload.github.com/acme/lib/tar.gz/${SHA}`)).toBe(`https://codeload.github.com/…/${SHORT}`);
    expect(lockfileSourceForReport(`https://npm.pkg.github.com/download/@acme/lib/1.0.0/${SHA64}`)).toBe(`https://npm.pkg.github.com/…/${SHORT}`);
    expect(lockfileSourceForReport(`https://reg.example/dl/${"abcdefghij".repeat(3)}`)).toBe(`https://reg.example/…/${"abcdefghij".repeat(3)}`);
  });

  it("keeps readable an encoded scoped tag as a last segment, and lists the bodies that stay hidden: known over-hiding past the thresholds", () => {
    expect(lockfileSourceForReport("https://github.com/acme/ds/releases/download/%40acme%2Fdesign-system%401.2.3")).toBe("https://github.com/…/%40acme%2Fdesign-system%401.2.3");
    const hidden = ["ReactNativeBackgroundGeolocation.git", "OpenTelemetryInstrumentationAWSLambda.git", "webpack5ModuleFederationPlugin.git", "LibraryWithAVeryLongCamelCaseNameForTesting-1.0.0.tgz", "typescript-5.4.0-dev.20240115T120000Z.tgz"];
    for (const name of hidden) expect(lockfileSourceForReport(`https://reg.example/dl/${name}`), name).toBe(name.endsWith(".git") ? `https://reg.example/dl/${name.replace(/^.*(?=\.git$)/, "redacted")}` : `https://reg.example/…/redacted${/\.tgz$/.exec(name)![0]}`);
    expect(lockfileSourceForReport("https://acmecorpproductionstorage.blob.core.windows.net/x/lib-1.0.0.tgz")).toBe("https://redacted.blob.core.windows.net/…/lib-1.0.0.tgz");
  });
});

describe("the strip is idempotent, and the three changes to main's own outputs are each right", () => {
  const generatedSources = (): string[] => {
    const prefixes = ["", "git+", "GIT+", " ", "\t"];
    const schemes = ["https://", "http://", "ssh://", "git://", "file:", "github:", "link:", "workspace:", "npm:", "//", "HTTPS://", "https:/"];
    const auths = ["", "user@", `user:${T1}@`, "git@"];
    const hosts = ["h.example", "H.EXAMPLE", `${T2}.example.com`, `${T1}.example.com`, "h.example:8443", "[::1]", "a", ""];
    const paths = ["", "/", "/a/b", "/a/b.git", "/a//b", "/a b/c", `/${T1}`, `/${T1}.git`, `/a/${T1}/b.tgz`, "/…/b", "/a/b/", `/tar.gz/${SHA}`, "/%41%42", "/x#y", `/tar.gz/${SHA.slice(0, 32)}`, `/1.2.3/${SHA.slice(0, 16)}.tgz`, `/…/${SHA.slice(0, 16)}`, `/archive/${SHA}.tar.gz`];
    const queries = ["", "?token=abc"];
    const fragments = ["", "#0123456", `#${T1}`, "#semver:^1.2.0", "#v1.2.3", "#", `#${SHA}`, `#${SHA.slice(0, 13)}`, `#commit=${SHA}`, `#semver:${T1}`, "#semver:>=1.0.0 <2.0.0", "#https://example.invalid/repo"];
    const bodies: string[] = [];
    let index = 0;
    for (const prefix of prefixes) for (const scheme of schemes) for (const auth of auths) for (const host of hosts) for (const path of paths) for (const query of queries) for (const fragment of fragments) {
      if (index++ % 23 === 0) bodies.push(`${prefix}${scheme}${auth}${host}${path}${query}${fragment}`);
    }
    return bodies;
  };

  // Every row of the grid, split over several tests so that no one of them runs near the timeout (GitLab#4099).
  const PARTS = 4;
  it.each(Array.from({ length: PARTS }, (_, part) => part))("prints a printed source again unchanged over a grid of generated sources, in every helper (part %i of 4)", (part) => {
    const bodies = generatedSources();
    expect(bodies.length).toBe(36_063);
    for (const body of bodies.filter((_, row) => row % PARTS === part)) {
      for (const [helper, print] of HELPERS) {
        const once = print(body);
        expect(print(once), `${helper} twice for ${JSON.stringify(body)}`).toBe(once);
      }
    }
  });

  it("lists the rows where this changes main's own output: a repository URL with no .git keeps git+, a URL with no path has no ellipsis, an npm: alias with a junk or token-word range is read as the kind or the alias", () => {
    const rows: [string, string, string][] = [
      ["git+https://example.invalid/org/repo", "https://example.invalid/org/repo", "git+https://example.invalid/org/repo"],
      [`git+https://example.invalid/org/repo#${SHA}`, `https://example.invalid/org/repo#${SHA}`, `git+https://example.invalid/org/repo#${SHORT}`],
      ["https://h.example", "https://h.example/…/", "https://h.example/"],
      ["https://h.example?token=abc#main", "https://h.example/…/", "https://h.example/"],
      [`npm:lodash@${T2}.example.com`, `npm:lodash@${T2}.example.com`, "npm:lodash@a source that is not a URL"],
    ];
    for (const [body, main, head] of rows) {
      expect(mainLockfileSource(body), `main ${body}`).toBe(main);
      expect(lockfileSourceForReport(body), body).toBe(head);
      expect(lockfileSourceForReport(head), `${body} twice`).toBe(head);
    }
    // A repository URL that ends in .git, and every other row, did not change.
    expect(lockfileSourceForReport("git+https://example.invalid/org/repo.git")).toBe(mainLockfileSource("git+https://example.invalid/org/repo.git"));
  });

  it("answers a hostile 100 kB source in bounded text with the token hidden, in every helper", () => {
    const parts = ["x".repeat(100_000), "A1".repeat(50_000), "/".repeat(100_000), "a.".repeat(50_000), "-".repeat(100_000), "%41".repeat(33_000), "a/".repeat(50_000), "…/".repeat(30_000)];
    for (const part of parts) {
      for (const body of [`https://h.example/${part}`, `https://${part}.example.com/x`, `file:./${part}`, `github:acme/${part}`, `git+https://h.example/${part}.git`, part]) {
        for (const [, print] of HELPERS) {
          // The range of a value that is not a source (the bare part) is prose and prints as main printed it.
          if (print === redactDependencyRange && body === part) continue;
          const printed = print(body);
          if (print !== redactDependencyRange) expect(printed.length).toBeLessThanOrEqual(512);
          expect(/[A-Za-z0-9]{40,}/.test(printed)).toBe(false);
        }
      }
    }
    expect(maskSourceTokens(`https://h.example/${"a/".repeat(50_000)}`, "multi")).toBe("https://h.example/…/a");
  });
});

describe("GitLab#2773 (a long hex value prints as its first 12 characters) and GitLab#2789 (a token-shaped fragment is hidden whole)", () => {
  const HEX = "0123456789abcdef";
  const LOWER_DIGITS = "abcdefghijklmnopqrstuvwxyz0123456789";
  const ROUTES = ["tar.gz", "zip", "tarball", "zipball", "archive", "get", "commit", "commits"];
  const VERSIONS = ["1.2.3", "v1.2.3", "2024.10", "v2", "10.0.1", "0.28.2"];
  const OWNER_REPOS = ["github:acme/x", "acme/lib", "gitlab:acme/lib", "git+https://github.com/acme/lib.git", "https://gitlab.com/acme/lib.git", "git+ssh://host.example/acme/lib.git"];

  // Drawn in one sequence, so each length keeps its values when it runs as a test of its own (GitLab#4099).
  const hexDraws = randomness(2773);
  const HEX_VALUES = [32, 40, 64].map((length) => [length, Array.from({ length: 120 }, () => draw(hexDraws, length, HEX))] as const);

  it.each(HEX_VALUES)("prints no more than the first 12 characters of a random %i character hex value in a fragment, after each commit route and after a version folder, in every helper, and prints that prefix again unchanged", (length, hexes) => {
    let rows = 0;
    const printedLong: string[] = [];
    const notShortened: string[] = [];
    const notFixed: string[] = [];
    for (const hex of hexes) {
      const bodies = [...OWNER_REPOS.map((repo) => `${repo}#${hex}`), ...ROUTES.flatMap((route) => [`https://h.example/acme/lib/${route}/${hex}`, `https://h.example/acme/lib/${route}/${hex}.tar.gz`, `https://h.example/acme/lib/${route}/${hex}.zip`]),
        ...VERSIONS.flatMap((version) => [`https://h.example/dl/lib/${version}/${hex}`, `https://h.example/dl/lib/${version}/${hex}.tgz`])];
      for (const body of bodies) {
        for (const [helper, print] of HELPERS) {
          rows++;
          const printed = print(body);
          if (ngrams(hex, 13).some((gram) => printed.includes(gram))) printedLong.push(`${helper} ${body}`);
          // The strip keeps a fragment only up to 40 characters; a longer one is dropped whole, which prints nothing of it.
          // Main hid a bare 32-character key after a route or a version folder, and still does (43-S1-1); every other row main printed whole prints as its prefix.
          const hiddenByMain = length === 32 && !body.includes("#") && !/\.(?:tar\.gz|zip|tgz)$/.test(body);
          if ((helper === "range" || length <= 40 || !body.includes("#")) && (hiddenByMain ? !printed.includes("redacted") : !printed.includes(`${hex.slice(0, 12)}…`))) notShortened.push(`${helper} ${body} -> ${printed}`);
          if (print(printed) !== printed) notFixed.push(`${helper} ${body}`);
        }
      }
    }
    expect(rows).toBe(15_120);
    expect({ printedLong: printedLong.slice(0, 3), notShortened: notShortened.slice(0, 3), notFixed: notFixed.slice(0, 3) }).toEqual({ printedLong: [], notShortened: [], notFixed: [] });
  });

  it("prints a commit pin as its prefix and an ellipsis in the SBOM and range forms, so it still reads as a commit and a 7 to 12 character commit prints whole", () => {
    for (const hex of [SHA.slice(0, 7), SHA.slice(0, 12)]) {
      for (const [, print] of HELPERS) expect(print(`github:acme/x#${hex}`)).toBe(`github:acme/x#${hex}`);
    }
    for (const length of [13, 20, 40]) for (const [, print] of HELPERS) expect(print(`github:acme/x#${SHA.slice(0, length)}`)).toBe(`github:acme/x#${SHORT}`);
    expect(lockfileSourceForReport(`git+ssh://git@github.com/acme/lib.git#commit=${SHA}`)).toBe(`ssh://github.com/acme/lib.git#commit=${SHORT}`);
    // Upper case hex is a commit too.
    expect(redactDependencyRange(`github:acme/x#${SHA.toUpperCase()}`)).toBe(`github:acme/x#${SHA.slice(0, 12).toUpperCase()}…`);
  });

  it("reads a version folder as a version, not as any digits: a hex value after a folder of digits only, or of no version, is hidden whole (22-S3-3)", () => {
    for (const folder of ["20240101", "123456", "1", "20241015123456", "abc", "1..2", "1.2.3.4.5"]) {
      expect(lockfileSourceForReport(`https://reg.example/dl/${folder}/${SHA}`), folder).toBe("https://reg.example/…/redacted");
      expect(lockfileSourceForReport(`https://reg.example/dl/${folder}/${SHA}.tgz`), folder).toBe("https://reg.example/…/redacted.tgz");
    }
    for (const folder of ["1.2.3", "v1.2.3", "2024.10", "v2", "10.0.1", "0.28.2"]) {
      expect(lockfileSourceForReport(`https://reg.example/dl/${folder}/${SHA}`), folder).toBe(`https://reg.example/…/${SHORT}`);
      expect(lockfileSourceForReport(`https://reg.example/dl/${folder}/${SHA}.tgz`), folder).toBe(`https://reg.example/…/${SHORT}.tgz`);
    }
    // The ellipsis that stands for a dropped middle is no route: a printed 13 to 19 character hex after it is printed as it was written.
    expect(lockfileSourceForReport(`https://reg.example/…/${SHA.slice(0, 16)}`)).toBe(`https://reg.example/…/${SHA.slice(0, 16)}`);
  });

  it("leaves a hash written inside a longer name and a vendored file: archive named by its commit as they were (whole parts, not shortened)", () => {
    expect(lockfileSourceForReport(`https://github.com/acme/lib/releases/download/v1.0.0/lib-${SHA64}.zip`)).toBe(`https://github.com/…/lib-${SHA64}.zip`);
    expect(lockfileSourceForReport(`file:./vendor/${SHA}.tgz`)).toBe(`file:./vendor/${SHA}.tgz`);
  });

  it("hides whole a random non-hex token of 32, 40, 43 or 64 characters after the hash mark of a git or shorthand specifier, and after semver:, in the range and the strip; none whole, none in part", () => {
    const next = randomness(2789);
    let rows = 0;
    const whole: string[] = [];
    const partial: string[] = [];
    const notFixed: string[] = [];
    for (const length of [32, 40, 43, 64]) {
      for (const alphabet of [URLSAFE, ALNUM, LOWER_DIGITS]) {
        for (let i = 0; i < 60; i++) {
          const token = draw(next, length, alphabet);
          if (/^[0-9a-f]+$/i.test(token)) continue;
          for (const body of [...OWNER_REPOS.map((repo) => `${repo}#${token}`), `github:acme/x#semver:${token}`, `acme/lib#semver:^${token}`, `https://h.example/a/b.git#${token}`, `github:acme/x#feature/${token}`, `acme/lib#fix/team/${token}`, `https://h.example/a/b.git#users/jdoe/${token}`]) {
            for (const [helper, print] of HELPERS) {
              rows++;
              const printed = print(body);
              if (printed.includes(token)) whole.push(`${helper} ${body}`);
              else if (ngrams(token, 8).some((gram) => printed.includes(gram))) partial.push(`${helper} ${body}`);
              if (print(printed) !== printed) notFixed.push(`${helper} ${body}`);
            }
          }
        }
      }
    }
    expect(rows).toBeGreaterThan(10_000);
    expect({ whole: whole.slice(0, 3), partial: partial.slice(0, 3), notFixed: notFixed.slice(0, 3) }).toEqual({ whole: [], partial: [], notFixed: [] });
    expect(redactDependencyRange(`github:acme/x#${T1}`)).toBe("github:acme/x#redacted");
    expect(redactDependencyRange(`github:acme/x#${T2}-${T2}`)).toBe("github:acme/x#redacted");
    expect(lockfileSourceForReport(`github:acme/x#semver:${T1}`)).toBe("github:acme/x#semver:redacted");
  });

  it("prints an ordinary tag, branch or semver range after the hash mark exactly as written: zero hidden over real tag and branch names, in every repository form", () => {
    const names = ["v1.2.3", "1.2.3", "v1.2.3-beta.1", "v10.20.30-rc.1+build.5", "release-2024.10", "release/2024.10", "2024-10-15", "2024.10.15", "v2024.10.15-hotfix", "main", "master", "develop", "next", "latest", "canary", "stable",
      "feature/long-descriptive-branch-name-here", "feature/add-multi-tenant-support", "bugfix/JIRA-1234-fix-null-pointer-exception", "dependabot/npm_and_yarn/lodash-4.17.21", "dependabot/npm_and_yarn/types/node-20.1.0", "dependabot/npm_and_yarn/@types/node-20.1.0",
      "renovate/major-typescript-monorepo", "release-candidate-2024.10.15.rc1", "hotfix/urgent-security-patch-2024", "users/jdoe/experimental-branch-for-testing", "v4.17.11", "4.17.11", "semver:^1.2.0", "semver:~4.17.0", "semver:^1.2.3||^2.0.0", "release/v1.2.x", "v1.x", "1.x",
      "node-20-support", "greenkeeper/webpack-5.0.0", "snyk-fix-4a5b6c7d", "refs/tags/v1.2.3", "tags/v1.2.3", "heads/main", "feature/PROJ-12345-implement-the-thing", "fix/memory-leak-in-event-emitter-handler", "chore/bump-eslint-plugin-react-hooks-to-5",
      "lts/gallium", "v3.0.0-alpha.12", "pre-release", "ReleaseCandidate", "Release-1.0", "v0.0.0-20241015123456", "feature/ABC-1/some-description", "user/name/feature_branch_with_underscores_long", "backport-1234-to-release-1.x", "gh-pages", "wip/refactor-the-authentication-middleware",
      // A camel case word after a slash or a hyphen (GitLab#2789): a branch name main printed whole.
      "feature/addMultiTenantSupport", "feature/fixLoginRedirectBug", "fix/handleNullPointerException", "bugfix/updateDependencyVersions", "users/jdoe/refactorAuthMiddleware", "feature/supportReact19", "renovate/eslintPluginReactHooks", "feature/JIRA-12345-AddNewFeatureFlag", "feat/newDashboardLayoutV2", "topic/improvePerformanceOfQueries",
      "feature/addUserProfilePage", "fix/resolveMergeConflicts", "hotfix/patchSecurityVulnerability", "chore/bumpTypescriptVersion", "feature/PROJ-42-implementDarkMode", "fix/PROJ-7-handleEmptyResponse", "release/prepareVersionTwo", "users/asmith/tryNewCacheLayer", "feature/migrateToPostgres16", "docs/updateReadmeInstructions", "refactor/extractSharedUtilities", "bugfix/JIRA-1234-FixNullPointerException",
      // A fragment the rule of the previous head printed whole (43-R4-1): every part a word, a version, a number or a short hex value.
      "refs/pull/12345/head", "refs/pull/1234/merge", "bugfix/Authentication", "feature/team/Dashboard", "users/jdoe/Experiment", "dependabot/npm_and_yarn/Lodash", "release/candidate/20241015", "snyk-upgrade/4a5b6c7d8e9f", "feature/node20x/thing", "users/jdoe/v12345678", "feature/oauth2provider", "20241015/feature-branch-x", "4a5b6c7d9e/branch-name-here", "v12345678/feature-branch-x", "Release/2024/final-thing"];
    expect(names.length).toBeGreaterThanOrEqual(50);
    const hidden: string[] = [];
    for (const name of names) {
      for (const repo of OWNER_REPOS.filter((r) => !r.includes("ssh"))) {
        const body = `${repo}#${name}`;
        const printed = redactDependencyRange(body);
        if (printed !== body) hidden.push(`${body} -> ${printed}`);
      }
      if (name.startsWith("semver:")) expect(lockfileSourceForReport(`github:acme/lib#${name}`), name).toBe(`github:acme/lib#${name}`);
    }
    expect(hidden).toEqual([]);
  });

  it("hides a mixed-case non-word after a slash that the whole-name rule also hides, so the allowance for camel case words after a slash cannot be widened to any camel case shape (43-R4-2)", () => {
    expect(redactDependencyRange("github:acme/x#feature/xKqzvbnmwrtpLsdfghjkQwer")).toBe("github:acme/x#redacted");
    // A stem whose first part holds no word is a one-word stem, judged by the whole-name rule: a long hex value after it is hidden (43-S6-1).
    for (const hex of ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", "9f86d081884c7d659a2feaa0c55ad015", "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B"]) {
      for (const lead of ["/", "-/", "./", "//", "path:/"]) {
        for (const [helper, print] of [...HELPERS, ["mask", maskSourceTokens]] as const) expect(print(`github:acme/x#${lead}${hex}`).toLowerCase(), `${helper} ${lead}${hex}`).not.toContain(hex.slice(0, 12).toLowerCase());
      }
    }
    for (const name of ["feature/xQwtrZkpLmvbHtrqw-", "feature/-xQwtrZkpLmvbHtrqw", "feature/xQwtrZkpLmvbHtrqw.", "feature/xQwtrZkpLmvbHtrqw@", "feature/ukRIZvashzKohwzwWC+"]) expect(redactDependencyRange(`github:acme/x#${name}`), name).toBe("github:acme/x#redacted");
    const next = randomness(4344);
    const lower = "abcdefghijklmnopqrstuvwxyz";
    const upper = lower.toUpperCase();
    const printed: string[] = [];
    let rows = 0;
    for (let i = 0; i < 4000 && rows < 300; i++) {
      // Runs of letters that alternate in case, so the word has few case changes: the shape a camel case check admits.
      let word = "";
      for (let run = 0, runs = 2 + (next() % 4); run < runs; run++) word += draw(next, 1 + (next() % (run % 2 === 0 ? 9 : 3)), run % 2 === 0 ? lower : upper) + (run % 2 === 0 ? "" : draw(next, 1 + (next() % 7), lower));
      const letters = word.length;
      const changes = word.match(/[a-z](?=[A-Z])/g)?.length ?? 0;
      const capitals = word.match(/[A-Z]/g)?.length ?? 0;
      // Camel case in shape (20 to 31 letters, at most four changes, at most 35 per cent capitals), but no word built of humps of three or more lower case letters, and no single Capitalised word.
      if (letters < 20 || letters > 31 || changes > 4 || capitals * 100 > letters * 35 || /^(?:[a-z]{2,}|[A-Z][a-z]{1,})(?:[A-Z][a-z]{2,})+$/.test(word) || /^[A-Z][a-z]+$/.test(word)) continue;
      // The word is judged with no separator at either end: a trailing or leading `-`, `_`, `.`, `+`, `~` or `@` is no part of it (43-S5-1).
      for (const [prefix, lead, trail] of [["feature/", "", ""], ["fix/team/", "", ""], ["feature/", "", "-"], ["feature/", "", "_"], ["feature/", "", "."], ["feature/", "", "+"], ["feature/", "", "~"], ["feature/", "", "@"], ["feature/", "-", ""], ["feature/", "_", ""], ["feature/", "@", ""]] as const) {
        rows++;
        const body = `github:acme/x#${prefix}${lead}${word}${trail}`;
        if (redactDependencyRange(body) !== "github:acme/x#redacted") printed.push(body);
      }
    }
    expect(rows).toBeGreaterThanOrEqual(200);
    expect(printed.slice(0, 3)).toEqual([]);
  });

  it("prints whatever the whole-name rule of main prints, over a grid of names of one to four parts: a part after a slash only adds names, never hides one (43-R4-1)", () => {
    const next = randomness(2790);
    const words = ["feature", "fix", "bugfix", "hotfix", "users", "jdoe", "release", "candidate", "Authentication", "Dashboard", "Lodash", "Experiment", "node20x", "thing", "refs", "pull", "head", "merge", "dependabot", "npm_and_yarn", "snyk-upgrade", "final-thing", "branch-name-here", "feature-branch-x",
      "addMultiTenantSupport", "JIRA-12345-AddNewFeatureFlag", "20241015", "2024", "v12345678", "4a5b6c7d8e9f", "4a5b6c7d9e", "1234", "12345", "Release", "team", "main", "v1.2.3", "x", "lts", "gallium", "wip", "refactor-the-authentication-middleware", "chore", "bump-eslint-plugin-react-hooks-to-5", "updateDependencyVersions", "handleNullPointerException", "Of", "pre-release", "PROJ-42-implementDarkMode"];
    let rows = 0;
    let printedByMain = 0;
    const moved: string[] = [];
    for (let i = 0; i < 6000; i++) {
      const name = Array.from({ length: 1 + (next() % 4) }, () => words[next() % words.length]!).join(next() % 7 === 0 ? "-" : "/");
      rows++;
      if (refHidden(name, "")) continue;
      printedByMain++;
      const body = `github:acme/x#${name}`;
      if (redactDependencyRange(body) !== body) moved.push(body);
    }
    expect(rows).toBe(6000);
    expect(printedByMain).toBeGreaterThan(1500);
    expect(moved.slice(0, 3)).toEqual([]);
  });

  it("prints a credential-free URL written as a fragment as a source of its own: unchanged when it holds no token, with the token hidden when it does", () => {
    expect(redactDependencyRange("https://safe.invalid/repo#https://example.invalid/repo")).toBe("https://safe.invalid/repo#https://example.invalid/repo");
    expect(redactDependencyRange(`https://safe.invalid/repo#https://example.invalid/dl/${T1}`)).toBe("https://safe.invalid/repo#https://example.invalid/…/redacted");
    expect(redactDependencyRange(`https://safe.invalid/repo#https://${T2}.example.invalid/repo`)).toBe("https://safe.invalid/repo#https://redacted.example.invalid/repo");
    for (const body of [`https://safe.invalid/repo#https://example.invalid/dl/${T1}`, "https://safe.invalid/repo#https://example.invalid/repo"]) {
      const printed = redactDependencyRange(body);
      expect(redactDependencyRange(printed)).toBe(printed);
    }
  });

  // Main's part rule (merge of GitHub pull request 22), frozen: the head may hide more than this, and show less, never the reverse.
  const REF_ARCHIVE = /(?:\.tar\.gz|\.tar\.bz2|\.tar\.xz|\.tgz|\.tar|\.zip|\.whl|\.jar|\.gem|\.nupkg|\.crate|\.git)$/i;
  const REF_ROUTES = new Set(["tar.gz", "zip", "tarball", "zipball", "archive", "get", "commit", "commits", "…", "%e2%80%a6"]);
  const REF_WORDS = [/^[a-z]{1,24}$/, /^[a-z][a-z0-9]{0,15}$/, /^[a-z0-9]{1,8}$/, /^[A-Z][a-z]{1,23}$/, /^[A-Z][a-z0-9]{1,8}$/, /^[A-Z0-9]{2,12}$/, /^v?\d{1,12}$/];
  const refIsWord = (t: string): boolean => REF_WORDS.some((w) => w.test(t)) && (t.match(/\d/g)?.length ?? 0) <= (/^v?\d+$/.test(t) ? 12 : /^[a-z0-9]{1,8}$/.test(t) ? 8 : 4);
  const refGrouped = (stem: string): boolean => {
    const g = stem.split(/[-_]/);
    return (g.length >= 3 && g.every((x) => /^[0-9a-f]{4,}$/i.test(x)) && /\d/.test(stem)) || (g.length >= 4 && g.every((x) => /^[A-Z0-9]{4,}$/.test(x)));
  };
  const refCamel = (word: string): boolean => {
    if (!/^[A-Za-z]+\d{0,4}$/.test(word)) return false;
    const letters = word.replace(/\d/g, "");
    if (letters === letters.toLowerCase() || letters === letters.toUpperCase()) return word.length <= 40;
    return word.length <= 31 && (letters.match(/[a-z](?=[A-Z])/g)?.length ?? 0) <= 4 && (letters.match(/[A-Z]/g)?.length ?? 0) * 100 <= letters.length * 35;
  };
  const refNameShaped = (stem: string, archive: boolean): boolean => {
    const tokens = stem.split(/[-_.+~@/]/).filter((t) => t !== "");
    if (tokens.length === 0) return true;
    if (!/^[A-Za-z0-9._+~@/-]+$/.test(stem) || refGrouped(stem)) return false;
    if (tokens.length === 1) return (archive && /^[0-9a-f]{7,31}$/i.test(tokens[0]!) && !/^\d{20,}$/.test(tokens[0]!)) || refCamel(tokens[0]!);
    return tokens.every((t, i) => /^[0-9a-f]{7,64}$/i.test(t) || refIsWord(t) || (i === 0 && refCamel(t)));
  };
  const refHidden = (text: string, previous: string): boolean => {
    if (text.length < 20) return false;
    const hashContext = REF_ROUTES.has(previous.toLowerCase()) || /^v?\d+(?:\.\d+)*$/.test(previous);
    if (/^[0-9a-f]{40,64}$/i.test(text)) return !hashContext;
    const extension = REF_ARCHIVE.exec(text)?.[0] ?? "";
    const stem = text.slice(0, text.length - extension.length);
    if (/^[0-9a-f]{32,64}$/i.test(stem) || /^\d{20,}$/.test(stem)) return !(hashContext && extension !== "" && extension.toLowerCase() !== ".git");
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(stem)) return true;
    return !(text.length <= 128 && refNameShaped(stem, extension !== "" && extension.toLowerCase() !== ".git"));
  };

  it("never shows more of a hex part than main does, over a grid of lengths, extensions and preceding folders: where main hides it the head hides it whole, where main prints it whole the head prints it whole or as its first 12 characters (43-S1-1)", () => {
    const next = randomness(4343);
    const folders = ["get", "commit", "commits", "tar.gz", "zip", "archive", "tarball", "zipball", "dl", "20240101", "123456", "1", "1.2.3", "v1.2.3", "2024.10", "v2", "1.0.0-rc1", "1.0.0-rc.1", "1.0.0-abcdefabcdefabcdef", "1.0.0-x", "1.2.3+1", "1.2.3.4.5", "abc", "…"];
    const extensions = ["", ".tgz", ".tar.gz", ".zip", ".git"];
    let rows = 0;
    const violations: string[] = [];
    for (const length of [7, 12, 13, 16, 19, 20, 24, 31, 32, 39, 40, 50, 64]) {
      for (let i = 0; i < 6; i++) {
        const hex = draw(next, length, HEX);
        for (const folder of folders) for (const extension of extensions) {
          const part = `${hex}${extension}`;
          const body = `https://h.example/dl/${folder}/${part}`;
          for (const [helper, print] of HELPERS) {
            rows++;
            const last = print(body).split("/").at(-1)!;
            const archive = extension !== "" && extension !== ".git";
            const shownHex = hex.slice(0, 12);
            if (refHidden(part, folder)) {
              if (last !== `redacted${extension}`) violations.push(`${helper} main hides ${folder}/${length}${extension}: ${last.slice(0, 20)}`);
            } else if (last !== part && last !== `${shownHex}…${extension}` && !(length >= 32 && last === `redacted${extension}`)) {
              violations.push(`${helper} main prints ${folder}/${length}${extension}: ${last.slice(0, 20)}`);
            }
            // A hex of 12 characters or fewer, or the archive of one, is never changed; the shortened form is never longer than the part.
            if (last.length > part.length) violations.push(`${helper} longer ${folder}/${length}${extension}`);
            if (length <= 12 && !archive && last !== part) violations.push(`${helper} short hex changed ${folder}/${length}${extension}`);
          }
        }
      }
    }
    expect(rows).toBeGreaterThan(20_000);
    expect(violations.slice(0, 5)).toEqual([]);
  });

  it("hides a 32-character key after a route word, a 40 or 64 character hex value after a pre-release folder with free text, and after a pre-release folder, as main did (43-S1-1)", () => {
    const hex32 = SHA.slice(0, 32);
    for (const route of ["get", "commit", "commits", "archive", "1.2.3", "2024.10"]) expect(lockfileSourceForReport(`https://reg.example/dl/${route}/${hex32}`), route).toBe("https://reg.example/…/redacted");
    for (const route of ["get", "commit", "commits", "archive"]) expect(lockfileSourceForReport(`https://reg.example/dl/${route}/${SHA.slice(0, 24)}`), route).toBe("https://reg.example/…/redacted");
    for (const folder of ["1.0.0-abcdefabcdefabcdef", "1.0.0-x", "1.0.0-rc1-extra-words", "1.2.3+abcdef", "1.0.0-rc1", "1.0.0-rc.1", "2.0.0-beta.2", "1.2.3+1"]) {
      expect(lockfileSourceForReport(`https://reg.example/dl/${folder}/${SHA}`), folder).toBe("https://reg.example/…/redacted");
      expect(lockfileSourceForReport(`https://reg.example/dl/${folder}/${SHA64}`), folder).toBe("https://reg.example/…/redacted");
    }
  });

  // Work is counted, not timed (GitLab#4099): every read of a part goes through decodeURIComponent. Only the first URL written as a
  // fragment goes through the rule again, so the number of reads does not grow with the depth of the nest, and the text read stays
  // within a small multiple of the source.
  it("masks a deep nest of URLs written as fragments with work that does not grow with the depth and without overflowing the stack, and hides what the second level holds (43-S1-2)", () => {
    const decode = vi.spyOn(globalThis, "decodeURIComponent");
    try {
      for (const unit of ["https://a.example/x#", `https://a.example/${T1}#`, "git+https://a.example/x.git#"]) {
        const reads = new Map<string, number>();
        for (const depth of [2, 3, 50, 2000, 5000]) {
          const body = `https://safe.invalid/repo#${unit.repeat(depth)}end`;
          for (const [helper, print] of [...HELPERS, ["mask", maskSourceTokens]] as const) {
            decode.mockClear();
            const printed = print(body);
            const calls = decode.mock.calls.length;
            const characters = decode.mock.calls.reduce((sum, [text]) => sum + String(text).length, 0);
            if (!reads.has(helper)) reads.set(helper, calls);
            expect(calls, `${helper} reads at depth ${depth}`).toBe(reads.get(helper));
            expect(calls, `${helper} reads at depth ${depth}`).toBeGreaterThan(0);
            expect(characters, `${helper} characters read at depth ${depth}`).toBeLessThan(3 * body.length);
            expect(printed.length, `${helper} ${depth}`).toBeLessThan(body.length + 100);
            expect(printed.includes(T1), `${helper} ${depth}`).toBe(false);
            expect(print(printed), `${helper} twice ${depth}`).toBe(printed);
          }
        }
      }
    } finally {
      decode.mockRestore();
    }
    expect(redactDependencyRange(`https://safe.invalid/repo#https://a.example/x#${"https://a.example/x#".repeat(2000)}`)).toContain("#redacted");
  });

  it("does not skip the masking of a source when its fragment holds a space (a semver range), in every helper", () => {
    for (const [, print] of HELPERS) {
      const printed = print(`github:acme/${T1}#semver:>=1.0.0 <2.0.0`);
      expect(printed.includes(T1)).toBe(false);
      expect(print(printed)).toBe(printed);
    }
  });

  it("makes the stored range a fixed point: the validator rejects a range that still holds a token fragment or a whole commit, and accepts the printed forms", () => {
    const example = JSON.parse(readFileSync(new URL("../report-template/findings.atc.json", import.meta.url), "utf8"));
    const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "fixture", range: `github:acme/x#${T1}` }, { manifest: "package.json", name: "pin", range: `github:acme/x#${SHA}` }]);
    const edges = finding!.dependencyRangeEvidence!.edges;
    expect(edges.map((edge) => edge.range).sort()).toEqual([`github:acme/x#${SHORT}`, "github:acme/x#redacted"].sort());
    expect(validateFindings({ ...example, findings: [finding] }).errors).toEqual([]);
    for (const range of [`github:acme/x#${T1}`, `github:acme/x#${SHA}`, `github:acme/x#${SHA.slice(0, 13)}`]) {
      const broken = { ...finding!.dependencyRangeEvidence!, edges: [{ ...edges[0]!, range }] };
      const result = validateFindings({ ...example, findings: [{ ...finding, dependencyRangeEvidence: broken }] });
      expect(result.ok, range).toBe(false);
      expect(result.errors.join("\n"), range).toContain("dependencyRangeEvidence");
    }
  });
});
