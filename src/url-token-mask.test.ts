// GitLab #2708 and #2709 (operator ruling 2026-12-08): a token that is a URL's last path segment or a host label is masked in
// every helper that prints a source (lockfileSourceForReport, declaredSpecForReport, redactDependencyRange), by one rule
// (src/sbom.ts, maskSourceTokens), judged per whole part. Main's redaction runs first and this only hides more.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { redactDependencyRange } from "./findings.js";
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
          for (const [, print] of HELPERS) if (ngrams(token, 6).some((gram) => print(body).includes(gram))) printedGrams++;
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
  it("prints a tag or a branch after the hash mark exactly as main does in the range of the non-registry finding, and a hexadecimal fragment as main does", () => {
    const rows: [string, string][] = [
      ["github:lodash/lodash#main", "github:lodash/lodash#main"],
      ["github:lodash/lodash#4.17.11", "github:lodash/lodash#4.17.11"],
      ["github:lodash/lodash#v4.17.11", "github:lodash/lodash#v4.17.11"],
      ["gitlab:acme/lib#v1.0.0", "gitlab:acme/lib#v1.0.0"],
      ["git+https://github.com/acme/lib.git#v1.0.0", "git+https://github.com/acme/lib.git#v1.0.0"],
      ["https://github.com/acme/lib.git#v1.0.0", "https://github.com/acme/lib.git#v1.0.0"],
      ["git+https://gitlab.com/acme-group/ci-infrastructure.git#v1.0.1", "git+https://gitlab.com/acme-group/ci-infrastructure.git#v1.0.1"],
      ["github:lodash/lodash", "github:lodash/lodash"],
      [`github:acme/x#${SHA}`, `github:acme/x#${SHA}`],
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
      const main = mainLockfileSource(body);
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
      expect(redactDependencyRange(body), body).toBe(expected);
    }
  });

  it("keeps a commit inside an archive name, hex asset names, a storage host with a digit, a camel-case repository, a GitLab archive and a GitHub Packages hash", () => {
    const rows: [string, string][] = [
      [`https://gitlab.com/acme/lib/-/archive/${SHA}/lib-${SHA}.tar.gz`, `https://gitlab.com/…/lib-${SHA}.tar.gz`],
      [`https://cdn.example.com/dist/app.${SHA}.tgz`, `https://cdn.example.com/…/app.${SHA}.tgz`],
      [`https://github.com/acme/lib/archive/${SHA}.tar.gz`, `https://github.com/…/${SHA}.tar.gz`],
      [`https://npm.pkg.github.com/download/@acme/lib/1.0.0/${SHA}`, `https://npm.pkg.github.com/…/${SHA}`],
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
    expect(lockfileSourceForReport(`https://github.com/acme/lib/archive/${SHA}.tar.gz`)).toBe(`https://github.com/…/${SHA}.tar.gz`);
    expect(lockfileSourceForReport(`https://reg.example/lib/1.2.3/${SHA64}.tgz`)).toBe(`https://reg.example/…/${SHA64}.tgz`);
  });

  it("keeps a commit readable after each documented commit or archive route word, and a vendored file: archive named by its commit (22-R3-1)", () => {
    const rows: [string, string][] = [
      [`https://github.com/acme/lib/archive/${SHA}.tar.gz`, `https://github.com/…/${SHA}.tar.gz`],
      [`https://codeload.github.com/acme/lib/tar.gz/${SHA}`, `https://codeload.github.com/…/${SHA}`],
      [`https://codeload.github.com/acme/lib/zip/${SHA}`, `https://codeload.github.com/…/${SHA}`],
      [`https://bitbucket.org/acme/lib/get/${SHA}.tar.gz`, `https://bitbucket.org/…/${SHA}.tar.gz`],
      [`https://bitbucket.org/acme/lib/get/${SHA}.zip`, `https://bitbucket.org/…/${SHA}.zip`],
      [`https://gitea.example.com/acme/lib/archive/${SHA}.tar.gz`, `https://gitea.example.com/…/${SHA}.tar.gz`],
      [`https://git.sr.ht/~acme/lib/archive/${SHA}.tar.gz`, `https://git.sr.ht/…/${SHA}.tar.gz`],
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

  it("prints as main does what GitLab#2773 leaves to the operator: 40 or 64 hex after a commit route or a version folder, and a run of 20 to 40 lower-case letters", () => {
    expect(lockfileSourceForReport(`https://codeload.github.com/acme/lib/tar.gz/${SHA}`)).toBe(`https://codeload.github.com/…/${SHA}`);
    expect(lockfileSourceForReport(`https://npm.pkg.github.com/download/@acme/lib/1.0.0/${SHA64}`)).toBe(`https://npm.pkg.github.com/…/${SHA64}`);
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
  it("prints a printed source again unchanged over a grid of generated sources, in every helper", () => {
    const prefixes = ["", "git+", "GIT+", " ", "\t"];
    const schemes = ["https://", "http://", "ssh://", "git://", "file:", "github:", "link:", "workspace:", "npm:", "//", "HTTPS://", "https:/"];
    const auths = ["", "user@", `user:${T1}@`, "git@"];
    const hosts = ["h.example", "H.EXAMPLE", `${T2}.example.com`, `${T1}.example.com`, "h.example:8443", "[::1]", "a", ""];
    const paths = ["", "/", "/a/b", "/a/b.git", "/a//b", "/a b/c", `/${T1}`, `/${T1}.git`, `/a/${T1}/b.tgz`, "/…/b", "/a/b/", `/tar.gz/${SHA}`, "/%41%42", "/x#y"];
    const queries = ["", "?token=abc"];
    const fragments = ["", "#0123456", `#${T1}`, "#semver:^1.2.0", "#v1.2.3", "#"];
    let index = 0;
    let rows = 0;
    for (const prefix of prefixes) for (const scheme of schemes) for (const auth of auths) for (const host of hosts) for (const path of paths) for (const query of queries) for (const fragment of fragments) {
      if (index++ % 23 !== 0) continue;
      const body = `${prefix}${scheme}${auth}${host}${path}${query}${fragment}`;
      rows++;
      for (const [helper, print] of HELPERS) {
        const once = print(body);
        expect(print(once), `${helper} twice for ${JSON.stringify(body)}`).toBe(once);
      }
    }
    expect(rows).toBeGreaterThan(1500);
  });

  it("lists the rows where this changes main's own output: a repository URL with no .git keeps git+, a URL with no path has no ellipsis, an npm: alias with a junk or token-word range is read as the kind or the alias", () => {
    const rows: [string, string, string][] = [
      ["git+https://example.invalid/org/repo", "https://example.invalid/org/repo", "git+https://example.invalid/org/repo"],
      [`git+https://example.invalid/org/repo#${SHA}`, `https://example.invalid/org/repo#${SHA}`, `git+https://example.invalid/org/repo#${SHA}`],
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
