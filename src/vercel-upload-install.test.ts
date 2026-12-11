// GitLab #1902: the Vercel build of site/ failed at `pnpm install` because the root lockfile pinned a dependency to a
// private git repository, which a build machine has no credential for. The install reads only what .vercelignore lets
// `vercel deploy` upload, so every package the lockfile resolves must come from the npm registry or from a linked
// directory inside that upload. A git or tarball resolution, or a link or directory out of the upload, fails here, before
// a deploy finds it. A public git dependency fails here too: whether one installs credential-less is what
// `tools/vercel-install-falsifier.sh` measures, and loosening this check for one should cite that run.
import { readFileSync } from "node:fs";
import { join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (path: string): string => readFileSync(join(ROOT, path), "utf8");

/** The top-level entries an allowlist .vercelignore (`/*`, then `!/<entry>` lines) uploads. */
function uploaded(vercelignore: string): Set<string> {
  const lines = vercelignore.split("\n").map((line) => line.trim());
  if (!lines.includes("/*")) throw new Error(".vercelignore does not exclude every top-level entry (`/*`), so the upload is not an allowlist this check can read");
  return new Set(lines.flatMap((line) => /^!\/([^/*]+)\/?$/.exec(line)?.[1] ?? []));
}

type Lockfile = { importers?: Record<string, Partial<Record<string, Record<string, { version: string }>>>>; packages?: Record<string, { resolution?: Record<string, unknown> }> };
const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;

/** Every lockfile entry a credential-less install of the upload could not satisfy from the registry or the upload itself. */
function uploadInstallProblems(lockText: string, vercelignore: string): string[] {
  const upload = uploaded(vercelignore);
  const lock = parse(lockText) as Lockfile;
  const problems: string[] = [];
  for (const [importer, sections] of Object.entries(lock.importers ?? {})) {
    for (const section of SECTIONS) {
      for (const [name, { version }] of Object.entries(sections[section] ?? {})) {
        const local = /^(?:link|file):(.*)$/.exec(version)?.[1];
        if (local === undefined) continue;
        const target = posix.normalize(posix.join(importer, local));
        if (!upload.has(target.split("/")[0]!)) problems.push(`${importer} ${section}.${name}: ${version} is ${target}, outside the .vercelignore upload`);
      }
    }
  }
  for (const [key, { resolution = {} }] of Object.entries(lock.packages ?? {})) {
    const fields = Object.keys(resolution).sort().join(",");
    if (fields === "integrity") continue;
    const directory = fields === "directory,type" && resolution.type === "directory" && typeof resolution.directory === "string" ? posix.normalize(resolution.directory) : undefined;
    if (directory !== undefined && upload.has(directory.split("/")[0]!)) continue;
    problems.push(`${key}: resolution ${JSON.stringify(resolution)} is neither a registry package (integrity only) nor a directory inside the .vercelignore upload`);
  }
  return problems;
}

const IGNORE = "/*\n!/site\n!/src\n!/vendor\n!/package.json\n!/pnpm-lock.yaml\n";
const lockWith = (importers: string, packages = "  zz@1.0.0:\n    resolution: {integrity: sha512-AAAA}\n"): string =>
  `lockfileVersion: '9.0'\nimporters:\n${importers}\npackages:\n${packages}`;
const devDep = (importer: string, name: string, version: string) => `  ${importer}:\n    devDependencies:\n      '${name}':\n        specifier: ${version}\n        version: ${version}\n`;

describe("a credential-less install of the Vercel upload (GitLab #1902)", () => {
  it("passes this checkout's lockfile against its .vercelignore", () => {
    const lock = read("pnpm-lock.yaml");
    expect(Object.keys((parse(lock) as Lockfile).packages ?? {}).length, "the lockfile parse went blind").toBeGreaterThan(100);
    expect(uploadInstallProblems(lock, read(".vercelignore"))).toEqual([]);
  });

  it("links @harvieux/verify-guard from the vendored copy, which the upload carries", () => {
    const lock = parse(read("pnpm-lock.yaml")) as Lockfile;
    expect(lock.importers?.["."]?.devDependencies?.["@harvieux/verify-guard"]?.version).toBe("link:vendor/verify-guard");
    expect(uploaded(read(".vercelignore")).has("vendor")).toBe(true);
    expect(JSON.parse(read("vendor/verify-guard/package.json"))).toMatchObject({ name: "@harvieux/verify-guard", bin: { "verify-guard": "./verify-guard.mjs" } });
  });

  it.each([
    ["the git resolution GitLab #1902 measured", lockWith(devDep(".", "@harvieux/verify-guard", "git+https://gitlab.com/zz/ci.git#1111111111111111111111111111111111111111"), "  '@harvieux/verify-guard@git+https://gitlab.com/zz/ci.git#1111111111111111111111111111111111111111':\n    resolution: {commit: 1111111111111111111111111111111111111111, repo: https://gitlab.com/zz/ci.git, type: git}\n    version: 1.0.1\n"), "resolution"],
    ["a tarball resolution", lockWith("  .: {}\n", "  zz@https://example.invalid/zz.tgz:\n    resolution: {tarball: https://example.invalid/zz.tgz}\n"), "resolution"],
    ["a registry package carrying a tarball URL beside its integrity", lockWith("  .: {}\n", "  zz@1.0.0:\n    resolution: {integrity: sha512-AAAA, tarball: https://example.invalid/zz.tgz}\n"), "resolution"],
    ["a directory resolution outside the upload", lockWith("  .: {}\n", "  zz@file:tools/zz:\n    resolution: {directory: tools/zz, type: directory}\n"), "resolution"],
    ["a link to a top-level directory the upload leaves out", lockWith(devDep(".", "zz", "link:tools/zz")), "is tools/zz, outside"],
    ["a link out of the checkout", lockWith(devDep(".", "zz", "link:../zz")), "is ../zz, outside"],
    ["a workspace member's link that climbs out of the upload", lockWith(devDep("site", "zz", "link:../tools/zz")), "is tools/zz, outside"],
    ["a file: dependency outside the upload", lockWith(devDep(".", "zz", "file:tools/zz")), "is tools/zz, outside"],
  ])("fails on %s", (_label, lock, problem) => {
    const problems = uploadInstallProblems(lock, IGNORE);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain(problem);
  });

  it.each([
    ["a registry package", lockWith(devDep(".", "zz", "1.0.0"))],
    ["a link into an uploaded directory", lockWith(devDep(".", "zz", "link:vendor/zz"))],
    ["a workspace member's link to a sibling uploaded directory", lockWith(devDep("site", "zz", "link:../src/zz"))],
    ["a directory resolution inside the upload", lockWith(devDep(".", "zz", "file:vendor/zz"), "  zz@file:vendor/zz:\n    resolution: {directory: vendor/zz, type: directory}\n")],
  ])("passes %s", (_label, lock) => {
    expect(uploadInstallProblems(lock, IGNORE)).toEqual([]);
  });

  it("refuses a .vercelignore that is not an allowlist rather than reading it as one", () => {
    expect(() => uploaded("site/.next\n")).toThrow(/not an allowlist/);
  });
});
