// GitLab #1902: the Vercel build of site/ failed at `pnpm install` because the root lockfile pinned a dependency to a
// private git repository, which a build machine has no credential for. The install reads only what .vercelignore lets
// `vercel deploy` upload, so every package the lockfile resolves must come from the npm registry or from a linked
// directory inside that upload. A git or tarball resolution, or a link or directory out of the upload, fails here, before
// a deploy finds it. A public git dependency fails here too: whether one installs credential-less is what
// `tools/vercel-install-falsifier.sh` measures, and loosening this check for one should cite that run.
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { readRecursiveSafe, statSafe } from "./fs-walk.js";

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

// GitLab #3064: the build runs on what the upload carries, so a site source that imports a file outside it builds in a full
// checkout (the hosted site-build) and fails to resolve on the deploy.
const SITE_SOURCE = /\.(?:tsx?|mjs|jsx?)$/;
const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+|\brequire\s*\(\s*)["'](\.{1,2}\/[^"']*)["']/g;
const TRY = ["", ".ts", ".tsx", ".mts", ".mjs", ".js", "/index.ts", "/index.tsx", "/index.mjs", "/index.js"];

/** Every relative import of a site source (tests excluded, they are not built) that resolves to a file outside the upload. */
function importsOutsideUpload(siteDir: string, root: string, vercelignore: string): string[] {
  const upload = uploaded(vercelignore);
  const problems: string[] = [];
  for (const path of readRecursiveSafe(siteDir).filter((p) => SITE_SOURCE.test(p) && !/\.test\.tsx?$/.test(p) && !/(?:^|\/)(?:node_modules|\.next)\//.test(p))) {
    const from = join(siteDir, path);
    for (const [, specifier] of readFileSync(from, "utf8").matchAll(SPECIFIER)) {
      const base = join(dirname(from), specifier!);
      const target = [base, base.replace(/\.js$/, "")].flatMap((b) => TRY.map((ext) => b + ext)).find((c) => statSafe(c)?.isFile()) ?? base;
      const repoRelative = relative(root, target).split("\\").join("/");
      if (repoRelative.startsWith("..") || !upload.has(repoRelative.split("/")[0]!)) problems.push(`${relative(root, from)} imports ${specifier}, which is ${repoRelative}, outside the .vercelignore upload`);
    }
  }
  return problems;
}

describe("the site's relative imports stay inside the Vercel upload (GitLab #3064)", () => {
  it("holds for this checkout's site sources", () => {
    const sources = readRecursiveSafe(join(ROOT, "site")).filter((p) => /^app\/sample-report\/SampleReportClient\.tsx$/.test(p));
    expect(sources, "the walk went blind").toHaveLength(1);
    expect(importsOutsideUpload(join(ROOT, "site"), ROOT, read(".vercelignore"))).toEqual([]);
  });

  it("names an import of report-template/, which the upload leaves out", () => {
    const dir = mkdtempSync(join(tmpdir(), "upload-imports-"));
    mkdirSync(join(dir, "site/app"), { recursive: true });
    mkdirSync(join(dir, "report-template"));
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "report-template/note-labels.mjs"), "export const x = 1;\n");
    writeFileSync(join(dir, "src/inside.mjs"), "export const y = 1;\n");
    writeFileSync(join(dir, "site/app/page.tsx"), 'import { x } from "../../report-template/note-labels.mjs";\nimport { y } from "../../src/inside.mjs";\n');
    expect(importsOutsideUpload(join(dir, "site"), dir, IGNORE)).toEqual([
      "site/app/page.tsx imports ../../report-template/note-labels.mjs, which is report-template/note-labels.mjs, outside the .vercelignore upload",
    ]);
  });
});

// pnpm runs these on the install itself, so the upload alone has to get through them: no dev dependency, no tools/, no git.
const INSTALL_SCRIPTS = ["preinstall", "install", "postinstall", "prepare"];

/** Runs every install script of the root and site manifests in a copy of the upload, and returns the ones that fail. */
function installScriptFailures(root: string, vercelignore: string): string[] {
  const dir = mkdtempSync(join(tmpdir(), "upload-scripts-"));
  try {
    for (const entry of uploaded(vercelignore)) {
      if (statSafe(join(root, entry))) cpSync(join(root, entry), join(dir, entry), { recursive: true, filter: (from) => !/\/(?:node_modules|\.next)$/.test(from) });
    }
    return ["", "site"].flatMap((member) => {
      const manifest = statSafe(join(dir, member, "package.json"));
      if (!manifest) return [];
      const { scripts = {} } = JSON.parse(readFileSync(join(dir, member, "package.json"), "utf8")) as { scripts?: Record<string, string> };
      return INSTALL_SCRIPTS.filter((name) => scripts[name] !== undefined).flatMap((name) => {
        // A fresh environment, as on the build machine: an inherited runner variable would skip the work.
        const ran = spawnSync("sh", ["-c", scripts[name]!], { cwd: join(dir, member), env: { PATH: process.env.PATH, HOME: dir, CI: "1" }, encoding: "utf8" });
        return ran.status === 0 ? [] : [`${member || "."} ${name}: exit ${ran.status}: ${ran.stderr.trim()}`];
      });
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("the install scripts run in the Vercel upload alone (GitLab#4334)", () => {
  it("holds for this checkout", () => {
    expect((JSON.parse(read("package.json")) as { scripts: Record<string, string> }).scripts.prepare, "no install script left to run").toBeDefined();
    expect(installScriptFailures(ROOT, read(".vercelignore"))).toEqual([]);
  });

  it("names a script that reaches a file the upload leaves out", () => {
    const root = mkdtempSync(join(tmpdir(), "upload-scripts-src-"));
    mkdirSync(join(root, "tools"));
    writeFileSync(join(root, "tools/x.sh"), "exit 0\n");
    writeFileSync(join(root, "package.json"), JSON.stringify({ scripts: { prepare: "sh tools/x.sh" } }));
    expect(installScriptFailures(root, IGNORE)).toEqual([expect.stringContaining(". prepare: exit ")]);
    rmSync(root, { recursive: true, force: true });
  });
});
