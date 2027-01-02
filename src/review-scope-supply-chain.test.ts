import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT, read, diffOf, noSource, linkedIn, treeFixture, renameOf } from "./cli/review-scope-test-support.js";
import { isFocusedLocalVerificationPath } from "./local-verify.js";
import { parseUnifiedDiff, reviewAnswer, securityScope, type FileDiff, type TreeReader } from "./review-scope.js";

// GitLab #3781: an exhaustive part of review-scope.test.ts.
const { fsReader, tierOf } = treeFixture(spawnSync("git", ["ls-files", "-s", "-z"], { cwd: ROOT, encoding: "utf8" }).stdout);

const scope = (diff: string, policy: ReadonlySet<string> = new Set(), source: (file: FileDiff) => string | undefined = noSource) =>
  securityScope(parseUnifiedDiff(diff), policy, source);

// GitLab #2717 (operator ruling 2026-12-09): a pnpm-lock.yaml line that points a dependency at a local or other
// non-registry source is High; a registry version change stays ordinary. MEASURED on the issue: package.json untouched,
// one importer line changed to `version: link:vendor/tsx`, and `CI=true pnpm install --frozen-lockfile` linked the MR's
// vendor/tsx, which tools/harvey-tsx ran. Each row edits a small lockfile of the shapes pnpm 11 writes, and every row's
// body is its own: a High row is a form the rule must not read as a registry resolution, a Medium row one it must.
describe("a pnpm lockfile entry that is not a registry resolution (GitLab #2717)", () => {
  const SECURITY = ["defect", "security", "acceptance"];
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = []): TreeReader => ({
    read: (path) => (path in files ? files[path] : fsReader.read(path)),
    list: fsReader.list,
    linked: (path) => linkedIn(new Set(links))(path) || fsReader.linked(path),
  });
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const LOCKFILE_REASON = /^a pnpm lockfile change not shown to resolve every dependency it adds or changes from the registry by name and exact version \(/;
  const GIT = "5".repeat(40);
  const LOCK = [
    "lockfileVersion: '9.0'",
    "",
    "settings:",
    "  autoInstallPeers: true",
    "  excludeLinksFromLockfile: false",
    "",
    "importers:",
    "",
    "  .:",
    "    devDependencies:",
    "      '@harvieux/verify-guard':",
    "        specifier: git+https://example.invalid/verify-guard.git#v1.0.1",
    `        version: git+https://example.invalid/verify-guard.git#${GIT}`,
    "      next-auth-v4:",
    "        specifier: npm:next-auth@4.24.15",
    "        version: next-auth@4.24.15(react@19.3.1)",
    "      tsx:",
    "        specifier: ^4.20.0",
    "        version: 4.23.15",
    "",
    "  site:",
    "    dependencies:",
    "      zz-local:",
    "        specifier: link:../vendor/zz-local",
    "        version: link:../vendor/zz-local",
    "",
    "packages:",
    "",
    `  '@harvieux/verify-guard@git+https://example.invalid/verify-guard.git#${GIT}':`,
    `    resolution: {commit: ${GIT}, repo: https://example.invalid/verify-guard.git, type: git}`,
    "    version: 1.0.1",
    "",
    "  '@isaacs/cliui@8.0.2':",
    "    resolution: {integrity: sha512-CCCC}",
    "    engines: {node: '>=12'}",
    "",
    "  esbuild@0.25.0:",
    "    resolution: {integrity: sha512-EEEE}",
    "    engines: {node: '>=18'}",
    "    hasBin: true",
    "",
    "  next-auth@4.24.15:",
    "    resolution: {integrity: sha512-NNNN}",
    "    peerDependencies:",
    "      react: ^17 || ^18 || ^19",
    "",
    "  react@19.3.1:",
    "    resolution: {integrity: sha512-RRRR}",
    "",
    "  string-width@4.2.3:",
    "    resolution: {integrity: sha512-SSSS}",
    "",
    "  tsx@4.23.15:",
    "    resolution: {integrity: sha512-TTTT}",
    "    engines: {node: '>=18.0.0'}",
    "    hasBin: true",
    "",
    "snapshots:",
    "",
    `  '@harvieux/verify-guard@git+https://example.invalid/verify-guard.git#${GIT}': {}`,
    "",
    "  '@isaacs/cliui@8.0.2':",
    "    dependencies:",
    "      string-width-cjs: string-width@4.2.3",
    "",
    "  esbuild@0.25.0:",
    "    optional: true",
    "",
    "  next-auth@4.24.15(react@19.3.1):",
    "    dependencies:",
    "      react: 19.3.1",
    "",
    "  react@19.3.1: {}",
    "",
    "  string-width@4.2.3: {}",
    "",
    "  tsx@4.23.15:",
    "    dependencies:",
    "      esbuild: 0.25.0",
    "    transitivePeerDependencies:",
    "      - supports-color",
    "",
  ].join("\n");
  type Edit = readonly [string, string];
  /** LOCK with each edit applied; an edit whose text LOCK does not hold throws, so no row is vacuous. */
  const lockWith = (...edits: readonly Edit[]): string => edits.reduce((text, [from, to]) => {
    if (!text.includes(from)) throw new Error(`the lockfile fixture holds no ${JSON.stringify(from)}`);
    return text.split(from).join(to);
  }, LOCK);
  const IMPORTER_TSX = "        version: 4.23.15";
  const PACKAGE_TSX = "  tsx@4.23.15:\n    resolution: {integrity: sha512-TTTT}";
  const SNAPSHOT_TSX = "  tsx@4.23.15:\n    dependencies:";
  // What Renovate's bump of tsx writes: the importer's version, a new package key with its integrity, a new snapshot key.
  const BUMP: readonly Edit[] = [[IMPORTER_TSX, "        version: 4.23.16"], [PACKAGE_TSX, "  tsx@4.23.16:\n    resolution: {integrity: sha512-UUUU}"], [SNAPSHOT_TSX, "  tsx@4.23.16:\n    dependencies:"]];
  const rated = (head: string, base: string = LOCK, path = "pnpm-lock.yaml") => answerOf(diffOf(path, "+x"), withFiles({ [path]: head }), withFiles({ [path]: base }));

  it("holds a fixture the rule reads as plain: the lockfile against itself changes nothing, and Renovate's bump of it is Medium", () => {
    expect(rated(LOCK)).toMatchObject({ tier: "medium", securityPass: false });
    expect(rated(lockWith(...BUMP))).toMatchObject({ tier: "medium", reviews: ["acceptance"], securityPass: false, paths: [{ path: "pnpm-lock.yaml", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
  });

  const HIGH = [
    // The importer section: the version pnpm installs for a dependency of the project.
    ["the issue's measured line: an importer version linked to a tracked directory", [[IMPORTER_TSX, "        version: link:vendor/tsx"]], '`importers["."].devDependencies.tsx`: {"specifier":"^4.20.0","version":"link:vendor/tsx"}'],
    ["an importer version copied from a directory, with its package entry", [[IMPORTER_TSX, "        version: file:vendor/tsx"], [PACKAGE_TSX, "  tsx@file:vendor/tsx:\n    resolution: {directory: vendor/tsx, type: directory}"]], '`importers["."].devDependencies.tsx`: {"specifier":"^4.20.0","version":"file:vendor/tsx"}'],
    ["an importer version from a git URL", [[IMPORTER_TSX, `        version: git+https://example.invalid/tsx.git#${"a".repeat(40)}`]], '`importers["."].devDependencies.tsx`'],
    ["an importer version from a tarball URL", [[IMPORTER_TSX, "        version: https://example.invalid/tsx/-/tsx-4.23.15.tgz"]], '"version":"https://example.invalid/tsx/-/tsx-4.23.15.tgz"'],
    ["an importer version that is a range, not one version", [[IMPORTER_TSX, "        version: ^4.23.15"]], '"version":"^4.23.15"'],
    ["an importer version whose peer suffix names a directory", [[IMPORTER_TSX, "        version: 4.23.15(zz@file:vendor/zz)"]], '"version":"4.23.15(zz@file:vendor/zz)"'],
    ["an importer version that installs another package under a plain specifier", [[IMPORTER_TSX, "        version: zz-tsx@4.23.15"]], '"version":"zz-tsx@4.23.15"'],
    ["an importer alias retargeted to another package", [["        version: next-auth@4.24.15(react@19.3.1)", "        version: zz-next-auth@4.24.15(react@19.3.1)"]], '`importers["."].devDependencies.next-auth-v4`'],
    ["an importer specifier and version both linked", [["        specifier: ^4.20.0\n        version: 4.23.15", "        specifier: link:vendor/tsx\n        version: link:vendor/tsx"]], '{"specifier":"link:vendor/tsx","version":"link:vendor/tsx"}'],
    ["an importer entry given a field beside its specifier and version", [[IMPORTER_TSX, `${IMPORTER_TSX}\n        injected: true`]], '"injected":true'],
    ["a new importer whose dependency is linked", [["  site:\n", "  tools/zz:\n    dependencies:\n      tsx:\n        specifier: link:../../vendor/tsx\n        version: link:../../vendor/tsx\n\n  site:\n"]], '`importers["tools/zz"].dependencies.tsx`'],
    ["an importer given another setting", [["  site:\n    dependencies:", "  site:\n    publishDirectory: dist\n    dependencies:"]], 'changes `importers["site"].publishDirectory`'],
    ["an importer section that is not one map", [["    dependencies:\n      zz-local:\n        specifier: link:../vendor/zz-local\n        version: link:../vendor/zz-local", "    dependencies: [zz-local]"]], '`importers["site"].dependencies` is not one map'],
    // The packages section: where each package is fetched from.
    ["a package resolution given a tarball beside its integrity", [["{integrity: sha512-TTTT}", "{integrity: sha512-TTTT, tarball: https://example.invalid/tsx-4.23.15.tgz}"]], "`packages.tsx@4.23.15`"],
    ["a package resolution made a tracked directory", [["{integrity: sha512-TTTT}", "{directory: vendor/tsx, type: directory}"]], '`packages.tsx@4.23.15`: {"resolution":{"directory":"vendor/tsx","type":"directory"},"baseResolution":{"integrity":"sha512-TTTT"}}'],
    ["a package resolution made a git repository", [["{integrity: sha512-TTTT}", `{commit: ${"b".repeat(40)}, repo: https://example.invalid/tsx.git, type: git}`]], "`packages.tsx@4.23.15`"],
    ["a package's integrity changed for a version the base already resolved", [["sha512-TTTT", "sha512-ZZZZ"]], '"resolution":{"integrity":"sha512-ZZZZ"},"baseResolution":{"integrity":"sha512-TTTT"}'],
    ["a package entry given a field that is not its own manifest's", [[PACKAGE_TSX, `${PACKAGE_TSX}\n    version: 4.23.15`]], "`packages.tsx@4.23.15`"],
    ["a new package keyed by a directory", [["  react@19.3.1:\n", "  zz@file:vendor/zz:\n    resolution: {directory: vendor/zz, type: directory}\n\n  react@19.3.1:\n"]], "`packages.zz@file:vendor/zz`"],
    // The snapshots section: what each installed package's own dependencies resolve to.
    ["a snapshot dependency linked to a tracked directory", [["      esbuild: 0.25.0", "      esbuild: link:../vendor/esbuild"]], '`snapshots.tsx@4.23.15`: {"dependencies":{"esbuild":"link:../vendor/esbuild"}'],
    ["a snapshot dependency copied from a directory", [["      esbuild: 0.25.0", "      esbuild: file:vendor/esbuild"]], '"esbuild":"file:vendor/esbuild"'],
    ["a snapshot dependency given a new alias", [["      esbuild: 0.25.0", "      esbuild: zz-esbuild@0.25.0"]], '"esbuild":"zz-esbuild@0.25.0"'],
    ["a snapshot alias retargeted", [["      string-width-cjs: string-width@4.2.3", "      string-width-cjs: zz-width@4.2.3"]], "`snapshots.@isaacs/cliui@8.0.2`"],
    ["a snapshot keyed with a patch hash", [[SNAPSHOT_TSX, "  tsx@4.23.15(patch_hash=abc123):\n    dependencies:"]], "`snapshots.tsx@4.23.15(patch_hash=abc123)`"],
    ["a snapshot given a field the rule does not read", [["    optional: true", "    optional: true\n    patched: true"]], "`snapshots.esbuild@0.25.0`"],
    // Outside the three sections: settings pnpm applies to every install.
    ["an override added", [["settings:", "overrides:\n  tsx: link:vendor/tsx\n\nsettings:"]], "changes `overrides`"],
    ["a setting changed", [["excludeLinksFromLockfile: false", "excludeLinksFromLockfile: true"]], "changes `settings`"],
    ["a patched dependency added", [["settings:", "patchedDependencies:\n  tsx:\n    hash: abc123\n    path: patches/tsx.patch\n\nsettings:"]], "changes `patchedDependencies`"],
    ["the lockfile version changed", [["lockfileVersion: '9.0'", "lockfileVersion: '6.0'"]], 'lockfile version "9.0" at the base and "6.0" at the head, where the rule reads only "9.0"'],
    // YAML that pnpm's own reader (js-yaml) may read otherwise, refused whatever it holds.
    ["an anchor and an alias", [["    resolution: {integrity: sha512-EEEE}", "    resolution: &r {integrity: sha512-EEEE}"], ["  react@19.3.1:\n    resolution: {integrity: sha512-RRRR}", "  react@19.3.1:\n    resolution: *r"]], "at the head it uses an anchor, which pnpm's YAML reader may read otherwise"],
    ["a merge key", [[PACKAGE_TSX, `  tsx@4.23.15:\n    <<: {resolution: {tarball: https://example.invalid/tsx.tgz}}\n    resolution: {integrity: sha512-TTTT}`]], "at the head it uses a merge key"],
    ["an explicit tag", [[IMPORTER_TSX, "        version: !!str 4.23.16"]], "at the head it uses an explicit tag"],
    ["a repeated key whose last copy is a link", [[IMPORTER_TSX, `${IMPORTER_TSX}\n        version: link:vendor/tsx`]], "at the head it does not parse as plain YAML (DUPLICATE_KEY)"],
    ["a second YAML document", [["      - supports-color\n", "      - supports-color\n---\nimporters: {}\n"]], "at the head it is not one YAML document"],
    ["a YAML version directive", [["lockfileVersion: '9.0'", "%YAML 1.1\n---\nlockfileVersion: '9.0'"]], "at the head it names a YAML version"],
    ["a `__proto__` key", [["      esbuild: 0.25.0", "      esbuild: 0.25.0\n      __proto__: link:../vendor/zz"]], "at the head it uses a `__proto__` key"],
    ["a key that is not a string", [["  react@19.3.1: {}", "  react@19.3.1: {}\n\n  ? [zz]\n  : {}"]], "at the head it uses a key that is not a string"],
    // Quoting and flow style change the text, not the value pnpm reads.
    ["a link written with a double-quoted escape", [[IMPORTER_TSX, '        version: "l\\x69nk:vendor/tsx"']], '"version":"link:vendor/tsx"'],
    ["a link in single quotes", [[IMPORTER_TSX, "        version: 'link:vendor/tsx'"]], '"version":"link:vendor/tsx"'],
    ["a link in a flow-style importer entry", [["      tsx:\n        specifier: ^4.20.0\n        version: 4.23.15", "      tsx: {specifier: ^4.20.0, version: 'link:vendor/tsx'}"]], '"version":"link:vendor/tsx"'],
  ] as const;

  const MEDIUM = [
    ["Renovate's bump in flow style, quoted", [["      tsx:\n        specifier: ^4.20.0\n        version: 4.23.15", "      tsx: {specifier: '^4.20.0', version: '4.23.16'}"], ...BUMP.slice(1)]],
    ["a bump inside an existing alias", [["        specifier: npm:next-auth@4.24.15\n        version: next-auth@4.24.15(react@19.3.1)", "        specifier: npm:next-auth@4.24.16\n        version: next-auth@4.24.16(react@19.3.1)"], ["  next-auth@4.24.15:\n    resolution: {integrity: sha512-NNNN}", "  next-auth@4.24.16:\n    resolution: {integrity: sha512-MMMM}"], ["  next-auth@4.24.15(react@19.3.1):", "  next-auth@4.24.16(react@19.3.1):"]]],
    ["a bump inside a transitive alias the base already resolves", [["      string-width-cjs: string-width@4.2.3", "      string-width-cjs: string-width@4.2.4"], ["  string-width@4.2.3:\n    resolution: {integrity: sha512-SSSS}", "  string-width@4.2.4:\n    resolution: {integrity: sha512-WWWW}"], ["  string-width@4.2.3: {}", "  string-width@4.2.4: {}"]]],
    ["a registry dependency added", [["      tsx:\n", "      yaml:\n        specifier: ^2.9.0\n        version: 2.9.1\n      tsx:\n"], ["  react@19.3.1:\n", "  yaml@2.9.1:\n    resolution: {integrity: sha512-YYYY}\n    engines: {node: '>= 14.6'}\n    hasBin: true\n\n  react@19.3.1:\n"], ["  react@19.3.1: {}", "  react@19.3.1: {}\n\n  yaml@2.9.1: {}"]]],
    ["a dependency removed", [["      tsx:\n        specifier: ^4.20.0\n        version: 4.23.15\n", ""], [`${PACKAGE_TSX}\n    engines: {node: '>=18.0.0'}\n    hasBin: true\n\n`, ""]]],
    ["a package's own metadata changed", [["  esbuild@0.25.0:\n    resolution: {integrity: sha512-EEEE}", "  esbuild@0.25.0:\n    resolution: {integrity: sha512-EEEE}\n    deprecated: use a newer esbuild"]]],
    ["a snapshot given a peer-suffixed registry variant", [["  next-auth@4.24.15(react@19.3.1):", "  next-auth@4.24.15(react@19.3.1)(zz-peer@1.0.0(react@19.3.1)):"]]],
  ] as const;

  // Every row of both tables is one lockfile of ONE diff (zz-<n>/pnpm-lock.yaml, each with LOCK as its base), so the rows
  // share a run, as an MR's several lockfiles do, and the tables cost one answer, not one per row.
  const TABLE = [...HIGH, ...MEDIUM].map(([label, edits], i) => ({ label, path: `zz-${i}/pnpm-lock.yaml`, head: lockWith(...edits) }));
  let shared: ReturnType<typeof answerOf> | undefined;
  const sharedRun = (): ReturnType<typeof answerOf> => (shared ??= answerOf(TABLE.map(({ path }) => diffOf(path, "+x")).join(""), withFiles(Object.fromEntries(TABLE.map(({ path, head }) => [path, head]))), withFiles(Object.fromEntries(TABLE.map(({ path }) => [path, LOCK])))));
  const rowOf = (label: string) => {
    const { path } = TABLE.find((row) => row.label === label)!;
    const result = sharedRun();
    return { path, row: result.paths.find((p) => p.path === path), match: result.matches.find((m) => m.path === path) };
  };

  it("answers the tables' one run High with the security pass, once per lockfile", () => {
    expect(sharedRun()).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, operatorSignoff: "not-required" });
    expect(sharedRun().paths.map((p) => p.path)).toEqual(TABLE.map((row) => row.path));
  });

  it.each(HIGH)("rates a pnpm-lock.yaml change, %s, High with the security pass", (label, _edits, detail) => {
    const { path, row, match } = rowOf(label);
    expect(row).toEqual({ path, tier: "high", reason: expect.stringMatching(/^security pass: a pnpm lockfile change/) });
    expect(match).toEqual({ path, reason: expect.stringMatching(LOCKFILE_REASON) });
    expect(match!.reason).toContain(detail);
  });

  it.each(MEDIUM)("keeps a pnpm-lock.yaml change that resolves only from the registry, %s, at Medium", (label) => {
    const { path, row, match } = rowOf(label);
    expect(row).toEqual({ path, tier: "medium", reason: "no Low or High rule matched (the default)" });
    expect(match).toBeUndefined();
  });

  // The tree's own lockfile, which holds a git dependency and workspace importers: the issue's one-line edit is High, and
  // an importer version moved to the exact version the tree resolves is Medium.
  it("reads the tree's own pnpm-lock.yaml: the issue's link line High, an exact registry version Medium", () => {
    const tree = read("pnpm-lock.yaml");
    const tsx = /(\n {6}tsx:\n {8}specifier: [^\n]+\n {8}version: )([^\n]+)\n/;
    expect(tree).toMatch(tsx);
    const linked = tree.replace(tsx, "$1link:vendor/tsx\n");
    expect(answerOf(diffOf("pnpm-lock.yaml", "+        version: link:vendor/tsx"), withFiles({ "pnpm-lock.yaml": linked }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: "pnpm-lock.yaml", reason: expect.stringContaining('`importers["."].devDependencies.tsx`') }] });
    const older = tree.replace(tsx, "$14.0.0\n");
    expect(answerOf(diffOf("pnpm-lock.yaml", "+x"), fsReader, withFiles({ "pnpm-lock.yaml": older }))).toMatchObject({ tier: "medium", securityPass: false });
  });

  // Several lockfiles in one run, in both orders, two of them with the same head text and different bases: each is
  // compared with its own base, so no verdict or parsed lockfile carries from one file to another.
  it.each([
    ["the root first", (parts: string[]) => parts],
    ["the root last", (parts: string[]) => [...parts].reverse()],
  ])("keeps each lockfile's own answer when several share one diff, %s", (_label, order) => {
    const bumped = lockWith(...BUMP);
    const head = withFiles({ "pnpm-lock.yaml": bumped, "epic-builder-web/pnpm-lock.yaml": bumped, "site/pnpm-lock.yaml": lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]) });
    const base = withFiles({ "pnpm-lock.yaml": LOCK, "epic-builder-web/pnpm-lock.yaml": bumped.replace("sha512-UUUU", "sha512-VVVV"), "site/pnpm-lock.yaml": LOCK });
    const diff = order([diffOf("pnpm-lock.yaml", "+x"), diffOf("epic-builder-web/pnpm-lock.yaml", "+x"), diffOf("site/pnpm-lock.yaml", "+x")]).join("");
    const result = answerOf(diff, head, base);
    expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual({ "pnpm-lock.yaml": "medium", "epic-builder-web/pnpm-lock.yaml": "high", "site/pnpm-lock.yaml": "high" });
    expect(result.matches.map((m) => m.path).sort()).toEqual(["epic-builder-web/pnpm-lock.yaml", "site/pnpm-lock.yaml"]);
  });

  // Fail closed: a lockfile whose base and head do not compare entry by entry.
  it.each([
    ["deleted", [`diff --git a/pnpm-lock.yaml b/pnpm-lock.yaml`, "deleted file mode 100644", "--- a/pnpm-lock.yaml", "+++ /dev/null", "@@ -1 +0,0 @@", "-x", ""].join("\n"), withFiles({ "pnpm-lock.yaml": undefined }), withFiles({ "pnpm-lock.yaml": LOCK }), "deleted"],
    ["added", diffOf("tools/zz/pnpm-lock.yaml", "+x"), withFiles({ "tools/zz/pnpm-lock.yaml": LOCK }), fsReader, "added"],
    ["renamed", renameOf("pnpm-lock.yaml", "tools/pnpm-lock.yaml"), withFiles({ "pnpm-lock.yaml": undefined, "tools/pnpm-lock.yaml": LOCK }), withFiles({ "pnpm-lock.yaml": LOCK }), "renamed from `pnpm-lock.yaml`"],
    ["a symbolic link at the head", diffOf("pnpm-lock.yaml", "+x"), withFiles({ "pnpm-lock.yaml": LOCK }, ["pnpm-lock.yaml"]), withFiles({ "pnpm-lock.yaml": LOCK }), "a symbolic link, or under one, at the base or the head"],
    ["unparseable at the base", diffOf("pnpm-lock.yaml", "+x"), withFiles({ "pnpm-lock.yaml": LOCK }), withFiles({ "pnpm-lock.yaml": "importers: [\n" }), "at the base it does not parse as plain YAML"],
    ["of lockfile version 6.0 on both sides", diffOf("pnpm-lock.yaml", "+x"), withFiles({ "pnpm-lock.yaml": "lockfileVersion: '6.0'\n\npackages:\n\n  /tsx@4.23.16:\n    resolution: {integrity: sha512-UUUU}\n" }), withFiles({ "pnpm-lock.yaml": "lockfileVersion: '6.0'\n\npackages:\n\n  /tsx@4.23.15:\n    resolution: {integrity: sha512-TTTT}\n" }), 'lockfile version "6.0" at the base and "6.0" at the head'],
  ] as const)("rates a pnpm-lock.yaml that is %s High with the security pass", (_label, diff, head, base, detail) => {
    const result = answerOf(diff, head, base);
    expect(result).toMatchObject({ tier: "high", securityPass: true });
    expect(result.matches[0]).toEqual({ path: expect.stringMatching(/pnpm-lock\.yaml$/), reason: expect.stringMatching(LOCKFILE_REASON) });
    expect(result.matches[0]!.reason).toContain(detail);
  });

  it.each([
    ["site/pnpm-lock.yaml", "site/pnpm-lock.yaml"],
    ["PNPM-Lock.yaml, a letter-case variant", "PNPM-Lock.yaml"],
  ])("reads %s as a lockfile", (_label, path) => {
    expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, path)).toMatchObject({ tier: "high", matches: [{ path, reason: expect.stringMatching(LOCKFILE_REASON) }] });
  });

  it.each(["targets/calibration/fixtures/zz/pnpm-lock.yaml", "src/__fixtures__/zz/pnpm-lock.yaml", "src/zz-pnpm-lock.yaml"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, path).tier).toBe("medium");
  });

  // GitLab #2717's design note: an .npmrc `registry=` line sends every integrity-only resolution to another registry.
  it.each([".npmrc", "site/.npmrc", ".NPMRC"])("rates any change to %s High with the security pass", (path) => {
    const diff = diffOf(path, "+registry=https://example.invalid/");
    expect(tierOf(diff)).toMatchObject({ tier: "high", reviews: SECURITY, paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: an \.npmrc: its `registry` and scoped registry settings decide where `pnpm install` fetches/) }] });
    expect(scope(diff)).toEqual([{ path, reason: expect.stringMatching(/^an \.npmrc: /) }]);
  });

  // 44-A1-1: targets/calibration/.npmrc now sits in a folder above an in-place install, rated in the GitLab #2757 rows below.
  it.each(["targets/calibration/fixtures/zz/.npmrc", "src/__fixtures__/zz/.npmrc", "docs-zz/.npmrc.txt"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(tierOf(diffOf(path, "+registry=https://example.invalid/")).tier).toBe("medium");
  });

  // GitLab #2757: a directory under targets/ or the test fixtures that Harvey's own tooling installs from
  // (src/cli/fixture-drift.ts and src/journey-run.runners.test.ts run `npm ci` there) is rated by the same rules as the
  // root, and every other fixture's lockfile stays as it was. The security review of GitHub PR 16 MEASURED `npm ci` running
  // the install script of a tarball such a lockfile pointed to.
  describe("a lockfile Harvey's own tooling installs from, under targets/ or a test fixture (GitLab #2757)", () => {
    const JOURNEY = "src/__fixtures__/journey-run";
    const INSTALLED_BY = /Harvey's own tooling installs from `(?:src\/__fixtures__\/journey-run\/\*|targets\/calibration\/test-quality|targets\/sample-app)`: `npm ci(?: --ignore-scripts)?` in /;
    const NPM_REASON = /^an npm lockfile change not shown to resolve every package it adds or changes from the public registry by name and exact version \(/;
    const tarball = (name: string, version: string): string => `https://registry.npmjs.org/${name}/-/${name.slice(name.lastIndexOf("/") + 1)}-${version}.tgz`;
    type NpmLock = { name: string; version: string; lockfileVersion: unknown; requires: boolean; packages: Record<string, Record<string, unknown>> } & Record<string, unknown>;
    const NPM_LOCK: NpmLock = {
      name: "zz-fixture",
      version: "1.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": { name: "zz-fixture", version: "1.0.0", devDependencies: { cypress: "16.2.0", "string-width-cjs": "npm:string-width@^4.2.3" } },
        "node_modules/cypress": { version: "16.2.0", resolved: tarball("cypress", "16.2.0"), integrity: "sha512-CCCC", dev: true, hasInstallScript: true, license: "MIT", dependencies: { "@cypress/request": "^3.0.0" }, bin: { cypress: "bin/cypress" }, engines: { node: ">=20" } },
        "node_modules/@cypress/request": { version: "3.0.1", resolved: tarball("@cypress/request", "3.0.1"), integrity: "sha512-RRRR", dev: true, license: "Apache-2.0" },
        "node_modules/string-width-cjs": { name: "string-width", version: "4.2.3", resolved: tarball("string-width", "4.2.3"), integrity: "sha512-SSSS", dev: true },
      },
    };
    /** NPM_LOCK, copied and edited, as npm writes it; an edit that names an entry NPM_LOCK lacks throws, so no row is vacuous. */
    const npmLockWith = (edit: (lock: NpmLock) => void): string => {
      const lock = structuredClone(NPM_LOCK);
      edit(lock);
      return `${JSON.stringify(lock, null, 2)}\n`;
    };
    const entry = (lock: NpmLock, key: string): Record<string, unknown> => {
      const found = lock.packages[key];
      if (!found) throw new Error(`the npm lockfile fixture holds no ${key}`);
      return found;
    };
    const BASE = npmLockWith(() => undefined);
    const bump = (lock: NpmLock) => {
      Object.assign(entry(lock, "node_modules/cypress"), { version: "16.2.1", resolved: tarball("cypress", "16.2.1"), integrity: "sha512-DDDD" });
      entry(lock, "").devDependencies = { cypress: "16.2.1", "string-width-cjs": "npm:string-width@^4.2.3" };
    };

    const HIGH_NPM = [
      ["the issue's measured case: a package fetched from a tarball on another host", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"), '"resolved":"https://example.invalid/cypress-16.2.0.tgz"'],
      ["a package linked to a tracked directory", (lock: NpmLock) => void (lock.packages["node_modules/cypress"] = { resolved: "vendor/cypress", link: true }), '"link":true'],
      ["a package fetched from a git repository", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").resolved = `git+ssh://git@example.invalid/cypress.git#${"a".repeat(40)}`), '"resolved":"git+ssh://'],
      ["a version whose tarball URL names another version", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").version = "16.2.1"), '"version":"16.2.1","resolved":"https://registry.npmjs.org/cypress/-/cypress-16.2.0.tgz"'],
      ["a version that is a range, not one version", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/cypress"), { version: "^16.2.0", resolved: tarball("cypress", "^16.2.0") }), '"version":"^16.2.0"'],
      ["a new alias on a package", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/cypress"), { name: "zz-cypress", resolved: tarball("zz-cypress", "16.2.0") }), '"name":"zz-cypress"'],
      ["an alias retargeted to another package", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/string-width-cjs"), { name: "zz-width", resolved: tarball("zz-width", "4.2.3") }), '`packages["node_modules/string-width-cjs"]`'],
      ["a changed integrity for a version the base already resolved", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").integrity = "sha512-ZZZZ"), '"integrity":"sha512-ZZZZ"'],
      ["a package with no integrity", (lock: NpmLock) => void delete entry(lock, "node_modules/cypress").integrity, '`packages["node_modules/cypress"]`'],
      ["a package entry given a field npm writes for no registry package", (lock: NpmLock) => void (entry(lock, "node_modules/@cypress/request").inBundle = true), '"inBundle":true'],
      ["a new package keyed by a workspace folder", (lock: NpmLock) => void (lock.packages["packages/zz"] = { version: "1.0.0", resolved: tarball("zz", "1.0.0"), integrity: "sha512-ZZZZ" }), '`packages["packages/zz"]`'],
      ["a package's own dependency set to a git URL", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").dependencies = { "@cypress/request": "github:example/request" }), '`packages["node_modules/cypress"]`'],
      ["a root dependency copied from a directory", (lock: NpmLock) => void (entry(lock, "").devDependencies = { cypress: "file:vendor/cypress" }), '`packages[""]`'],
      ["a root entry given workspaces", (lock: NpmLock) => void (entry(lock, "").workspaces = ["packages/*"]), '`packages[""]`'],
      ["npm 6's dependencies section added", (lock: NpmLock) => void (lock.dependencies = { cypress: { version: "file:vendor/cypress" } }), "changes `dependencies`"],
      ["the lockfile version changed", (lock: NpmLock) => void (lock.lockfileVersion = 2), "lockfile version 3 at the base and 2 at the head, where the rule reads only 3"],
      ["a packages section that is not one object", (lock: NpmLock) => void ((lock as Record<string, unknown>).packages = []), "`packages` is not one object at the base or the head"],
      // 44-S1-1: `npm ci` runs every package's install script, so a package the base never resolved, or a script newly
      // declared, is code the diff does not show.
      ["a registry package whose name the base resolves nowhere", (lock: NpmLock) => void (lock.packages["node_modules/yaml"] = { version: "2.9.1", resolved: tarball("yaml", "2.9.1"), integrity: "sha512-YYYY", dev: true, bin: { yaml: "bin.mjs" }, engines: { node: ">= 14.6" } }), "a package the base lockfile resolves nowhere, `yaml`"],
      ["the review's case: a fresh registry package with an install script, beside its manifest line", (lock: NpmLock) => {
        lock.packages["node_modules/zz-fresh"] = { version: "1.0.0", resolved: tarball("zz-fresh", "1.0.0"), integrity: "sha512-FFFF", dev: true, hasInstallScript: true };
        entry(lock, "").devDependencies = { cypress: "16.2.0", "string-width-cjs": "npm:string-width@^4.2.3", "zz-fresh": "1.0.0" };
      }, "a package the base lockfile resolves nowhere, `zz-fresh`"],
      ["a new transitive package nested under another", (lock: NpmLock) => void (lock.packages["node_modules/cypress/node_modules/zz-deep"] = { version: "1.0.0", resolved: tarball("zz-deep", "1.0.0"), integrity: "sha512-GGGG", dev: true }), "a package the base lockfile resolves nowhere, `zz-deep`"],
      ["a new name that differs from a resolved one only by letter case", (lock: NpmLock) => void (lock.packages["node_modules/Cypress"] = { version: "16.2.0", resolved: tarball("Cypress", "16.2.0"), integrity: "sha512-HHHH", dev: true }), "a package the base lockfile resolves nowhere, `Cypress`"],
      ["a new name that differs from a resolved one only by scope", (lock: NpmLock) => void (lock.packages["node_modules/@zz/request"] = { version: "3.0.1", resolved: tarball("@zz/request", "3.0.1"), integrity: "sha512-IIII", dev: true }), "a package the base lockfile resolves nowhere, `@zz/request`"],
      ["a bump of a resolved package that newly declares an install script", (lock: NpmLock) => void Object.assign(entry(lock, "node_modules/@cypress/request"), { version: "3.0.2", resolved: tarball("@cypress/request", "3.0.2"), integrity: "sha512-JJJJ", hasInstallScript: true }), "`@cypress/request` newly declares an install script (`hasInstallScript`)"],
      ["a resolved package's install script declared at its own version", (lock: NpmLock) => void (entry(lock, "node_modules/@cypress/request").hasInstallScript = true), "`@cypress/request` newly declares an install script"],
    ] as const;
    const MEDIUM_NPM = [
      ["a registry bump", bump],
      ["a package removed", (lock: NpmLock) => void delete lock.packages["node_modules/@cypress/request"]],
      ["a bump that removes a package", (lock: NpmLock) => {
        bump(lock);
        delete lock.packages["node_modules/@cypress/request"];
      }],
      ["a resolved package moved to another key path under its own name", (lock: NpmLock) => {
        lock.packages["node_modules/cypress/node_modules/@cypress/request"] = entry(lock, "node_modules/@cypress/request");
        delete lock.packages["node_modules/@cypress/request"];
      }],
      ["a bump of a package that already declares an install script", (lock: NpmLock) => {
        bump(lock);
        if (entry(lock, "node_modules/cypress").hasInstallScript !== true) throw new Error("the fixture's cypress entry no longer declares an install script");
      }],
      ["a bump inside an existing alias", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/string-width-cjs"), { version: "4.2.4", resolved: tarball("string-width", "4.2.4"), integrity: "sha512-WWWW" })],
      ["the root's own name and version", (lock: NpmLock) => Object.assign(lock, { name: "zz-renamed", version: "1.0.1" })],
    ] as const;

    // Every row is one installed lockfile of ONE diff, each with BASE as its base, so the rows share a run.
    const NPM_TABLE = [...HIGH_NPM, ...MEDIUM_NPM].map(([label, edit], i) => ({ label, path: `${JOURNEY}/zz-${i}/package-lock.json`, head: npmLockWith(edit) }));
    let npmShared: ReturnType<typeof answerOf> | undefined;
    const npmRun = (): ReturnType<typeof answerOf> => (npmShared ??= answerOf(NPM_TABLE.map(({ path }) => diffOf(path, "+x")).join(""), withFiles(Object.fromEntries(NPM_TABLE.map(({ path, head }) => [path, head]))), withFiles(Object.fromEntries(NPM_TABLE.map(({ path }) => [path, BASE])))));
    const npmRow = (label: string) => {
      const { path } = NPM_TABLE.find((row) => row.label === label)!;
      return { path, row: npmRun().paths.find((p) => p.path === path), match: npmRun().matches.find((m) => m.path === path) };
    };

    it("holds an npm fixture the rule reads as plain: the lockfile against itself and a registry bump of it are Medium", () => {
      const path = `${JOURNEY}/zz/package-lock.json`;
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: BASE }), withFiles({ [path]: BASE }))).toMatchObject({ tier: "medium", securityPass: false });
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: npmLockWith(bump) }), withFiles({ [path]: BASE }))).toMatchObject({ tier: "medium", securityPass: false, paths: [{ path, tier: "medium", reason: "no Low or High rule matched (the default)" }] });
    });

    it.each(HIGH_NPM)("rates an installed package-lock.json change, %s, High with the security pass", (label, _edit, detail) => {
      const { path, row, match } = npmRow(label);
      expect(row).toEqual({ path, tier: "high", reason: expect.stringMatching(/^security pass: an npm lockfile change/) });
      expect(match).toEqual({ path, reason: expect.stringMatching(NPM_REASON) });
      expect(match!.reason).toContain(detail);
      expect(match!.reason).toMatch(INSTALLED_BY);
    });

    it.each(MEDIUM_NPM)("keeps an installed package-lock.json change that resolves only from the registry, %s, at Medium", (label) => {
      const { path, row, match } = npmRow(label);
      expect(row).toEqual({ path, tier: "medium", reason: "no Low or High rule matched (the default)" });
      expect(match).toBeUndefined();
    });

    // The tree's own installed lockfiles, each read against a base that resolved every one of its packages under another
    // key path (a nested folder no entry of the head uses), so every entry is read as added under a name the base holds:
    // the reader accepts every entry npm wrote there (an alias the base already resolves is kept at its key), and one
    // entry moved to another host is High.
    it.each([`${JOURNEY}/cypress/package-lock.json`, `${JOURNEY}/webdriverio/package-lock.json`, "targets/calibration/test-quality/package-lock.json", "targets/sample-app/package-lock.json"])("reads the tree's own %s: every entry a registry resolution, one moved to another host High", (path) => {
      const tree = JSON.parse(read(path)) as NpmLock;
      const elsewhere: NpmLock = { ...tree, packages: Object.fromEntries(Object.entries(tree.packages).map(([key, value]) => (key === "" || value.name !== undefined ? [key, value] : [`node_modules/zz-moved/${key}`, value]))) };
      expect(Object.keys(elsewhere.packages).filter((key) => key.startsWith("node_modules/zz-moved/")).length).toBeGreaterThan(50);
      expect(answerOf(diffOf(path, "+x"), fsReader, withFiles({ [path]: JSON.stringify(elsewhere) }))).toMatchObject({ tier: "medium", securityPass: false });
      const key = Object.keys(tree.packages).find((k) => k !== "" && tree.packages[k]!.name === undefined)!;
      const moved = structuredClone(tree);
      moved.packages[key]!.resolved = "https://example.invalid/zz.tgz";
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: JSON.stringify(moved) }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path, reason: expect.stringContaining(`packages[${JSON.stringify(key)}]`) }] });
    });

    // The same edit to a fixture lockfile nothing installs keeps its rating; so does a lockfile directly in journey-run/,
    // which is no fixture's directory.
    it.each([
      "targets/calibration/fixtures/b30-lock-url-tarball/package-lock.json",
      "src/__fixtures__/zz/package-lock.json",
      `${JOURNEY}/package-lock.json`,
      `${JOURNEY}/zz/nested/package-lock.json`,
    ])("leaves %s, a lockfile nothing Harvey runs installs, at Medium", (path) => {
      const head = npmLockWith((lock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"));
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: head }), withFiles({ [path]: BASE })).tier).toBe("medium");
    });

    // Fail closed, as the root lockfile is: a lockfile whose base and head do not compare entry by entry.
    it.each([
      ["deleted", [`diff --git a/${JOURNEY}/zz/package-lock.json b/${JOURNEY}/zz/package-lock.json`, "deleted file mode 100644", `--- a/${JOURNEY}/zz/package-lock.json`, "+++ /dev/null", "@@ -1 +0,0 @@", "-x", ""].join("\n"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: undefined }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), "deleted"],
      ["added", diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: undefined }), "added"],
      ["renamed in from a fixture nothing installs", renameOf("src/__fixtures__/zz/package-lock.json", `${JOURNEY}/zz/package-lock.json`), withFiles({ "src/__fixtures__/zz/package-lock.json": undefined, [`${JOURNEY}/zz/package-lock.json`]: BASE }), withFiles({ "src/__fixtures__/zz/package-lock.json": BASE }), "renamed from `src/__fixtures__/zz/package-lock.json`"],
      ["renamed out to a fixture nothing installs", renameOf(`${JOURNEY}/zz/package-lock.json`, "src/__fixtures__/zz/package-lock.json"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: undefined, "src/__fixtures__/zz/package-lock.json": BASE }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), `renamed from \`${JOURNEY}/zz/package-lock.json\``],
      ["a symbolic link at the head", diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }, [`${JOURNEY}/zz/package-lock.json`]), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), "a symbolic link, or under one, at the base or the head"],
      ["a repeated key at the head", diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE.replace('"integrity": "sha512-CCCC",', '"integrity": "sha512-CCCC",\n      "resolved": "https://example.invalid/cypress.tgz",') }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), "does not parse as one JSON object with unique keys"],
    ] as const)("rates an installed package-lock.json that is %s High with the security pass", (_label, diff, head, base, detail) => {
      const result = answerOf(diff, head, base);
      expect(result).toMatchObject({ tier: "high", securityPass: true });
      const match = result.matches.find((m) => m.path.startsWith(JOURNEY));
      expect(match).toEqual({ path: expect.stringMatching(/package-lock\.json$/), reason: expect.stringMatching(NPM_REASON) });
      expect(match!.reason).toContain(detail);
    });

    // A spelling a case-insensitive checkout writes over the installed path, in the file name or a directory.
    it.each([
      `${JOURNEY}/zz/Package-Lock.json`,
      `${JOURNEY}/zz/package-lock.j\u017Fon`,
      "targets/Calibration/TEST-quality/package-lock.json",
      "src/__FIXTURES__/journey-run/zz/package-lock.json",
    ])("reads %s as an installed npm lockfile", (path) => {
      const head = npmLockWith((lock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"));
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: head }), withFiles({ [path]: BASE }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path, reason: expect.stringMatching(NPM_REASON) }] });
    });

    // The other inputs of an install there: pnpm's lockfile by #2717's rule, the manifest by #2674's, and each settings
    // file and lockfile no rule reads by shape High on any change.
    it("rates an installed pnpm-lock.yaml and package.json by the root's rules, and their ordinary changes at Medium", () => {
      const pnpm = `${JOURNEY}/zz/pnpm-lock.yaml`;
      expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, pnpm)).toMatchObject({ tier: "high", matches: [{ path: pnpm, reason: expect.stringMatching(LOCKFILE_REASON) }] });
      expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, pnpm).matches[0]!.reason).toMatch(INSTALLED_BY);
      expect(rated(lockWith(...BUMP), LOCK, pnpm).tier).toBe("medium");
      const manifest = "targets/calibration/test-quality/package.json";
      const base = read(manifest);
      const pkg = JSON.parse(base) as { scripts?: Record<string, string>; devDependencies: Record<string, string> };
      const scripted = JSON.stringify({ ...pkg, scripts: { ...pkg.scripts, preinstall: "node zz.js" } }, null, 2);
      expect(answerOf(diffOf(manifest, "+x"), withFiles({ [manifest]: scripted }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: manifest, reason: expect.stringContaining("changes `scripts`") }] });
      const bumped = JSON.stringify({ ...pkg, devDependencies: { ...pkg.devDependencies, vitest: "^3.2.1" } }, null, 2);
      expect(answerOf(diffOf(manifest, "+x"), withFiles({ [manifest]: bumped }))).toMatchObject({ tier: "medium", securityPass: false });
      expect(answerOf(diffOf("targets/calibration/fixtures/zz/package.json", "+x"), withFiles({ "targets/calibration/fixtures/zz/package.json": scripted }), withFiles({ "targets/calibration/fixtures/zz/package.json": base })).tier).toBe("medium");
    });

    // GitLab #2986: the sample app's lockfile and manifest are installed from too (tools/sample-app-proof.mjs and the
    // stand-up), though only ever in a copy, so the folders above it are rated as any folder is.
    it("rates the sample app's installed manifest, lockfile and settings files as the root's: a new lifecycle script, a tarball package and an .npmrc are High", () => {
      const manifest = "targets/sample-app/package.json";
      const pkg = JSON.parse(read(manifest)) as { scripts?: Record<string, string> };
      const scripted = JSON.stringify({ ...pkg, scripts: { ...pkg.scripts, postinstall: "node zz.js" } }, null, 2);
      expect(answerOf(diffOf(manifest, "+x"), withFiles({ [manifest]: scripted }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: manifest, reason: expect.stringContaining("changes `scripts`") }] });
      const lock = "targets/sample-app/package-lock.json";
      const tree = JSON.parse(read(lock)) as NpmLock;
      const key = Object.keys(tree.packages).find((k) => k !== "" && tree.packages[k]!.name === undefined)!;
      const moved = structuredClone(tree);
      moved.packages[key]!.resolved = "https://example.invalid/zz.tgz";
      expect(answerOf(diffOf(lock, "+x"), withFiles({ [lock]: JSON.stringify(moved) }))).toMatchObject({ tier: "high", securityPass: true });
      expect(tierOf(diffOf("targets/sample-app/.npmrc", "+registry=https://example.invalid/"))).toMatchObject({ tier: "high", reviews: SECURITY });
    });

    it.each([".npmrc", "yarn.lock", "bun.lockb", ".yarnrc.yml", "pnpm-workspace.yaml", ".pnpmfile.cjs"])("rates any change to %s in an installed directory High, and in a fixture nothing installs Medium", (name) => {
      const installed = `targets/calibration/test-quality/${name}`;
      expect(tierOf(diffOf(installed, "+registry=https://example.invalid/"))).toMatchObject({ tier: "high", reviews: SECURITY, paths: [{ path: installed, tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: a \`${name.replace(/\./g, "\\.")}\` in a directory an install reads it in`)) }] });
      expect(tierOf(diffOf(`targets/calibration/fixtures/zz/${name}`, "+registry=https://example.invalid/")).tier).toBe("medium");
    });

    // 44-A1-1: npm (11.17.0, @npmcli/config loadLocalPrefix) takes a parent folder as the install root once its package.json
    // lists the installed folder under `workspaces`, and then reads the parent's lockfile and .npmrc. So the folders above
    // targets/calibration/test-quality, which fixture-drift installs in place, are rated as it is; the journey fixtures are
    // copied out first, so the folders above them are not.
    const ANCESTOR = /`targets(?:\/calibration)?` is a folder above `targets\/calibration\/test-quality`, which Harvey's own tooling installs in place .*\(44-A1-1, GitLab #2757\)/;
    const PARENT_MANIFEST = "targets/calibration/package.json";
    const PARENT_LOCK = "targets/calibration/package-lock.json";
    const parentWith = (edit: (pkg: Record<string, unknown>) => void): string => {
      const pkg = JSON.parse(read(PARENT_MANIFEST)) as Record<string, unknown>;
      edit(pkg);
      return `${JSON.stringify(pkg, null, 2)}\n`;
    };

    it("rates the verifier's shape High: the parent lists the installed folder under workspaces and its lockfile gains a non-registry package with an install script", () => {
      const lock = JSON.parse(read(PARENT_LOCK)) as NpmLock;
      expect(lock.lockfileVersion).toBe(3);
      lock.packages["node_modules/zz-planted"] = { version: "1.0.0", resolved: "https://example.invalid/zz-planted-1.0.0.tgz", integrity: "sha512-PPPP", hasInstallScript: true };
      const head = withFiles({ [PARENT_MANIFEST]: parentWith((pkg) => void (pkg.workspaces = ["test-quality"])), [PARENT_LOCK]: `${JSON.stringify(lock, null, 2)}\n` });
      const result = answerOf(diffOf(PARENT_MANIFEST, "+x") + diffOf(PARENT_LOCK, "+x"), head);
      expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true });
      const reasonOf = (path: string) => result.matches.find((m) => m.path === path)?.reason;
      expect(reasonOf(PARENT_MANIFEST)).toContain("changes `workspaces`");
      expect(reasonOf(PARENT_MANIFEST)).toMatch(ANCESTOR);
      expect(reasonOf(PARENT_LOCK)).toMatch(NPM_REASON);
      expect(reasonOf(PARENT_LOCK)).toContain("`packages[\"node_modules/zz-planted\"]`");
      expect(reasonOf(PARENT_LOCK)).toMatch(ANCESTOR);
    });

    it.each([
      ["workspaces added alone", (pkg: Record<string, unknown>): void => void (pkg.workspaces = ["test-quality"]), "changes `workspaces`"],
      ["workspaces given as an object", (pkg: Record<string, unknown>): void => void (pkg.workspaces = { packages: ["*"] }), "changes `workspaces`"],
      // Not workspaces, scripts or dependencies: High all the same, as any key outside dependencies and versions is in a
      // manifest an install reads (GitLab #2674); the manifest rule does not tell a description from a setting npm reads.
      ["a description changed", (pkg: Record<string, unknown>): void => void (pkg.description = "zz"), "changes `description`"],
    ] as const)("rates a parent manifest change, %s, High with the rule named", (_label, edit, detail) => {
      const result = answerOf(diffOf(PARENT_MANIFEST, "+x"), withFiles({ [PARENT_MANIFEST]: parentWith(edit) }));
      expect(result).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: PARENT_MANIFEST, reason: expect.stringContaining(detail) }] });
      expect(result.matches[0]!.reason).toMatch(ANCESTOR);
    });

    it("rates a parent manifest that does not parse High, and a dependency bump there Medium", () => {
      expect(answerOf(diffOf(PARENT_MANIFEST, "+x"), withFiles({ [PARENT_MANIFEST]: "{ \"workspaces\": [\"test-quality\"],\n" }))).toMatchObject({ tier: "high", matches: [{ path: PARENT_MANIFEST, reason: expect.stringContaining("does not parse") }] });
      const bumped = parentWith((pkg) => void ((pkg.dependencies as Record<string, string>)["@supabase/supabase-js"] = "^2.46.0"));
      expect(answerOf(diffOf(PARENT_MANIFEST, "+x"), withFiles({ [PARENT_MANIFEST]: bumped }))).toMatchObject({ tier: "medium", securityPass: false });
    });

    it.each(["targets/calibration/.npmrc", "targets/.npmrc", "targets/calibration/yarn.lock", "targets/calibration/pnpm-workspace.yaml", "targets/Calibration/.NPMRC"])("rates any change to %s, in a folder above the in-place install, High", (path) => {
      expect(tierOf(diffOf(path, "+registry=https://example.invalid/"))).toMatchObject({ tier: "high", paths: [{ path, tier: "high", reason: expect.stringMatching(ANCESTOR) }] });
    });

    // The folder above stays as on main for every other file, and for the folders above a fixture that is copied out first.
    it.each(["targets/calibration/zz-notes.txt", "targets/calibration/fixtures/zz/package.json", "src/__fixtures__/package.json", "src/__fixtures__/journey-run/.npmrc", "targets/zz-other/test-quality/.npmrc"])("leaves %s, which no install reads, at Medium", (path) => {
      expect(tierOf(diffOf(path, "+registry=https://example.invalid/")).tier).toBe("medium");
    });

    // Several lockfiles in one run, in both orders, two with the same head text and different bases: an installed one,
    // a calibration fixture nothing installs and the root, each compared with its own base.
    it.each([
      ["the installed lockfile first", (parts: string[]) => parts],
      ["the installed lockfile last", (parts: string[]) => [...parts].reverse()],
    ])("keeps each lockfile's own answer when an installed one shares a diff with others, %s", (_label, order) => {
      const moved = npmLockWith((lock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"));
      const installed = "targets/calibration/test-quality/package-lock.json";
      const fixture = "targets/calibration/fixtures/zz/package-lock.json";
      const bumped = npmLockWith(bump);
      const head = withFiles({ [installed]: bumped, [`${JOURNEY}/zz/package-lock.json`]: bumped, [fixture]: moved, "pnpm-lock.yaml": lockWith(...BUMP) });
      const base = withFiles({ [installed]: BASE, [`${JOURNEY}/zz/package-lock.json`]: npmLockWith((lock) => Object.assign(entry(lock, "node_modules/cypress"), { version: "16.2.1", resolved: tarball("cypress", "16.2.1"), integrity: "sha512-EEEE" })), [fixture]: BASE, "pnpm-lock.yaml": LOCK });
      const diff = order([diffOf(installed, "+x"), diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), diffOf(fixture, "+x"), diffOf("pnpm-lock.yaml", "+x")]).join("");
      const result = answerOf(diff, head, base);
      expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual({ [installed]: "medium", [`${JOURNEY}/zz/package-lock.json`]: "high", [fixture]: "medium", "pnpm-lock.yaml": "medium" });
      expect(result.matches.map((m) => m.path)).toEqual([`${JOURNEY}/zz/package-lock.json`]);
    });
  });
});

// GitLab #2819 (operator ruling 2026-12-11): every file behind the `pnpm verify` script chain is High with the security
// pass, computed from the package.json and pnpm-lock.yaml of the base and the head. Each row below was Medium before the
// rule (MEASURED on main de76760 for the five rows of this checkout's own chain).
describe("the files behind the `pnpm verify` script chain (GitLab #2819)", () => {
  const SECURITY = ["defect", "security", "acceptance"];
  // `rootNames` are names the head adds at the repository root, each listed there and listed as an empty folder.
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = [], rootNames: readonly string[] = []): TreeReader => ({
    read: (path) => (path in files ? files[path] : fsReader.read(path)),
    list: (dir) => (dir === "" ? [...fsReader.list(""), ...rootNames] : rootNames.includes(dir) ? [] : fsReader.list(dir)),
    linked: (path) => linkedIn(new Set(links))(path) || fsReader.linked(path),
  });
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const CHAIN = "the `pnpm verify` chain, which CI's verify job runs and whose exit status is that job's result for the same MR (GitLab #2819)";
  const chained = (entry: string, why: string): string => `security pass: ${CHAIN}: \`${entry}\`, ${why}`;
  const tiers = (result: ReturnType<typeof answerOf>) => Object.fromEntries(result.paths.map((p) => [p.path, p.tier]));
  const reasonOf = (result: ReturnType<typeof answerOf>, path: string) => result.paths.find((p) => p.path === path)?.reason;
  const PKG = JSON.parse(read("package.json")) as Record<string, unknown> & { scripts: Record<string, string>; devDependencies: Record<string, string> };
  const manifestWith = (edit: (pkg: typeof PKG) => void): string => {
    const copy = structuredClone(PKG);
    edit(copy);
    return `${JSON.stringify(copy, null, 2)}\n`;
  };
  const GUARD_DEPENDENCY = 'the target of the `devDependencies.@harvieux/verify-guard` dependency of package.json ("link:vendor/verify-guard")';

  // One row per kind of file the chain reaches in this checkout: a wrapper a verify script starts with node, a program a
  // script reached through `pnpm <script>` runs, a CLI such a script hands tools/harvey-tsx, and the two vendored
  // verify-guard files under the link: dependency's target directory.
  it.each([
    ["a wrapper a verify script starts with node", "tools/local-yield.mjs", "tools/local-yield.mjs", "named by the package.json script `verify`"],
    ["the runner `verify:steps` hands its steps", "tools/verify-steps.mjs", "tools/verify-steps.mjs", "named by the package.json script `verify:steps`"],
    ["a program a script reached through `pnpm <script>` runs", "tools/typecheck-parts.sh", "tools/typecheck-parts.sh", "named by the package.json script `typecheck:measured`"],
    ["a CLI a reached script hands tools/harvey-tsx", "src/cli/validate-precision.ts", "src/cli/validate-precision.ts", "named by the package.json script `validate:precision`"],
    ["the vendored verify-guard bin, under the link: dependency's target", "vendor/verify-guard/verify-guard.mjs", "vendor/verify-guard", GUARD_DEPENDENCY],
    ["the vendored verify-guard module, under the same target", "vendor/verify-guard/src/guard.mjs", "vendor/verify-guard", GUARD_DEPENDENCY],
  ])("rates %s, %s, High with the security pass", (_label, path, entry, why) => {
    expect(existsSync(join(ROOT, path)), path).toBe(true);
    const result = answerOf(diffOf(path, "+// zz"), fsReader);
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, paths: [{ path, tier: "high", reason: chained(entry, why) }] });
    expect(result.matches).toEqual([{ path, reason: chained(entry, why).replace(/^security pass: /, "") }]);
  });

  it("rates a spelling of a chain path that differs only in letter case High, as the path itself", () => {
    expect(answerOf(diffOf("TOOLS/local-yield.mjs", "+// zz"), fsReader)).toMatchObject({ tier: "high", paths: [{ path: "TOOLS/local-yield.mjs", tier: "high", reason: expect.stringContaining(`${CHAIN}: \`tools/local-yield.mjs\``) }] });
  });

  // Several units in one run, in two orders: the union is computed once per answer and read per path.
  it.each([
    [["tools/local-yield.mjs", "src/zz-ordinary.ts", "vendor/verify-guard/src/guard.mjs", "MODULES.md"]],
    [["MODULES.md", "vendor/verify-guard/src/guard.mjs", "src/zz-ordinary.ts", "tools/local-yield.mjs"]],
  ])("rates each path of a diff by its own place in the chain: %j", (paths) => {
    const result = answerOf(paths.map((path) => diffOf(path, "+// zz")).join(""), fsReader);
    expect(tiers(result)).toEqual({ "tools/local-yield.mjs": "high", "src/zz-ordinary.ts": "medium", "vendor/verify-guard/src/guard.mjs": "high", "MODULES.md": "low" });
    expect(result.tier).toBe("high");
  });

  it("rates a wrapper the head points `verify` at High, in that MR and in a later one", () => {
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts.verify = "node tools/zz-new-wrapper.mjs -- pnpm verify:steps")), "tools/zz-new-wrapper.mjs": "process.exit(0);\n" });
    const diff = diffOf("package.json", '+    "verify": "node tools/zz-new-wrapper.mjs -- pnpm verify:steps",') + diffOf("tools/zz-new-wrapper.mjs", "+process.exit(0);");
    expect(reasonOf(answerOf(diff, head), "tools/zz-new-wrapper.mjs")).toBe(chained("tools/zz-new-wrapper.mjs", "named by the package.json script `verify`"));
    expect(answerOf(diffOf("tools/zz-new-wrapper.mjs", "+// zz"), head, head)).toMatchObject({ tier: "high", paths: [{ path: "tools/zz-new-wrapper.mjs", tier: "high" }] });
    expect(answerOf(diffOf("tools/zz-new-wrapper.mjs", "+// zz"), fsReader).tier).toBe("medium");
  });

  it("rates an edit to a wrapper the same MR takes out of the chain by its base's chain", () => {
    const head = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts.verify = "pnpm verify:guarded";
      pkg.scripts["verify:guarded"] = "verify-guard pnpm verify:steps";
      pkg.scripts["verify:steps"] = pkg.scripts["verify:steps"]!.replace(" -- node tools/local-yield.mjs --notice verify:steps", "");
    }) });
    const result = answerOf(diffOf("package.json", '+    "verify": "pnpm verify:guarded",') + diffOf("tools/local-yield.mjs", "+process.exit(0);"), head);
    expect(reasonOf(result, "tools/local-yield.mjs")).toBe(chained("tools/local-yield.mjs", "named by the package.json script `verify`"));
    // Rated from the head alone, the file would be outside the chain.
    expect(answerOf(diffOf("tools/local-yield.mjs", "+// zz"), head, head).tier).toBe("medium");
  });

  it("follows a pre and post script of a name the chain reaches", () => {
    const head = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts.preverify = "node tools/zz-pre.mjs";
      pkg.scripts["postverify:steps"] = "tools/harvey-tsx src/cli/zz-post.ts";
    }) });
    const result = answerOf(diffOf("tools/zz-pre.mjs", "+x") + diffOf("src/cli/zz-post.ts", "+x"), head, head);
    expect(reasonOf(result, "tools/zz-pre.mjs")).toBe(chained("tools/zz-pre.mjs", "named by the package.json script `preverify`"));
    expect(reasonOf(result, "src/cli/zz-post.ts")).toBe(chained("src/cli/zz-post.ts", "named by the package.json script `postverify:steps`"));
  });

  it.each([
    ["a file: dependency the head adds to package.json", { "package.json": manifestWith((pkg) => void (pkg.devDependencies["zz-file"] = "file:./vendor/zz-file")) }, "vendor/zz-file", 'the target of the `devDependencies.zz-file` dependency of package.json ("file:./vendor/zz-file")'],
    ["a link the head adds only in the lockfile", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("      '@harvieux/verify-guard':\n", "      zz-lock:\n        specifier: link:vendor/zz-lock\n        version: link:vendor/zz-lock\n      '@harvieux/verify-guard':\n") }, "vendor/zz-lock", 'the target of `pnpm-lock.yaml importers["."].devDependencies.zz-lock.specifier` ("link:vendor/zz-lock")'],
    // 53-S1-2: a link: or file: value in any other place pnpm reads one.
    ["a link the head adds only to a lockfile snapshot", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("\nsnapshots:\n\n", "\nsnapshots:\n\n  zz-host@1.0.0:\n    dependencies:\n      zz-snap: link:vendor/zz-snap\n\n") }, "vendor/zz-snap", 'the target of `pnpm-lock.yaml snapshots.zz-host@1.0.0.dependencies.zz-snap` ("link:vendor/zz-snap")'],
    ["a link the head adds only to the lockfile's overrides", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("overrides:\n  tldts-core: ^7.4.22\n", "overrides:\n  tldts-core: ^7.4.22\n  zz-over: link:vendor/zz-over\n") }, "vendor/zz-over", 'the target of `pnpm-lock.yaml overrides.zz-over` ("link:vendor/zz-over")'],
    ["a file: override the head adds to pnpm-workspace.yaml", { "pnpm-workspace.yaml": read("pnpm-workspace.yaml").replace("overrides:\n  tldts-core: ^7.4.22\n", "overrides:\n  tldts-core: ^7.4.22\n  zz-ws: file:vendor/zz-ws\n") }, "vendor/zz-ws", 'the target of `pnpm-workspace.yaml overrides.zz-ws` ("file:vendor/zz-ws")'],
    ["a link override the head adds to package.json's pnpm.overrides", { "package.json": manifestWith((pkg) => void (pkg.pnpm = { overrides: { "zz-pkg": "link:vendor/zz-pkg" } })) }, "vendor/zz-pkg", 'the target of `package.json pnpm.overrides.zz-pkg` ("link:vendor/zz-pkg")'],
    ["a file: resolution the head adds to package.json", { "package.json": manifestWith((pkg) => void (pkg.resolutions = { "zz-res": "file:vendor/zz-res" })) }, "vendor/zz-res", 'the target of `package.json resolutions.zz-res` ("file:vendor/zz-res")'],
    ["a directory resolution the head adds to the lockfile", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("\npackages:\n\n", "\npackages:\n\n  zz-dir@file:vendor/zz-dir:\n    resolution: {directory: vendor/zz-dir, type: directory}\n\n") }, "vendor/zz-dir", "the directory `packages.zz-dir@file:vendor/zz-dir` in pnpm-lock.yaml resolves to"],
  ])("rates a file under %s High", (_label, files, dir, why) => {
    const head = withFiles(files);
    const path = `${dir}/index.mjs`;
    expect(reasonOf(answerOf(diffOf(path, "+x"), head, head), path)).toBe(chained(dir, why));
    expect(answerOf(diffOf(path, "+x"), fsReader).tier).toBe("medium");
  });

  // Fail closed: a chain the rule does not read whole makes every changed path High, with why; main's own chain reads whole.
  const UNKNOWN = `security pass: ${CHAIN}, which is not known (`;
  it.each([
    ["package.json does not parse", { "package.json": "{\n" }, [], "package.json does not parse as one JSON object with unique keys, at the head"],
    ["package.json repeats a key", { "package.json": `{"scripts": {"verify": "node tools/local-yield.mjs"}, "scripts": {"verify": "true"}}\n` }, [], "package.json does not parse as one JSON object with unique keys, at the head"],
    ["a link target outside the repository", { "package.json": manifestWith((pkg) => void (pkg.devDependencies.zz = "link:../zz")) }, [], 'the target of the `devDependencies.zz` dependency of package.json ("link:../zz") names `../zz`, outside the repository, at the head'],
    ["an absolute file: target", { "package.json": manifestWith((pkg) => void (pkg.devDependencies.zz = "file:/opt/zz")) }, [], 'the target of the `devDependencies.zz` dependency of package.json ("file:/opt/zz") names `/opt/zz`, outside the repository, at the head'],
    ["a link target through a symbolic link", { "package.json": manifestWith((pkg) => void (pkg.devDependencies.zz = "link:vendor/zz-linked/pkg")) }, ["vendor/zz-linked"], 'the target of the `devDependencies.zz` dependency of package.json ("link:vendor/zz-linked/pkg") names `vendor/zz-linked/pkg`, a symbolic link or under one, at the head'],
    ["a lockfile link target outside the repository", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("        version: link:vendor/verify-guard\n", "        version: link:../zz\n") }, [], 'the target of `pnpm-lock.yaml importers["."].devDependencies.@harvieux/verify-guard.version` ("link:../zz") names `../zz`, outside the repository, at the head'],
    ["a lockfile value holds link: after its start", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("overrides:\n  tldts-core: ^7.4.22\n", "overrides:\n  tldts-core: ^7.4.22\n  zz-mid: npm:zz@link:vendor/zz-mid\n") }, [], '`pnpm-lock.yaml overrides.zz-mid` holds "npm:zz@link:vendor/zz-mid", a `link:` or `file:` value the rule does not place, at the head'],
    ["the lockfile does not parse as plain YAML", { "pnpm-lock.yaml": "lockfileVersion: &v '9.0'\nother: *v\n" }, [], "pnpm-lock.yaml uses an anchor, which pnpm's YAML reader may read otherwise, at the head"],
    ["a reached script uses a command substitution", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && $(cat zz)")) }, [], 'the package.json script `verify:steps` uses shell syntax the rule does not follow ("$"), at the head'],
    ["a reached script quotes a word", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && node 'tools/zz.mjs'")) }, [], "the package.json script `verify:steps` uses shell syntax the rule does not follow (\"'\"), at the head"],
    ["a reached script runs npx", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && npx zz")) }, [], "the package.json script `verify:steps` runs `npx`, whose scripts or packages the rule does not follow, at the head"],
    ["a reached script runs pnpm with an option", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm --filter zz test")) }, [], "the package.json script `verify:steps` runs `pnpm --filter`, which does not name a script of package.json, at the head"],
    ["a reached script runs pnpm on a name that is no script", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm zz-missing")) }, [], "the package.json script `verify:steps` runs `pnpm zz-missing`, which does not name a script of package.json, at the head"],
    // 53-S1-1 (a)-(e): an assignment whose value is a path or an option, before the command or after env; env with an
    // option; a pnpm built-in that shares a script's name; a command that changes folder or sources a file.
    ["a reached script sets NODE_OPTIONS before a command", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && NODE_OPTIONS=--import=./tools/zz-preload.mjs pnpm validate:env-census")) }, [], 'the package.json script `verify:steps` sets `NODE_OPTIONS` to "--import=./tools/zz-preload.mjs", a value the rule does not read, at the head'],
    ["a reached script sets NODE_OPTIONS through env", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && env NODE_OPTIONS=--require=./zz/p.cjs pnpm lint")) }, [], 'the package.json script `verify:steps` sets `NODE_OPTIONS` to "--require=./zz/p.cjs", a value the rule does not read, at the head'],
    ["a reached script runs env with an option", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && env -S zz pnpm lint")) }, [], "the package.json script `verify:steps` runs `env -S`, an option of env the rule does not read, at the head"],
    ["a reached script runs a bare pnpm name that is also a script", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm test")) }, [], "the package.json script `verify:steps` runs `pnpm test`, which pnpm runs as its own command when it has one of that name; only `pnpm run test`, or a name holding `:`, is read as the script, at the head"],
    // 53-S2-1 (1), (2): pnpm commands of the reviewers' measurements, each beside a script of the same name.
    ["a reached script runs `pnpm ci` beside a script `ci`", { "package.json": manifestWith((pkg) => {
      pkg.scripts["verify:steps"] += " && pnpm ci";
      pkg.scripts.ci = "node tools/zz-ci.mjs";
    }) }, [], "the package.json script `verify:steps` runs `pnpm ci`, which pnpm runs as its own command when it has one of that name; only `pnpm run ci`, or a name holding `:`, is read as the script, at the head"],
    ["a reached script runs `pnpm with current <script>` beside a script `with`", { "package.json": manifestWith((pkg) => {
      pkg.scripts["verify:steps"] += " && pnpm with current zz-hidden";
      pkg.scripts.with = "node tools/zz-with.mjs";
      pkg.scripts["zz-hidden"] = "node tools/zz-hidden.mjs";
    }) }, [], "the package.json script `verify:steps` runs `pnpm with`, which pnpm runs as its own command when it has one of that name; only `pnpm run with`, or a name holding `:`, is read as the script, at the head"],
    // 53-S2-1 (3): node runs a package.json script by --run; one that names no script, and code given as text, are not read.
    ["a reached script runs `node --run` on a name that is no script", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && node --run zz-missing")) }, [], "the package.json script `verify:steps` runs `node --run zz-missing`, which does not name a script of package.json, at the head"],
    ["a reached script runs node on code given as text", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && node --eval=zz")) }, [], "the package.json script `verify:steps` runs `node --eval=zz`, which runs text as code, at the head"],
    ["a reached script changes folder", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && cd tools && node zz-preload.mjs")) }, [], "the package.json script `verify:steps` runs `cd`, which changes the folder the rest runs in or runs other text as a command, at the head"],
    ["a reached script sources a file with `.`", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && . tools/zz-env.sh")) }, [], "the package.json script `verify:steps` runs `.`, which changes the folder the rest runs in or runs other text as a command, at the head"],
    ["a reached script is not a string", { "package.json": manifestWith((pkg) => void ((pkg.scripts as Record<string, unknown>)["verify:steps"] = ["pnpm", "lint"])) }, [], "the package.json script `verify:steps` is not a string, at the head"],
  ] as const)("rates every changed path High when %s", (_label, files, links, detail) => {
    const head = withFiles(files, links);
    const result = answerOf(diffOf("package.json", "+x") + diffOf("src/zz-ordinary.ts", "+x"), head);
    expect(tiers(result)).toEqual({ "package.json": "high", "src/zz-ordinary.ts": "high" });
    expect(reasonOf(result, "src/zz-ordinary.ts")).toBe(`${UNKNOWN}${detail}), so no changed path is known to be outside it`);
  });

  // 53-S1-1 (c): an operand naming a file or folder is a path whatever its shape: no extension, a dotfile, a folder.
  // 53-S2-1 (4): so is the plain value of an assignment. 53-S2-1 (3): `node --run` is a script call, after a wrapper too.
  it.each([
    ["a root file with no extension handed to node", " && node zz-runner", ["zz-runner"], "zz-runner", "zz-runner", "verify:steps"],
    ["a root file with no extension handed to a path in the tree", " && tools/harvey-tsx zz-verifyrun", ["zz-verifyrun"], "zz-verifyrun", "zz-verifyrun", "verify:steps"],
    ["a root folder handed to node", " && node zz-entry", ["zz-entry"], "zz-entry/index.ts", "zz-entry", "verify:steps"],
    ["a dotfile an option takes as its next word", " && node --env-file .env.zz-verify zz.mjs", [], ".env.zz-verify", ".env.zz-verify", "verify:steps"],
    ["a root file the plain value of an assignment names", " && TSX_TSCONFIG_PATH=zz_alttsconfig tools/harvey-tsx src/cli/doctrine.ts", ["zz_alttsconfig"], "zz_alttsconfig", "zz_alttsconfig", "verify:steps"],
    ["a file of a script `node --run` calls", " && node --run zz-hidden", [], "tools/zz-hidden.mjs", "tools/zz-hidden.mjs", "zz-hidden"],
    ["a file of a script `node --run=` calls", " && node --run=zz-hidden", [], "tools/zz-hidden.mjs", "tools/zz-hidden.mjs", "zz-hidden"],
    ["a file of a script `node --run` calls after a wrapper", " && verify-guard node --run zz-hidden", [], "tools/zz-hidden.mjs", "tools/zz-hidden.mjs", "zz-hidden"],
    // 53-S3-1: a word a program in the tree is handed may be a script name it runs (`pnpm run "$1"` in a wrapper).
    ["a file of a script whose name a path program is handed", " && tools/zz-wrap.sh zz-evilrun", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz-evilrun"],
    ["a file of a script whose name a path program is handed after `--`", " && node tools/local-yield.mjs --notice zz -- tools/zz-wrap.sh zz-evilrun", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz-evilrun"],
    ["a file of a script whose name node's program is handed", " && node tools/zz-wrap.mjs zz-evilrun", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz-evilrun"],
    ["a file of a script whose name a plain assignment value holds", " && ZZ_RUN=zz_evilrun tools/zz-wrap.sh", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz_evilrun"],
  ] as const)("rates %s High", (_label, extra, rootNames, path, entry, script) => {
    const head = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts["verify:steps"] += extra;
      pkg.scripts["zz-hidden"] = "node tools/zz-hidden.mjs";
      pkg.scripts["zz-evilrun"] = "node tools/zz-e1.mjs";
      pkg.scripts.zz_evilrun = "node tools/zz-e1.mjs";
    }) }, [], rootNames);
    expect(reasonOf(answerOf(diffOf(path, "+x"), head, head), path)).toBe(chained(entry, `named by the package.json script \`${script}\``));
    expect(answerOf(diffOf(path, "+x"), fsReader).tier).toBe("medium");
  });

  // 53-S2-1: the command words the rule has a model for (the comment above OPERAND_BINS in src/review-scope.ts). Each one
  // below is read whole; any other word in command position is not read, with its reason.
  const UNDERSTOOD = [" && env CI=true node tools/local-yield.mjs --notice zz", " && verify-guard eslint .", " && knip", " && tools/harvey-tsx src/cli/doctrine.ts check", " && pnpm run lint", " && node tools/local-yield.mjs -- pnpm verify:guarded"];
  it.each(UNDERSTOOD)("reads the command words of %j whole", (extra) => {
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += extra)) });
    expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x"), head, head))).toEqual({ "src/zz-ordinary.ts": "medium" });
  });
  it.each(["eslint", "knip", "verify-guard"])("finds the dependency binary %s the model names in node_modules/.bin", (bin) => {
    expect(existsSync(join(ROOT, "node_modules", ".bin", bin)), bin).toBe(true);
  });
  it.each([
    ["sh", " && sh zz-runner"],
    ["vitest", " && vitest run"],
    ["tsx", " && tsx zz-entry"],
    ["-x", " && -x zz"],
    ["python3", " && node tools/local-yield.mjs -- python3 zz.py"],
    ["bash", " && verify-guard bash zz.sh"],
    ["tsx", " && env CI=true tsx zz.ts"],
  ])("does not read past the command word %s, which has no model, in %j", (word, extra) => {
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += extra)) });
    const result = answerOf(diffOf("src/zz-ordinary.ts", "+x"), head);
    expect(reasonOf(result, "src/zz-ordinary.ts")).toBe(`${UNKNOWN}the package.json script \`verify:steps\` runs \`${word}\`, a command the rule has no model for, at the head), so no changed path is known to be outside it`);
  });

  // Main's own chain reads whole: `eslint .` names the root, not a sourced file, and a plain assignment, `pnpm run lint`
  // and `node --run lint` are read; so an ordinary path, a dependency bump and a document keep the tiers the other rules
  // give them.
  it("reads this checkout's own chain whole, so an ordinary path stays Medium", () => {
    expect(answerOf(diffOf("src/zz-ordinary.ts", "+x"), fsReader)).toMatchObject({ tier: "medium", paths: [{ path: "src/zz-ordinary.ts", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
    const bumped = withFiles({ "package.json": manifestWith((pkg) => void (pkg.devDependencies.vitest = "4.9.9")) });
    expect(tiers(answerOf(diffOf("package.json", '+    "vitest": "4.9.9",'), bumped))).toEqual({ "package.json": "medium" });
    const pinned = withFiles({ "package.json": manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.2.0")) });
    expect(tiers(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.2.0",'), pinned))).toEqual({ "package.json": "medium" });
    expect(tiers(answerOf(diffOf("MODULES.md", "+x"), fsReader))).toEqual({ "MODULES.md": "low" });
    for (const extra of [" && CI=true FORCE_COLOR=0 pnpm lint", " && pnpm run lint", " && node --run lint"]) {
      const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += extra)) });
      expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x"), head, head)), extra).toEqual({ "src/zz-ordinary.ts": "medium" });
    }
  });

  it("follows each script once, so a cycle and a long chain end", () => {
    const cycle = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm run verify && pnpm run verify:guarded")) });
    expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x") + diffOf("tools/local-yield.mjs", "+x"), cycle, cycle))).toEqual({ "src/zz-ordinary.ts": "medium", "tools/local-yield.mjs": "high" });
    const long = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts.verify = "pnpm run zz-0";
      for (let i = 0; i < 500; i++) pkg.scripts[`zz-${i}`] = i === 499 ? "node tools/zz-last.mjs && pnpm run zz-0" : `pnpm run zz-${i + 1}`;
    }) });
    expect(reasonOf(answerOf(diffOf("tools/zz-last.mjs", "+x"), long, long), "tools/zz-last.mjs")).toBe(chained("tools/zz-last.mjs", "named by the package.json script `zz-499`"));
  });

  it("has no chain to follow in a tree without a package.json or without a verify script", () => {
    const none = withFiles({ "package.json": undefined });
    expect(answerOf(diffOf("tools/local-yield.mjs", "+x"), none, none).tier).toBe("medium");
    const noVerify = withFiles({ "package.json": manifestWith((pkg) => void delete pkg.scripts.verify) });
    expect(answerOf(diffOf("tools/local-yield.mjs", "+x"), noVerify, noVerify).tier).toBe("medium");
    // The link: dependency's target is read whatever the scripts say.
    expect(answerOf(diffOf("vendor/verify-guard/src/guard.mjs", "+x"), noVerify, noVerify).tier).toBe("high");
  });
});
