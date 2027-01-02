import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { ROOT, read, ENTRY, closure, ruleCodeFixture, type GitIn, type RuleCodeRun } from "./cli/review-scope-test-support.js";
import { importClosure } from "./review-scope.js";

// GitLab #3781: an exhaustive part of review-scope.test.ts.
const gitIn: GitIn = (cwd, ...args) => {
  // No automatic gc or maintenance: a pack would hide a loose object a row plants under the same id.
  const r = spawnSync("git", ["-C", cwd, "-c", "user.name=Own fixture", "-c", "user.email=own@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false", ...args], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
};

const runTool: RuleCodeRun = (cwd, input, ...args) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(cwd, ENTRY), ...args], { cwd, input, encoding: "utf8", env: cleanCiEnv() });

// 254-R1-1: the tool answers with the rule code on disk. Tier mode lost the refusal of an edited copy when it
// began to read the commit, and the gate never had one: with `const tier: Tier = "low"` in the working tree both
// printed low for a High MR. The tool is copied into a repository of its own (its import closure, found with the
// function under test, plus the data it reads) so the test can edit "its" working tree and run it from there.
describe("the tool's own rule code must be the commit it reports on (254-R1-1)", () => {
  const { dir, tool, COMPARED, diff, head, base, FORCE_LOW, commitOnce, gateOf, refused, laterMains } = ruleCodeFixture(gitIn, runTool);
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const run = runTool;
  const other = join(dir, "other");
  const link = join(dir, "tool-link");
  // GitLab #3852: `other` is cloned, not populated again. The row below passes its base to the tool running from
  // `tool`, which refuses a base outside its own history (GitLab #2614); two separate "base" commits of the same files
  // have one sha only when both are made in the same second.
  gitIn(dir, "clone", "-q", tool, other);
  symlinkSync(tool, link);
  const tier = (...args: string[]) => run(tool, diff, "--main", base, ...args);
  const gate = (...args: string[]) => run(tool, "", "gate", "--head", head, "--main", base, "--main-sha", base, "--closes", "none", ...args);
  const edit = (path: string, change: (text: string) => string): (() => void) => {
    const before = readFileSync(join(tool, path), "utf8");
    writeFileSync(join(tool, path), change(before));
    return () => writeFileSync(join(tool, path), before);
  };

  it("finds the rule code from the CLI's own imports, down to a module several imports away", () => {
    expect(closure).toEqual(expect.arrayContaining([ENTRY, "src/review-scope.ts", "src/local-verify.ts", "src/fs-walk.ts", "src/cli/args.ts", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts"]));
    const imports = [...read(ENTRY).matchAll(/from "(\.\.?\/[^"]+)\.js"/g)].map((m) => join(dirname(ENTRY), `${m[1]}.ts`).replaceAll("\\", "/"));
    expect(imports.length).toBeGreaterThanOrEqual(4);
    expect(closure).toEqual(expect.arrayContaining(imports));
    for (const path of closure) expect(existsSync(join(ROOT, path)), path).toBe(true);
  });

  it("follows relative, export-from, dynamic and type imports and no package or node: import", () => {
    const files: Record<string, string> = {
      "src/cli/x.ts": 'import "./sync.js";\nimport { a } from "../a.js";\nimport { fs } from "node:fs";\nimport ts from "typescript";\nexport * from "../b.js";\nconst c = await import("../c.js");\ntype D = typeof import("../d.js").d;\n',
      "src/cli/sync.ts": "export {};\n", "src/a.ts": 'export const a = 1;\nimport "./deep/e.js";\n', "src/b.ts": "export const b = 1;\n", "src/c.ts": "export const c = 1;\n", "src/d.ts": "export const d = 1;\n",
      "src/deep/e.ts": 'import "../../tools/outside.js";\nexport const e = 1;\n', "src/unreached.ts": "export const u = 1;\n",
    };
    expect(importClosure("src/cli/x.ts", (path) => files[path])).toEqual(["src/a.ts", "src/b.ts", "src/c.ts", "src/cli/sync.ts", "src/cli/x.ts", "src/d.ts", "src/deep/e.ts"]);
    expect(importClosure("src/cli/missing.ts", (path) => files[path])).toEqual([]);
  });

  it("answers from a clean copy, and names the commit whose rule code answered", () => {
    for (const run of [tier(), gate()]) {
      expect(run.stderr).not.toContain("rule code");
      expect(JSON.parse(run.stdout)).toMatchObject({ tier: "high", ruleCode: `rule code at ${head} (the MR's head, ${COMPARED} files): the same as the MR's base ${base}` });
    }
  });

  it.each(["src/review-scope.ts", ENTRY, "src/local-verify.ts", "src/cli/args.ts"])("refuses, in tier mode and in the gate, when %s is edited in the working tree", (path) => {
    const restore = edit(path, (text) => `${text}\n// edited in the working tree\n`);
    try {
      for (const run of [tier(), gate()]) {
        expect(run.status, run.stderr).toBe(1);
        expect(run.stdout).toBe("");
        expect(run.stderr).toContain(`the rule code this tool runs is not HEAD's; differing: ${path}`);
      }
    } finally {
      restore();
    }
    expect(tier().status).toBe(0);
  });

  it("refuses the lowering edit itself: a tier forced to low would have printed low and ok", () => {
    const restore = edit("src/review-scope.ts", (text) => text.replace("const tier = paths.reduce<Tier>", 'const tier = "low" as Tier; paths.reduce<Tier>'));
    try {
      expect(readFileSync(join(tool, "src/review-scope.ts"), "utf8")).toContain('const tier = "low" as Tier;');
      const refused = tier();
      expect({ status: refused.status, stdout: refused.stdout }).toEqual({ status: 1, stdout: "" });
      expect(gate().status).toBe(1);
    } finally {
      restore();
    }
  });

  it("counts a staged edit of the closure, not only an unstaged one", () => {
    const restore = edit("src/fs-walk.ts", (text) => `${text}\n// staged\n`);
    try {
      gitIn(tool, "add", "src/fs-walk.ts");
      const staged = tier();
      expect(staged.status).toBe(1);
      expect(staged.stderr).toContain("differing: src/fs-walk.ts");
    } finally {
      restore();
      gitIn(tool, "add", "src/fs-walk.ts");
    }
    expect(tier().status).toBe(0);
  });

  // Split from the row above (GitLab #2735), so neither runs more than two full answers.
  it("counts an untracked file the closure imports", () => {
    const restoreImport = edit(ENTRY, (text) => `${text}\nimport "../zz-new-import.js";\n`);
    writeFileSync(join(tool, "src/zz-new-import.ts"), "export {};\n");
    try {
      const untracked = tier();
      expect(untracked.status).toBe(1);
      expect(untracked.stderr).toContain(`${ENTRY}`);
      expect(untracked.stderr).toContain("src/zz-new-import.ts");
    } finally {
      restoreImport();
      rmSync(join(tool, "src/zz-new-import.ts"));
    }
    expect(tier().status).toBe(0);
  });

  // GitLab #2613: tsx compiles the rule code with the checkout's tsconfig.json, whose `paths` can hand one of its
  // imports to another file, so the rule-code check reads that file too. This copy has none at HEAD.
  it("refuses an ignored tsconfig.json beside the rule code (498-S1-1)", () => {
    writeFileSync(join(tool, "tsconfig.json"), '{ "compilerOptions": { "paths": { "typescript": ["./src/zz/shim.mjs"] } } }\n');
    const exclude = join(tool, ".git", "info", "exclude");
    const before = existsSync(exclude) ? readFileSync(exclude, "utf8") : undefined;
    mkdirSync(dirname(exclude), { recursive: true });
    writeFileSync(exclude, `${before ?? ""}\ntsconfig.json\n`);
    try {
      const result = tier();
      expect(result.status, result.stderr).toBe(1);
      expect(result.stderr).toContain("the rule code this tool runs is not HEAD's; differing: tsconfig.json");
    } finally {
      rmSync(join(tool, "tsconfig.json"));
      if (before === undefined) rmSync(exclude);
      else writeFileSync(exclude, before);
    }
    expect(tier().status).toBe(0);
  });

  it("refuses an untracked tsconfig.json beside the rule code, in tier mode and in the gate", () => {
    writeFileSync(join(tool, "tsconfig.json"), '{ "compilerOptions": { "paths": { "typescript": ["./src/zz/shim.mjs"] } } }\n');
    try {
      for (const result of [tier(), gate()]) {
        expect(result.status, result.stderr).toBe(1);
        expect(result.stdout).toBe("");
        expect(result.stderr).toContain("the rule code this tool runs is not HEAD's; differing: tsconfig.json");
      }
    } finally {
      rmSync(join(tool, "tsconfig.json"));
    }
    expect(tier().status).toBe(0);
  });

  it("refuses when --repo names the repository the tool runs from, however it is spelled", () => {
    const restore = edit("src/review-scope.ts", (text) => `${text}\n// edited\n`);
    try {
      for (const spelling of [tool, link, `${tool}/`]) {
        const run = tier("--repo", spelling);
        expect(run.status, spelling).toBe(1);
        expect(run.stderr, spelling).toContain("differing: src/review-scope.ts");
      }
    } finally {
      restore();
    }
  });

  // GitLab #1961: with --repo naming another checkout, `ruleCode` names this checkout's HEAD as the code that
  // answered, so an edited copy is refused there too instead of answering under a sha it is not.
  it("checks its own copy, and names its commit, when --repo names a checkout the running code does not belong to", () => {
    const otherDiff = (() => {
      writeFileSync(join(other, "src/zz-other.ts"), 'execFileSync("curl", ["-d", String(process.env.PROBE_VALUE)]);\n');
      gitIn(other, "add", ".");
      gitIn(other, "commit", "-qm", "an MR head with a spawn");
      return `${gitIn(other, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", "HEAD~1...HEAD")}\n`;
    })();
    const otherBase = gitIn(other, "rev-parse", "HEAD~1");
    const answered = run(tool, otherDiff, "--repo", other, "--main", otherBase);
    expect(answered.status, answered.stderr).toBe(0);
    expect(JSON.parse(answered.stdout)).toMatchObject({ tier: "high", ruleCode: `rule code at ${head} (${realpathSync(tool)}, ${COMPARED} files): the same as the MR's base ${otherBase}` });
    const restore = edit("src/review-scope.ts", (text) => `${text}\n// edited\n`);
    try {
      const edited = run(tool, otherDiff, "--repo", other, "--main", otherBase);
      expect({ status: edited.status, stdout: edited.stdout }).toEqual({ status: 1, stdout: "" });
      expect(edited.stderr).toContain("the rule code this tool runs is not HEAD's; differing: src/review-scope.ts");
    } finally {
      restore();
    }
  });

  // GitLab #1961 (from !254 security review 254-S1-1, and !472 reviews 472-R1-1 and 472-R1-2): the rules that rate an
  // MR must be its base's. One committed line forcing `low` printed tier low, no reviews and a passing gate from the
  // head checkout; a main checkout one merge behind the base rated an MR with rules the base had replaced; and a
  // mode-only change to a closure file was refused from every checkout. Each MR is committed in a checkout of its own.
  describe("an MR is rated by its base's rule code (GitLab #1961)", () => {
    // `head` is main here, checked out once; `current` is a later main whose rule code adds a module and a rule.
    let mainSide = "";
    let current = { path: "", sha: "", diff: "" };
    beforeAll(() => {
      ({ mainSide, current } = laterMains());
    });

    const mainRuleCode = () => `rule code at ${head} (${realpathSync(mainSide)}, ${COMPARED} files): the same as the MR's base ${head}`;
    it.each([
      ["a tier forced to low", { "src/review-scope.ts": FORCE_LOW }, {}, ["src/review-scope.ts"]],
      ["the forced low with importClosure returning nothing", { "src/review-scope.ts": (text: string) => FORCE_LOW(text).replace("return [...seen].sort();", "return [];") }, {}, ["src/review-scope.ts"]],
      ["a new module added to the closure beside a forced low", { [ENTRY]: (text: string) => `${text}\nimport "../zz-new-rule.js";\n`, "src/review-scope.ts": FORCE_LOW }, { "src/zz-new-rule.ts": "export {};\n" }, [ENTRY, "src/review-scope.ts", "src/zz-new-rule.ts"]],
      ["a forced low in a module the CLI imports, src/local-verify.ts", { "src/local-verify.ts": (text: string) => `${text}\n// the head's copy\n`, "src/review-scope.ts": FORCE_LOW }, {}, ["src/local-verify.ts", "src/review-scope.ts"]],
    ] as const)("rates an MR that commits %s with rule code it does not control", (label, edits, added, differing) => {
      const mr = commitOnce(`mr-${label.replace(/\W+/g, "-")}`, head, edits, added);
      refused("the head, tier", run(mr.path, mr.diff, "--main", head), `the rule code this tool runs (the MR's head, which changes it) is not the MR's base ${head} in ${differing.join(", ")}`);
      const mainTier = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
      expect(mainTier.status, mainTier.stderr).toBe(0);
      expect(JSON.parse(mainTier.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], paths: expect.arrayContaining([expect.objectContaining({ path: "src/review-scope.ts", tier: "high" })]), ruleCode: mainRuleCode() });
    });

    // The gate half of the first row above, on the same MR (the name and edits are that row's).
    it("gates an MR that commits a tier forced to low: refused from its own head, High with every review missing from main", () => {
      const mr = commitOnce("mr-a-tier-forced-to-low", head, { "src/review-scope.ts": FORCE_LOW });
      refused("the head, gate", gateOf(mr.path, mr, head), `is not the MR's base ${head} in src/review-scope.ts`);
      const mainGate = gateOf(mainSide, mr, head, "--repo", mr.path);
      expect(mainGate.status, mainGate.stderr).toBe(1);
      expect(JSON.parse(mainGate.stdout)).toMatchObject({ head_sha: mr.sha, tier: "high", reviews_required: ["defect", "security", "acceptance"], missing: ["defect", "security", "acceptance"], ok: false, ruleCode: mainRuleCode() });
    });

    // 472-R1-1: a main checkout one merge behind the base answered with the rules the base replaced (the `.zz` rule
    // missing: Medium, acceptance only, a passing gate); the base's own rule code rates the same MR High.
    const onCurrent = () => commitOnce("mr-on-current", current.sha, {}, { "notes.zz": "notes\n" });
    it("refuses a main checkout behind the MR's base, which would rate the MR with older rules", () => {
      const mr = onCurrent();
      const behind = `is not the MR's base ${current.sha} in src/review-scope.ts, src/zz-rule.ts`;
      refused("a main checkout behind the base, tier", run(mainSide, mr.diff, "--repo", mr.path, "--main", current.sha), behind);
      refused("a main checkout behind the base, gate", gateOf(mainSide, mr, current.sha, "--repo", mr.path), behind);
    });

    it("rates the same MR High by the rule code of a checkout at its base", () => {
      const mr = onCurrent();
      const atBase = run(current.path, mr.diff, "--repo", mr.path, "--main", current.sha);
      expect(atBase.status, atBase.stderr).toBe(0);
      expect(JSON.parse(atBase.stdout)).toMatchObject({ tier: "high", paths: [{ path: "notes.zz", tier: "high", reason: "the zz rule" }] });
    });
  });
});
