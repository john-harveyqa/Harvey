import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deflateSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { ROOT, read, ENTRY, ruleCodeFixture, type GitIn, type RuleCodeRun } from "./cli/review-scope-test-support.js";
import { securityDecidingPaths } from "./review-scope.js";

// GitLab #3781: an exhaustive part of review-scope.test.ts.
const gitIn: GitIn = (cwd, ...args) => {
  // No automatic gc or maintenance: a pack would hide a loose object a row plants under the same id.
  const r = spawnSync("git", ["-C", cwd, "-c", "user.name=Own fixture", "-c", "user.email=own@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false", ...args], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
};

const runTool: RuleCodeRun = (cwd, input, ...args) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(cwd, ENTRY), ...args], { cwd, input, encoding: "utf8", env: cleanCiEnv() });

describe("an MR is rated by its base's rule code, main ahead of the MR's base (GitLab #1961, #2833)", () => {
  const { dir, tool, COMPARED, head, checkoutAt, commitIn, commitOnce, gateOf, refused, laterMains } = ruleCodeFixture(gitIn, runTool);
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const run = runTool;
  // `head` is main here, checked out once; `current` is a later main whose rule code adds a module and a rule.
  let mainSide = "";
  let current = { path: "", sha: "", diff: "" };
  beforeAll(() => {
    ({ mainSide, current } = laterMains());
  });


  // 472-R1-1: a main checkout one merge behind the base answered with the rules the base replaced (the `.zz` rule
  // missing: Medium, acceptance only, a passing gate); the base's own rule code rates the same MR High.
  const onCurrent = () => commitOnce("mr-on-current", current.sha, {}, { "notes.zz": "notes\n" });
  // GitLab #2833: given main's tip (--main-sha), a main checkout ahead of the MR's base rates the MR by both rule sets,
  // its own and the base's, and answers only when they agree on the tier, the reviews owed and the operator's sign-off.
  // Until then every such run was refused, and the MR rebased, whatever the rule change; a refusal now names what each
  // rule set adds.
  const zzOnOldMain = () => commitOnce("mr-on-old-main", head, {}, { "notes.zz": "notes\n" });
  const zzDifference = () => `is not the MR's base ${head} in src/review-scope.ts, src/zz-rule.ts. Rated by both rule sets, this checkout's (the newer) and the base's, the answers differ: tier high by the newer rules, medium by the base's; the newer rules add the review(s) defect, security, operator; operator sign-off required by the newer rules, not-required by the base's.`;
  it("refuses a main checkout ahead of an MR only its newer rules rate High, naming the difference, and a base with no merge base", () => {
    const mr = zzOnOldMain();
    refused("a main checkout ahead of the base", run(current.path, mr.diff, "--repo", mr.path, "--main", head, "--main-sha", current.sha), zzDifference());
    refused("no merge base", run(mainSide, mr.diff, "--repo", mr.path, "--main", "no-such-main"), `no merge base of no-such-main and ${mr.sha}`);
  });

  const verdictOf = (pass: string, sha: string): string => {
    const file = join(dir, `verdict-${pass}-${sha.slice(0, 12)}.json`);
    writeFileSync(file, JSON.stringify({ pass, reviewed_head_sha: sha, verdict: "clean" }));
    return file;
  };
  it("refuses the gate of an MR only the newer rules rate High when its verdicts cover only the base's rating", () => {
    const mr = zzOnOldMain();
    const acceptance = verdictOf("acceptance", mr.sha);
    const older = gateOf(mainSide, mr, current.sha, "--repo", mr.path, "--verdict", acceptance);
    expect(older.status, older.stderr).toBe(0);
    expect(JSON.parse(older.stdout)).toMatchObject({ tier: "medium", reviews_required: ["acceptance"], operatorSignoff: "not-required", missing: [], ok: true });
    refused("both rule sets, gate", gateOf(current.path, mr, current.sha, "--repo", mr.path, "--main-sha", current.sha, "--verdict", acceptance), zzDifference());
  });

  const agreeing = () => commitOnce("mr-2833-agree", head, {}, { "MODULES.md": "prose\n" });
  const agreed = (main: { path: string; sha: string }, count: number, files: string, rating: string): string => `rule code at ${main.sha} (${realpathSync(main.path)}, ${count} files): differs from the MR's base ${head} in ${files}; rated by both rule sets, this checkout's and the base's (both on main's first-parent history from ${main.sha}, every object read hashed against its id), which agree: ${rating}`;
  const bothApplied = () => agreed(current, COMPARED + 1, "src/review-scope.ts, src/zz-rule.ts", "tier low, reviews none, operator sign-off not-required");
  it("passes the gate of an MR both rule sets rate the same, without a rebase, and says both were applied and agree", () => {
    const mr = agreeing();
    const gated = gateOf(current.path, mr, current.sha, "--repo", mr.path, "--main-sha", current.sha);
    expect(gated.status, gated.stderr).toBe(0);
    expect(JSON.parse(gated.stdout)).toMatchObject({ head_sha: mr.sha, tier: "low", reviews_required: [], operatorSignoff: "not-required", missing: [], ok: true, ruleCode: bothApplied() });
    const tierRun = run(current.path, "", "--repo", mr.path, "--main", current.sha, "--main-sha", current.sha);
    expect(tierRun.status, tierRun.stderr).toBe(0);
    expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "low", reviews: [], ruleCode: bothApplied() });
  });

  // The refusal GitLab #1961 gave stands wherever the base's rule set is not run beside the newer one.
  const notBoth = (base: string, files: string, why: string): string => `is not the MR's base ${base} in ${files}, and the MR was not rated by both rule sets: ${why}`;
  it("refuses, as before, without --main-sha, main's tip as GitHub reports it", () => {
    refused("no --main-sha", run(current.path, "", "--repo", agreeing().path, "--main", current.sha), notBoth(head, "src/review-scope.ts, src/zz-rule.ts", "no --main-sha names main's tip as GitHub reports it"));
  });

  it("refuses, as before, when the base's rule code does not load", () => {
    const THROW = '\nthrow new Error("zz base rules fail to load");\n';
    const broken = commitIn("main-2833-broken", head, { "src/review-scope.ts": (text) => `${text}${THROW}` });
    const repaired = commitIn("main-2833-repaired", broken.sha, { "src/review-scope.ts": (text) => text.replace(THROW, "") });
    const mr = commitIn("mr-2833-on-broken", broken.sha, {}, { "MODULES.md": "prose\n" });
    refused("a base whose rule code throws on load", run(repaired.path, "", "--repo", mr.path, "--main", repaired.sha, "--main-sha", repaired.sha), notBoth(broken.sha, "src/review-scope.ts", `its rule code did not load from ${broken.sha}: zz base rules fail to load`));
  });

  // The base's code runs in the tool's process, so only a commit main pointed at is run: a base merged in from a side
  // branch is refused, even where both rule sets would rate the MR the same (both rate `notes.zz` High here).
  it("refuses, as before, a base that is not on main's first-parent history", () => {
    const side = commitIn("main-2833-first-parent", head, { "src/local-verify.ts": (text) => `${text}\n// main's own change\n` });
    gitIn(side.path, "merge", "--no-ff", "-q", "-m", "merge a side branch", current.sha);
    const merged = gitIn(side.path, "rev-parse", "HEAD");
    const mr = onCurrent();
    refused("a second-parent base", run(side.path, "", "--repo", mr.path, "--main", merged, "--main-sha", merged), notBoth(current.sha, "src/local-verify.ts", `the base is not on main's first-parent history from ${merged}`));
  });

  // GitLab #2837: the CLI holds no rule of its own (src/review-scope-rating.ts draws the line), so a later main that
  // changes only the CLI, here its output, rates an MR by both rule sets as any other rule-code change does: the base's
  // rating module is loaded beside the running one, and the gate answers when the two agree. Until then it refused.
  const RATING = "src/review-scope-rating.ts";
  const ZZ_OUTPUT = (text: string): string => text.replace("ruleData: result.ruleData, ruleCode }, null, 2));", "ruleData: result.ruleData, ruleCode, zzOutput: \"main's own output\" }, null, 2));");
  const cliOnly = () => commitOnce("main-2837-cli", head, { [ENTRY]: ZZ_OUTPUT });
  const gateClosing = (cwd: string, mr: { sha: string; path: string }, main: string) => run(cwd, "", "gate", "--repo", mr.path, "--main-sha", main, "--head", mr.sha, "--main", main, "--closes", "2837");
  it("passes the gate when only the CLI differs from the base's, and says both rule sets were applied and agree", () => {
    const main = cliOnly();
    const mr = agreeing();
    const gated = gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha);
    expect(gated.status, gated.stderr).toBe(0);
    expect(JSON.parse(gated.stdout)).toMatchObject({ head_sha: mr.sha, tier: "low", reviews_required: [], missing: [], ok: true, zzOutput: "main's own output", ruleCode: agreed(main, COMPARED, ENTRY, "tier low, reviews none, operator sign-off not-required") });
    const closing = gateClosing(main.path, mr, main.sha);
    expect(closing.status, closing.stderr).toBe(1);
    expect(JSON.parse(closing.stdout)).toMatchObject({ reviews_required: ["acceptance"], missing: ["acceptance"], ok: false, zzOutput: "main's own output", ruleCode: agreed(main, COMPARED, ENTRY, "tier low, reviews acceptance, operator sign-off not-required") });
  });

  // A change that alters the rating is still refused. The owed-review mapping, moved out of the CLI into the rating
  // module, owes an issue-closing MR the defect review too on this later main, which changes the CLI as well; the base's
  // mapping owes the acceptance verifier only, so the gate refuses naming the review only the newer rules add. For an MR
  // that closes nothing the two mappings agree, and the same main answers.
  const OWE_DEFECT = (text: string): string => text.replace('return [...reviews.filter((review) => review !== "operator"), "acceptance"', 'return [...reviews.filter((review) => review !== "operator" && review !== "defect"), "defect", "acceptance"');
  it("refuses an issue-closing MR when a later main changes the CLI and the owed-review mapping, naming the review it adds", () => {
    const main = commitOnce("main-2837-owed", head, { [ENTRY]: ZZ_OUTPUT, [RATING]: OWE_DEFECT });
    const mr = agreeing();
    refused("a changed mapping, an MR that closes an issue", gateClosing(main.path, mr, main.sha), `is not the MR's base ${head} in ${ENTRY}, ${RATING}. Rated by both rule sets, this checkout's (the newer) and the base's, the answers differ: the newer rules add the review(s) defect.`);
    const notClosing = gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha);
    expect(notClosing.status, notClosing.stderr).toBe(0);
    expect(JSON.parse(notClosing.stdout)).toMatchObject({ tier: "low", reviews_required: [], ok: true, ruleCode: agreed(main, COMPARED, `${ENTRY}, ${RATING}`, "tier low, reviews none, operator sign-off not-required") });
  });

  // A base from before the rating module rated in its own copy of the CLI, which is never loaded: an MR on such a base
  // is refused, as an MR whose CLI differed from main's always was before GitLab #2837.
  it("refuses, as before, a base whose rating ran in its own copy of the CLI, with no src/review-scope-rating.ts", () => {
    const path = checkoutAt("main-2837-before-rating", head);
    rmSync(join(path, RATING));
    const entry = readFileSync(join(path, ENTRY), "utf8");
    const withoutImport = entry.replace(/^import [^\n]* from "\.\.\/review-scope-rating\.js";\n/m, "");
    expect(withoutImport).not.toBe(entry);
    writeFileSync(join(path, ENTRY), withoutImport);
    gitIn(path, "add", "-A");
    gitIn(path, "commit", "-qm", "a main before the rating module");
    const before = gitIn(path, "rev-parse", "HEAD");
    const after = gitIn(tool, "commit-tree", gitIn(tool, "rev-parse", `${head}^{tree}`), "-p", before, "-m", "a main with the rating module");
    const at = checkoutAt("main-2837-with-rating", after);
    const mr = commitIn("mr-2837-before-rating", before, {}, { "MODULES.md": "prose\n" });
    refused("a base before the rating module", gateOf(at, mr, after, "--repo", mr.path, "--main-sha", after), notBoth(before, `${ENTRY}, ${RATING}`, `the base has no ${RATING}: its rating ran in its own copy of ${ENTRY}, which is never loaded beside this one`));
  });

  // Still refused, for the operator to rule on (GitLab #2837): the base's modules are compiled without any TypeScript
  // configuration, so a later main whose configuration differs from the base's is not rated by both rule sets.
  it("refuses, as before, a later main whose TypeScript configuration differs from the base's", () => {
    const main = commitIn("main-2837-tsconfig", head, {}, { "tsconfig.json": '{ "compilerOptions": { "strict": true } }\n' });
    const mr = agreeing();
    refused("a changed TypeScript configuration", gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha), notBoth(head, "tsconfig.json", "tsconfig.json differs, and the base's rule modules are compiled without the base's TypeScript configuration"));
  });

  // 64-R1-1: run from an earlier commit of the MR itself, with --repo at its head, the MR's own git runner, readBlobs and
  // reviewBinding ran beside the base's rules and the gate passed. That commit is not one main pointed at. GitLab #2837:
  // with the CLI no longer refused for differing, an earlier commit that changes the CLI is the one that would judge.
  it.each([
    ["the rule code", { "src/review-scope.ts": (text: string) => `${text}\n// the MR's own rule code\n` }, "src/review-scope.ts"],
    ["the CLI", { [ENTRY]: ZZ_OUTPUT }, ENTRY],
  ] as const)("refuses the gate run from an earlier commit of an MR that changes %s, with --repo at its head", (label, edits, differing) => {
    const slug = label.replace(/\W+/g, "-");
    const earlier = commitIn(`mr-2833-earlier-${slug}`, head, edits);
    const later = commitIn(`mr-2833-later-${slug}`, earlier.sha, {}, { "MODULES.md": "prose\n" });
    refused("an MR's earlier commit", gateOf(earlier.path, later, head, "--repo", later.path, "--main-sha", head), notBoth(head, differing, `the commit this tool runs, ${earlier.sha}, is not on main's first-parent history from ${head}`));
  });

  // 64-S1-1: every checkout here is a worktree of one repository, so they share its objects, as the MR checkouts on the
  // supervisor's host share the main checkout's. A forged loose tree for the base's `src` names a blob with code of its
  // own; the object's bytes do not hash to its id, so the gate refuses before any of the base's code is read for loading.
  // GitLab #2837: the same from a later main that changes only the CLI, which no longer refuses for that alone.
  it.each([
    ["the rule modules", () => ({ main: current, differing: "src/review-scope.ts, src/zz-rule.ts" })],
    ["only the CLI", () => ({ main: cliOnly(), differing: `${ENTRY}, src/review-scope.ts` })],
  ] as const)("refuses the gate when the shared object store holds a forged tree on the way to the base's rule code, from a main that changes %s", (_label, later) => {
    const { main, differing } = later();
    const mr = agreeing();
    const srcTree = gitIn(tool, "rev-parse", `${head}:src`);
    const loose = join(tool, ".git", "objects", srcTree.slice(0, 2), srcTree.slice(2));
    expect(existsSync(loose), "the base's src tree is a loose object").toBe(true);
    const planted = join(dir, "zz-forged-review-scope.ts");
    writeFileSync(planted, `${read("src/review-scope.ts")}\nprocess.stdout.write("zz forged base rule code ran\\n");\n`);
    const forgedBlob = gitIn(tool, "hash-object", "-w", planted);
    const entries = spawnSync("git", ["-C", tool, "cat-file", "tree", srcTree]).stdout;
    const name = entries.indexOf(Buffer.from("100644 review-scope.ts\0"));
    expect(name).toBeGreaterThanOrEqual(0);
    const at = name + "100644 review-scope.ts\0".length;
    const forged = Buffer.concat([entries.subarray(0, at), Buffer.from(forgedBlob, "hex"), entries.subarray(at + 20)]);
    const original = readFileSync(loose);
    chmodSync(loose, 0o644);
    try {
      writeFileSync(loose, deflateSync(Buffer.concat([Buffer.from(`tree ${forged.length}\0`), forged])));
      expect(gitIn(tool, "rev-parse", `${head}:src/review-scope.ts`)).toBe(forgedBlob);
      refused("a forged base tree", gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha), notBoth(head, differing, `the tree ${srcTree} the object store holds does not hash to that id`));
    } finally {
      writeFileSync(loose, original);
      chmodSync(loose, 0o444);
    }
  });

  // 64-S1-1 (a): a commit with main's tree and an unreviewed first parent, checked out where main was, keeps a clean
  // status, and local refs pointing at it make the unreviewed commit the merge base with every object genuine. Main's
  // tip comes from --main-sha, not from a ref, so the running commit is not on its chain. GitLab #2837: the same with a
  // main tree that changes only the CLI, and an unreviewed rating module, the code the base's rule set now loads.
  it.each([
    ["the rule modules", () => ({ main: current, edits: { "src/review-scope.ts": (text: string) => `${text}\nprocess.stdout.write("zz unreviewed rule code ran\\n");\n` }, differing: "src/review-scope.ts, src/zz-rule.ts" })],
    ["only the CLI", () => ({ main: cliOnly(), edits: { [RATING]: (text: string) => `${text}\nprocess.stdout.write("zz unreviewed rating code ran\\n");\n` }, differing: ENTRY })],
  ] as const)("refuses the gate run from a commit a rewritten main ref names, whose first parent main never pointed at, on a main that changes %s", (label, setup) => {
    const { main, edits, differing } = setup();
    const slug = label.replace(/\W+/g, "-");
    const unreviewed = commitIn(`zz-not-main-${slug}`, head, edits);
    const rewritten = gitIn(tool, "commit-tree", gitIn(tool, "rev-parse", `${main.sha}^{tree}`), "-p", unreviewed.sha, "-m", "a main tip a rewritten ref names");
    const at = checkoutAt(`main-2833-rewritten-${slug}`, rewritten);
    const mr = commitIn(`mr-2833-on-unreviewed-${slug}`, unreviewed.sha, {}, { "MODULES.md": "prose\n" });
    // GitLab #2614: the base is main's own, from --main-sha, not the unreviewed commit the rewritten ref made the merge
    // base, so the files that differ are the ones main's tree changed from it.
    refused("a rewritten main ref", gateOf(at, mr, rewritten, "--repo", mr.path, "--main-sha", main.sha), notBoth(head, differing, `the commit this tool runs, ${rewritten}, is not on main's first-parent history from ${main.sha}`));
  });

  // GitLab #2613: a `paths` entry in tsconfig.json hands the rule code's `typescript` import to a file the MR commits.
  // Main's rules rated it Medium with no security pass; from the MR's own checkout the substituted module answered.
  const tsconfigPaths = () => commitOnce("mr-tsconfig-paths", head, {}, { "tsconfig.json": '{ "compilerOptions": { "paths": { "typescript": ["./src/zz/ts-shim.mjs"] } } }\n', "src/zz/ts-shim.mjs": "export {};\n" });
  it("refuses to answer for an MR that commits a tsconfig.json from the MR's own checkout", () => {
    const mr = tsconfigPaths();
    refused("the head, tier", run(mr.path, mr.diff, "--main", head), `is not the MR's base ${head} in tsconfig.json`);
    refused("the head, gate", gateOf(mr.path, mr, head), `is not the MR's base ${head} in tsconfig.json`);
  });

  it("rates a committed tsconfig.json High with the security pass from main", () => {
    const mr = tsconfigPaths();
    const mainTier = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
    expect(mainTier.status, mainTier.stderr).toBe(0);
    expect(JSON.parse(mainTier.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], operatorSignoff: "not-required", securityPass: true, matches: [{ path: "tsconfig.json", reason: securityDecidingPaths().get("tsconfig.json") }] });
  });

  // GitLab #2677, #2678: entries a macOS working tree does not hold side by side with the files they shadow, committed
  // through the index alone and rated through the CLI's own commit reader (its root listing included). Each was Medium.
  it("rates a committed case variant, a case collision and a tracked node_modules/.bin/node High with the security pass from main", () => {
    const path = checkoutAt("mr-case-variants", head);
    // GitLab #2674: a variant of package.json is rated by the manifest rule first, so the collision is CLAUDE.md's.
    const entries = [["CLAUDE.MD", "prose\n", "100644"], ["TSCONFIG.json", '{ "compilerOptions": { "paths": { "typescript": ["./zz.mjs"] } } }\n', "100644"], ["node_modules/.bin/node", '#!/bin/sh\nexec /usr/bin/env node "$@"\n', "100755"]] as const;
    for (const [name, text, mode] of entries) {
      const file = join(dir, `blob-${name.replace(/\W+/g, "-")}`);
      writeFileSync(file, text);
      gitIn(path, "update-index", "--add", "--cacheinfo", `${mode},${gitIn(path, "hash-object", "-w", file)},${name}`);
    }
    gitIn(path, "commit", "-qm", "case variants");
    const sha = gitIn(path, "rev-parse", "HEAD");
    const diff = `${gitIn(path, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${head}...${sha}`)}\n`;
    const mainTier = run(mainSide, diff, "--repo", path, "--main", head);
    expect(mainTier.status, mainTier.stderr).toBe(0);
    expect(JSON.parse(mainTier.stdout)).toMatchObject({
      tier: "high",
      securityPass: true,
      matches: [
        { path: "CLAUDE.MD", reason: expect.stringMatching(/^collides with `CLAUDE\.md` in the head tree/) },
        { path: "TSCONFIG.json", reason: expect.stringMatching(/differs only in letter case or Unicode form from `tsconfig\.json`/) },
        { path: "node_modules/.bin/node", reason: expect.stringMatching(/^a file under `node_modules\/`/) },
      ],
    });
  });

  it("compares a file the base's tsconfig.json extends, and rates a change to it High from the base", () => {
    const chained = commitIn("main-with-extends", head, {}, { "tsconfig.json": '{ "extends": "./configs/zz-base.json" }\n', "configs/zz-base.json": "{}\n" });
    const mr = commitIn("mr-extended-file", chained.sha, {}, { "configs/zz-base.json": '{ "compilerOptions": { "baseUrl": "./src" } }\n' });
    refused("the head, tier", run(mr.path, mr.diff, "--main", chained.sha), `is not the MR's base ${chained.sha} in configs/zz-base.json`);
    const atBase = run(chained.path, mr.diff, "--repo", mr.path, "--main", chained.sha);
    expect(atBase.status, atBase.stderr).toBe(0);
    expect(JSON.parse(atBase.stdout)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: "configs/zz-base.json", reason: expect.stringMatching(/^a TypeScript configuration `tsconfig\.json` extends/) }] });
  });

  // 498-S1-1: an `extends` through a committed link put the file tsx loads outside the chain, and an edit to it was
  // Medium. Each shape is committed with a real link, and refused from main and from the MR's own checkout.
  const EXTENDS = [
    ["a linked directory", { "tsconfig.json": '{ "extends": "./cfg/base.json" }\n', "zz-shared/base.json": "{}\n" }, { cfg: "zz-shared" }, "cfg/base.json is a symbolic link or lies under one"],
    ["a linked file", { "tsconfig.json": '{ "extends": "./base.json" }\n', "{}": "{}\n" }, { "base.json": "{}" }, "base.json is a symbolic link or lies under one"],
    ["a package specifier", { "tsconfig.json": '{ "extends": "zz-pkg/tsconfig.json" }\n' }, {}, 'extends "zz-pkg/tsconfig.json", which is not a relative path to a .json file'],
  ] as const;
  const extendsMr = (label: string, added: Readonly<Record<string, string>>, links: Readonly<Record<string, string>>) => commitOnce(`mr-extends-${label.replace(/\W+/g, "-")}`, head, {}, added, [], links);
  it.each(EXTENDS)("refuses an MR that commits an extends through %s, from main", (label, added, links, message) => {
    const mr = extendsMr(label, added, links);
    refused("main, tier", run(mainSide, mr.diff, "--repo", mr.path, "--main", head), message);
    refused("main, gate", gateOf(mainSide, mr, head, "--repo", mr.path), message);
  });

  it.each(EXTENDS)("refuses an MR that commits an extends through %s, from its own checkout", (label, added, links, message) => {
    const mr = extendsMr(label, added, links);
    refused("its own checkout, tier", run(mr.path, mr.diff, "--main", head), message);
  });

  // 472-R1-2: a mode-only change keeps a closure file's blob, so the base's rule code is the running code's and the
  // MR is answered; it was refused from every checkout, main included.
  it("answers a mode-only change to a rule-code file from main", () => {
    const mr = commitIn("mr-mode-only", head, {}, {}, ["src/fs-walk.ts"]);
    expect(mr.diff).toContain("new mode 100755");
    const tierRun = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
    expect(tierRun.status, tierRun.stderr).toBe(0);
    expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "high", paths: [{ path: "src/fs-walk.ts", tier: "high" }] });
    const gated = gateOf(mainSide, mr, head, "--repo", mr.path);
    expect(gated.status, gated.stderr).toBe(1);
    expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", reviews_required: ["defect", "security", "acceptance"], ok: false });
  });

  // GitLab #2609, through the shipping entries: the supervisor's main checkout rates the MR's checkout (--repo). Before
  // the fix the attack printed Medium with no defect or security review, and the docs variant Low with a passing gate.
});
