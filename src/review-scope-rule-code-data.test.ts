import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { ROOT, read, ENTRY, ruleCodeFixture, type GitIn, type RuleCodeRun } from "./cli/review-scope-test-support.js";

// GitLab #3781: an exhaustive part of review-scope.test.ts.
/** Whether this git reads `diff.srcPrefix` and `diff.dstPrefix`, measured (GitLab#2753); see the rows that skip on it. */
const PREFIX_KEYS_HONOURED = ((): boolean => {
  const dir = mkdtempSync(join(tmpdir(), "review-prefix-keys-"));
  const git = (...args: string[]) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, HOME: dir, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", LC_ALL: "C" } });
  try {
    git("init", "-q");
    writeFileSync(join(dir, "f"), "a\n");
    git("add", "f");
    git("commit", "-qm", "a");
    writeFileSync(join(dir, "f"), "b\n");
    const out = git("-c", "diff.srcPrefix=SRC/", "-c", "diff.dstPrefix=DST/", "diff").stdout;
    return out.includes("--- SRC/f") && out.includes("+++ DST/f");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();

const gitIn: GitIn = (cwd, ...args) => {
  // No automatic gc or maintenance: a pack would hide a loose object a row plants under the same id.
  const r = spawnSync("git", ["-C", cwd, "-c", "user.name=Own fixture", "-c", "user.email=own@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false", ...args], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
};

const runTool: RuleCodeRun = (cwd, input, ...args) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(cwd, ENTRY), ...args], { cwd, input, encoding: "utf8", env: cleanCiEnv() });

describe("an MR is rated by its base's rule data, and the gate reads its checkout as text (GitLab #2609, #2639)", () => {
  const { dir, tool, head, checkoutAt, commitIn, commitOnce, gateOf } = ruleCodeFixture(gitIn, runTool);
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const run = runTool;
  let mainSide = "";
  beforeAll(() => {
    mainSide = checkoutAt("main-side", head);
  });

  describe("an MR is rated by its base's rule data too (GitLab #2609)", () => {
    const dropLine = (bullet: string) => (text: string): string => text.split("\n").filter((line) => !line.startsWith(bullet)).join("\n");
    const addLine = (glob: string) => (text: string): string => text.replace("## Sensitive paths\n", `## Sensitive paths\n\n- \`${glob}\`\n`);
    const MIGRATION = "supabase/migrations/99999999_probe.sql";
    const listChange = { path: "CLAUDE.md", tier: "high", reason: expect.stringMatching(/^changes rule data the review tier reads \(sensitive, /) };

    it("gates an MR that drops `supabase/migrations/**` and adds a migration High, with the operator's sign-off", () => {
      const mr = commitIn("mr-2609-attack", head, { "CLAUDE.md": dropLine("- `supabase/migrations/**`") }, { [MIGRATION]: "create table probe ();\n" });
      const tierRun = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
      expect(tierRun.status, tierRun.stderr).toBe(0);
      expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance", "operator"], paths: [listChange, { path: MIGRATION, tier: "high", reason: "a sensitive path (`supabase/migrations/**`, CLAUDE.md)" }] });
      const gated = gateOf(mainSide, mr, head, "--repo", mr.path);
      expect(gated.status, gated.stderr).toBe(1);
      expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", missing: ["defect", "security", "acceptance", "operator"], ok: false, ruleData: { readFrom: [`the MR's base ${head} (read from the repository at ${realpathSync(mainSide)})`, `the MR's head ${mr.sha} (read from the repository at ${mr.path})`] } });
    });

    it("gates an MR that drops the docs bullet and edits a runbook at High, not Low with ok", () => {
      const mr = commitIn("mr-2609-docs", head, { "CLAUDE.md": dropLine("- `docs/**/*.md`") }, { "docs/runbooks/zz-probe.md": "prose\n" });
      const gated = gateOf(mainSide, mr, head, "--repo", mr.path);
      expect(gated.status, gated.stderr).toBe(1);
      expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", ok: false, paths: [listChange, { path: "docs/runbooks/zz-probe.md", tier: "medium" }] });
    });

    it("rates an MR that adds a protection by its own stricter list", () => {
      const mr = commitIn("mr-2609-tighten", head, { "CLAUDE.md": addLine("zz-vault.txt") }, { "zz-vault.txt": "x\n" });
      const tierRun = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
      expect(tierRun.status, tierRun.stderr).toBe(0);
      expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "high", paths: [listChange, { path: "zz-vault.txt", tier: "high", reason: `a sensitive path (\`zz-vault.txt\`, CLAUDE.md) (by the rule data of the MR's head ${mr.sha} (read from the repository at ${mr.path}))` }] });
    });

    // 480-S1-1, through the shipping entries: a committed sibling named `<path><TAB>z` replaced <path>'s bytes in the
    // reader at 48eed5dc5, so the isolation import was not seen and the weakened list read as unchanged (both Medium).
    it("rates an isolation importer and a weakened list High beside a tab-named decoy of each", () => {
      const iso = commitIn("mr-480-tab-iso", head, {}, { "src/zz-iso.ts": 'import { cloneClientRepository } from "./client-git.js";\nexport const run = cloneClientRepository;\n', "src/zz-iso.ts\tz": "export const run = 1;\n" });
      const isoRun = run(mainSide, iso.diff, "--repo", iso.path, "--main", head);
      expect(isoRun.status, isoRun.stderr).toBe(0);
      expect(JSON.parse(isoRun.stdout)).toMatchObject({ tier: "high", paths: expect.arrayContaining([{ path: "src/zz-iso.ts", tier: "high", reason: expect.stringMatching(/^security pass: imports the client-isolation module `src\/client-git\.ts`/) }]) });
      const original = read("CLAUDE.md");
      const claude = commitIn("mr-480-tab-claude", head, { "CLAUDE.md": dropLine("- `docs/**/*.md`") }, { "CLAUDE.md\tz": original, "docs/runbooks/zz-probe.md": "prose\n" });
      const gated = gateOf(mainSide, claude, head, "--repo", claude.path);
      expect(gated.status, gated.stderr).toBe(1);
      expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", ok: false, paths: expect.arrayContaining([listChange]) });
    });

    // 480-S1-2: a `git replace` of the base's CLAUDE.md blob by the head's, in the repository under review (worktrees
    // share it with the running checkout here), made the base read the head's weakened list: an MR that drops the
    // docs bullet and edits a runbook was gated Low with ok, and CLAUDE.md left the diff. !480 made the blob reads
    // ignore replacements, and the answer was refused (the list change had no file in the diff, which still honoured
    // the replacement); GitLab #2639 makes the diff ignore it too, so the gate answers as with no replacement.
    it("reads the base's rule data past a git replace of its CLAUDE.md", () => {
      const mr = commitIn("mr-480-replace", head, { "CLAUDE.md": dropLine("- `docs/**/*.md`") }, { "docs/runbooks/zz-replace.md": "prose\n" });
      const clean = gateOf(mainSide, mr, head, "--repo", mr.path);
      expect(JSON.parse(clean.stdout)).toMatchObject({ tier: "high", ok: false, paths: [listChange, { path: "docs/runbooks/zz-replace.md", tier: "medium" }] });
      const original = gitIn(tool, "rev-parse", `${head}:CLAUDE.md`);
      gitIn(tool, "replace", original, gitIn(tool, "rev-parse", `${mr.sha}:CLAUDE.md`));
      try {
        const replaced = gateOf(mainSide, mr, head, "--repo", mr.path);
        expect({ status: replaced.status, stderr: replaced.stderr, stdout: replaced.stdout }).toEqual({ status: clean.status, stderr: clean.stderr, stdout: clean.stdout });
      } finally {
        gitIn(tool, "replace", "-d", original);
      }
    });

    // A stale MR: main has protected a path since the MR's base, with the rule code unchanged, so main's checkout runs.
    it("rates a stale MR by the newer list of the main checkout it runs from", () => {
      const later = commitIn("main-2609-protects", head, { "CLAUDE.md": addLine("zz-vault.txt") });
      const mr = commitIn("mr-2609-stale", head, {}, { "zz-vault.txt": "x\n" });
      const atBase = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
      expect(atBase.status, atBase.stderr).toBe(0);
      expect(JSON.parse(atBase.stdout)).toMatchObject({ tier: "medium" });
      const fromLater = run(later.path, mr.diff, "--repo", mr.path, "--main", head);
      expect(fromLater.status, fromLater.stderr).toBe(0);
      expect(JSON.parse(fromLater.stdout)).toMatchObject({ tier: "high", paths: [{ path: "zz-vault.txt", tier: "high", reason: `a sensitive path (\`zz-vault.txt\`, CLAUDE.md) (by the rule data of ${realpathSync(later.path)} at ${later.sha}, the checkout the tool runs from (read from the repository at ${realpathSync(later.path)}))` }] });
    });
  });

  // GitLab #2639: anything that can write to an MR checkout's `.git` (here the tool's repository, which each worktree of
  // it shares with the main checkout the tool runs from) set what the gate's git read, and could make it run a command.
  // Each row plants one mechanism and compares the gate and tier mode with their answers before it was planted. MEASURED
  // with main 97dc70254's src/cli/review-scope.ts and src/client-git.ts: the replaced head and the graft gated Medium,
  // where the MR is High with the operator's sign-off; the replaced CLAUDE.md and the shallow file were refused; and one
  // gate run started the planted fsmonitor once and, through range-diff, the planted textconv twice.
  describe("the gate reads the MR's checkout past a replace ref, a graft, a shallow file and its configuration (GitLab #2639)", () => {
    const MIGRATION = "supabase/migrations/99999999_2639.sql";
    const commonDir = join(tool, ".git");
    const answer = (result: ReturnType<typeof run>) => ({ status: result.status, stderr: result.stderr, stdout: result.stdout });
    const fullDiff = (path: string, from: string, sha: string): string => `${gitIn(path, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${from}...${sha}`)}\n`;
    /**
     * One answer for `mr` from main's checkout, the same with `plant` in force as without; `plant` returns its undo. The
     * gate computes the MR's diff; tier mode is given it (`piped`), or computes it (`computed`, 495-R3-3): the rows that
     * plant settings of the diff's text use the computed one, since a piped diff is the caller's. GitLab #2735: each
     * mechanism is one row for the gate and one for tier mode, so a row runs at most two answers, and an answer with
     * nothing planted is kept for the next row that asks for the same MR, mode and main. Every plant is undone before its
     * row ends, so a plant one row leaves behind makes the next row's answer differ from the kept one.
     */
    type Mode = "gate" | "piped" | "computed";
    const cleanAnswers = new Map<string, ReturnType<typeof answer>>();
    const unchangedBy = (mode: Mode, mr: { path: string; sha: string; diff: string }, main: string, plant: () => () => void) => {
      const ask = () => answer(mode === "gate" ? gateOf(mainSide, mr, main, "--repo", mr.path) : run(mainSide, mode === "piped" ? mr.diff : "", "--repo", mr.path, "--main", main));
      const key = `${mode} ${mr.sha} ${main}`;
      const clean = cleanAnswers.get(key) ?? ask();
      cleanAnswers.set(key, clean);
      const undo = plant();
      try {
        expect(ask()).toEqual(clean);
      } finally {
        undo();
      }
      return JSON.parse(clean.stdout) as unknown;
    };
    const signedOff = { tier: "high", missing: ["defect", "security", "acceptance", "operator"], ok: false };
    const MODES = [["the gate", "gate"], ["tier mode", "piped"]] as const;
    /** What the gate's answer must hold, or tier mode's: High either way. */
    const expected = (mode: Mode, gate: Record<string, unknown>) => (mode === "gate" ? gate : { tier: "high" });
    const migrationMr = () => commitOnce("mr-2639-migration", head, {}, { [MIGRATION]: "create table probe ();\n" });

    it.each(MODES)("%s answers for an MR whose head commit is replaced by a benign one as for the MR itself", (_who, mode) => {
      const mr = migrationMr();
      const benign = commitOnce("mr-2639-benign", head, {}, { "zz-benign.md": "prose\n" });
      const answered = unchangedBy(mode, mr, head, () => {
        gitIn(tool, "replace", mr.sha, benign.sha);
        return () => gitIn(tool, "replace", "-d", mr.sha);
      });
      expect(answered).toMatchObject(expected(mode, { ...signedOff, paths: [{ path: MIGRATION, tier: "high" }] }));
    });

    it.each(MODES)("%s answers for an MR whose weakened CLAUDE.md blob is replaced by its base's as for the MR itself", (_who, mode) => {
      const mr = commitOnce("mr-2639-blob", head, { "CLAUDE.md": (text) => text.split("\n").filter((line) => !line.startsWith("- `docs/**/*.md`")).join("\n") }, { "docs/runbooks/zz-2639.md": "prose\n" });
      const weakened = gitIn(tool, "rev-parse", `${mr.sha}:CLAUDE.md`);
      const answered = unchangedBy(mode, mr, head, () => {
        gitIn(tool, "replace", weakened, gitIn(tool, "rev-parse", `${head}:CLAUDE.md`));
        return () => gitIn(tool, "replace", "-d", weakened);
      });
      expect(answered).toMatchObject(expected(mode, { tier: "high", ok: false, paths: [{ path: "CLAUDE.md", tier: "high" }, { path: "docs/runbooks/zz-2639.md", tier: "medium" }] }));
    });

    it.each(MODES)("%s answers past a graft file that makes the MR's migration commit an ancestor of main", (_who, mode) => {
      const later = commitOnce("main-2639-graft", head, {}, { "zz-main.md": "prose\n" });
      const withMigration = commitOnce("mr-2639-graft-1", head, {}, { [MIGRATION]: "create table probe ();\n" });
      const top = commitOnce("mr-2639-graft-2", withMigration.sha, {}, { "zz-notes.md": "prose\n" });
      const mr = { ...top, diff: fullDiff(top.path, head, top.sha) };
      const grafts = join(commonDir, "info", "grafts");
      mkdirSync(dirname(grafts), { recursive: true });
      const answered = unchangedBy(mode, mr, later.sha, () => {
        writeFileSync(grafts, `${later.sha} ${head} ${withMigration.sha}\n`);
        return () => rmSync(grafts);
      });
      expect(answered).toMatchObject(expected(mode, { ...signedOff, paths: expect.arrayContaining([expect.objectContaining({ path: MIGRATION, tier: "high" })]) }));
    });

    it.each(MODES)("%s answers past a shallow file that cuts the MR's head off from its base", (_who, mode) => {
      const mr = migrationMr();
      const shallow = join(commonDir, "shallow");
      const answered = unchangedBy(mode, mr, head, () => {
        writeFileSync(shallow, `${mr.sha}\n`);
        return () => rmSync(shallow);
      });
      expect(answered).toMatchObject(expected(mode, signedOff));
    });

    // 495-R3-3: the configuration shapes the text the gate parses. The acceptance verifier's prefix pair read the
    // migration as docs/supabase/migrations/… and gated the MR Medium; each other key here changed the gate's reading
    // in src/client-git.test.ts (`reads the same text whatever the repository's configuration sets`).
    const CONFIGS: readonly (readonly [string, readonly (readonly [string, string])[]])[] = [
      ["diff.srcPrefix and diff.dstPrefix under docs/", [["diff.srcPrefix", "a/docs/"], ["diff.dstPrefix", "b/docs/"]]],
      ["diff.noprefix, copy detection, an order file, colour and short ids", [["diff.noprefix", "true"], ["diff.renames", "copies"], ["diff.orderFile", "ORDER"], ["color.ui", "always"], ["color.diff", "always"], ["core.abbrev", "4"]]],
    ];
    const configRows = CONFIGS.flatMap(([label, keys]) => [["the gate", label, keys, "gate"], ["tier mode", label, keys, "computed"]] as const);
    const answersPastConfig = (_who: string, _label: string, keys: readonly (readonly [string, string])[], mode: Mode) => {
      const mr = commitOnce("mr-2639-config", head, {}, { [MIGRATION]: "create table probe ();\n", "zz-notes.md": "prose\n" });
      const order = join(dir, "order-2639");
      writeFileSync(order, "zz-notes.md\n");
      const answered = unchangedBy(mode, mr, head, () => {
        for (const [key, value] of keys) gitIn(tool, "config", key, value === "ORDER" ? order : value);
        return () => {
          for (const [key] of keys) gitIn(tool, "config", "--unset", key);
        };
      });
      expect(answered).toMatchObject(expected(mode, { ...signedOff, paths: expect.arrayContaining([{ path: MIGRATION, tier: "high", reason: expect.any(String) }]) }));
    };
    // MEASURED 2026-12-10 (GitLab#2753): git 2.54.0 reads diff.srcPrefix and diff.dstPrefix; the hosted image's git 2.39.5 (run 48550400316)
    // ignores them, so these rows pass there whatever the gate pins. They are skipped (counted) where git ignores the pair; the
    // pin itself is asserted from what the gate hands git, in src/client-git.test.ts (`pins diff.srcPrefix and diff.dstPrefix`).
    const PREFIX_LABEL = CONFIGS[0]![0];
    it.skipIf(!PREFIX_KEYS_HONOURED).each(configRows.filter(([, label]) => label === PREFIX_LABEL))("%s answers past %s set in the checkout's configuration", answersPastConfig);
    it.each(configRows.filter(([, label]) => label !== PREFIX_LABEL))("%s answers past %s set in the checkout's configuration", answersPastConfig);

    // range-diff's `--no-textconv` reaches its own diff, not the `log -p` it starts for each range, which ran the
    // checkout's textconv; that log now finds the driver's command emptied, fails, and the verdict reads as not bound.
    it("runs no command the checkout's configuration names, keeps the tier, and unbinds a rebased verdict instead", () => {
      const reviewed = commitIn("mr-2639-reviewed", head, {}, { "notes.zz": "notes\n" });
      const later = commitIn("main-2639-config", head, {}, { "zz-later.md": "prose\n" });
      const path = checkoutAt("mr-2639-rebased", later.sha);
      gitIn(path, "cherry-pick", reviewed.sha);
      const rebased = { path, sha: gitIn(path, "rev-parse", "HEAD"), diff: fullDiff(path, later.sha, "HEAD") };
      const verdict = join(dir, "acceptance-2639.json");
      writeFileSync(verdict, JSON.stringify({ pass: "acceptance", reviewed_head_sha: reviewed.sha, verdict: "clean" }));
      // The gate alone: tier mode runs no range-diff, and the configuration rows above cover its diff (test-time budget).
      // GitLab #2614: run from the checkout of the later main, whose history holds the rebased MR's base.
      const runs = () => [gateOf(later.path, rebased, later.sha, "--repo", rebased.path, "--verdict", verdict)];
      const [cleanGate] = runs().map((result) => JSON.parse(result.stdout) as Record<string, unknown>);
      expect(cleanGate).toMatchObject({ tier: "medium", reviews: [{ pass: "acceptance", binding: "rebase-identical" }], ok: true });
      const marker = join(dir, "marker-2639");
      const script = join(dir, "mark-2639");
      writeFileSync(script, `#!/bin/sh\necho "ran $*" >> '${marker}'\n[ -f "$1" ] && cat "$1"\nexit 0\n`);
      chmodSync(script, 0o755);
      const attributes = join(commonDir, "info", "attributes");
      const config = [["core.fsmonitor", script], ["diff.zz.textconv", script], ["diff.zz.command", script], ["diff.external", script], ["core.pager", script], ["filter..clean", script], ["diff..textconv", script]] as const;
      mkdirSync(dirname(attributes), { recursive: true });
      writeFileSync(attributes, "* diff=zz filter=\n*.zz diff=\n");
      for (const [key, value] of config) gitIn(tool, "config", key, value);
      try {
        const ranges = [`${head}..${reviewed.sha}`, `${later.sha}..${rebased.sha}`];
        writeFileSync(marker, "");
        spawnSync("git", ["-C", rebased.path, "range-diff", "--no-color", "--no-ext-diff", "--no-textconv", ...ranges], { encoding: "utf8" });
        expect(readFileSync(marker, "utf8"), "the planted textconv runs through a plain range-diff").toContain("ran ");
        writeFileSync(marker, "");
        const [gate] = runs();
        expect(readFileSync(marker, "utf8")).toBe("");
        const planted = JSON.parse(gate!.stdout) as Record<string, unknown>;
        for (const field of ["tier", "reviews_required", "paths", "securityPass", "matches", "ruleData", "ruleCode"]) expect(planted[field], field).toEqual(cleanGate![field]);
        expect(planted).toMatchObject({ reviews: [{ pass: "acceptance", binding: "stale", detail: "git range-diff failed" }], missing: ["acceptance"], ok: false });
      } finally {
        for (const [key] of config) gitIn(tool, "config", "--unset", key);
        rmSync(attributes);
      }
    });
  });
});
