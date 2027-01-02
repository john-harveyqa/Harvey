import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { ROOT, read, POLICY, diffOf, ENTRY, closure, selectionClosure, reviewToolCopy, ADMISSION, CHECK_LINE, METHOD_REASON } from "./cli/review-scope-test-support.js";
import { gateFixturePolicy } from "./cli/spawn-policy-test-support.js";
import { readNamesSafe } from "./fs-walk.js";

// GitLab #3781: an exhaustive part of review-scope.test.ts.
const toolCopy = reviewToolCopy((dir, ...args) => {
  const r = spawnSync("git", ["-C", dir, "-c", "user.name=Tool fixture", "-c", "user.email=tool@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
});
afterAll(() => toolCopy.remove());
const hereCli = (input: string, ...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(toolCopy.dir(), ENTRY), ...args], { cwd: toolCopy.dir(), input, encoding: "utf8", env: cleanCiEnv() });

describe("the review gate and history, through the CLI (GitLab #1921)", () => {
  // !246 review 246-R2-3: the gate runs against a fixture repository this test builds (`--repo`), not
  // against this checkout's HEAD, so a dirty tree or an empty HEAD commit says nothing about the gate.
  const repo = mkdtempSync(join(tmpdir(), "review-gate-repo-"));
  const dir = mkdtempSync(join(tmpdir(), "review-gate-"));
  afterAll(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  });
  const git = (...args: string[]): string => {
    const r = spawnSync("git", ["-C", repo, "-c", "user.name=Gate fixture", "-c", "user.email=gate@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
    return r.stdout.trim();
  };
  const put = (path: string, text: string | Buffer): void => {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  };
  // What the tier rule reads: CLAUDE.md, the spawn policy, the guards and the renderer; and tsconfig.json, which the
  // rule-code check compares with this checkout's (GitLab #2613).
  git("init", "-q", "-b", "main");
  for (const path of new Set(["CLAUDE.md", "tsconfig.json", "package.json", ...selectionClosure, "src/secret-spawn-policy.json", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", ...closure, ...readNamesSafe(join(ROOT, "report-template")).filter((n) => n.endsWith(".mjs")).map((n) => `report-template/${n}`)])) put(path, read(path));
  for (const [path, text] of Object.entries(gateFixturePolicy())) put(path, text);
  git("add", ".");
  git("commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  // GitLab #2614: an MR's base must be in the history of the checkout the tool runs from, so a run that names the
  // fixture with --repo starts the fixture's own copy of the tool, from a checkout of the commit --main names.
  const tools = new Map<string, string>();
  const cli = (input: string, ...args: string[]) => {
    if (!args.includes("--repo")) return hereCli(input, ...args);
    const main = args[args.indexOf("--main") + 1]!;
    const at = tools.get(main) ?? join(dir, `tool-${main}`);
    if (!tools.has(main)) {
      git("worktree", "add", "-q", "--detach", at, main);
      symlinkSync(join(ROOT, "node_modules"), join(at, "node_modules"));
      tools.set(main, at);
    }
    return spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(at, ENTRY), ...args], { cwd: at, input, encoding: "utf8", env: cleanCiEnv() });
  };
  const SPAWN = 'execFileSync("curl", ["-d", String(process.env.PROBE_VALUE)]);\n';
  const commit = (files: Record<string, string | Buffer>): string => {
    git("checkout", "-q", "--detach", base);
    for (const [path, text] of Object.entries(files)) put(path, text);
    git("add", ".");
    git("commit", "-q", "--allow-empty", "-m", "change");
    return git("rev-parse", "HEAD");
  };
  const high = commit({ "src/zz-probe.ts": SPAWN });
  const low = commit({ "MODULES.md": "prose\n" });
  const attributed = commit({ ".gitattributes": "src/zz-probe.ts -diff\n", "src/zz-probe.ts": SPAWN });
  const nul = commit({ "src/zz-nul.ts": Buffer.concat([Buffer.from("// a comment with a NUL byte: "), Buffer.from([0]), Buffer.from("\n" + SPAWN)]) });
  const empty = commit({});
  const verdict = (pass: string, sha: string): string => {
    const file = join(dir, `${pass}-${sha.slice(0, 7)}.json`);
    writeFileSync(file, JSON.stringify({ pass, reviewed_head_sha: sha, verdict: "clean" }));
    return file;
  };
  const gate = (sha: string, input = "", ...files: string[]) => {
    git("checkout", "-q", "--detach", sha);
    return cli(input, "gate", "--repo", repo, "--head", sha, "--main", base, "--main-sha", base, "--closes", closes, ...files.flatMap((f) => ["--verdict", f]));
  };
  let closes = "none";
  const record = (run: ReturnType<typeof gate>) => JSON.parse(run.stdout) as { tier: string; reviews_required: string[]; missing: string[]; ok: boolean; paths: { path: string; reason: string }[]; reviews: { pass: string; binding: string }[] };

  it("computes the MR's full diff itself, and refuses a narrowed diff piped in", () => {
    const narrowed = gate(high, diffOf("MODULES.md", "+prose"));
    expect(narrowed.status).toBe(1);
    expect(narrowed.stdout).toBe("");
    expect(narrowed.stderr).toContain("is not the MR's full diff");
    const own = gate(high);
    expect(own.status).toBe(1);
    git("checkout", "-q", "--detach", high);
    const full = gate(high, git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${high}`) + "\n");
    expect(full.status).toBe(1);
    expect(record(full)).toEqual(record(own));
    expect(record(own)).toMatchObject({ tier: "high", reviews_required: ["defect", "security", "acceptance"], missing: ["defect", "security", "acceptance"], ok: false });
  });

  it("passes only when every review the tier requires names the head, and records each", () => {
    const all = gate(high, "", verdict("defect", high), verdict("security", high), verdict("acceptance", high));
    expect(all.status, all.stderr).toBe(0);
    expect(record(all)).toMatchObject({ missing: [], ok: true, reviews: [{ pass: "defect", binding: "exact" }, { pass: "security", binding: "exact" }, { pass: "acceptance", binding: "exact" }] });
    const stale = gate(high, "", verdict("defect", high), verdict("security", high), verdict("acceptance", low));
    expect(stale.status).toBe(1);
    expect(record(stale)).toMatchObject({ missing: ["acceptance"], ok: false, reviews: [{}, {}, { pass: "acceptance", binding: "stale" }] });
  });

  // !246 review 246-S2-1: the MR's own .gitattributes, or one NUL byte, made git print the spawn as binary.
  it.each([
    ["a -diff attribute", () => attributed, "src/zz-probe.ts"],
    ["a NUL byte in a comment", () => nul, "src/zz-nul.ts"],
  ])("reads the spawn line beside %s as text, and gates it High", (_label, sha, path) => {
    const run = gate(sha());
    expect(run.status).toBe(1);
    expect(record(run)).toMatchObject({ tier: "high", paths: expect.arrayContaining([{ path, tier: "high", reason: "security pass: changes a child-process call" }]) });
  });

  // Operator ruling on GitLab #1921: the acceptance verifier runs on every MR that closes an issue, Low included.
  const closingIssue = (body: () => void): void => {
    closes = "1921";
    try {
      body();
    } finally {
      closes = "none";
    }
  };
  it("requires the acceptance verdict on a Low MR that closes an issue", () => {
    closingIssue(() => {
      const closing = gate(low);
      expect(closing.status).toBe(1);
      expect(record(closing)).toMatchObject({ tier: "low", reviews_required: ["acceptance"], missing: ["acceptance"], ok: false });
      const verified = gate(low, "", verdict("acceptance", low));
      expect(verified.status, verified.stderr).toBe(0);
    });
  });

  // GitLab #2735: a full answer is a tsx cold start and dozens of git children, so a row here runs at most two of them;
  // rows of three timed out on a loaded host.
  it("keeps the defect and security reviews on a High MR that closes an issue", () => {
    closingIssue(() => expect(record(gate(high)).reviews_required).toEqual(["defect", "security", "acceptance"]));
  });

  // Split from the row above (GitLab #2609): each gate run now reads the rule data from three commits, and five runs in
  // one row ran past the light suite's 30 s timeout on a loaded host. The Low MR that closes nothing is gated here only
  // (GitLab #2735: the row "passes only when every review ..." ran the same gate run with the same assertions).
  it("requires nothing on a Low MR that closes none, and refuses a gate run without --closes", () => {
    const none = gate(low);
    expect(none.status, none.stderr).toBe(0);
    expect(record(none)).toMatchObject({ tier: "low", reviews_required: [], ok: true });
    git("checkout", "-q", "--detach", low);
    const forgotten = cli("", "gate", "--repo", repo, "--head", low, "--main", base, "--main-sha", base);
    expect(forgotten.status).toBe(2);
    expect(forgotten.stderr).toContain("gate needs --closes");
  });

  // !246 review 246-S3-1: every tier input comes from the head commit, and only a repository's top is gated.
  it("reads the spawn policy from the head commit, not from an edited working tree", () => {
    const named = commit({ "src/lighthouse.ts": "export const x = 1;\n" });
    expect(POLICY.has("src/lighthouse.ts")).toBe(true);
    const policy = join(repo, "src/secret-spawn-policy.json");
    const committed = readFileSync(policy, "utf8");
    try {
      git("checkout", "-q", "--detach", named);
      writeFileSync(policy, committed.replaceAll('"src/lighthouse.ts"', '"src/not-lighthouse.ts"'));
      const run = cli("", "gate", "--repo", repo, "--head", named, "--main", base, "--main-sha", base, "--closes", "none");
      expect(run.status).toBe(1);
      expect(record(run)).toMatchObject({ tier: "high", paths: [{ path: "src/lighthouse.ts", tier: "high", reason: "security pass: an input of an audited child-process policy row" }] });
    } finally {
      writeFileSync(policy, committed);
    }
  });

  // GitLab #1939: tier mode is the command the reviewer profiles give the supervisor, and it read the working
  // tree: with the clone at a probe commit and the working-tree policy dirtied, the piped diff rated a policy
  // input Medium where the committed policy rates it High.
  it("tier mode reads every input from the repository's HEAD commit, not from an edited working tree (GitLab #1939)", () => {
    const named = commit({ "src/lighthouse.ts": "export const x = 1;\n" });
    expect(POLICY.has("src/lighthouse.ts")).toBe(true);
    const policy = join(repo, "src/secret-spawn-policy.json");
    const committed = readFileSync(policy, "utf8");
    const diff = `${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${named}`)}\n`;
    try {
      git("checkout", "-q", "--detach", named);
      const clean = cli(diff, "--repo", repo, "--main", base);
      expect(clean.status, clean.stderr).toBe(0);
      writeFileSync(policy, committed.replaceAll('"src/lighthouse.ts"', '"src/not-lighthouse.ts"'));
      const dirty = cli(diff, "--repo", repo, "--main", base);
      expect(dirty.status, dirty.stderr).toBe(0);
      expect(JSON.parse(dirty.stdout)).toEqual(JSON.parse(clean.stdout));
      expect(JSON.parse(dirty.stdout)).toMatchObject({ tier: "high", paths: [{ path: "src/lighthouse.ts", tier: "high", reason: "security pass: an input of an audited child-process policy row" }] });
    } finally {
      writeFileSync(policy, committed);
    }
  });

  it("tier mode refuses a HEAD that is not the diff's head, even when the working tree matches it", () => {
    const named = commit({ "src/zz-head.ts": "export const x = 1;\n" });
    const other = commit({ "src/zz-head.ts": "export const x = 2;\n" });
    const diff = `${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${named}`)}\n`;
    git("checkout", "-q", "--detach", other);
    writeFileSync(join(repo, "src/zz-head.ts"), "export const x = 1;\n");
    try {
      const run = cli(diff, "--repo", repo, "--main", base);
      expect(run.status).toBe(1);
      expect(run.stdout).toBe("");
      expect(run.stderr).toContain("this checkout is not the diff's head; differing: src/zz-head.ts");
    } finally {
      git("checkout", "-q", "--", "src/zz-head.ts");
    }
  });

  // GitLab #1932 and #1934, through the shipping entries: the gate (head commit, full MR diff) and tier mode.
  it.each([
    ["a deleted state.secrets.assertArgvClean(...)", "src/zz-admission.ts", ADMISSION, `${CHECK_LINE}\n`, "", METHOD_REASON],
    ["a removed trimOut(...) wrapper call", "src/zz-runners.ts", 'import { redactSecrets } from "./secret-redact.js";\nconst trimOut = (output: string, limit?: number): string => cut(redactSecrets(output), limit);\nexport const excerpt = (output: string) => trimOut(output, 400);\n', "trimOut(output, 400)", "output", expect.stringMatching(/^changes a use of `trimOut`, a local binding of a call to `redactSecrets`/)],
  ])("rates %s High in a file outside every list, through the gate and tier mode", (_label, path, before, find, replacement, reason) => {
    const withGuard = commit({ [path]: before });
    git("checkout", "-q", "--detach", withGuard);
    put(path, before.replace(find, replacement));
    git("add", ".");
    git("commit", "-q", "-m", "drop the protection");
    const dropped = git("rev-parse", "HEAD");
    const gated = cli("", "gate", "--repo", repo, "--head", dropped, "--main", withGuard, "--main-sha", withGuard, "--closes", "none");
    expect(gated.status).toBe(1);
    expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", reviews_required: ["defect", "security", "acceptance"], securityPass: true, paths: [{ path, tier: "high", reason: expect.stringContaining("security pass: changes a ") }], matches: [{ path, reason }] });
    const tier = cli(`${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${withGuard}...${dropped}`)}\n`, "--repo", repo, "--main", withGuard);
    expect(tier.status, tier.stderr).toBe(0);
    expect(JSON.parse(tier.stdout)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path, reason }] });
  });

  it("refuses a --repo that is a directory inside a repository, not its top", () => {
    const nested = join(repo, "nested");
    mkdirSync(nested, { recursive: true });
    try {
      git("checkout", "-q", "--detach", high);
      const run = cli("", "gate", "--repo", nested, "--head", high, "--main", base, "--main-sha", base, "--closes", "none", ...["defect", "security", "acceptance"].flatMap((pass) => ["--verdict", verdict(pass, high)]));
      expect(run.status).toBe(1);
      expect(run.stdout).toBe("");
      expect(run.stderr).toContain("is not the top of its repository");
    } finally {
      rmSync(nested, { recursive: true, force: true });
    }
  });

  it("says when the merge request changes nothing, instead of blaming an empty pipe", () => {
    const run = gate(empty);
    expect(run.status).toBe(1);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("changes nothing, so there is no merge request diff to gate");
  });

  // 495-R3-3: with nothing piped, tier mode computes the MR's diff through the gate's runner, so the supervisor's tier
  // command needs no git of its own; an MR that changes nothing is refused rather than read as needing no review.
  it("tier mode computes the MR's diff itself when nothing is piped, and refuses an MR that changes nothing", () => {
    git("checkout", "-q", "--detach", high);
    const computed = cli("", "--repo", repo, "--main", base);
    expect(computed.status, computed.stderr).toBe(0);
    const piped = cli(`${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${high}`)}\n`, "--repo", repo, "--main", base);
    expect(JSON.parse(computed.stdout)).toEqual(JSON.parse(piped.stdout));
    expect(JSON.parse(computed.stdout)).toMatchObject({ tier: "high", securityPass: true });
    git("checkout", "-q", "--detach", empty);
    const nothing = cli("", "--repo", repo, "--main", base);
    expect({ status: nothing.status, stdout: nothing.stdout }).toEqual({ status: 1, stdout: "" });
    expect(nothing.stderr).toContain("changes nothing, so there is no merge request diff to rate");
  });

  // GitLab #2674: the CLI compares a changed package.json with the one at the MR's base commit, read through its commit
  // reader. Relies only on the git behaviour the rows above use (merge-base, diff --unified=0, ls-tree, cat-file).
  it("rates a package.json scripts change High and a dependency bump Medium, against the manifest at the MR's base", () => {
    const manifest = (scripts: string, vitest: string): string => `${JSON.stringify({ name: "zz", type: "module", scripts: { "test:select": scripts }, devDependencies: { vitest } }, null, 2)}\n`;
    const withManifest = commit({ "package.json": manifest("tools/harvey-tsx src/cli/test-deps.ts run", "^3.2.7") });
    const on = (text: string): string => {
      git("checkout", "-q", "--detach", withManifest);
      put("package.json", text);
      git("commit", "-qam", "manifest change");
      return git("rev-parse", "HEAD");
    };
    const rows = [
      [on(manifest("CI= tools/harvey-tsx src/cli/test-deps.ts run --manifest ci-fixtures/selection.json", "^3.2.7")), "high", true],
      [on(manifest("tools/harvey-tsx src/cli/test-deps.ts run", "^3.3.0")), "medium", false],
    ] as const;
    for (const [sha, tier, securityPass] of rows) {
      git("checkout", "-q", "--detach", sha);
      const run = cli("", "--repo", repo, "--main", withManifest);
      expect(run.status, run.stderr).toBe(0);
      expect(JSON.parse(run.stdout), tier).toMatchObject({ tier, securityPass, paths: [{ path: "package.json", tier }] });
    }
  });

  it("refuses to gate a checkout that is not --head, and a flag the mode does not read", () => {
    git("checkout", "-q", "--detach", low);
    const run = cli("", "gate", "--repo", repo, "--head", high, "--main", base, "--main-sha", base, "--closes", "none");
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("this checkout is at");
    expect(cli("", "--head", high).status).toBe(2);
    expect(cli("", "history", "--merges", "0").status).toBe(2);
  });

  // The two rows below read the same command's answer over this checkout's HEAD, which no row changes, so it runs once
  // (GitLab #2735).
  let historyRun: ReturnType<typeof cli> | undefined;
  const history = () => (historyRun ??= cli("", "history", "--merges", "2", "--main", "HEAD"));
  it("prints each merge's tier from that merge's own tree, with the agent counts of both rules", () => {
    const run = history();
    expect(run.status, run.stderr).toBe(0);
    const { summary, rows } = JSON.parse(run.stdout) as { summary: { merges: number; tiers: Record<string, number> }; rows: { tier: string }[] };
    expect(summary.merges).toBe(2);
    expect(summary.merges).toBe(rows.length);
    expect(Object.values(summary.tiers).reduce((a, b) => a + b, 0)).toBe(rows.length);
  });

  // GitLab #1939: the tier decides; the prose trigger beside it is context, and a Low Markdown merge can print
  // true for it. The field says so, and the gate and tier mode keep `securityPass`, which the profiles name.
  it("names the prose trigger in history output as informational, and not as securityPass", () => {
    const run = history();
    expect(run.status, run.stderr).toBe(0);
    const { summary, rows } = JSON.parse(run.stdout) as { summary: Record<string, unknown>; rows: Record<string, unknown>[] };
    expect(summary).toHaveProperty("securityTriggerInformational", rows.filter((r) => r.securityTriggerInformational === true).length);
    expect(summary).not.toHaveProperty("securityPass");
    for (const row of rows) {
      expect(typeof row.securityTriggerInformational, String(row.merge)).toBe("boolean");
      expect(row).not.toHaveProperty("securityPass");
    }
  });
});
