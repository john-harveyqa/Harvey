// GitLab #3912: the deadline on the gh and glab children that carry the tooling's writes and the reads the sweep does
// not use. Every stand-in ignores SIGTERM and never answers; `survived` appears only when the child outlived its
// deadline, so no row reads a clock.
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { cliDeadlineSeconds } from "./host-deadline.js";
import { ghRest } from "./review-threads-cloud.js";
import { createGhApi } from "./review-threads-github.js";
import { createGlabApi } from "./review-threads.js";
import { createCommentsApi } from "./review-verdicts.js";

const ROOT = resolve(import.meta.dirname, "..");
const scratch = mkdtempSync(join(tmpdir(), "host-deadline-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/** A `gh` or `glab` that runs `answers` and, for a call that reaches the end of it, never comes back. */
function deafStub(program: "gh" | "glab", answers = ""): { dir: string; bin: string; calls: () => string[]; survived: () => boolean } {
  const dir = mkdtempSync(join(scratch, "deaf-"));
  const bin = join(dir, program);
  writeFileSync(bin, `#!/bin/sh\ntrap '' TERM\nprintf '%s %s %s\\n' "$1" "$2" "$3" >> "${dir}/calls"\n${answers}\nsleep 6\necho . >> "${dir}/survived"\n`);
  chmodSync(bin, 0o755);
  return { dir, bin, calls: () => readFileSync(join(dir, "calls"), "utf8").split("\n").filter(Boolean), survived: () => existsSync(join(dir, "survived")) };
}

function thrownBy(run: () => unknown): string {
  try {
    run();
  } catch (e) {
    return (e as Error).message;
  }
  return "";
}

describe("a write that is never answered (GitLab #3912)", () => {
  const repo = { owner: "o", name: "n" };
  const unknown = (request: string): string => `outcome UNKNOWN: no answer to ${request} within 1 s, so the child was killed; the write may have landed. Nothing was retried. Run the same command again: `;

  it.each([
    ["a GitLab discussion", "glab", (bin: string) => createGlabApi(bin, 1).send("POST", "projects/:id/merge_requests/1/discussions", { body: "x" }), "POST projects/:id/merge_requests/1/discussions (glab api)"],
    ["a pull request comment", "gh", (bin: string) => createCommentsApi(bin, 1).post(repo, 7, "body"), "gh api --method POST repos/o/n/issues/7/comments"],
    ["a GraphQL mutation", "gh", (bin: string) => createGhApi(bin, 1).graphql("resolve", { thread: "T" }), "gh api graphql (resolve)"],
    ["a REST POST", "gh", (bin: string) => ghRest(bin, 1)("POST", "repos/o/n/pulls/7/comments", { body: "b" }), "gh api --method POST repos/o/n/pulls/7/comments"],
    ["a REST POST with no body", "gh", (bin: string) => ghRest(bin, 1)("POST", "repos/o/n/pulls/7/ccr/comments/3/resolve"), "gh api --method POST repos/o/n/pulls/7/ccr/comments/3/resolve"],
  ] as const)("is killed once and reported as unknown: %s", (_name, program, write, request) => {
    const stub = deafStub(program);
    expect(thrownBy(() => write(stub.bin))).toContain(unknown(request));
    expect({ calls: stub.calls().length, survived: stub.survived() }).toEqual({ calls: 1, survived: false });
  });
});

describe("a CLI read that is never answered (GitLab #3912)", () => {
  const silent = (request: string): string => `no answer to ${request} within 1 s, so the child was killed`;
  const run = (stub: { dir: string }, argv: readonly string[]) =>
    spawnSync(join(ROOT, "tools", "harvey-tsx"), [...argv, "--host-deadline", "1"], { cwd: ROOT, encoding: "utf8", timeout: 25_000, killSignal: "SIGKILL", env: cleanCiEnv({ PATH: `${stub.dir}${delimiter}${process.env.PATH}` }) });

  it.each([
    [2, "src/cli/relay-census.ts", [], `✗ nothing is reported: ${silent("gh api graphql (issues)")}`],
    [2, "src/cli/superseded-acceptance-census.ts", [], `✗ nothing is reported: ${silent("gh api graphql (issues)")}`],
    [1, "src/cli/validate-reasons.ts", ["--issues"], `✗ --issues: ${silent("gh repo view")}`],
    [2, "src/cli/validate-supervised-declines.ts", ["--pr", "1"], `✗ nothing is reported: ${silent("gh pr view 1")}`],
    [2, "src/cli/validate-acceptance.ts", ["--forge", "github", "--closed-issue", "1"], `✗ there is no acceptance verdict: ${silent("gh repo view")}`],
    [2, "src/cli/validate-acceptance.ts", ["--forge", "github", "--closed-issue", "1", "--repo", "o/n"], `✗ there is no acceptance verdict: ${silent("gh issue view 1")}`],
  ] as const)("exits %i from %s %j, having asked once", (status, cli, flags, said) => {
    const stub = deafStub("gh");
    const got = run(stub, [cli, ...flags]);
    expect(got.stderr).toContain(said);
    expect(got.stdout).not.toContain("✓");
    expect({ status: got.status, calls: stub.calls().length, survived: stub.survived() }).toEqual({ status, calls: 1, survived: false });
  });

  // This checkout holds no .github/alert-paths.json, so the CLI answers NOT ASSESSED before it starts gh here; it is run
  // from a copy of the sources beside an empty registry.
  it("exits 127 from validate-alert-paths --labels, without the retries a failed gh gets", () => {
    const root = realpathSync(mkdtempSync(join(scratch, "alerts-")));
    cpSync(join(ROOT, "src"), join(root, "src"), { recursive: true, filter: (from) => !/__fixtures__|\.test\.ts$/.test(from) });
    for (const name of ["package.json", "tsconfig.json"]) cpSync(join(ROOT, name), join(root, name));
    symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
    mkdirSync(join(root, ".github", "workflows"), { recursive: true });
    writeFileSync(join(root, ".github", "alert-paths.json"), JSON.stringify({ paths: [], unconverted: [], scheduledWithoutAlertPath: [] }));
    const stub = deafStub("gh");
    const got = run(stub, [join(root, "src", "cli", "validate-alert-paths.ts"), "--labels"]);
    expect(got.stderr).toContain(`✗ UNVERIFIABLE — ${silent("gh label list --limit")}`);
    expect({ status: got.status, calls: stub.calls().length, survived: stub.survived() }).toEqual({ status: 127, calls: 1, survived: false });
  });

  // The `--act` writes of the GitHub close gate, over an issue that fails it. `onComment` answers the notice; without it
  // the comment is never answered. `posted` holds what the gate sent.
  const issue = (body: string, comments: object[]): string => JSON.stringify({ number: 1, state: "CLOSED", body, comments, author: { login: "a", is_bot: false }, closedByPullRequestsReferences: [] });
  const ONE = "## Acceptance\n\n- a criterion\n";
  const closeGate = (comments: object[] = [], onComment = "", body = ONE) => {
    const dir = mkdtempSync(join(scratch, "issue-"));
    const file = join(dir, "issue.json");
    const posted = join(dir, "posted");
    writeFileSync(file, issue(body, comments));
    const answer = onComment && `"issue comment") cat > "${posted}"; ${onComment};;\n`;
    const stub = deafStub("gh", `case "$1 $2" in\n"issue view") case "$*" in *--jq*) echo "";; *) cat "${file}";; esac; exit 0;;\n"label create"|"issue edit"|"issue reopen") exit 0;;\n${answer}esac`);
    const got = run(stub, ["src/cli/validate-acceptance.ts", "--forge", "github", "--repo", "o/n", "--closed-issue", "1", "--act"]);
    return { got, stub, asked: stub.calls().map((line) => line.split(" ").slice(0, 2).join(" ")), posted: () => (existsSync(posted) ? readFileSync(posted, "utf8") : undefined) };
  };
  // The notice the gate itself sends for an issue with these criteria and these earlier comments.
  const noticeFor = (body = ONE, earlier: object[] = []): string => closeGate(earlier, "exit 0", body).posted() as string;
  const ours = (body: string, over: object = {}) => ({ body, viewerDidAuthor: true, includesCreatedEdit: false, ...over });

  it("reports a killed comment as unknown and stops before the next write", () => {
    const { got, stub, asked } = closeGate();
    expect(got.stderr).toContain(`✗ outcome UNKNOWN, the write may have landed and nothing was retried: ${silent("gh issue comment 1")}`);
    expect({ status: got.status, last: asked.at(-1), survived: stub.survived() }).toEqual({ status: 2, last: "issue comment", survived: false });
  });

  it("does not repeat its own unedited notice that is still the newest comment, says so, and still re-opens", () => {
    const earlier = [{ body: "closing" }];
    const { got, asked } = closeGate([...earlier, ours(noticeFor(ONE, earlier).replaceAll("\n", "\r\n"))], "exit 0");
    expect(asked).not.toContain("issue comment");
    expect(got.stdout).toContain("notice already present, not repeated.");
    expect(got.stdout).toContain("ACTED: labelled #1 `acceptance-unaccounted`.");
    expect(got.stdout).toContain("ACTED: RE-OPENED");
    expect({ status: got.status, last: asked.at(-1) }).toEqual({ status: 1, last: "issue reopen" });
  });

  it.each([
    ["another account's copy of it", (notice: string) => [ours(notice, { viewerDidAuthor: false })], ONE],
    ["an edited copy of its own", (notice: string) => [ours(notice, { includesCreatedEdit: true })], ONE],
    ["a comment that says neither who wrote it nor whether it was edited", (notice: string) => [{ body: notice }], ONE],
    ["its own notice with something else under the same heading", (notice: string) => [ours(`${notice.split("\n", 1)[0]}\n\nbody`)], ONE],
    ["its own older notice, followed by another comment", (notice: string) => [ours(notice), ours("closing again")], ONE],
    ["its own older notice for fewer criteria", (notice: string) => [ours(notice)], `${ONE}- another criterion\n`],
  ] as const)("sends the notice when the newest comment is %s", (_name, comments, body) => {
    const { got, asked, posted } = closeGate([...comments(noticeFor())], "exit 0", body);
    expect(asked).toContain("issue comment");
    expect(posted()).toContain("1.1 [—] a criterion");
    expect(got.stdout).toContain("ACTED: commented.");
    expect(got.stdout).toContain("ACTED: RE-OPENED");
  });

  it("does not say it commented when gh refuses the notice", () => {
    const { got } = closeGate([], "echo refused >&2; exit 1");
    expect(got.stdout).toContain("✗ comment NOT posted (exit 1): refused");
    expect(got.stdout).toContain("ACTED: RE-OPENED");
    expect(got.stdout).not.toContain("commented");
  });
});

describe("--host-deadline", () => {
  it("shortens the wait and is 120 s without it", () => {
    expect(cliDeadlineSeconds(["--host-deadline", "7"])).toBe(7);
    expect(cliDeadlineSeconds([])).toBe(120);
  });
});
