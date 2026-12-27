import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

// GitLab #3582: `--write-index` reads every issue of the tracker, so it meets the shared account's rate limit.
const TOOL = join(import.meta.dirname, "issue-reference-census.mjs");
let dir = "";
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("issue-reference-census --write-index", () => {
  it("waits out an HTTP 429 and writes the whole index (stub glab, no network)", () => {
    dir = mkdtempSync(join(tmpdir(), "census-429-"));
    mkdirSync(join(dir, "exports"));
    writeFileSync(join(dir, "exports", "github-issue-map.csv"), "github_number,gitlab_iid\n7,1\n");
    writeFileSync(join(dir, "glab"), [
      "#!/bin/sh",
      `if [ ! -e "$0.asked" ]; then : > "$0.asked"; echo 'glab: 429 Too Many Requests (HTTP 429)' >&2; exit 1; fi`,
      `case "$2" in *'page=1') echo '[{"iid":1,"state":"opened"}]' ;; *) echo '[]' ;; esac`,
    ].join("\n"));
    chmodSync(join(dir, "glab"), 0o755);
    const out = join(dir, "index.json");
    const result = spawnSync(process.execPath, [TOOL, "--write-index", out, "--archive", dir], { encoding: "utf8", env: { PATH: `${dir}:${process.env.PATH}`, HOME: dir } });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toMatch(/GitLab answered 429 \(rate limit\); retrying in 1 s/);
    expect(existsSync(out)).toBe(true);
    expect(JSON.parse(readFileSync(out, "utf8"))).toMatchObject({ openGitlabIssueIids: [1], githubToGitlab: { "7": 1 } });
  });
});
