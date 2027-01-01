// GitLab #4144: the session-start hook that fetches the user-level issue-sweep skill in a cloud
// session (.claude/hooks/cloud-user-skills.sh). It runs for everyone who opens this repository, so
// what matters is what it does NOT do: nothing outside a cloud session, no partial file, and never a
// failed session start. Run here against a stub `glab` on PATH and a temporary HOME: no network.

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readNamesSafe } from "./fs-walk.js";

const ROOT = process.cwd();
const HOOK = join(ROOT, ".claude/hooks/cloud-user-skills.sh");
// [path in claude-config, path under ~/.claude], in the order the hook fetches them.
const FILES: Array<[string, string]> = [
  ["commands-reference/issue-sweep-lessons.md", "commands-reference/issue-sweep-lessons.md"],
  ["commands/issue-sweep.md", "skills/issue-sweep/SKILL.md"],
];

const temporaries: string[] = [];
afterEach(() => {
  for (const dir of temporaries.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// The stub records each call and answers per STUB_MODE: ok, fail (exit 1 after partial output), empty,
// or stall (partial output, then no answer for longer than the test waits).
const STUB_GLAB = `#!/bin/bash
echo "token=$GITLAB_TOKEN $*" >> "$STUB_LOG"
case "\${STUB_MODE:-ok}" in
  ok) echo "content of $*" ;;
  fail) echo "partial"; exit 1 ;;
  empty) exit 0 ;;
  stall) echo "partial"; exec sleep 120 ;;
esac
`;

function run(env: Record<string, string>, withGlab = true) {
  const dir = mkdtempSync(join(tmpdir(), "harvey-cloud-skills-"));
  temporaries.push(dir);
  const home = join(dir, "home");
  const bin = join(dir, "bin");
  mkdirSync(home);
  mkdirSync(bin);
  if (withGlab) {
    writeFileSync(join(bin, "glab"), STUB_GLAB);
    chmodSync(join(bin, "glab"), 0o755);
  }
  const log = join(dir, "glab.log");
  const result = spawnSync("/bin/bash", [HOOK], {
    env: { PATH: `${bin}:/usr/bin:/bin`, HOME: home, STUB_LOG: log, ...env },
    encoding: "utf8",
  });
  const calls = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : [];
  return { result, home, calls };
}

describe("cloud-user-skills session-start hook", () => {
  it.each([[{}], [{ CLAUDE_CODE_REMOTE: "false" }], [{ CLAUDE_CODE_REMOTE: "1" }]])(
    "does nothing outside a cloud session (%j)",
    (env) => {
      const { result, home, calls } = run(env as Record<string, string>);
      expect(result.status).toBe(0);
      expect(calls).toEqual([]);
      expect(readNamesSafe(home)).toEqual([]);
      expect(result.stderr).toBe("");
    },
  );

  it("fetches both files from claude-config on gitlab.com in a cloud session", () => {
    const { result, home, calls } = run({ CLAUDE_CODE_REMOTE: "true" });
    expect(result.status).toBe(0);
    expect(calls).toEqual([
      "token=proxy-injected api --hostname gitlab.com projects/harvieux-enterprises-group%2Fclaude-config/repository/files/commands-reference%2Fissue-sweep-lessons.md/raw?ref=main",
      "token=proxy-injected api --hostname gitlab.com projects/harvieux-enterprises-group%2Fclaude-config/repository/files/commands%2Fissue-sweep.md/raw?ref=main",
    ]);
    for (const [from, to] of FILES) {
      expect(readFileSync(join(home, ".claude", to), "utf8")).toContain(`files/${from.replace("/", "%2F")}/raw`);
    }
    expect(readNamesSafe(join(home, ".claude")).sort()).toEqual(["commands-reference", "skills"]);
    const out = JSON.parse(result.stdout);
    expect(out.hookSpecificOutput.hookEventName).toBe("SessionStart");
    expect(out.hookSpecificOutput.reloadSkills).toBe(true);
    expect(out.hookSpecificOutput.additionalContext).toContain("~/.claude/skills/issue-sweep/SKILL.md");
  });

  it.each([["fail"], ["empty"]])("leaves no file and still exits 0 when the fetch is %s", (mode) => {
    const { result, home } = run({ CLAUDE_CODE_REMOTE: "true", STUB_MODE: mode });
    expect(result.status).toBe(0);
    expect(readNamesSafe(join(home, ".claude", "skills", "issue-sweep"))).toEqual([]);
    expect(readNamesSafe(join(home, ".claude", "commands-reference"))).toEqual([]);
    for (const [from] of FILES) expect(result.stderr).toContain(`could not fetch ${from}`);
    expect(result.stdout).toBe("");
  });

  // A connection that never answers must end inside the hook's own limit, through the same failure
  // branch: killed with the hook instead, it left a temporary file and said nothing. No clock is read
  // here: without the limit the stub's partial answer is kept as the file, which the rows below refuse.
  it("gives up on a fetch that stalls, with no file left and a line per file", () => {
    const { result, home, calls } = run({ CLAUDE_CODE_REMOTE: "true", STUB_MODE: "stall", CLOUD_USER_SKILLS_FETCH_SECONDS: "1" });
    expect(result.status).toBe(0);
    expect(calls).toHaveLength(2);
    expect(readNamesSafe(join(home, ".claude", "skills", "issue-sweep"))).toEqual([]);
    expect(readNamesSafe(join(home, ".claude", "commands-reference"))).toEqual([]);
    for (const [from] of FILES) expect(result.stderr).toContain(`could not fetch ${from}`);
    expect(result.stdout).toBe("");
  });

  it("keeps each request inside the hook's 60-second limit by default", () => {
    const limit = /^limit="\$\{CLOUD_USER_SKILLS_FETCH_SECONDS:-(\d+)\}"$/m.exec(readFileSync(HOOK, "utf8"));
    expect(limit).not.toBeNull();
    expect(Number(limit![1]) * FILES.length).toBeLessThan(60);
  });

  it("keeps the copy already there when a later fetch fails", () => {
    const { home } = run({ CLAUDE_CODE_REMOTE: "true" });
    const skill = join(home, ".claude", "skills/issue-sweep/SKILL.md");
    const kept = readFileSync(skill, "utf8");
    const again = spawnSync("/bin/bash", [HOOK], {
      env: { PATH: `${join(home, "..", "bin")}:/usr/bin:/bin`, HOME: home, STUB_LOG: join(home, "..", "glab.log"), CLAUDE_CODE_REMOTE: "true", STUB_MODE: "fail" },
      encoding: "utf8",
    });
    expect(again.status).toBe(0);
    expect(readFileSync(skill, "utf8")).toBe(kept);
    expect(again.stdout).toBe("");
  });

  it("says so and exits 0 when glab is not installed", () => {
    const { result, home } = run({ CLAUDE_CODE_REMOTE: "true" }, false);
    expect(result.status).toBe(0);
    expect(result.stderr).toContain("glab is not installed");
    expect(readNamesSafe(home)).toEqual([]);
  });

  it("is wired to session start by the committed settings, and to nothing else", () => {
    const settings = JSON.parse(readFileSync(join(ROOT, ".claude/settings.json"), "utf8"));
    expect(Object.keys(settings)).toEqual(["hooks"]);
    expect(Object.keys(settings.hooks)).toEqual(["SessionStart"]);
    expect(settings.hooks.SessionStart).toEqual([
      {
        matcher: "startup|resume",
        hooks: [{ type: "command", command: 'bash "$CLAUDE_PROJECT_DIR/.claude/hooks/cloud-user-skills.sh"', timeout: 60 }],
      },
    ]);
  });
});
