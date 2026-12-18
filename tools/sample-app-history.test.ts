import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { readRecursiveSafe, statSafe } from "../src/fs-walk.js";
import { materializeSampleHistory } from "./sample-app-history.mjs";
import { attributeCommit } from "../src/ai-authorship-patterns.js";
import { readAiAuthorshipHistory } from "../src/ai-authorship-history.js";

// GitLab #2986: the sample app's history generator reads the tracked tree only, refuses what is not a plain tracked
// file, and starts git with an environment built from nothing. Each row below fails with the matching rule removed.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const END = "2026-12-14";
const scratch: string[] = [];
const temp = (label: string): string => {
  const dir = mkdtempSync(join(tmpdir(), `sample-history-${label}-`));
  scratch.push(dir);
  return dir;
};
afterEach(() => {
  for (const path of scratch.splice(0)) rmSync(path, { recursive: true, force: true });
});

const GIT_ENV = { PATH: process.env.PATH ?? "", HOME: tmpdir(), GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
const git = (cwd: string, ...args: string[]): string => execFileSync("git", ["-C", cwd, ...args], { env: GIT_ENV, encoding: "utf8" });
const identity = ["-c", "user.name=t", "-c", "user.email=t@example.test"];

/** A small repository shaped like the app's tracked tree, committed. */
function sourceRepo(extra: Record<string, string> = {}): string {
  const dir = temp("source");
  git(dir, "init", "-q", "-b", "main");
  const files: Record<string, string> = {
    "package.json": '{"name":"x"}\n',
    "README.md": `${Array.from({ length: 20 }, (_, i) => `readme line ${i + 1}`).join("\n")}\n`,
    ".gitignore": ".env\n.env*.local\ntsconfig.tsbuildinfo\n",
    "app/layout.tsx": "export default 1;\n",
    "lib/reports/monthly.ts": "a\nb\nc\nd\ne\nf\ng\n",
    "lib/util/web.ts": "a\nb\nc\nd\ne\nf\n",
    "supabase/config.toml": "[auth]\n",
    "pages/api/x.ts": "export default 1;\n",
    "tests/x.test.ts": "export {};\n",
    ...extra,
  };
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  git(dir, "add", "-A");
  git(dir, ...identity, "commit", "-q", "-m", "source");
  return dir;
}

const listTree = (root: string): string[] => readRecursiveSafe(root)
    .filter((file) => file !== ".git" && !file.startsWith(".git/") && statSafe(join(root, file))?.isFile())
    .sort();

describe("tools/sample-app-history.mjs", () => {
  it("never copies an untracked file: a planted env file and build product stay out of the tree and out of the commit ids", () => {
    const source = sourceRepo();
    const clean = materializeSampleHistory({ source, out: join(temp("a"), "o"), end: END });
    writeFileSync(join(source, ".env.local"), "SECRET=planted\n");
    writeFileSync(join(source, "tsconfig.tsbuildinfo"), "{}\n");
    mkdirSync(join(source, "supabase/.temp"), { recursive: true });
    writeFileSync(join(source, "supabase/.temp/project-ref"), "ref\n");
    writeFileSync(join(source, "stray-note.txt"), "untracked and not ignored\n");
    const dirty = materializeSampleHistory({ source, out: join(temp("b"), "o"), end: END });
    const tree = listTree(dirty.out);
    for (const planted of [".env.local", "tsconfig.tsbuildinfo", "supabase/.temp/project-ref", "stray-note.txt"]) expect(tree).not.toContain(planted);
    expect(dirty.head).toBe(clean.head);
  });

  it("gives the same commit ids for the same tracked tree and end date, 22 commits ending on that date, and other ids for another date", () => {
    const source = sourceRepo();
    const one = materializeSampleHistory({ source, out: join(temp("a"), "o"), end: END });
    const two = materializeSampleHistory({ source, out: join(temp("b"), "o"), end: END });
    const later = materializeSampleHistory({ source, out: join(temp("c"), "o"), end: "2026-12-20" });
    expect(two.head).toBe(one.head);
    expect(later.head).not.toBe(one.head);
    expect(git(one.out, "rev-list", "--count", "HEAD").trim()).toBe("22");
    expect(git(one.out, "log", "-1", "--format=%ad", "--date=short").trim()).toBe(END);
    expect(listTree(one.out)).toEqual(listTree(source).filter((f) => !f.startsWith(".git/")));
  });

  it("keeps the history credential in history only: found by a history search, absent from the generated working tree", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    expect(git(out, "log", "--all", "--oneline", "-S", "FAKEsample_stripe_secret").trim().length).toBeGreaterThan(0);
    expect(existsSync(join(out, ".env.production"))).toBe(false);
    for (const file of listTree(out)) expect(readFileSync(join(out, file), "utf8")).not.toContain("FAKEsample_stripe_secret");
  });

  it("starts git with an environment of its own: an inherited GIT_DIR, GIT_WORK_TREE, template hook and config do not redirect or run anything", () => {
    const source = sourceRepo();
    const decoy = temp("decoy");
    git(decoy, "init", "-q", "-b", "main");
    git(decoy, ...identity, "commit", "-q", "--allow-empty", "-m", "decoy");
    const before = git(decoy, "rev-parse", "HEAD");
    const marker = join(temp("marker"), "hook-ran");
    const template = temp("template");
    mkdirSync(join(template, "hooks"));
    writeFileSync(join(template, "hooks", "pre-commit"), `#!/bin/sh\necho ran > '${marker}'\n`, { mode: 0o755 });
    const saved = { ...process.env };
    Object.assign(process.env, {
      GIT_DIR: join(decoy, ".git"),
      GIT_WORK_TREE: decoy,
      GIT_INDEX_FILE: join(decoy, ".git", "index"),
      GIT_TEMPLATE_DIR: template,
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "core.hooksPath",
      GIT_CONFIG_VALUE_0: join(template, "hooks"),
      GIT_AUTHOR_NAME: "Inherited Author",
    });
    let result: { out: string; head: string };
    try {
      result = materializeSampleHistory({ source, out: join(temp("a"), "o"), end: END });
    } finally {
      for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
      Object.assign(process.env, saved);
    }
    expect(git(decoy, "rev-parse", "HEAD")).toBe(before);
    expect(git(decoy, "rev-list", "--count", "--all").trim()).toBe("1");
    expect(existsSync(marker)).toBe(false);
    expect(git(result.out, "rev-list", "--count", "HEAD").trim()).toBe("22");
    expect(git(result.out, "log", "--format=%an", "-1").trim()).not.toBe("Inherited Author");
    expect(result.head).toBe(materializeSampleHistory({ source, out: join(temp("b"), "o"), end: END }).head);
  });

  it("refuses a modified tracked file, a symbolic link, an existing output directory and a bad end date", () => {
    const modified = sourceRepo();
    writeFileSync(join(modified, "package.json"), '{"name":"changed"}\n');
    expect(() => materializeSampleHistory({ source: modified, out: join(temp("a"), "o"), end: END })).toThrow(/tracked files are modified/);

    const linked = sourceRepo();
    symlinkSync("/etc/hosts", join(linked, "lib", "hosts-link"));
    git(linked, "add", "-A");
    git(linked, ...identity, "commit", "-q", "-m", "link");
    expect(() => materializeSampleHistory({ source: linked, out: join(temp("b"), "o"), end: END })).toThrow(/symbolic link: lib\/hosts-link/);

    const occupied = temp("occupied");
    writeFileSync(join(occupied, "keep"), "x");
    expect(() => materializeSampleHistory({ source: sourceRepo(), out: occupied, end: END })).toThrow(/existing directory/);
    expect(() => materializeSampleHistory({ source: sourceRepo(), out: join(temp("c"), "o"), end: "yesterday" })).toThrow(/--end must be a date/);
  });

  it("the app's own ignore rules keep local env files, build products and Supabase CLI state out of an ordinary `git add -A`", () => {
    const base = "targets/sample-app";
    for (const path of [".env", ".env.local", ".env.development.local", ".env.production.local", ".env.keys", "tsconfig.tsbuildinfo", "supabase/.temp/project-ref", "supabase/.branches/_current_branch", "supabase/snippets/query.sql"]) {
      expect(() => execFileSync("git", ["-C", REPO_ROOT, "check-ignore", "--no-index", "-q", `${base}/${path}`], { env: GIT_ENV }), `${path} is ignored`).not.toThrow();
    }
  });
});

// GitLab#3110: the fixture history M3's AI-authorship read is shown on. Each row fails with the matching behaviour removed.
const DAY = 86_400_000;
const noonOf = (end: string): number => Date.parse(`${end}T12:00:00Z`);
const EXPECTED = { commitsExamined: 22, attributedCommits: 6, byTool: { Claude: 1, Cursor: 3, "GitHub Copilot": 2 }, windowCommits: 22, attributedWindowCommits: 6, automationCommits: 1 };
const read = (dir: string, now: number) => readAiAuthorshipHistory(dir, { now });

describe("the fixture history's AI-attributed commits", () => {
  it("reads in full with the exact counts the answer key states, and names README.md as the one file at or above the share", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const history = read(out, noonOf(END));
    expect(history).toMatchObject({ outcome: "read", complete: true, shallow: false, limitedToTarget: false, ...EXPECTED, files: [{ file: "README.md", attributed: 6, changes: 9 }] });
  });

  it("holds the counts on the app's own tracked tree, not only on a stand-in (the numbers ANSWER-KEY.md states)", () => {
    const { out } = materializeSampleHistory({ out: join(temp("a"), "o"), end: END });
    expect(read(out, noonOf(END))).toMatchObject({ outcome: "read", complete: true, ...EXPECTED, files: [{ file: "README.md", attributed: 6, changes: 9 }] });
    expect(git(out, "rev-list", "--count", "HEAD").trim()).toBe("22");
  }, 120_000);

  it("covers every place attribution is read from, and counts neither the CI bot nor the person named after a tool", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const raw = git(out, "log", "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%s%x1f%B%x1e").split("\x1e").map((row) => row.replace(/^\n/, "")).filter((row) => row !== "");
    const sources = new Set<string>();
    const unattributed: string[] = [];
    for (const row of raw) {
      const [an, ae, cn, ce, subject, message] = row.split("\x1f") as [string, string, string, string, string, string];
      const result = attributeCommit({ author: { name: an, email: ae }, committer: { name: cn, email: ce }, message });
      for (const match of result.matches) sources.add(match.source);
      if (result.matches.length === 0) unattributed.push(subject);
      if (an === "github-actions[bot]") expect(result).toMatchObject({ matches: [], automation: true });
      if (an === "Claude Devereaux") expect(result.matches).toEqual([]);
    }
    expect([...sources].sort()).toEqual(["author", "co-author trailer", "committer", "footer line", "marker trailer"]);
    expect(unattributed).toHaveLength(16);
    expect(unattributed).toContain("Refresh the README's table of contents");
    expect(unattributed).toContain("Fix typos in the README");
  });

  it("keeps the dates of the thirteen base commits: the first is 72 days before the end and the AI commits lie between 46 and 16 days before it", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const days = (ref: string): number => Math.round((Date.parse(`${END}T10:00:00Z`) - Date.parse(git(out, "log", "-1", "--format=%aI", ref).trim())) / DAY);
    expect(days("HEAD")).toBe(0);
    expect(days(git(out, "rev-list", "--max-parents=0", "HEAD").trim())).toBe(72);
    const ai = git(out, "log", "--format=%s%x1f%aI", "--grep=README").trim().split("\n").map((line) => line.split("\x1f") as [string, string]);
    const aiDays = ai.filter(([subject]) => /Describe the app|Add the setup|Explain the test|Note the Supabase|Tidy the README|Reword the README/.test(subject)).map(([, date]) => Math.round((Date.parse(`${END}T10:00:00Z`) - Date.parse(date)) / DAY));
    expect(Math.max(...aiDays)).toBe(46);
    expect(Math.min(...aiDays)).toBe(16);
  });

  it("is anchored to the capture date: built for any end date and read on it, the result is the same; read long after, the window empties but the total does not", () => {
    const source = sourceRepo();
    for (const end of [END, "2028-02-29"]) {
      const { out } = materializeSampleHistory({ source, out: join(temp("a"), "o"), end });
      expect(read(out, noonOf(end))).toMatchObject(EXPECTED);
      expect(read(out, noonOf(end) + 40 * DAY)).toMatchObject({ attributedWindowCommits: 6 });
    }
    const { out } = materializeSampleHistory({ source, out: join(temp("b"), "o"), end: END });
    expect(read(out, noonOf(END) + 81 * DAY)).toMatchObject({ attributedCommits: 6, attributedWindowCommits: 0, files: [] });
    expect(read(out, noonOf(END) + 81 * DAY)).not.toMatchObject(EXPECTED);
  }, 120_000);
});
