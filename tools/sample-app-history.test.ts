import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { readRecursiveSafe, statSafe } from "../src/fs-walk.js";
import { materializeSampleHistory } from "./sample-app-history.mjs";
import { attributeCommit } from "../src/ai-authorship-patterns.js";
import { AI_SHARE_THRESHOLD, readAiAuthorshipHistory } from "../src/ai-authorship-history.js";
import { toFactFindings, type VitalsReport } from "../src/hotspot-scan.js";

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
    "README.md": "# Stand-in\n",
    "lib/mongo.ts": `${Array.from({ length: 40 }, (_, i) => `const line${i + 1} = ${i + 1};`).join("\n")}\n`,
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

  it("gives the same commit ids for the same tracked tree and end date, 26 commits ending on that date, and other ids for another date", () => {
    const source = sourceRepo();
    const one = materializeSampleHistory({ source, out: join(temp("a"), "o"), end: END });
    const two = materializeSampleHistory({ source, out: join(temp("b"), "o"), end: END });
    const later = materializeSampleHistory({ source, out: join(temp("c"), "o"), end: "2026-12-20" });
    expect(two.head).toBe(one.head);
    expect(later.head).not.toBe(one.head);
    expect(git(one.out, "rev-list", "--count", "HEAD").trim()).toBe("26");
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
    expect(git(result.out, "rev-list", "--count", "HEAD").trim()).toBe("26");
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
const FILE = "lib/mongo.ts";
// Vitals labels a file's churn HIGH above this many changes in 90 days (health_score.classify_churn).
const HIGH_CHURN_ABOVE = 8;
const EXPECTED = { commitsExamined: 26, attributedCommits: 8, byTool: { Claude: 3, Cursor: 3, "GitHub Copilot": 2 }, windowCommits: 26, attributedWindowCommits: 8, automationCommits: 1 };
const EXPECTED_FILES = [{ file: FILE, attributed: 8, changes: 13 }];
const todayUtc = (daysBack = 0): string => new Date(Date.now() - daysBack * DAY).toISOString().slice(0, 10);
// Every figure the reader pins holds until a run this many days after the end date: the oldest commit is 36 days before it, in a 90-day window.
const WINDOW_HOLDS_DAYS = 54 * DAY;
// The most days a history may be older than its build date for the pins below to hold, less a margin of 9 days.
const BUILT_DAYS_AGO = 45;
const read = (dir: string, now: number) => readAiAuthorshipHistory(dir, { now });

describe("the fixture history's AI-attributed commits", () => {
  it("reads in full with the exact counts the answer key states, and names the helper as the one file at or above the share", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    expect(read(out, noonOf(END))).toMatchObject({ outcome: "read", complete: true, shallow: false, limitedToTarget: false, ...EXPECTED, files: EXPECTED_FILES });
  });

  it("holds the counts on the app's own tracked tree, not only on a stand-in (the numbers ANSWER-KEY.md states)", () => {
    const { out } = materializeSampleHistory({ out: join(temp("a"), "o"), end: END });
    expect(read(out, noonOf(END))).toMatchObject({ outcome: "read", complete: true, ...EXPECTED, files: EXPECTED_FILES });
    expect(git(out, "rev-list", "--count", "HEAD").trim()).toBe("26");
  });

  it("touches only the helper: thirteen commits change it and nothing else, and README.md keeps its one change", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const touching = git(out, "log", "--format=%H", "--", FILE).trim().split("\n");
    expect(touching).toHaveLength(13);
    // The first of the thirteen adds the file; the helper is the only path each of them changes.
    for (const sha of touching) expect(git(out, "show", "--format=", "--name-only", sha).trim().split("\n")).toEqual([FILE]);
    expect(git(out, "log", "--format=%H", "--", "README.md").trim().split("\n")).toHaveLength(1);
  });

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
      if (an === "example-ci[bot]") expect(result).toMatchObject({ matches: [], automation: true });
      if (an === "Claude Devereaux") expect(result.matches).toEqual([]);
    }
    expect([...sources].sort()).toEqual(["author", "co-author trailer", "committer", "footer line", "marker trailer"]);
    expect(unattributed).toHaveLength(18);
    expect(unattributed).toContain("Format the helper");
    expect(unattributed).toContain("Fix a typo in the helper");
  });

  it("uses only fictional identities or the addresses the reader's own pattern tests pin as a tool's (170-S1-1)", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const pinnedText = readFileSync(join(REPO_ROOT, "src", "ai-authorship-patterns.test.ts"), "utf8");
    // Each address a tool's identity may use, and the name the reader's test pairs it with.
    const PINNED = [
      { name: "Cursor Agent", email: "cursoragent@cursor.com" },
      { name: "copilot-swe-agent[bot]", email: "198982749+Copilot@users.noreply.github.com" },
      { name: "Claude", email: "noreply@anthropic.com" },
      { name: "Copilot", email: "copilot@github.com" },
    ];
    for (const { email } of PINNED) expect(pinnedText, `${email} is pinned by the pattern tests`).toContain(`"${email}"`);
    const seen = new Set<string>();
    const log = git(out, "log", "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e").split("\x1e").map((row) => row.replace(/^\n/, "")).filter((row) => row !== "");
    for (const row of log) {
      const [an, ae, cn, ce, message] = row.split("\x1f") as [string, string, string, string, string];
      seen.add(`${an}\0${ae}`).add(`${cn}\0${ce}`);
      for (const trailer of message.matchAll(/^co-authored-by:\s*(.+?)\s*<([^<>\s]+)>\s*$/gim)) seen.add(`${trailer[1]}\0${trailer[2]}`);
    }
    expect(seen.size).toBeGreaterThan(8);
    for (const identity of seen) {
      const [name, email] = identity.split("\0") as [string, string];
      const fictional = email.endsWith("@example.test");
      const pinned = PINNED.some((p) => p.email === email && (name === p.name || name.startsWith("Claude")));
      expect(fictional || pinned, `${name} <${email}> is neither fictional nor pinned`).toBe(true);
    }
    // A wrong id is caught: the numeric id before +Copilot is the pinned one, not another account's.
    expect([...seen].some((identity) => identity.includes("198345671"))).toBe(false);
    expect([...seen].some((identity) => identity.includes("198982749+Copilot@users.noreply.github.com"))).toBe(true);
  });

  it("keeps the dates of the thirteen base commits: the first is 36 days before the end and the AI commits lie between 26 and 5 days before it", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const daysBefore = (iso: string): number => Math.round((Date.parse(`${END}T10:00:00Z`) - Date.parse(iso)) / DAY);
    expect(daysBefore(git(out, "log", "-1", "--format=%aI", "HEAD").trim())).toBe(0);
    expect(daysBefore(git(out, "log", "-1", "--format=%aI", git(out, "rev-list", "--max-parents=0", "HEAD").trim()).trim())).toBe(36);
    const ai = git(out, "log", "--format=%s%x1f%aI", "--", FILE).trim().split("\n").map((line) => line.split("\x1f") as [string, string]);
    const aiDays = ai.filter(([subject]) => /^(Add the collection handle|Evaluate operator|Add the seeded|Cache the rows|Tidy the helper|Reword the helper|Handle a missing|Narrow the helper)/.test(subject)).map(([, date]) => daysBefore(date));
    expect(aiDays).toHaveLength(8);
    expect(Math.max(...aiDays)).toBe(26);
    expect(Math.min(...aiDays)).toBe(5);
  });

  it("is anchored to the capture date: built for any end date and read on it, the result is the same; read long after, the window empties but the total does not", () => {
    const source = sourceRepo();
    for (const end of [END, "2028-02-29"]) {
      const { out } = materializeSampleHistory({ source, out: join(temp("a"), "o"), end });
      expect(read(out, noonOf(end))).toMatchObject(EXPECTED);
      expect(read(out, noonOf(end) + WINDOW_HOLDS_DAYS - 4 * DAY)).toMatchObject(EXPECTED);
    }
    const { out } = materializeSampleHistory({ source, out: join(temp("b"), "o"), end: END });
    expect(read(out, noonOf(END) + 100 * DAY)).toMatchObject({ attributedCommits: 8, attributedWindowCommits: 0, files: [] });
    expect(read(out, noonOf(END) + 100 * DAY)).not.toMatchObject(EXPECTED);
    expect(read(out, noonOf(END) + WINDOW_HOLDS_DAYS + 2 * DAY)).not.toMatchObject(EXPECTED);
  });
});

// GitLab#3110 round 1 (170-R1-1) and round 2 (170-R2-1): the AI-authored high-churn row is the expected result by design, with
// margins on every threshold, and it holds for a history built on the run's own date and for one built up to BUILT_DAYS_AGO before.
describe("the AI-authored high-churn row the fixture is built to give", () => {
  const hotspot = (changes: number) => ({ file_path: FILE, health: 7.2, role: "core", centrality: 0, churn_data: { changes, lines_added: 1, lines_removed: 1, author_count: 3, last_change: END }, churn_label: changes > HIGH_CHURN_ABOVE ? "HIGH" : "MED", complexity_score: 49, coupling_strength: 0, changes, risk_score: 36.4 });
  const report = (changes: number): VitalsReport => ({ hotspots: [hotspot(changes)], coupling: [], knowledge_risk: [], mode: "full", overall_health: 5.8 } as unknown as VitalsReport);
  const aiRows = (findings: ReturnType<typeof toFactFindings>) => findings.filter((f) => f.id.startsWith("M3-AIPROV-")).map((f) => f.id);

  it("gives the row for the helper from the real reader's file share, and none when the churn label is not HIGH", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const history = read(out, noonOf(END));
    expect(history.outcome).toBe("read");
    const files = history.outcome === "read" ? (history.files ?? []) : [];
    expect(aiRows(toFactFindings(report(13), files))).toEqual([`M3-AIPROV-${FILE}`]);
    expect(aiRows(toFactFindings(report(HIGH_CHURN_ABOVE), files))).toEqual([]);
  });

  it("is not at a threshold: it survives dropping any three commits, of either kind, and is lost at four AI commits", () => {
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end: END });
    const history = read(out, noonOf(END));
    const share = history.outcome === "read" ? history.files?.[0] : undefined;
    expect(share).toMatchObject({ file: FILE, attributed: 8, changes: 13 });
    const { attributed, changes } = share!;
    for (const [dropAi, dropHuman] of [[3, 0], [2, 1], [1, 2], [0, 3]] as const) {
      const left = { file: FILE, attributed: attributed - dropAi, changes: changes - dropAi - dropHuman };
      expect(left.changes).toBeGreaterThan(HIGH_CHURN_ABOVE);
      expect(left.attributed / left.changes).toBeGreaterThanOrEqual(AI_SHARE_THRESHOLD);
      expect(aiRows(toFactFindings(report(left.changes), [left]))).toEqual([`M3-AIPROV-${FILE}`]);
    }
    expect((attributed - 4) / (changes - 4)).toBeLessThan(AI_SHARE_THRESHOLD);
  });

  it("holds through the reader, which runs on every host, for a history built up to 45 days before the run: the window margin the answer key states", () => {
    const end = todayUtc(BUILT_DAYS_AGO);
    const { out } = materializeSampleHistory({ source: sourceRepo(), out: join(temp("a"), "o"), end });
    expect(readAiAuthorshipHistory(out)).toMatchObject({ outcome: "read", complete: true, ...EXPECTED, files: EXPECTED_FILES });
  });

  // GitLab#3142: the whole chain on the app's own history. The hosted runner has no Vitals plugin, so it feeds the CLI a recorded
  // plugin report (tools/__fixtures__/sample-app-vitals-capture.json); where the plugin is installed the live run must still produce that report.
  // The history ends on the run's own date or BUILT_DAYS_AGO before it, because Vitals counts its 90-day window from the real clock.
  // The CLI child gets a minimal environment (the search path and a home directory, no inherited secret) and its output is discarded.
  const CAPTURE = join(REPO_ROOT, "tools", "__fixtures__", "sample-app-vitals-capture.json");
  const REFRESH = "refresh the recorded report on a machine with the Vitals plugin: pnpm test:file tools/sample-app-history.test.ts -u";
  const vitalsInstalled = existsSync(join(homedir(), ".claude", "plugins", "marketplaces", "vitals", "scripts", "vitals_cli.py"));

  type M3 = { overallHealth: number; hotspots: Array<{ file_path: string; risk_score: number; health: number; churn_label: string; changes: number; complexity_score: number }>; findings: Array<{ id: string; title: string; evidence: string }> };
  const hotspotScan = (history: string, home: string, ...extra: string[]): M3 => {
    const artifact = join(temp("m3"), "m3.json");
    execFileSync(join(REPO_ROOT, "tools", "harvey-tsx"), [join(REPO_ROOT, "src", "cli", "hotspot-scan.ts"), history, "--out", artifact, ...extra], { cwd: REPO_ROOT, stdio: "ignore", env: { PATH: process.env.PATH ?? "", HOME: home } });
    return JSON.parse(readFileSync(artifact, "utf8")) as M3;
  };

  /**
   * What of a generated history the plugin's report depends on: each commit's author, age and line counts for the files changed more
   * than once (only those are scored or coupled), those files' contents, and the list of tracked files. Dates and commit ids are left out.
   */
  const historyFingerprint = (history: string, end: string): string => {
    const commits = git(history, "log", "--no-renames", "--numstat", "--date=short", "--format=%x01%aN%x00%ad").split("\x01").slice(1).map((block) => {
      const [header = "", ...rows] = block.split("\n").filter((line) => line !== "");
      const [author, date = ""] = header.split("\0");
      return { author, daysBeforeEnd: (Date.parse(end) - Date.parse(date)) / DAY, rows: rows.map((row) => row.split("\t")) };
    });
    const changes = new Map<string, number>();
    for (const { rows } of commits) for (const [, , path = ""] of rows) changes.set(path, (changes.get(path) ?? 0) + 1);
    const repeated = (path: string): boolean => (changes.get(path) ?? 0) > 1;
    const tracked = git(history, "ls-tree", "-r", "HEAD").trim().split("\n").map((line) => {
      const [meta = "", path = ""] = line.split("\t");
      return repeated(path) || path.endsWith(".gitattributes") ? `${path} ${meta}` : path;
    });
    const log = commits.map((c) => [c.author, c.daysBeforeEnd, c.rows.filter(([, , path = ""]) => repeated(path))]);
    return createHash("sha256").update(JSON.stringify({ log, tracked })).digest("hex");
  };

  /** The plugin's report with its two build-date-dependent fields made relative (`last_change`) or removed (`repo_age_days`). Harvey reads neither. */
  const recordable = (report: RecordedReport, end: string): RecordedReport => {
    for (const { churn_data } of report.hotspots) churn_data.last_change = `end-${(Date.parse(end) - Date.parse(churn_data.last_change.slice(0, 10))) / DAY}d`;
    delete report.repo_info.repo_age_days;
    return report;
  };
  type RecordedReport = { hotspots: Array<{ churn_data: { last_change: string } }>; repo_info: { repo_age_days?: number } };

  const expectPinnedSample = (m3: M3): void => {
    expect(m3.hotspots.map((h) => [h.file_path, h.risk_score, h.health, h.churn_label, h.changes, h.complexity_score])).toEqual([
      ["lib/reports/monthly.ts", 63.4, 5.2, "MED", 6, 58],
      ["lib/reports/weekly.ts", 63.4, 5.2, "MED", 6, 58],
      ["lib/util/web.ts", 51.5, 6.1, "MED", 6, 32],
      [FILE, 36.4, 7.2, "HIGH", 13, 49],
    ]);
    expect(m3.overallHealth).toBe(5.8);
    // Vitals' own roll-up (health_score.compute_codebase_health) before it rounds: the pinned figure must sit clear of both edges.
    const weights = m3.hotspots.map((h) => [h.health, Math.max(1, 11 - h.health)] as const);
    const unrounded = weights.reduce((sum, [h, w]) => sum + h * w, 0) / weights.reduce((sum, [, w]) => sum + w, 0);
    expect(unrounded - 5.75).toBeGreaterThanOrEqual(0.03);
    expect(5.85 - unrounded).toBeGreaterThanOrEqual(0.03);
    const ids = m3.findings.map((f) => f.id).sort();
    expect(ids.filter((id) => id.startsWith("M3-COUPLING-"))).toEqual([
      "M3-COUPLING-app/actions.ts-lib/billing/webhook-events.ts", "M3-COUPLING-app/actions.ts-lib/reports/monthly.ts", "M3-COUPLING-app/actions.ts-lib/reports/weekly.ts", "M3-COUPLING-app/actions.ts-lib/util/data.ts", "M3-COUPLING-app/actions.ts-lib/util/web.ts",
    ]);
    expect(ids.filter((id) => id.startsWith("M3-TRUCKFACTOR-"))).toEqual([]);
    expect(m3.findings.find((f) => f.id === "M3-KNOWLEDGE-00")?.title).toBe("No truck-factor-1 file — authorship analysed across 4 files");
    expect(ids.filter((id) => id.startsWith("M3-AIPROV-"))).toEqual([`M3-AIPROV-${FILE}`]);
    expect(m3.findings.find((f) => f.id === `M3-AIPROV-${FILE}`)?.evidence).toContain("git history attributes 8 of the 13 change(s)");
    expect(m3.findings.find((f) => f.id === "M3-AIAUTHOR-00")?.title).toBe("M3 AI authorship: 8 of 26 examined commit(s) carry AI attribution");
    expect(m3.findings).toHaveLength(10);
  };

  it("fingerprints a history the same for any end date and after an edit to a file changed once, and differently after an edit to a file changed more than once or a new file", () => {
    const fingerprint = (extra: Record<string, string>, end = END): string => historyFingerprint(materializeSampleHistory({ source: sourceRepo(extra), out: join(temp("a"), "o"), end }).out, end);
    const base = fingerprint({});
    expect(fingerprint({}, "2028-02-29")).toBe(base);
    expect(fingerprint({ "README.md": "# Another stand-in\n" })).toBe(base);
    expect(fingerprint({ "lib/util/web.ts": "a\nb\nc\nd\ne\nf\ng\n" })).not.toBe(base);
    expect(fingerprint({ "lib/util/new.ts": "export {};\n" })).not.toBe(base);
  });

  for (const builtDaysAgo of [0, BUILT_DAYS_AGO]) {
    const when = builtDaysAgo === 0 ? "today" : `${builtDaysAgo} days ago`;

    it(`pins the sample's M3 result from the recorded plugin report, history built ${when}: the hotspot table, overall health and its margin, coupling, knowledge risk and the AI row`, () => {
      const end = todayUtc(builtDaysAgo);
      const { out } = materializeSampleHistory({ out: join(temp("a"), "o"), end });
      const capture = JSON.parse(readFileSync(CAPTURE, "utf8")) as { history: string; report: RecordedReport };
      expect(historyFingerprint(out, end), `the generated history is no longer the one the report was recorded from; ${REFRESH}`).toBe(capture.history);
      const report = join(temp("report"), "vitals.json");
      writeFileSync(report, JSON.stringify(capture.report));
      expectPinnedSample(hotspotScan(out, temp("home"), "--report", report));
    });

    it.skipIf(!vitalsInstalled)(`gets the same result from the installed plugin, and the report it writes is still the recorded one, history built ${when}`, async () => {
      const end = todayUtc(builtDaysAgo);
      const { out } = materializeSampleHistory({ out: join(temp("a"), "o"), end });
      const population = join(temp("raw"), "population.json");
      expectPinnedSample(hotspotScan(out, homedir(), "--history-cache", temp("cache"), "--raw-out", population));
      const { toolVersion, report } = JSON.parse(readFileSync(population, "utf8")) as { toolVersion: string; report: RecordedReport };
      const recorded = { vitals: toolVersion, history: historyFingerprint(out, end), report: recordable(report, end) };
      // vitest replaces an assertion message on a snapshot mismatch, so the refresh command is added around it.
      await expect(`${JSON.stringify(recorded, null, 2)}\n`).toMatchFileSnapshot(CAPTURE).catch((cause: unknown) => {
        throw new Error(`the plugin's report differs from the recorded one; ${REFRESH}`, { cause });
      });
    });
  }
});
