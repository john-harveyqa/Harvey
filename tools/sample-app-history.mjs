#!/usr/bin/env node
// Writes the tracked files of targets/sample-app into a fresh directory with a deterministic git history of its own.
//
// The sample app lives in a sub-folder of Harvey's repository, so a scan of that folder has no history of its own: the
// git-history secret scan and the hotspot (churn, coupling and knowledge-risk) analysis have nothing to read. This builds
// the history instead of committing one. It is first-party tooling, kept outside the app folder so that the generated
// directory carries no copy of it, and so that the discovery ratchet in src/client-git.test.ts reads it.
//
// The same tracked tree and the same end date give the same commit ids: authors and messages are fixed, files are added
// in a fixed order, and the dates count back from the end date (today, UTC, unless --end is given). The hotspot analysis
// and M3's AI-authorship window read only the last 90 days, so a history fixed in the past would rank nothing and its
// AI-attributed commits would age out: the dates are anchored to the capture date by --end, never fixed.
//
// GitLab#3110: the history also carries the fixture of M3's AI-authorship read (src/ai-authorship-history.ts). Thirteen commits
// grow one small source file, lib/mongo.ts (a support module of a route fixture, the one non-hotspot file of the app that
// Vitals scores: its nesting is deep enough), interleaved with the thirteen below, each dated a day after one of them. No other
// file is touched, so the churn of the three hotspot files and every co-change pair are what they were. The thirteen hold eight
// AI-attributed commits (one for each place attribution is read from, and some twice), a generic CI bot that is no AI tool, a
// human whose first name is a tool's name, and three humans. That is thirteen changes to the file in the 90-day window, where
// Vitals labels more than eight HIGH and scores a file's churn in the same band from eleven to fifteen, and eight of the thirteen
// are attributed, so the AI-authored high-churn row for the file is the expected result, not an accident of a threshold. The
// last two kinds must not count, and a test pins the reader's counts on the whole history. README.md is left alone, with the one
// change the history gives it. Every identity is a fictional person or bot at the reserved example.test domain, or one the
// reader's own pattern tests pin as a tool's (Claude's no-reply address, the Cursor agent, the Copilot agent and co-author
// addresses): never a real person's account.
//
// The schedule is compressed on purpose: the thirteen base commits are three days apart, so the oldest commit is 36 days
// before the end date and every figure Vitals and the reader measure over their 90-day windows holds until a run 54 days after
// it (a test builds a history ending 45 days back and reads the same figures through the reader).
//
// Usage: node tools/sample-app-history.mjs <empty-or-missing-output-directory> [--end YYYY-MM-DD]
//
// What it reads and what it refuses:
//   - the file list is `git ls-files` of the source folder, so an untracked file (a local env file, a build product, the
//     Supabase CLI's state) never reaches the output; it refuses to run while a tracked file is modified, so the output is
//     a function of a commit and the end date; and it refuses a symbolic link or any tracked path that is not a plain file;
//   - every git child gets an environment built here from nothing: no inherited GIT_* variable, a PATH of absolute entries
//     only, a fresh HOME, no system or global configuration, no hooks and no template. Git is told the repository by
//     --git-dir and --work-tree, so an inherited GIT_DIR cannot point it at another repository.
//
// The history carries one synthetic credential on purpose (a deployment file committed early and removed a few commits
// later), for the git-history secret scan. The value is written here, at run time, into the generated repository's
// history; it is not part of the app folder and not in the generated working tree. The audit does not report it: the
// history pass runs TruffleHog with --only-verified, and a synthetic value cannot verify against a provider.
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const DEFAULT_SOURCE = resolve(dirname(fileURLToPath(import.meta.url)), "..", "targets", "sample-app");
const COMMITS = 13;
const FIXTURE_COMMITS = 13;
const FIXTURE_FILE = "lib/mongo.ts";
const STEP_DAYS = 3;
const GROWTH_STEPS = 6;

const PEOPLE = [
  { name: "Alice Rivera", email: "alice.rivera@example.test" },
  { name: "Bob Okafor", email: "bob.okafor@example.test" },
  { name: "Carol Nguyen", email: "carol.nguyen@example.test" },
];

const DANA = { name: "Dana Whitfield", email: "dana.whitfield@example.test" };
// A person whose name is a tool's name, at no tool's address: a human, and not counted.
const CLAUDE_HUMAN = { name: "Claude Devereaux", email: "claude.devereaux@example.test" };
// The two tool identities are the ones src/ai-authorship-patterns.test.ts pins as that tool's own (a test holds each to the
// literal there); the CI bot and every person are fictional, at the reserved example.test domain.
const COPILOT_BOT = { name: "copilot-swe-agent[bot]", email: "198982749+Copilot@users.noreply.github.com" };
const CURSOR_AGENT = { name: "Cursor Agent", email: "cursoragent@cursor.com" };
const CI_BOT = { name: "example-ci[bot]", email: "ci-bot@example.test" };

const CLAUDE_FOOTER = [
  "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>",
  "Claude-Session: https://claude.ai/code/session_sample-fixture-0001",
  "",
  "🤖 Generated with [Claude Code](https://claude.com/claude-code)",
].join("\n");

// What each fixture commit does to the file, in history order (the file grows by an equal share of its lines each time and is
// whole after the last), and the base commit (1-based, of the thirteen) it follows. `committer` defaults to the author.
const CLAUDE_MARKER = "Claude-Session: https://claude.ai/code/session_sample-fixture-0002";
const FIXTURE = [
  { after: 3, author: DANA, message: "Start the document-store helper" },
  { after: 4, author: PEOPLE[0], message: `Add the collection handle to the helper\n\n${CLAUDE_FOOTER}` },
  { after: 5, author: PEOPLE[1], message: "Evaluate operator objects in the helper\n\nMade-with: Cursor" },
  { after: 6, author: PEOPLE[2], message: "Add the seeded users to the helper\n\nAI assistance: Cursor Agent assisted with this change." },
  { after: 6, author: PEOPLE[0], message: "Name the helper's document type" },
  { after: 7, author: PEOPLE[1], message: "Cache the rows per collection\n\nCo-authored-by: Copilot <copilot@github.com>" },
  { after: 8, author: COPILOT_BOT, committer: PEOPLE[0], message: "Tidy the helper's types" },
  { after: 9, author: DANA, committer: CURSOR_AGENT, message: "Reword the helper's header comment" },
  { after: 10, author: CI_BOT, message: "Format the helper" },
  { after: 10, author: PEOPLE[2], message: "Handle a missing collection in the helper\n\nCo-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>" },
  { after: 11, author: CLAUDE_HUMAN, message: "Fix a typo in the helper" },
  { after: 11, author: PEOPLE[2], message: `Narrow the helper's return types\n\n${CLAUDE_MARKER}` },
  { after: 12, author: DANA, message: "Finish the helper" },
];

// Files that keep changing and are edited by everyone: the churn and shared-ownership hotspots.
const HOTSPOTS = [
  "lib/billing/webhook-events.ts",
  "lib/util/web.ts",
  "lib/util/data.ts",
  "lib/reports/weekly.ts",
  "lib/reports/monthly.ts",
  "app/actions.ts",
  "pages/api/billing/invoice.ts",
];

const CREDENTIAL_FILE = ".env.production";
const CREDENTIAL_TEXT = "# Deployment variables\nDATABASE_URL=postgres://deploy:Qm2vXcW8rNpKd9LhGfYs@db.sampleref00000.supabase.test:5432/postgres\nSTRIPE_SECRET_KEY=FAKEsample_stripe_secret_not_a_real_key_a9xZ3mNpQrStUvWx\n";

/** The environment of every git child: built from nothing, never from the caller's. */
function gitEnvironment(home) {
  const path = (process.env.PATH ?? "").split(delimiter).filter((entry) => isAbsolute(entry));
  return {
    PATH: path.length > 0 ? path.join(delimiter) : "/usr/bin:/bin",
    HOME: home,
    LC_ALL: "C",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
  };
}

const HARDENING = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"];

/** A git runner with the environment above, and the temporary HOME it owns (remove it with `cleanup`). */
function isolatedGit() {
  const home = mkdtempSync(join(tmpdir(), "sample-history-home-"));
  const env = gitEnvironment(home);
  const run = (args, extra = {}) => execFileSync("git", [...HARDENING, ...args], { env: { ...env, ...extra }, stdio: ["ignore", "pipe", "inherit"], maxBuffer: 64 * 1024 * 1024 }).toString();
  return { run, cleanup: () => rmSync(home, { recursive: true, force: true }) };
}

/**
 * The tracked files of `source`, sorted, relative to it. Refuses while a tracked file is modified, a symbolic link, and any
 * tracked path that is not a plain file: so what is read is a function of a commit, never of what is lying on disk.
 */
export function trackedSampleFiles(source = DEFAULT_SOURCE) {
  const from = resolve(source);
  const { run, cleanup } = isolatedGit();
  try {
    const modified = run(["-C", from, "status", "--porcelain=v1", "-z", "--untracked-files=no", "--", "."]).split("\0").filter(Boolean);
    if (modified.length > 0) throw new Error(`refusing to run while tracked files are modified (${modified.slice(0, 3).join(", ")}): commit or discard them, so the output is a function of a commit`);
    const files = run(["-C", from, "ls-files", "-z", "--", "."]).split("\0").filter(Boolean).sort();
    if (files.length === 0) throw new Error(`no tracked files under ${from}`);
    for (const file of files) {
      if (isAbsolute(file) || file.split("/").includes("..")) throw new Error(`refusing a tracked path that leaves the folder: ${file}`);
      const stat = lstatSync(join(from, file));
      if (stat.isSymbolicLink()) throw new Error(`refusing a symbolic link: ${file}`);
      if (!stat.isFile()) throw new Error(`refusing a tracked path that is not a plain file: ${file}`);
    }
    return files;
  } finally {
    cleanup();
  }
}

/**
 * Writes the tracked files of `source` into `out` with the history described above. `out` must be empty or missing.
 * Returns the output directory and its HEAD commit.
 */
export function materializeSampleHistory({ source = DEFAULT_SOURCE, out, end }) {
  if (!out) throw new Error("an output directory is required");
  const target = resolve(out);
  const from = resolve(source);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(end ?? "") || Number.isNaN(Date.parse(`${end}T00:00:00Z`))) throw new Error(`--end must be a date, YYYY-MM-DD (got ${end})`);
  if (existsSync(target)) throw new Error(`refusing to write into an existing directory: ${target}`);
  const files = trackedSampleFiles(from);

  const { run, cleanup } = isolatedGit();
  const inOut = (args, extra) => run(["--git-dir", join(target, ".git"), "--work-tree", target, ...args], extra);

  try {
    const [endYear, endMonth, endDay] = end.split("-").map(Number);
    let tick = 0;
    let fixtureCount = 0;
    const baseDate = (index) => Date.UTC(endYear, endMonth - 1, endDay - (COMMITS - 1 - index) * STEP_DAYS, 10, 0, 0);
    const record = (author, message, whenMs, committer = author) => {
      const when = new Date(whenMs).toISOString();
      inOut(["add", "-A"]);
      inOut(["commit", "-q", "--allow-empty", "-m", message], {
        GIT_AUTHOR_NAME: author.name,
        GIT_AUTHOR_EMAIL: author.email,
        GIT_AUTHOR_DATE: when,
        GIT_COMMITTER_NAME: committer.name,
        GIT_COMMITTER_EMAIL: committer.email,
        GIT_COMMITTER_DATE: when,
      });
    };
    const fixtureLines = files.includes(FIXTURE_FILE) ? readFileSync(join(from, FIXTURE_FILE), "utf8").split("\n") : undefined;
    if (fixtureLines === undefined) throw new Error(`the fixture history needs ${FIXTURE_FILE} among the tracked files`);
    const commit = (person, message) => {
      record(person, message, baseDate(tick));
      tick += 1;
      // A fixture commit follows its base commit by a day (and an hour more for each earlier one after the same base).
      FIXTURE.forEach((step, at) => {
        if (step.after !== tick) return;
        const last = at === FIXTURE.length - 1;
        const upto = last ? fixtureLines.length : Math.max(1, Math.floor((fixtureLines.length * (at + 1)) / FIXTURE.length));
        write(FIXTURE_FILE, fixtureLines.slice(0, upto).join("\n") + (last ? "" : "\n"));
        const offset = FIXTURE.slice(0, at).filter((earlier) => earlier.after === tick).length;
        record(step.author, step.message, baseDate(tick - 1) + 86_400_000 + offset * 3_600_000, step.committer);
        fixtureCount += 1;
      });
    };
    const write = (file, text) => {
      mkdirSync(dirname(join(target, file)), { recursive: true });
      writeFileSync(join(target, file), text);
    };
    const copyAll = (list) => {
      for (const file of list) {
        mkdirSync(dirname(join(target, file)), { recursive: true });
        copyFileSync(join(from, file), join(target, file));
      }
    };
    const owner = (file) => PEOPLE[[...file].reduce((sum, ch) => sum + ch.charCodeAt(0), 0) % PEOPLE.length];

    const hotspots = HOTSPOTS.filter((file) => files.includes(file));
    const plain = files.filter((file) => !hotspots.includes(file));
    const group = (prefixes) => plain.filter((file) => prefixes.some((p) => file === p || file.startsWith(p)));

    mkdirSync(target, { recursive: true });
    run(["init", "-q", "-b", "main", "--template=", target]);

    // 1. Scaffold, by Alice. A deployment credential is committed by mistake.
    copyAll(group(["package.json", "package-lock.json", "tsconfig.json", "next.config.js", "vitest.config.ts", "stryker.config.json", ".gitignore", "supabase/config.toml", "app/layout.tsx", "app/page.tsx", "lib/supabase/", "lib/auth/session.ts"]));
    commit(PEOPLE[0], "Scaffold the Tideboard app");
    write(CREDENTIAL_FILE, CREDENTIAL_TEXT);
    commit(PEOPLE[0], "Add production environment file");

    // 2. The data layer, by Bob.
    copyAll(group(["supabase/"]));
    commit(PEOPLE[1], "Add the database schema and row-level security");

    // 3. Hotspots grow in steps, rotating authors.
    const hotText = Object.fromEntries(hotspots.map((file) => [file, readFileSync(join(from, file), "utf8").split("\n")]));
    for (let step = 1; step <= GROWTH_STEPS; step++) {
      for (const file of hotspots) {
        const lines = hotText[file];
        const upto = step === GROWTH_STEPS ? lines.length : Math.max(1, Math.floor((lines.length * step) / GROWTH_STEPS));
        write(file, lines.slice(0, upto).join("\n") + (step === GROWTH_STEPS ? "" : "\n"));
      }
      // The credential is removed again, but stays in history.
      if (step === 3) inOut(["rm", "-q", "-f", CREDENTIAL_FILE]);
      commit(PEOPLE[step % PEOPLE.length], `Grow the billing and utility modules, part ${step}`);
      if (step === 2) {
        copyAll(group(["lib/", "app/api/", "pages/"]).filter((file) => !existsSync(join(target, file))));
        commit(owner("routes"), "Add routes and shared libraries");
      }
    }

    // 4. Everything else, by whoever the path hashes to, one commit per author; the last takes what is left.
    PEOPLE.forEach((person, i) => {
      const last = i === PEOPLE.length - 1;
      copyAll(files.filter((file) => !existsSync(join(target, file)) && (last || owner(file) === person)));
      commit(person, `Add ${person.name.split(" ")[0]}'s modules and tests`);
    });

    if (tick !== COMMITS) throw new Error(`built ${tick} commits, expected ${COMMITS}: update COMMITS so the dates end on --end`);
    if (fixtureCount !== FIXTURE_COMMITS || FIXTURE.length !== FIXTURE_COMMITS) throw new Error(`built ${fixtureCount} fixture commits, expected ${FIXTURE_COMMITS}`);
    return { out: target, head: inOut(["rev-parse", "HEAD"]).trim() };
  } finally {
    cleanup();
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const endFlag = process.argv.indexOf("--end");
  const end = endFlag === -1 ? new Date().toISOString().slice(0, 10) : process.argv[endFlag + 1];
  const out = process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : undefined;
  if (!out) {
    process.stderr.write("usage: node tools/sample-app-history.mjs <output-directory> [--end YYYY-MM-DD]\n");
    process.exit(2);
  }
  try {
    process.stdout.write(`${materializeSampleHistory({ out, end }).out}\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
