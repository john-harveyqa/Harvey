#!/usr/bin/env node
// Copies this app into a fresh directory and gives it a deterministic git history of its own.
//
// The sample app lives in a sub-folder of Harvey's repository, so a scan of that folder has no history of its
// own: the git-history secret scan and the hotspot (churn and knowledge-risk) analysis have nothing to read.
// This script builds the history instead of committing one. The same input always produces the same commit ids:
// authors and messages are fixed, files are added in a fixed order, and the dates count back from one end date (today,
// UTC, unless --end is given), so the same input and end date give the same commit ids. The hotspot analysis reads only
// the last 90 days of churn, so a history fixed in the past would rank nothing: the end date follows the audit date.
//
// Usage: node scripts/materialize-history.mjs <empty-or-missing-output-directory> [--end YYYY-MM-DD]
//
// The final tree equals this folder's tracked files. The history is built so that:
//   - a few files grow over many commits and by several authors (churn and shared ownership),
//   - most files have one author (knowledge risk),
//   - a synthetic database credential is committed early and removed later (git-history secret scan).
// The credential exists only in the generated directory, never in Harvey's own repository.
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SOURCE = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = process.argv[2] ? resolve(process.argv[2]) : undefined;
const endFlag = process.argv.indexOf("--end");
const END = endFlag === -1 ? new Date().toISOString().slice(0, 10) : process.argv[endFlag + 1];
if (!OUT || !/^\d{4}-\d{2}-\d{2}$/.test(END ?? "")) {
  process.stderr.write("usage: node scripts/materialize-history.mjs <output-directory> [--end YYYY-MM-DD]\n");
  process.exit(2);
}
if (existsSync(OUT) && readdirSync(OUT).length > 0) {
  process.stderr.write(`refusing to write into a non-empty directory: ${OUT}\n`);
  process.exit(2);
}

// Build output and tool state never belong to the history. "reports" is skipped at the top level only: app/reports and
// lib/reports are source folders.
const SKIP_ANYWHERE = new Set(["node_modules", ".next", ".stryker-tmp", ".git"]);
const SKIP_TOP_LEVEL = new Set(["reports", "coverage"]);
const SKIP_FILES = new Set(["next-env.d.ts"]);

function listFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      if (SKIP_ANYWHERE.has(name) || (dir === SOURCE && SKIP_TOP_LEVEL.has(name))) continue;
      out.push(...listFiles(full));
    } else if (!SKIP_FILES.has(name)) out.push(relative(SOURCE, full));
  }
  return out;
}

const PEOPLE = [
  { name: "Alice Rivera", email: "alice.rivera@example.test" },
  { name: "Bob Okafor", email: "bob.okafor@example.test" },
  { name: "Carol Nguyen", email: "carol.nguyen@example.test" },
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
const GROWTH_STEPS = 6;

const files = listFiles(SOURCE);
const owner = (file) => PEOPLE[[...file].reduce((sum, ch) => sum + ch.charCodeAt(0), 0) % PEOPLE.length];

const git = (args, env = {}) =>
  execFileSync("git", args, { cwd: OUT, env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", ...env }, stdio: ["ignore", "pipe", "inherit"] }).toString();

mkdirSync(OUT, { recursive: true });
git(["init", "-q", "-b", "main"]);

const COMMITS = 13;
const STEP_DAYS = 6;
const [endYear, endMonth, endDay] = END.split("-").map(Number);
let tick = 0;
function commit(person, message) {
  const when = new Date(Date.UTC(endYear, endMonth - 1, endDay - (COMMITS - 1 - tick) * STEP_DAYS, 10, 0, 0)).toISOString();
  tick += 1;
  git(["add", "-A"]);
  git(["commit", "-q", "--allow-empty", "-m", message], {
    GIT_AUTHOR_NAME: person.name,
    GIT_AUTHOR_EMAIL: person.email,
    GIT_AUTHOR_DATE: when,
    GIT_COMMITTER_NAME: person.name,
    GIT_COMMITTER_EMAIL: person.email,
    GIT_COMMITTER_DATE: when,
  });
}

function write(file, text) {
  const target = join(OUT, file);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, text);
}

const plain = files.filter((f) => !HOTSPOTS.includes(f));
const group = (prefixes) => plain.filter((f) => prefixes.some((p) => f === p || f.startsWith(p)));
const copyAll = (list) => {
  for (const f of list) {
    mkdirSync(dirname(join(OUT, f)), { recursive: true });
    copyFileSync(join(SOURCE, f), join(OUT, f));
  }
};

// 1. Scaffold, by Alice. A deployment credential is committed by mistake.
const scaffold = group(["package.json", "package-lock.json", "tsconfig.json", "next.config.js", "vitest.config.ts", "stryker.config.json", ".gitignore", "supabase/config.toml", "app/layout.tsx", "app/page.tsx", "lib/supabase/", "lib/auth/session.ts"]);
copyAll(scaffold);
commit(PEOPLE[0], "Scaffold the Tideboard app");
write(".env.production", "# Deployment variables\nDATABASE_URL=postgres://deploy:Qm2vXcW8rNpKd9LhGfYs@db.sampleref00000.supabase.test:5432/postgres\nSTRIPE_SECRET_KEY=FAKEsample_stripe_secret_not_a_real_key_a9xZ3mNpQrStUvWx\n");
commit(PEOPLE[0], "Add production environment file");

// 2. The data layer, by Bob.
const schema = group(["supabase/"]);
copyAll(schema);
commit(PEOPLE[1], "Add the database schema and row-level security");

// 3. Hotspots grow in steps, rotating authors.
const hotText = Object.fromEntries(HOTSPOTS.map((f) => [f, readFileSync(join(SOURCE, f), "utf8").split("\n")]));
for (let step = 1; step <= GROWTH_STEPS; step++) {
  for (const f of HOTSPOTS) {
    const lines = hotText[f];
    const upto = step === GROWTH_STEPS ? lines.length : Math.max(1, Math.floor((lines.length * step) / GROWTH_STEPS));
    write(f, lines.slice(0, upto).join("\n") + (step === GROWTH_STEPS ? "" : "\n"));
  }
  if (step === 3) {
    // The credential is removed again, but stays in history.
    git(["rm", "-q", "-f", ".env.production"]);
  }
  commit(PEOPLE[step % PEOPLE.length], `Grow the billing and utility modules, part ${step}`);
  if (step === 2) {
    copyAll(group(["lib/", "app/api/", "pages/"]).filter((f) => !existsSync(join(OUT, f))));
    commit(owner("routes"), "Add routes and shared libraries");
  }
}

// 4. Everything else, by whoever the path hashes to, one commit per author.
for (const person of PEOPLE) {
  const mine = files.filter((f) => !existsSync(join(OUT, f)) && owner(f) === person);
  if (mine.length === 0) continue;
  copyAll(mine);
  commit(person, `Add ${person.name.split(" ")[0]}'s modules and tests`);
}
const rest = files.filter((f) => !existsSync(join(OUT, f)));
if (rest.length > 0) {
  copyAll(rest);
  commit(PEOPLE[0], "Add remaining files");
}

if (tick !== COMMITS) {
  process.stderr.write(`built ${tick} commits, expected ${COMMITS}: update COMMITS so the dates end on --end\n`);
  process.exit(1);
}
process.stdout.write(`${OUT}\n`);
