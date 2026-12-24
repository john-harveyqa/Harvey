// tools/harvey-tsx src/cli/validate-fs-walk.ts [--list] [--seed-unguarded]
//
// The #1451 gate: no directory walk may call a link-following stat or a raw directory enumerator
// directly. `statSync` follows symlinks and throws on a committed link that does not resolve, and
// because these walks run near the END of a scan the throw discards a COMPLETED pass — MEASURED
// 2026-07-28, M1 went 336→10, 1625→9 and 1951→0 on three of the fifteen #899 breadth targets, with
// `--findings-out` never written.
//
// --list            prints every call site that routes through src/fs-walk.ts, so the population
//                   this gate judges is visible rather than inferred from a violation count of
//                   zero (#1345). A gate over an empty population is not a gate.
// --seed-unguarded  the negative control: injects the literal regression shapes into a real scan
//                   module before auditing it. It MUST exit non-zero.
//
// The gate's own scope is stated in src/fs-walk-guard.ts. The logic runs under `pnpm verify` via
// src/fs-walk.test.ts; this CLI is the human-readable and negative-control face of it.

import "./sync-stdio.js";
import { assertKnownFlags } from "./args.js";
import {
  BANNED,
  DISCOVERY_ROOTS,
  GUARD_MODULE,
  SAFE_API,
  discoverSourceFiles,
  findBannedStatSites,
  findGuardedSites,
  findNonNativeRealpathSites,
  populationDrift,
  readSourceFiles,
  unbannedPopulations,
} from "../fs-walk-guard.js";

const REPO_ROOT = new URL("../../", import.meta.url).pathname;

// Seeded into a REAL scan module rather than a synthetic file, so what the gate is shown to catch is
// the shape that actually shipped twice — a readdir loop that stats each entry to decide whether to
// recurse — sitting where such a walker really lives, plus the unbounded async listing of #1418.
const SEED = {
  file: "src/scan/pg-idor.ts",
  inject:
    "\nfunction seededWalk(d: string): void {\n  for (const e of readdirSync(d)) if (statSync(join(d, e)).isDirectory()) seededWalk(join(d, e));\n}\n" +
    "async function seededAsyncWalk(d: string): Promise<string[]> {\n  return (await readdir(d)).sort();\n}\n",
};

function main(): void {
  assertKnownFlags(["--list", "--seed-unguarded"]);
  const seed = process.argv.includes("--seed-unguarded");
  const paths = discoverSourceFiles(REPO_ROOT);
  const files = readSourceFiles(REPO_ROOT, paths).map((f) => (seed && f.path === SEED.file ? { ...f, text: f.text + SEED.inject } : f));

  const violations = findBannedStatSites(files);
  const guarded = findGuardedSites(files);
  const populations = unbannedPopulations(files);
  const drift = populationDrift(files);
  // GitLab #3378: tests spell their own fixtures, so the real-path rule reads production files only.
  const textual = findNonNativeRealpathSites(files.filter((f) => !/\.test\.[cm]?[jt]sx?$|(^|\/)__tests__\//.test(f.path)));
  const banned = BANNED.map((b) => `\`${b}\``).join(" / ");

  console.log(`Directory-walk symlink and enumeration guard (#1451, #1418)`);
  console.log(`  files swept:              ${files.length} under ${DISCOVERY_ROOTS.join(", ")}`);
  console.log(`  call sites via ${GUARD_MODULE}: ${guarded.length} across ${new Set(guarded.map((s) => s.file)).size} file(s)`);
  console.log(`  raw ${banned} calls:  ${violations.length}`);
  console.log(`  real-path calls that are not realpathSync.native: ${textual.length}`);
  console.log(`  unbanned tokens, population measured now (claimed):`);
  for (const row of populations) console.log(`    ${row.token.padEnd(14)} ${String(row.measured).padStart(4)}  (${row.claimed})`);
  if (seed) console.log(`  (--seed-unguarded: the regression shapes injected into ${SEED.file}; the gate must report them below)`);

  if (process.argv.includes("--list")) {
    for (const file of [...new Set(guarded.map((s) => s.file))].sort()) {
      console.log(`\n${file}`);
      for (const s of guarded.filter((g) => g.file === file)) console.log(`  :${s.line}  ${s.snippet}`);
    }
  }

  if (drift.length > 0) {
    console.error(`\n✗ ${drift.length} UNBANNED row(s) in src/fs-walk-guard.ts claim a population the tree no longer has.`);
    for (const row of drift) console.error(`  ${row.token}: claims ${row.claimed}, measured ${row.measured}`);
    console.error(`  A "zero" row that gained a site needs a decision — ban it and route the site, or record a reason. A "nonzero" row at zero can be banned for free.`);
  }
  if (violations.length > 0) {
    console.error(`\n✗ ${violations.length} raw ${banned} call(s) outside ${GUARD_MODULE}.`);
    for (const v of violations) console.error(`\n  ${v.file}:${v.line}\n    ${v.snippet}`);
    console.error(
      `\nFix by routing through ${GUARD_MODULE}: ${SAFE_API.join(", ")}.` +
        `\n  readEntriesSafe(dir) is the one to reach for in a walk — it omits an unresolvable link from` +
        `\n  \`entries\` entirely, so a later readFileSync on it cannot throw either, and returns the names it` +
        `\n  skipped in \`dangling\` for whoever is counting. At a confinement boundary that must see every name,` +
        `\n  readNamesBounded(dir, limit, onExceeded) stops reading at the per-directory bound (#1375).` +
        `\n  Guarding the site with an existsSync of your own is not a fix: it leaves the next walker to remember` +
        `\n  the same thing, which is how #944's fix was undone one day later by #1044's.`,
    );
  }
  if (textual.length > 0) {
    console.error(`\n✗ ${textual.length} real-path call(s) that are not realpathSync.native.`);
    for (const v of textual) console.error(`\n  ${v.file}:${v.line}\n    ${v.snippet}`);
  }
  if (violations.length > 0 || drift.length > 0 || textual.length > 0) process.exit(1);

  console.log(
    `\n✓ no directory walk in ${DISCOVERY_ROOTS.join("/")} calls ${banned} directly, and every UNBANNED row's` +
      `\n  claimed population matches the tree. Bounded, and the bound is the point: this bans a TOKEN,` +
      `\n  discovery-backed over every source file, so a new walker is in scope the day it is written. It does` +
      `\n  not reason about whether a given call is inside a walk. \`lstatSync\` is deliberately allowed (it does` +
      `\n  not follow the link); the unbanned tokens and their reasons are in src/fs-walk-guard.ts.`,
  );
}

main();
