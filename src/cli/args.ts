// Shared CLI argument handling for the scan/validate entry points.
//
// WHY THIS EXISTS. Every CLI defined its own two-line `arg()` and NONE validated that the flags it
// was handed were flags it understands. Combined with `arg("--dir") ?? process.cwd()`, an
// unrecognized flag did not fail — it fell through to the current working directory and the tool
// produced a complete, confident, plausible report about THE WRONG TREE.
//
// MEASURED 2026-07-26, which is how this was found: `quick-scan --target targets/calibration
// --findings-out f.json` exited 0 with 650 findings, 188 of them in Harvey's own source
// (`src/cli/**`, `site/**`, `.github/**`, `epic-builder-web/**`) — paths that do not exist under the
// stated target. The correct invocation (`--dir`) returns 462 findings, none outside the target.
// Nothing warned. The flag name was simply wrong: `dry-run.ts` documents `--target`, `run-audit`
// takes the target positionally, and these five take `--dir`.
//
// The damage is not limited to a wasted scan. `validate-calibration --target <dir>` would score
// `process.cwd()` and print a recall figure for a tree nobody asked about — a false capability
// number, which is the exact failure the "measure, don't recall" doctrine exists to prevent.
//
// So: `assertKnownFlags` fails loud on any unrecognized `--flag`, and `targetDir` accepts `--target`
// as an alias for `--dir` rather than punishing a caller for guessing the other CLI's spelling.

import { credentialSecretsFromUrl, redactSecrets } from "../secret-redact.js";

/**
 * A token the CLI refuses, made safe to print. A refused token is by definition one nobody
 * validated, so a connection string typed as a positional or as `--flag=<url>` would otherwise land
 * in a CI log with its password (GitLab #2407).
 */
function printable(token: string): string {
  return redactSecrets(token, credentialSecretsFromUrl(token));
}

/** Value of `flag`, or undefined when absent. */
export function arg(flag: string, argv: string[] = process.argv): string | undefined {
  const i = argv.indexOf(flag);
  return i >= 0 ? argv[i + 1] : undefined;
}

// Boolean flags: they consume no value. --supabase and --functions are NOT here: scan.ts reads them
// as `--supabase <ref>` / `--functions <dir>` outside --mechanical, and listing them made the value
// look like a stray positional (GitLab #1567).
const VALUELESS_FLAGS = new Set([
  "--json", "--real", "--mechanical", "--list", "--update-baseline", "--print-pin", "--blind-spot", "--seed-loss",
  "--seed-dark-knip", "--seed-dark-review", "--seed-untiered-miss", "--seed-dark-m1-tagged",
  "--seed-violation", "--seed-dead-arm", "--residual-count", "--ts-detector-surface", "--seed-omission", "--seed-unguarded",
  "--update-residual", "--seed-drift", "--seed-unprovable", "--labels", "--seed-missing-label", "--seed-closed-tracking", "--corpus", "--execute",
  "--seed-missing-script", "--seed-broken-cadence", "--seed-unclassified", "--seed-dead-venue",
  "--from-advisory-payload", "--act", "--dry-run", "--escapes", "--check", "--verify-credentials", "--install", "--full", "--fail-on-overdue",
]);

export interface KnownFlagOptions {
  /**
   * How many positional arguments this CLI documents (default 0). A positional that no flag consumed
   * is otherwise refused: the CLI would ignore it and fall back to a default target, which is how
   * `quick-scan <path>` scanned the cwd, exit 0, wrong tree (GitLab #1567).
   */
  positionals?: number;
  /**
   * Value-taking flags this CLI reads more than once (`--root a --root b`). Any other value flag that
   * appears twice is refused: `arg()` keeps the FIRST occurrence, so `--dir A --dir nonexistent` ran
   * against A with no warning (GitLab #1644).
   */
  repeatable?: readonly string[];
}

interface ArgScan {
  unknown: string[];
  stray: string[];
  repeated: string[];
  valueless: string[];
}

function scanArgs(known: readonly string[], argv: readonly string[], repeatable: readonly string[]): ArgScan {
  const unknown: string[] = [];
  const stray: string[] = [];
  const seen = new Set<string>();
  const repeated: string[] = [];
  const valueless: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === undefined) continue;
    if (!token.startsWith("--")) {
      stray.push(token);
      continue;
    }
    if (!known.includes(token)) {
      unknown.push(token);
      continue;
    }
    if (VALUELESS_FLAGS.has(token)) continue;
    if (seen.has(token) && !repeatable.includes(token) && !repeated.includes(token)) repeated.push(token);
    seen.add(token);
    const next = argv[i + 1];
    // A value-taking flag at the end of argv, or directly followed by another known flag, has no value:
    // `arg()` would read undefined and `targetDir` would fall back to the cwd (GitLab #1644).
    if (next === undefined || known.includes(next)) valueless.push(token);
    else i++; // consume this flag's value so it is not itself checked
  }
  return { unknown, stray, repeated, valueless };
}

/**
 * The positional arguments, with each value-taking flag's value skipped. `find(t => !t.startsWith("--"))`
 * returns a flag's VALUE instead (`corpus-m8 --target <dir> plan` read `<dir>` as the mode word).
 */
export function positionalArgs(known: readonly string[], argv: readonly string[] = process.argv.slice(2)): string[] {
  return scanArgs(known, argv, known).stray;
}

/**
 * Exit non-zero naming any `--flag` this CLI does not accept, and any positional argument it does
 * not document. Call BEFORE reading any argument, so a typo can never reach a `?? process.cwd()`
 * fallback and silently retarget the run.
 *
 * Values are skipped by position: a token is only checked when it is not consumed as the value of a
 * preceding known flag. A known flag directly after a value-taking flag is not swallowed as its value
 * (a boolean flag missing from VALUELESS_FLAGS must not turn the next `--dir x` into a stray `x`).
 */
export function assertKnownFlags(known: readonly string[], argv: string[] = process.argv.slice(2), options: KnownFlagOptions = {}): void {
  const { unknown, stray, repeated, valueless } = scanArgs(known, argv, options.repeatable ?? []);
  const accepted = `Accepted: ${[...known].sort().join(" ")}`;
  if (unknown.length > 0) {
    console.error(
      `Unrecognized ${unknown.length === 1 ? "flag" : "flags"}: ${unknown.map(printable).join(", ")}\n${accepted}\n` +
        `Refusing to run — an ignored flag would silently scan the wrong directory.`,
    );
    process.exit(2);
  }
  if (repeated.length > 0 || valueless.length > 0) {
    console.error(
      `${repeated.length > 0 ? `Repeated value ${repeated.length === 1 ? "flag" : "flags"}: ${repeated.join(", ")} (the first would silently win; pass each once)\n` : ""}` +
        `${valueless.length > 0 ? `Value ${valueless.length === 1 ? "flag" : "flags"} given no value: ${valueless.join(", ")}\n` : ""}${accepted}\n` +
        `Refusing to run — a dropped or missing value would silently use a default target.`,
    );
    process.exit(2);
  }
  const extra = stray.slice(options.positionals ?? 0);
  if (extra.length > 0) {
    const targetFlag = ["--dir", "--target", "--root", "--repo"].find((flag) => known.includes(flag));
    console.error(
      `Unexpected positional argument${extra.length === 1 ? "" : "s"}: ${extra.map(printable).join(", ")}\n${accepted}\n` +
        `${targetFlag ? `Pass the target as ${targetFlag} <path>; ` : ""}refusing to run on a default target instead.`,
    );
    process.exit(2);
  }
}

/**
 * The directory to scan. Accepts `--dir` or `--target` (the spelling `dry-run.ts` uses) and falls
 * back to the process cwd. Pass both and it exits rather than picking a winner. A stray positional
 * is refused by `assertKnownFlags`, which every caller runs first, so the cwd fallback never absorbs a path.
 */
export function targetDir(argv: string[] = process.argv): string {
  const dir = arg("--dir", argv);
  const target = arg("--target", argv);
  if (dir !== undefined && target !== undefined && dir !== target) {
    console.error(`--dir (${printable(dir)}) and --target (${printable(target)}) disagree; pass one.`);
    process.exit(2);
  }
  return dir ?? target ?? process.cwd();
}
