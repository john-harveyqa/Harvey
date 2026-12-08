import "./sync-stdio.js";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { storedObjectsGit } from "../client-git.js";
import { checkReaderReport, parseReaderReport, reportTemplate } from "../reader-report.js";
import { MANIFEST_PATH, parseManifest, type Manifest } from "../test-deps.js";
import { arg, assertKnownFlags } from "./args.js";

// GitLab #2695. Compares a sweep executor's `reader_report` with the light-suite readers of what it changed.
//
//   tools/harvey-tsx src/cli/reader-report.ts check    --base <ref> --head <ref> --report <file> [--repo <dir>] [--manifest <file>]
//   tools/harvey-tsx src/cli/reader-report.ts template --base <ref> --head <ref> [--repo <dir>] [--manifest <file>]
//
// `check` reads the report (the executor's JSON, or just its `reader_report` array), lists the files changed between
// `<base>...<head>`, and exits 1 when a changed non-test file has no report row, a reader `test-deps readers` lists for it
// is missing, is `run` without a positive count, or is `NOT RUN` without a reason. Every reader reported NOT RUN is printed
// for the supervisor to read. `template` prints the skeleton to fill in. Exit 2: bad arguments, no manifest on disk
// (`pnpm test-deps:fetch`), or an unreadable report. The manifest is main's, so a file the manifest has never seen gets only
// the readers that list its directory.

const FLAGS = ["--base", "--head", "--report", "--repo", "--manifest"];

function usage(message: string): number {
  console.error(`reader-report: ${message}\nusage: reader-report.ts check|template --base <ref> --head <ref> [--report <file>] [--repo <dir>] [--manifest <file>]`);
  return 2;
}

function main(argv: string[]): number {
  assertKnownFlags(FLAGS, argv, { positionals: 1 });
  const mode = argv.find((token, i) => !token.startsWith("--") && !FLAGS.includes(argv[i - 1] ?? ""));
  const base = arg("--base", argv);
  const head = arg("--head", argv);
  const report = arg("--report", argv);
  if ((mode !== "check" && mode !== "template") || !base || !head) return usage("a mode (check or template), --base and --head are required");
  if (mode === "check" && !report) return usage("check needs --report <file>");
  const repo = resolve(arg("--repo", argv) ?? ".");
  const manifestPath = resolve(repo, arg("--manifest", argv) ?? MANIFEST_PATH);
  if (!existsSync(manifestPath)) return usage(`${manifestPath} is missing; fetch main's with \`pnpm test-deps:fetch\``);
  let manifest: Manifest;
  try {
    manifest = parseManifest(readFileSync(manifestPath, "utf8"));
  } catch (error) {
    return usage(`${manifestPath} is unreadable: ${error instanceof Error ? error.message : String(error)}`);
  }
  const listed = storedObjectsGit(repo)(["diff", "--name-only", "--no-renames", "-z", `${base}...${head}`]);
  if (listed === undefined) return usage(`git could not diff ${base}...${head} in ${repo}`);
  const changed = listed.split("\0").filter(Boolean);
  if (mode === "template") {
    console.log(JSON.stringify({ reader_report: reportTemplate(manifest, changed) }, null, 2));
    return 0;
  }
  let parsed;
  try {
    parsed = parseReaderReport(readFileSync(resolve(report!), "utf8"));
  } catch (error) {
    return usage(`${report} is unreadable: ${error instanceof Error ? error.message : String(error)}`);
  }
  const verdict = checkReaderReport(manifest, changed, parsed);
  for (const line of verdict.run) console.log(`run      ${line}`);
  for (const line of verdict.notRun) console.log(`NOT RUN  ${line}`);
  for (const line of verdict.failures) console.error(`FAIL     ${line}`);
  console.log(`reader-report: ${changed.length} changed path(s), ${verdict.run.length} reader(s) run, ${verdict.notRun.length} NOT RUN with a reason, ${verdict.failures.length} unmet`);
  return verdict.failures.length === 0 ? 0 : 1;
}

process.exitCode = main(process.argv.slice(2));
