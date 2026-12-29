import "./sync-stdio.js";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { storedObjectsGit } from "../client-git.js";
import { manifestFreshness } from "../manifest-freshness.js";
import { withJobLogFallback } from "../manifest-log.js";
import { runningCodeRefusal, runReaderReport } from "../reader-report.js";
import { arg, assertKnownFlags } from "./args.js";
import { fetchManifest } from "./test-deps.js";

// GitLab #2695. Compares a sweep executor's `reader_report` with the light-suite readers of what it changed.
//
//   tools/harvey-tsx src/cli/reader-report.ts check    --base <ref> --head <ref> --report <file> [--main <ref>] [--repo <dir>] </dev/null
//   tools/harvey-tsx src/cli/reader-report.ts template --base <ref> --head <ref> [--main <ref>] [--repo <dir>] </dev/null
//
// `check` reads the report (the executor's JSON, or just its `reader_report` array) and exits 1 when a changed file has no
// report row, a reader `test-deps readers` lists for it (and, for a changed test file, the test itself) is missing, is `run`
// without a positive count, or is `NOT RUN` without a reason. Every reader reported NOT RUN is printed for the supervisor.
// `template` prints the skeleton to fill in: every reader `check` requires, the narrow ones under `readers` and the broad
// ones under `broadReaders`, to be covered by one `broadReason` per file or moved into `readers`. Exit 2: it could not answer (a ref that is not a commit in --repo, a base that
// is not an ancestor of --main (default origin/main), an empty change list, no verified manifest, an unreadable report).
//
// The supervisor runs it from its own clean checkout of main: `--repo <checkout at the MR head> --head <MR head sha> --base
// <diff_refs.base_sha> --main <origin/main sha>`. The code it runs (this file and the modules it imports, with tsconfig.json) must
// equal HEAD of the checkout it runs from, or it exits 2 naming the files. An executor runs it in its own worktree as a
// self-check, with its work committed.
//
// The readers come from main's manifest, fetched and verified in this run (GitLab #2647, #2676), never from a copy on
// disk: the checkout under test is the executor's. It needs the environment `pnpm test-deps:fetch` sets (GitLab #2722):
// `HARVEY_GITHUB_REPOSITORY` with `GH_TOKEN` (gh's token) reads GitHub main's artifact first, and `HARVEY_GITLAB_PROJECT_ID`
// with `GITLAB_TOKEN` (glab's) reads GitLab's registry when GitHub has none. The refs are resolved to commits and the
// two shas are diffed.
//
// GitLab #3877: whichever source the manifest came from, it is refused (exit 2) when main has published a newer one,
// or when it has no row for a test file the head holds from outside the change, so the GitHub pair is required. While
// main's newer push runs failed without publishing, it answers, says main is red, and requires the report to name
// each test file those runs' commits added. Where the artifact download is refused (a cloud session), the copy main's run printed in its job log is
// used, held to the artifact's recorded digest (src/manifest-log.ts).

const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const ENTRY = relative(ROOT, fileURLToPath(import.meta.url));
const SHA = /^[0-9a-f]{40}$/;
const FLAGS = ["--base", "--head", "--report", "--repo", "--main"];

/** The fetch with the job-log copy behind a failed artifact download, for the manifest fetch alone. */
async function viaJobLog<T>(work: () => Promise<T>): Promise<T> {
  const fetched = globalThis.fetch;
  globalThis.fetch = withJobLogFallback(fetched, console.error);
  try {
    return await work();
  } finally {
    globalThis.fetch = fetched;
  }
}

/** fetchManifest reports its source on stdout; here stdout is the template's JSON, so that line goes to stderr. */
async function quietly<T>(work: () => Promise<T>): Promise<T> {
  const log = console.log;
  console.log = console.error;
  try {
    return await work();
  } finally {
    console.log = log;
  }
}

async function main(argv: string[]): Promise<number> {
  assertKnownFlags(FLAGS, argv, { positionals: 1 });
  const mode = argv.find((token, i) => !token.startsWith("--") && !FLAGS.includes(argv[i - 1] ?? ""));
  const base = arg("--base", argv);
  const head = arg("--head", argv);
  const report = arg("--report", argv);
  if ((mode !== "check" && mode !== "template") || !base || !head) {
    console.error("reader-report: a mode (check or template), --base and --head are required\nusage: reader-report.ts check|template --base <ref> --head <ref> [--report <file>] [--main <ref>] [--repo <dir>]");
    return 2;
  }
  if (mode === "check" && !report) {
    console.error("reader-report: check needs --report <file>");
    return 2;
  }
  // GitLab #2695 (508-S2-1), as src/cli/review-scope.ts does for its rule code: this tool's own code must be HEAD's of the
  // checkout it runs from, and the checkout under review is named with --repo, by a 40-hex --head.
  const repo = resolve(arg("--repo", argv) ?? ROOT);
  const refusal = runningCodeRefusal(ROOT, ENTRY, storedObjectsGit(ROOT));
  if (refusal) {
    console.error(`reader-report: ${refusal}`);
    return 2;
  }
  if (realpathSync.native(repo) !== realpathSync.native(ROOT) && !SHA.test(head)) {
    console.error(`reader-report: --repo ${repo} names a checkout other than the one this tool runs from, so --head must be a 40-hex sha, not ${head}`);
    return 2;
  }
  const git = storedObjectsGit(repo);
  const scratch = mkdtempSync(join(tmpdir(), "reader-report-"));
  try {
    const result = await runReaderReport(
      { mode, base, head, main: arg("--main", argv) ?? "origin/main", report },
      {
        git,
        manifest: () => quietly(() => viaJobLog(() => fetchManifest(join(scratch, "test-deps-manifest.json")))),
        freshness: (commit) => manifestFreshness(process.env, commit),
        readReport: (path) => readFileSync(resolve(path), "utf8"),
      },
    );
    for (const line of result.stdout) console.log(line);
    for (const line of result.stderr) console.error(line);
    return result.code;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

process.exitCode = await main(process.argv.slice(2));
