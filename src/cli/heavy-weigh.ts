// GitLab#2649: the heavy:cli re-weigh's evidence. How to use it: ci/gitlab/README.txt, "Re-weighing the heavy shards".
//
//   tools/harvey-tsx src/cli/heavy-weigh.ts fetch   --since <ISO> --until <ISO> --out <dir>
//   tools/harvey-tsx src/cli/heavy-weigh.ts compare --since <ISO> --until <ISO> --raw <dir> [--split <test file>=<tests>] [--cut 1.5]
//   tools/harvey-tsx src/cli/heavy-weigh.ts write   (the arguments of compare)
//   tools/harvey-tsx src/cli/heavy-weigh.ts check   --since <ISO> --until <ISO>
//
// compare and check exit 1 when the committed record differs; 2 means the command could not run.
// GitLab is read with the operator's own `glab` login, so no token is passed here.
import "./sync-stdio.js";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { storedObjectsGit } from "../client-git.js";
import { readNamesSafe, readRegularFileText } from "../fs-walk.js";
import { loadHeavyRegistry } from "../heavy-test-plan.mjs";
import { buildEvidence, evidenceDifferences, jobListProblems, jobsInWindow, heavyShardOf, listHeavyJobs, withEvidence, type SavedJob, type VitestReport } from "../heavy-weigh-evidence.js";
import { glabJsonReader, PACE_SECONDS } from "../rate-limit-retry.js";
import { arg, assertKnownFlags } from "./args.js";

const PROJECT = "harvieux-enterprises-group%2FHarvey";
const ROOT = fileURLToPath(new URL("../..", import.meta.url));
/** A 14-day window had 73 jobs; past this a mistyped window would download for hours. */
const JOB_LIMIT = 1000;

function refuse(message: string): never {
  console.error(`heavy-weigh: ${message}`);
  process.exit(2);
}

const argv = process.argv.slice(2);
assertKnownFlags(["--since", "--until", "--out", "--raw", "--split", "--cut", "--registry"], argv, { positionals: 1, repeatable: ["--split"] });
const command = argv[0];
if (command !== "fetch" && command !== "compare" && command !== "write" && command !== "check") refuse("the first argument is fetch, compare, write or check");
const required = (flag: string): string => arg(flag, argv) ?? refuse(`${command} needs ${flag}`);
const window = { since: required("--since"), until: required("--until") };
const registryPath = arg("--registry", argv) ?? join(ROOT, "src", "heavy-test-workloads.json");

function readRaw(dir: string): { jobs: SavedJob[]; reports: Map<number, VitestReport> } {
  const lists = readNamesSafe(dir).filter((name) => /^jobs-\d+\.json$/.test(name));
  if (lists.length === 0) refuse(`${dir} holds no jobs-<pipeline>.json`);
  const jobs = lists.flatMap((name) => JSON.parse(readRegularFileText(join(dir, name))) as SavedJob[]);
  const reports = new Map<number, VitestReport>();
  for (const name of readNamesSafe(join(dir, "artifacts"))) {
    const match = /^job-(\d+)-shard-\d+\.json$/.exec(name);
    if (match) reports.set(Number(match[1]), JSON.parse(readRegularFileText(join(dir, "artifacts", name))) as VitestReport);
  }
  return { jobs, reports };
}

// Harvey's own checkout; an unread source leaves that run's cause recorded as unknown, with the reason.
const ownObjects = storedObjectsGit(ROOT);
const sourceAt = (sha: string, file: string): string | undefined => ownObjects(["cat-file", "blob", `${sha}:${file}`]);

function run(): number {
  const read = glabJsonReader("heavy-weigh", { paceSeconds: PACE_SECONDS });
  if (command === "check") {
    const jobs = listHeavyJobs(read, PROJECT, window);
    const problems = jobListProblems(loadHeavyRegistry(registryPath), jobs, window);
    console.log(`GitLab lists ${jobsInWindow(jobs, window).length} heavy:cli job(s) that started in ${window.since} to ${window.until}`);
    for (const problem of problems) console.log(`  ${problem}`);
    console.log(problems.length === 0 ? "the committed population, killed jobs and failed jobs agree with the job list" : `${problems.length} disagreement(s) with the job list`);
    return problems.length === 0 ? 0 : 1;
  }
  if (command === "fetch") {
    const out = required("--out");
    mkdirSync(join(out, "artifacts"), { recursive: true });
    const jobs = jobsInWindow(listHeavyJobs(read, PROJECT, window), window);
    if (jobs.length > JOB_LIMIT) refuse(`${jobs.length} jobs is more than ${JOB_LIMIT}: narrow the window`);
    for (const id of new Set(jobs.map((job) => job.pipeline.id))) {
      writeFileSync(join(out, `jobs-${id}.json`), JSON.stringify(jobs.filter((job) => job.pipeline.id === id)));
    }
    for (const job of jobs) {
      const shard = heavyShardOf(job.name)!;
      try {
        const report = read(`projects/${PROJECT}/jobs/${job.id}/artifacts/.vitest-heavy-shard-${shard}.json`);
        writeFileSync(join(out, "artifacts", `job-${job.id}-shard-${shard}.json`), JSON.stringify(report));
      } catch (e) {
        // A killed job uploads nothing, and GitLab drops artifacts after 14 days. compare refuses a passed job with none.
        if (!/HTTP 404/.test(String(e))) throw e;
        console.log(`  job ${job.id} (${job.status}, ${job.failure_reason ?? "no failure reason"}) has no report`);
      }
    }
    console.log(`saved ${jobs.length} job(s) under ${out}`);
    return 0;
  }

  const splitTests = new Map(
    argv.flatMap((token, i) => (token === "--split" ? [argv[i + 1]!] : [])).map((pair) => {
      const match = /^(.+)=(\d+)$/.exec(pair) ?? refuse(`--split takes <test file>=<tests>, got ${pair}`);
      return [match[1]!, Number(match[2])] as const;
    }),
  );
  const cut = Number(arg("--cut", argv) ?? "1.5");
  if (!(cut >= 1)) refuse("--cut is a multiple of the median, 1 or more");
  const { jobs, reports } = readRaw(required("--raw"));
  const registry = loadHeavyRegistry(registryPath);
  const generated = buildEvidence(jobs, reports, { window, cut, splitTests, sourceAt });
  const inWindow = jobsInWindow(jobs, window);
  const { population, excludedSamples } = generated;
  console.log(JSON.stringify({ ...population, outliers: excludedSamples.outliers.length, unsplit: excludedSamples.unsplitInventory.length, otherFailedJobs: generated.otherFailedJobs.length }));
  console.log("largest counted sample per file (a weight is its ceiling; the receipt names the job):");
  for (const sample of generated.largest) {
    const committed = registry.workloads.find((w) => w.testFile === sample.file);
    console.log(`  ${sample.file}  ${sample.seconds} s  job ${sample.jobId}  committed weight ${committed?.weightSeconds ?? "none"}`);
  }
  for (const workload of registry.workloads) {
    if (!generated.largest.some((s) => s.file === workload.testFile)) console.log(`  ${workload.testFile}  no counted sample in this window; committed weight ${workload.weightSeconds}`);
  }
  console.log("receipt and largest-overhead jobs, for weightProvenance.jobs (id shard wall suite pipeline):");
  const receipts = new Set(generated.largest.map((s) => s.jobId));
  const overhead = (j: (typeof generated.jobs)[number]): number => (j.status === "success" && j.suiteSeconds !== undefined ? j.wallSeconds - j.suiteSeconds : -1);
  const widest = generated.jobs.reduce((a, b) => (overhead(b) > overhead(a) ? b : a));
  for (const job of generated.jobs.filter((j) => receipts.has(j.jobId) || j === widest)) {
    console.log(`  ${job.jobId} ${job.shard} ${job.wallSeconds} ${job.suiteSeconds ?? "-"} ${job.pipelineId}`);
  }

  if (command === "write") {
    writeFileSync(registryPath, `${JSON.stringify(withEvidence(registry, inWindow, generated, `${new Date().toISOString().slice(0, 19)}Z`), null, 2)}\n`);
    console.log(`wrote workloadEvidence to ${registryPath}`);
    return 0;
  }
  const differences = evidenceDifferences(registry, inWindow, generated);
  for (const difference of differences) console.log(difference);
  console.log(differences.length === 0 ? "the input reproduces the committed workloadEvidence" : `${differences.length} difference(s) from the committed workloadEvidence`);
  return differences.length === 0 ? 0 : 1;
}

try {
  process.exit(run());
} catch (e) {
  refuse(e instanceof Error ? e.message : String(e));
}
