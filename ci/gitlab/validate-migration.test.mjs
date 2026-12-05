import assert from "node:assert/strict";
import { execFile, spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { performance } from "node:perf_hooks";
import { clearInterval, setInterval } from "node:timers";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { parse, stringify } from "yaml";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const original = parse(readFileSync(join(root, ".gitlab-ci.yml"), "utf8"));
const validator = join(root, "ci/gitlab/validate-migration.mjs");
// GitLab #1635 and #1669: the validator is a CPU-bound child, so a wall-clock timeout measures host
// load, not the validator. It is bounded by CPU progress instead: a child whose process group makes no
// CPU progress for STALL_MS is hung. Total CPU is NOT a bound: inside the gitlab-light VM, host
// contention is charged to the guest as CPU (steal reads 0), so the validator's ~13 s of CPU read as
// ~123 s under host load (MEASURED 2026-10-31, 2026-10-31-sweep-1669-vm-measure.log), and a 120 s
// CPU budget fired on healthy runs. A child that spins forever still makes CPU progress, so it is
// caught by WALL_CEILING_MS instead: a backstop far above any healthy run (the slowest healthy run
// observed took 241 s of wall time, in the VM under 80 host spinners), not a measure of speed.
const STALL_MS = 30_000;
const WALL_CEILING_MS = 1_200_000;
const CPU_SAMPLE_MS = 250;
/** Cumulative user+system CPU in ms of each live member of process group `pgid`. */
async function groupCpuMs(pgid) {
  const members = new Map();
  if (process.platform === "linux") {
    for (const entry of readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      let stat;
      try { stat = readFileSync(`/proc/${entry}/stat`, "utf8"); } catch (error) { if (error.code === "ENOENT" || error.code === "ESRCH") continue; throw error; }
      // After the parenthesised name: state, ppid, pgrp, ..., then utime, stime, cutime, cstime (fields 11-14) in 100 Hz ticks.
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      if (Number(fields[2]) !== pgid) continue;
      members.set(Number(entry), fields.slice(11, 15).reduce((sum, ticks) => sum + Number(ticks), 0) * 10);
    }
    return members;
  }
  const stdout = await new Promise((done, fail) => execFile("ps", ["-Ao", "pid=,pgid=,time="], { encoding: "utf8", timeout: 5_000 }, (error, out) => (error ? fail(error) : done(out))));
  for (const line of stdout.split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+([\d:.]+)\s*$/.exec(line);
    if (match === null || Number(match[2]) !== pgid) continue;
    members.set(Number(match[1]), Math.round(match[3].split(":").reduce((total, part) => total * 60 + Number(part), 0) * 1000));
  }
  return members;
}
/** Runs a command in its own process group, bounded by CPU progress. `killed` names why it was stopped, else null. */
function runCpuBounded(command, args, { cwd, stallMs = STALL_MS, wallCeilingMs = WALL_CEILING_MS, sampleMs = CPU_SAMPLE_MS }) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { cwd, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = ""; let stderr = ""; let killed = null; let totalCpuMs = 0; const started = performance.now(); let lastProgress = started; let sampling = false;
    const last = new Map();
    child.stdout.setEncoding("utf8").on("data", (chunk) => { stdout += chunk; });
    child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
    const stop = (reason) => { killed = reason; try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); } };
    const sampler = setInterval(() => {
      if (sampling || killed) return;
      sampling = true;
      groupCpuMs(child.pid).then((members) => {
        let gained = 0;
        for (const [pid, cpuMs] of members) { gained += Math.max(0, cpuMs - (last.get(pid) ?? 0)); last.set(pid, cpuMs); }
        totalCpuMs += gained;
        if (gained > 0) lastProgress = performance.now();
        if (performance.now() - started > wallCeilingMs) stop("wall-ceiling");
        else if (performance.now() - lastProgress > stallMs) stop("stall");
      }).catch(reject).finally(() => { sampling = false; });
    }, sampleMs);
    child.once("error", (error) => { clearInterval(sampler); reject(error); });
    child.once("close", (status, signal) => {
      clearInterval(sampler);
      try { process.kill(-child.pid, "SIGKILL"); } catch { /* group already gone */ }
      resolvePromise({ status, signal, stdout, stderr, killed, cpuMs: totalCpuMs });
    });
  });
}
async function check(config) {
  const temporary = mkdtempSync(join(tmpdir(), "harvey-gitlab-cli-test-"));
  try {
    const path = join(temporary, "candidate.yml");
    writeFileSync(path, stringify(config));
    const result = await runCpuBounded(process.execPath, [validator, "--config", path], { cwd: root });
    assert.equal(result.killed, null, `validator stopped for ${result.killed} after ${result.cpuMs} ms of CPU: ${result.stderr}`);
    assert.equal(result.signal, null);
    return result;
  } finally { rmSync(temporary, { recursive: true, force: true }); }
}
function mutation(label, mutate, diagnostic) {
  test(`real validator CLI rejects ${label}`, async () => {
    const candidate = globalThis.structuredClone(original); mutate(candidate);
    const result = await check(candidate);
    assert.equal(result.status, 1, `candidate was not rejected: ${result.stdout}\n${result.stderr}`);
    assert.match(result.stderr, diagnostic);
  });
}

test("real validator CLI accepts the reviewed pipeline and runs its existing controls", async () => {
  const result = await check(original);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /20 workflows \(5 translated, 5 partial, 10 blocked\)/);
  assert.match(result.stdout, /134 configuration and 22 functional negative\/positive controls passed/);
  assert.match(result.stdout, /[1-9][0-9]* effective event\/path scenarios checked/);
  // GitLab #1105: the no-op disclosure names every path-filtered job and says light:verify is not one.
  assert.match(result.stdout, /Path-filtered automatic jobs \(GitLab #1105\).*light:site-build \[.*light:runtime-freshness \[.*light:verify and every other automatic job run on every merge-request and default-branch pipeline/);
});

test("real validator CLI resolves multilevel and ordered multiple inheritance", async () => {
  const candidate = globalThis.structuredClone(original);
  // A later parent replaces the earlier parent's array, while maps deep-merge.
  candidate[".earlier"] = { script: ["exit 0"], variables: { PNPM_STORE_DIR: "$CI_PROJECT_DIR/node_modules/.cache/pnpm" } };
  candidate[".reviewed-verify"] = { extends: ".automatic", script: candidate["light:verify"].script };
  candidate[".middle"] = { extends: [".earlier", ".reviewed-verify"] };
  delete candidate["light:verify"].script;
  candidate["light:verify"].extends = ".middle";
  candidate["light:verify"].inherit = { default: ["image", "tags", "interruptible", "before_script", "cache"], variables: ["GIT_DEPTH", "PNPM_STORE_DIR"] };
  const result = await check(candidate);
  assert.equal(result.status, 0, result.stderr);
});

test("real validator CLI accepts equivalent first-match expressions and irrelevant absent site jobs", async () => {
  const candidate = globalThis.structuredClone(original);
  candidate["light:site-build"].rules[2].changes.reverse();
  const first = candidate[".automatic"].rules[1].if;
  const second = candidate[".automatic"].rules[2].if;
  candidate[".automatic"].rules = [candidate[".automatic"].rules[0], { if: `(${first}) || (${second})`, when: "on_success", allow_failure: false }];
  const result = await check(candidate);
  assert.equal(result.status, 0, result.stderr);
});

mutation("site rules disabled by their matching when", (c) => { for (const rule of c["light:site-build"].rules) rule.when = "never"; }, /light:site-build first-match/);
mutation("site allowed failure", (c) => { c["light:site-build"].allow_failure = true; }, /light:site-build must block every failure/);
mutation("both site path domains silently replaced", (c) => { for (const rule of c["light:site-build"].rules) rule.changes = ["nonexistent/**/*"]; }, /change domains/);
mutation("inherited automatic allowed failure", (c) => { c[".automatic"].allow_failure = true; }, /must block every failure/);
mutation("verification exits before its required command", (c) => { c["light:verify"].before_script = ["exit 0"]; }, /light:verify.before_script/);
mutation("job-level allow_failure exit-code array", (c) => { c["light:verify"].allow_failure = { exit_codes: [1] }; }, /light:verify must block every failure/);
mutation("job-level allow_failure scalar exit code", (c) => { c["light:verify"].allow_failure = { exit_codes: 1 }; }, /light:verify must block every failure/);
mutation("inherited controlled allowed failure", (c) => { c[".manual-controlled-compute"].allow_failure = true; }, /must block every failure/);
mutation("multilevel inherited allowed failure", (c) => { c[".middle"] = { extends: ".automatic", allow_failure: { exit_codes: [1, 2] } }; c["light:verify"].extends = ".middle"; }, /light:verify must block every failure/);
mutation("multiple-parent inherited early success", (c) => { c[".early-exit"] = { before_script: ["exit 0"] }; c["light:verify"].extends = [".automatic", ".early-exit"]; }, /light:verify.before_script/);
mutation("light:verify moved to the 1 CPU owned-light runner", (c) => { c["light:verify"].tags = ["owned-light"]; }, /light:verify.tags/);
mutation("small job dropped back to default tags", (c) => { delete c["ci:migration-contract"].tags; }, /ci:migration-contract.tags/);
mutation("gate wrapper removed", (c) => { c["light:verify"].script = ["pnpm verify"]; }, /light:verify.script/);
mutation("nonroot setup removed", (c) => { c.default.before_script = c.default.before_script.filter((line) => !line.includes("prepare-unprivileged")); }, /before_script/);
mutation("dependency install restored to root", (c) => { c.default.before_script[c.default.before_script.findIndex((line) => line.includes("pnpm install"))] = "pnpm install --frozen-lockfile"; }, /before_script/);
mutation("install loses its malloc cap, so an empty store installs at the owned-light OOM edge (#1538)", (c) => { const i = c.default.before_script.findIndex((line) => line.includes("pnpm install")); c.default.before_script[i] = c.default.before_script[i].replace("MALLOC_MMAP_THRESHOLD_=65536 ", ""); }, /ci:migration-contract\.before_script/);
mutation("delivery setup copy loses the malloc cap (#1538)", (c) => { const i = c["light:delivery"].before_script.findIndex((line) => line.includes("pnpm install")); c["light:delivery"].before_script[i] = c["light:delivery"].before_script[i].replace("MALLOC_MMAP_THRESHOLD_=65536 ", ""); }, /light:delivery\.before_script/);
mutation("malloc cap weakened to a threshold that keeps tarballs in the arenas (#1538)", (c) => { const i = c.default.before_script.findIndex((line) => line.includes("pnpm install")); c.default.before_script[i] = c.default.before_script[i].replace("=65536", "=134217728"); }, /ci:migration-contract\.before_script/);
mutation("cache key returns to the lockfile hash, so a lockfile change installs cold", (c) => { c.default.cache.key = { files: ["pnpm-lock.yaml"] }; }, /ci:migration-contract\.cache/);
mutation("cache key becomes per-ref, so each new branch installs cold", (c) => { c.default.cache.key = "pnpm-store-$CI_COMMIT_REF_SLUG"; }, /ci:migration-contract\.cache/);
mutation("cache stops pushing, so the warm store is never refreshed", (c) => { c.default.cache.policy = "pull"; }, /ci:migration-contract\.cache/);
mutation("delivery checks restored to root", (c) => { c["light:delivery"].script[0] = c["light:delivery"].script[0].replace("ci/gitlab/run-unprivileged.sh ", ""); }, /light:delivery.script/);
mutation("runtime bootstrap removed", (c) => { c.default.before_script.shift(); }, /before_script/);
mutation("Corepack shadows native classic Yarn", (c) => { c.default.before_script[c.default.before_script.indexOf("corepack enable pnpm")] = "corepack enable"; }, /before_script/);
mutation("native Yarn path assertion removed", (c) => { c.default.before_script = c.default.before_script.filter((line) => !line.includes("/opt/yarn-v1.22.22")); }, /before_script/);
mutation("Yarn version pin removed", (c) => { c.default.before_script = c.default.before_script.filter((line) => !line.includes("yarn --version")); }, /before_script/);
mutation("delivery retains its separate unseeded Yarn shim", (c) => { c["light:delivery"].before_script[c["light:delivery"].before_script.indexOf("corepack enable pnpm")] = "corepack enable"; }, /before_script/);
mutation("package cache reenters the source tree", (c) => { c.variables.PNPM_STORE_DIR = "$CI_PROJECT_DIR/.pnpm-store"; }, /global variables/);
mutation("default early success before every gate", (c) => { c.default.before_script.unshift("exit 0"); }, /before_script/);
mutation("inherited shell function replacing the gate", (c) => { c[".automatic"].before_script = ["pnpm() { return 0; }"]; }, /before_script/);
mutation("after-script destruction of retained evidence", (c) => { c["heavy:cli"].after_script = ["rm -f .heavy-shard-*.provenance.json"]; }, /after_script/);
mutation("default after-script destruction", (c) => { c.default.after_script = ["rm -rf test-results"]; }, /after_script/);
mutation("inherited script replacing the required gate", (c) => { delete c["light:verify"].script; c[".automatic"].script = ["exit 0"]; }, /light:verify.script/);
mutation("site becomes manual", (c) => { c["light:site-build"].rules[1].when = "manual"; }, /light:site-build first-match/);
mutation("first matching site rule shadows later valid ones", (c) => { c["light:site-build"].rules.unshift({ when: "never" }); }, /light:site-build first-match/);
mutation("default-branch-only site omission", (c) => { c["light:site-build"].rules.pop(); }, /light:site-build first-match/);
mutation("site path domain removed from one branch", (c) => { c["light:site-build"].rules[2].changes.pop(); }, /change domains/);
mutation("site runs for irrelevant paths", (c) => { delete c["light:site-build"].rules[1].changes; }, /light:site-build first-match/);
mutation("site rule allowed failure", (c) => { c["light:site-build"].rules[1].allow_failure = true; }, /rule must block every failure/);
mutation("rule-level allow_failure object", (c) => { c["light:site-build"].rules[1].allow_failure = { exit_codes: [1] }; }, /rule must block every failure/);
mutation("job-level when suppresses inherited automatic rules", (c) => { c["light:verify"].when = "never"; }, /light:verify first-match/);
// GitLab #1105: the light suite reads CI config, so a path filter on it is a green no-op for CI-only diffs.
mutation("light suite path-filtered to a source domain (#1105)", (c) => { c["light:verify"].rules = [{ if: '$CI_PIPELINE_SOURCE == "schedule"', when: "never" }, { if: '$CI_PIPELINE_SOURCE == "merge_request_event"', changes: ["src/**/*"] }, { if: "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" }]; }, /light:verify has unreviewed change paths/);
mutation("controlled selector omitted", (c) => { c["heavy:cli"].rules = [{ if: '$CI_PIPELINE_SOURCE == "web"' }]; }, /heavy:cli first-match/);
mutation("controlled job weakened only on the API path", (c) => { c["heavy:cli"].rules.unshift({ if: '$CI_PIPELINE_SOURCE == "api"', when: "never" }); }, /heavy:cli first-match/);
mutation("selector bypass through unsupported expression", (c) => { c["heavy:cli"].rules[0].if = '$UNREVIEWED_VARIABLE == "true"'; }, /finite event contract/);
mutation("unmodeled selector literal shadowing a valid release", (c) => { c["heavy:cli"].rules.unshift({ if: '$HARVEY_RUN_JOB == "release"', when: "never" }); }, /finite event contract/);
mutation("unmodeled branch literal", (c) => { c[".automatic"].rules.unshift({ if: '$CI_COMMIT_BRANCH == "release"', when: "never" }); }, /finite event contract/);
mutation("unmodeled event literal", (c) => { c[".automatic"].rules.unshift({ if: '$CI_PIPELINE_SOURCE == "release"', when: "never" }); }, /finite event contract/);
mutation("unmodeled variable equality", (c) => { c[".automatic"].rules.unshift({ if: '$CI_PIPELINE_SOURCE == $HARVEY_RUN_JOB', when: "never" }); }, /finite event contract/);
mutation("unexamined conditional needs", (c) => { c["light:site-build"].rules[1].needs = []; }, /unsupported key needs/);
mutation("unexamined exists condition", (c) => { c["light:site-build"].rules[1].exists = ["nonexistent"]; }, /unsupported key exists/);
mutation("unexamined compare_to changes condition", (c) => { c["light:site-build"].rules[1].changes = { paths: ["site/**/*"], compare_to: "$CI_COMMIT_SHA" }; }, /unreviewed change paths/);
mutation("dependency stages reversed", (c) => { c.stages.reverse(); }, /stage order/);
mutation("acceptance gate placed after deployment", (c) => { c["light:verify"].stage = "deploy"; }, /light:verify.stage/);
for (const job of ["light:verify", "light:delivery", "policy:disclosure-and-conditional-scans", "light:site-build"]) {
  mutation(`${job} waits on the validate stage again`, (c) => { delete c[job].needs; }, new RegExp(`${job}.needs`));
}
mutation("validate-stage job given needs it should not carry", (c) => { c["ci:migration-contract"].needs = []; }, /ci:migration-contract.needs/);
mutation("test-stage job needs the validate stage explicitly", (c) => { c["light:verify"].needs = ["ci:migration-contract"]; }, /light:verify.needs/);
mutation("deployment drops prerequisite needs", (c) => { c["deploy:production"].needs = []; }, /deploy:production.needs/);
mutation("unconditional prerequisite optionalized", (c) => { c["deploy:production"].needs[0].optional = true; }, /deploy:production.needs/);
mutation("site dependency dropped", (c) => { c["deploy:production"].needs.pop(); }, /deploy:production.needs/);
mutation("matrix silently loses a heavy shard", (c) => { c["heavy:cli"].parallel.matrix[0].SHARD.pop(); }, /heavy:cli.parallel/);
mutation("unreviewed runtime environment", (c) => { c.default.image = { name: c.default.image, entrypoint: ["sh", "-c", "exit 0"] }; }, /image/);
mutation("global environment disables execution", (c) => { c.variables.NODE_OPTIONS = "--import=./skip.mjs"; }, /global variables/);
mutation("inherited job variable bypass", (c) => { c[".automatic"].variables = { HARVEY_SKIP_CHECKS: "1" }; }, /variables/);
mutation("unreviewed runner hook", (c) => { c.default.hooks = { pre_get_sources_script: ["exit 0"] }; }, /unsupported key hooks/);
mutation("external include can rewrite effective jobs", (c) => { c.include = [{ local: "other.yml" }]; }, /include must be a mapping/);
mutation("unreviewed destination job", (c) => { c["alternate:deploy"] = { script: ["true"], rules: [{ when: "manual" }] }; }, /destination job population/);
mutation("default inheritance omitted", (c) => { c["light:verify"].inherit = { default: false }; }, /light:verify.image/);
// GitLab #1809: every job that sources the mechanical-binaries installer carries the download cache.
for (const job of ["security:semgrep-ast", "heavy:cli", "heavy:calibration-and-recall", "heavy:conservation", "heavy:render-fidelity", "heavy:dry-run-drift", "schedule:dry-run-advisory", "schedule:semgrep-fixture-drift"]) {
  mutation(`${job} loses the mechanical-binaries download cache`, (c) => { c[job].extends = ".manual-controlled-compute"; }, new RegExp(`${job}.cache`));
}
mutation("download cache keyed on something other than the pinned installer files", (c) => { c[".mechanical-binaries-cache"].cache[1].key = "mechanical-binaries"; }, /security:semgrep-ast.cache differs/);
mutation("download cache key drops the helper that holds the retry and checksum rules", (c) => { c[".mechanical-binaries-cache"].cache[1].key.files.pop(); }, /security:semgrep-ast.cache differs/);
mutation("download cache replaces the pnpm store instead of joining it", (c) => { c[".mechanical-binaries-cache"].cache.shift(); }, /security:semgrep-ast.cache differs/);
// GitLab #1872: the site build keeps the build's exit status and prints the container's memory figures.
mutation("site build swallows the build's exit status", (c) => { c["light:site-build"].script[0] = c["light:site-build"].script[0].replace('exit "$status"', "exit 0"); }, /light:site-build.script/);
mutation("site build drops the memory readout", (c) => { c["light:site-build"].script[0] = c["light:site-build"].script[0].replace(/ci\/gitlab\/cgroup-memory-readout\.sh report [^\n]*\n/, ""); }, /light:site-build.script/);
// GitLab #2145: light:verify keeps verify's exit status and prints the container's memory figures after it.
mutation("light:verify swallows verify's exit status", (c) => { c["light:verify"].script[0] = c["light:verify"].script[0].replace('exit "$status"', "exit 0"); }, /light:verify.script/);
mutation("light:verify drops the memory readout", (c) => { c["light:verify"].script[0] = c["light:verify"].script[0].replace(/ci\/gitlab\/cgroup-memory-readout\.sh report [^\n]*\n/, ""); }, /light:verify.script/);
mutation("circular inheritance", (c) => { c[".automatic"].extends = ".loop"; c[".loop"] = { extends: ".automatic" }; }, /invalid extends chain/);
mutation("unknown inheritance target", (c) => { c["light:verify"].extends = ".missing"; }, /unknown extends target/);
mutation("outside-rules manual deployment implicitly allows failure", (c) => { c["deploy:production"].when = "manual"; delete c["deploy:production"].rules[0].when; delete c["deploy:production"].rules[0].allow_failure; }, /deploy:production first-match/);
// #1503: the daily freshness schedule and the merge-request-only runtime table gate (ruling (c)).
mutation("any schedule admitted alongside freshness", (c) => { c.workflow.rules[1].if = '$CI_PIPELINE_SOURCE == "schedule"'; }, /workflow rules must exactly preserve/);
// GitLab #1740: auto-cancel is read per source, so the effective-pipeline scenarios (not only the ordered rule list) must catch each of these.
mutation("schedule pipelines lose the auto-cancel exemption (#1740)", (c) => { for (const rule of c.workflow.rules) if (rule.if?.includes('"schedule"')) delete rule.auto_cancel; }, /workflow rules must exactly preserve|auto-cancel/);
mutation("api pipelines lose the auto-cancel exemption (#1740)", (c) => { delete c.workflow.rules[7].auto_cancel; }, /workflow rules must exactly preserve|auto-cancel/);
mutation("api rule moved behind the default-branch rule (#1740)", (c) => { const [api] = c.workflow.rules.splice(7, 1); c.workflow.rules.splice(9, 0, api); }, /workflow rules must exactly preserve|auto-cancel/);
mutation("merge-request pipelines stop auto-cancelling (#1740)", (c) => { c.workflow.rules[8].auto_cancel = { on_new_commit: "none" }; }, /workflow rules must exactly preserve|auto-cancel/);
mutation("auto-cancel weakened to interruptible-only (#1740)", (c) => { c.workflow.rules[0].auto_cancel = { on_new_commit: "interruptible" }; }, /workflow rules must exactly preserve|auto-cancel/);
mutation("freshness job runs on merge requests", (c) => { c["schedule:freshness"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); }, /schedule:freshness first-match/);
mutation("freshness job leaves the default branch", (c) => { c["schedule:freshness"].rules[0].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"'; }, /schedule:freshness first-match/);
mutation("freshness job drops the runtime feed check", (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replace(/^tools\/harvey-tsx src\/cli\/runtime-feed-staleness\.ts.*\n/m, "")]; }, /schedule:freshness.script/);
mutation("runtime table gate calls its 127-signalling CLI through pnpm", (c) => { c["light:runtime-freshness"].script = [c["light:runtime-freshness"].script[0].replace("tools/harvey-tsx src/cli/runtime-feed-staleness.ts", "pnpm runtime-feed-staleness")]; }, /light:runtime-freshness invokes runtime-feed-staleness through pnpm/);
mutation("freshness job calls runtime-feed-staleness through pnpm", (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replace("tools/harvey-tsx src/cli/runtime-feed-staleness.ts", "pnpm runtime-feed-staleness")]; }, /schedule:freshness invokes runtime-feed-staleness through pnpm/);
mutation("freshness job calls osv-staleness through pnpm", (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replace("tools/harvey-tsx src/cli/osv-staleness.ts", "pnpm osv-staleness")]; }, /schedule:freshness invokes osv-staleness through pnpm/);
mutation("freshness job calls a 127 CLI through pnpm exec tsx", (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replace("tools/harvey-tsx src/cli/osv-staleness.ts", "pnpm exec tsx src/cli/osv-staleness.ts")]; }, /schedule:freshness invokes osv-staleness through pnpm/);
mutation("freshness job allowed to fail", (c) => { c["schedule:freshness"].allow_failure = true; }, /schedule:freshness must block every failure/);
mutation("freshness logs not retained", (c) => { c["schedule:freshness"].artifacts.paths.pop(); }, /schedule:freshness.artifacts/);
mutation("runtime table gate loses its table path", (c) => { c["light:runtime-freshness"].rules[0].changes.shift(); }, /light:runtime-freshness change domains/);
mutation("runtime table gate runs on default-branch pushes", (c) => { c["light:runtime-freshness"].rules.push({ if: "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" }); }, /light:runtime-freshness first-match/);
mutation("runtime table gate allowed to fail", (c) => { c["light:runtime-freshness"].rules[0].allow_failure = true; }, /rule must block every failure/);
mutation("site build claims the runtime path domain", (c) => { c["light:site-build"].rules[1].changes = [...c["light:runtime-freshness"].rules[0].changes]; }, /light:site-build change domains/);
// #1323: the heavy:cli schedule on main, admitted by its own schedule kind only.
mutation("heavy schedule kind dropped from the workflow", (c) => { c.workflow.rules.splice(2, 1); }, /workflow rules must exactly preserve/);
mutation("heavy:cli loses its main schedule", (c) => { c["heavy:cli"].rules.pop(); }, /heavy:cli first-match/);
mutation("heavy:cli schedule leaves the default branch", (c) => { c["heavy:cli"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "heavy"'; }, /heavy:cli first-match/);
mutation("heavy:cli runs on the freshness schedule", (c) => { c["heavy:cli"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"'; }, /heavy:cli first-match/);
mutation("heavy:cli runs on every main push", (c) => { c["heavy:cli"].rules.push({ if: "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" }); }, /heavy:cli first-match/);

mutation("Renovate loses the scoped maintenance environment", (c) => { delete c["dependency:renovate"].environment; }, /dependency:renovate.environment/);

// GitLab #887: the live-tier corpus gate has its own schedule kind, on main only, never on a merge request.
mutation("connected schedule kind dropped from the workflow (#887)", (c) => { c.workflow.rules.splice(3, 1); }, /workflow rules must exactly preserve/);
mutation("connected job runs from any schedule kind (#887)", (c) => { c["heavy:connected"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; }, /heavy:connected first-match/);
mutation("connected schedule leaves the default branch (#887)", (c) => { c["heavy:connected"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "connected"'; }, /heavy:connected first-match/);
// GitLab #1613: the weekly full light suite. Each mutation removes or widens the one rule that makes light:verify run on the light kind.
mutation("light schedule kind dropped from the workflow (#1613)", (c) => { c.workflow.rules.splice(4, 1); }, /workflow rules must exactly preserve/);
mutation("macos-sandbox schedule kind dropped from the workflow (#2456)", (c) => { c.workflow.rules.splice(5, 1); }, /workflow rules must exactly preserve/);
mutation("macos sandbox tests run from any schedule kind (#2456)", (c) => { c["macos:sandbox-tests"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; }, /macos:sandbox-tests/);
mutation("macos sandbox tests run on merge requests (#2456)", (c) => { c["macos:sandbox-tests"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); }, /macos:sandbox-tests/);
mutation("macos sandbox tests allowed to fail (#2456)", (c) => { c["macos:sandbox-tests"].allow_failure = true; }, /macos:sandbox-tests/);
mutation("macos sandbox tests stop running the checker (#2456)", (c) => { c["macos:sandbox-tests"].script = [c["macos:sandbox-tests"].script[0], "true"]; }, /macos:sandbox-tests/);
mutation("macos sandbox install loses its process-local credential helper (430-S1-2)", (c) => { c["macos:sandbox-tests"].script[0] = c["macos:sandbox-tests"].script[0].replace(/ GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=\S+ GIT_CONFIG_VALUE_0='[^']*'/, ""); }, /macos:sandbox-tests/);
mutation("macos sandbox install writes the global git configuration (430-S1-2)", (c) => { c["macos:sandbox-tests"].script.unshift("git config --global url.x.insteadOf y"); }, /macos:sandbox-tests/);
mutation("macos sandbox install runs from the inherited environment (430-S1-1)", (c) => { c["macos:sandbox-tests"].script[0] = c["macos:sandbox-tests"].script[0].replace("env -i ", "env "); }, /macos:sandbox-tests/);
mutation("light:verify stops running on the light schedule (#1613)", (c) => { c["light:verify"].rules.shift(); }, /light:verify first-match/);
mutation("light:verify runs from any schedule kind (#1613)", (c) => { c["light:verify"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; }, /light:verify first-match/);
mutation("light schedule leaves the default branch (#1613)", (c) => { c["light:verify"].rules[0].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "light"'; }, /light:verify first-match/);
mutation("connected schedule never reaches heavy:connected (#887)", (c) => { c["heavy:connected"].rules.pop(); }, /heavy:connected first-match/);
mutation("connected job runs on merge requests (#887)", (c) => { c["heavy:connected"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); }, /heavy:connected first-match/);
mutation("connected job allowed to fail (#887)", (c) => { c["heavy:connected"].allow_failure = true; }, /heavy:connected must block every failure/);

// GitLab #1036: the daily live-OSV measurement against the dry-run's pinned snapshot rides the freshness schedule on main only.
mutation("dry-run advisory observation runs from any schedule kind (#1036)", (c) => { c["schedule:dry-run-advisory"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; }, /schedule:dry-run-advisory first-match/);
mutation("dry-run advisory observation leaves the default branch (#1036)", (c) => { c["schedule:dry-run-advisory"].rules[0].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"'; }, /schedule:dry-run-advisory first-match/);
mutation("dry-run advisory observation runs on merge requests (#1036)", (c) => { c["schedule:dry-run-advisory"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); }, /schedule:dry-run-advisory first-match/);
mutation("dry-run advisory observation stops observing live OSV (#1036)", (c) => { c["schedule:dry-run-advisory"].script = [c["schedule:dry-run-advisory"].script[0].replace(/ --observe-live-osv "[^"]+"/, "")]; }, /schedule:dry-run-advisory.script/);
mutation("dry-run advisory observation allowed to fail (#1036)", (c) => { c["schedule:dry-run-advisory"].allow_failure = true; }, /schedule:dry-run-advisory must block every failure/);
mutation("dry-run advisory receipt not retained (#1036)", (c) => { c["schedule:dry-run-advisory"].artifacts.paths = []; }, /schedule:dry-run-advisory.artifacts/);
mutation("dry-run advisory observation rides the light schedule (#1036/#1613)", (c) => { c["schedule:dry-run-advisory"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "light"'; }, /schedule:dry-run-advisory first-match/);
// GitLab #1867: the real-framework journey cases ride the nightly heavy schedule on main only and must run the lane with the cache and libraries they need.
mutation("journey-runners runs from any schedule kind (#1867)", (c) => { c["heavy:journey-runners"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; }, /heavy:journey-runners first-match/);
mutation("journey-runners runs on merge requests (#1867)", (c) => { c["heavy:journey-runners"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); }, /heavy:journey-runners first-match/);
mutation("journey-runners never reached by the heavy schedule (#1867)", (c) => { c["heavy:journey-runners"].rules.pop(); }, /heavy:journey-runners first-match/);
mutation("journey-runners allowed to fail (#1867)", (c) => { c["heavy:journey-runners"].allow_failure = true; }, /heavy:journey-runners must block every failure/);
mutation("journey-runners stops running the lane (#1867)", (c) => { c["heavy:journey-runners"].script = [c["heavy:journey-runners"].script[0].replace(" pnpm test:journey-runners", " pnpm test:journey-browser")]; }, /heavy:journey-runners.script/);
mutation("journey-runners loses its browser libraries (#1867)", (c) => { c["heavy:journey-runners"].before_script.pop(); }, /heavy:journey-runners.before_script/);
mutation("journey-runners loses its download cache (#1867)", (c) => { c["heavy:journey-runners"].cache.pop(); }, /heavy:journey-runners.cache/);
// GitLab #1676: the pinned Semgrep corpus rebuild rides the weekly light schedule on main only and must run the drift check.
mutation("semgrep fixture drift runs from any schedule kind (#1676)", (c) => { c["schedule:semgrep-fixture-drift"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; }, /schedule:semgrep-fixture-drift first-match/);
mutation("semgrep fixture drift runs on merge requests (#1676)", (c) => { c["schedule:semgrep-fixture-drift"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); }, /schedule:semgrep-fixture-drift first-match/);
mutation("semgrep fixture drift allowed to fail (#1676)", (c) => { c["schedule:semgrep-fixture-drift"].allow_failure = true; }, /schedule:semgrep-fixture-drift must block every failure/);
mutation("semgrep fixture drift stops running the drift check (#1676)", (c) => { c["schedule:semgrep-fixture-drift"].script = [c["schedule:semgrep-fixture-drift"].script[0].replace(/^pnpm semgrep-fixture-drift\n/m, "")]; }, /schedule:semgrep-fixture-drift.script/);
// GitLab #1796: a negative control pins its exit, so a typo'd seed flag (exit 2) cannot read as "fired".
mutation("disclosure-venue negative control stops pinning its exit (#1796)", (c) => { c["policy:disclosure-and-conditional-scans"].script = [c["policy:disclosure-and-conditional-scans"].script[0].replace("expect-failure.sh --exit 1 ", "expect-failure.sh ")]; }, /policy:disclosure-and-conditional-scans.script/);
mutation("render-fidelity negative control stops pinning its exit (#1796)", (c) => { c["heavy:render-fidelity"].script = [c["heavy:render-fidelity"].script[0].replace("expect-failure.sh --exit 1 ", "expect-failure.sh ")]; }, /heavy:render-fidelity.script/);
mutation("connected job loses its dind service (#887)", (c) => { delete c["heavy:connected"].services; }, /heavy:connected.services/);
mutation("connected gate dials the job container instead of the published host (#887)", (c) => { c["heavy:connected"].variables.HARVEY_CONNECTED_DB_HOST = "127.0.0.1"; }, /heavy:connected.variables/);
mutation("connected job skips the stand-up helper (#887)", (c) => { c["heavy:connected"].script = [c["heavy:connected"].script[0].replace(/^ci\/gitlab\/run-connected-gate\.sh\n/m, "")]; }, /heavy:connected.script/);

// GitLab #1041: the render-seam check over a real deliverable rides the heavy schedule on main only and never gates a merge request.
mutation("render-fidelity runs from any schedule kind (#1041)", (c) => { c["heavy:render-fidelity"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; }, /heavy:render-fidelity first-match/);
mutation("render-fidelity schedule leaves the default branch (#1041)", (c) => { c["heavy:render-fidelity"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "heavy"'; }, /heavy:render-fidelity first-match/);
mutation("heavy schedule never reaches render-fidelity (#1041)", (c) => { c["heavy:render-fidelity"].rules.pop(); }, /heavy:render-fidelity first-match/);
mutation("render-fidelity blocks merge requests (#1041)", (c) => { c["heavy:render-fidelity"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); }, /heavy:render-fidelity first-match/);
mutation("render-fidelity allowed to fail (#1041)", (c) => { c["heavy:render-fidelity"].allow_failure = true; }, /heavy:render-fidelity must block every failure/);
mutation("render-fidelity scores a fixture instead of the assembled deliverable (#1041)", (c) => { c["heavy:render-fidelity"].script = [c["heavy:render-fidelity"].script[0].replace(/^tools\/harvey-tsx src\/cli\/run-audit\.ts.*\n/m, "")]; }, /heavy:render-fidelity.script/);

// GitLab #1042: a job with independent gates must keep `gate <id>` on each and claim them all.
for (const job of ["ci:migration-contract", "light:delivery", "policy:disclosure-and-conditional-scans", "heavy:conservation", "manual:semantic-freshness", "heavy:render-fidelity"]) {
  mutation(`${job} stops at its first failing gate (#1042)`, (c) => { c[job].script = [c[job].script[0].replace(/^gate [a-z0-9-]+ /gm, "")]; }, new RegExp(`${job}.script`));
  mutation(`${job} drops the verdict that claims its gates (#1042)`, (c) => { c[job].script = [c[job].script[0].replace(/^gates_verdict .*\n/m, "")]; }, new RegExp(`${job}.script`));
}
// GitLab #1434: the journey browser lane is a blocking gate of light:delivery. Each mutation removes one of
// its two halves (the `gate` line, the claim in the verdict) and the reviewed contract must reject it.
mutation("light:delivery drops the journey-browser gate line (#1434)", (c) => { c["light:delivery"].script = [c["light:delivery"].script[0].replace(/^gate journey-browser .*\n/m, "")]; }, /light:delivery.script/);
mutation("light:delivery stops claiming journey-browser in its verdict (#1434)", (c) => { c["light:delivery"].script = [c["light:delivery"].script[0].replace(" journey-browser", "")]; }, /light:delivery.script/);
mutation("light:delivery runs journey-browser unguarded so its failure ends the body (#1434)", (c) => { c["light:delivery"].script = [c["light:delivery"].script[0].replace("gate journey-browser ", "")]; }, /light:delivery.script/);

test("actual shell proves a failing gate no longer skips its siblings (#1042)", () => {
  const temporary = mkdtempSync(join(tmpdir(), "harvey-gitlab-gates-test-"));
  try {
    const marker = join(temporary, "sibling-ran");
    const body = (lines) => spawnSync("bash", ["-euo", "pipefail", "-c", lines.join("\n")], { cwd: root, encoding: "utf8" });
    // The masking shape, in this shell: under `set -e` the sibling never runs.
    const masked = body(["false", `touch '${marker}'`]);
    assert.notEqual(masked.status, 0); assert.equal(existsSync(marker), false);
    // The shipped helper: the sibling runs, the verdict names the failed gate, the job is still red.
    const independent = body(["source ci/gitlab/independent-gates.sh", "gate first false", `gate second touch '${marker}'`, "gates_verdict first second"]);
    assert.equal(independent.status, 1, independent.stderr); assert.equal(existsSync(marker), true);
    assert.match(independent.stdout, /GATE first: FAIL \(exit 1\)[\s\S]*GATE second: PASS \(exit 0\)/);
    assert.match(independent.stderr, /GATES FAILED: first/);
    // Claiming a gate that never ran is red too: a deleted gate line cannot pass by absence.
    const unrun = body(["source ci/gitlab/independent-gates.sh", "gate first true", "gates_verdict first second"]);
    assert.equal(unrun.status, 1); assert.match(unrun.stderr, /claimed gate\(s\) never ran: second/);
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});
mutation("Renovate drops --allow-scripts and so loses the pnpmfileChecksum", (c) => { c["dependency:renovate"].script = c["dependency:renovate"].script.map((l) => l.replace(" --allow-scripts=true", "")); }, /dependency:renovate/);
// GitLab #2216: the root lockfile update peaks at 3470 MiB, over the 3 GiB owned-linux container.
mutation("Renovate falls back to the 3 GiB owned-linux runner", (c) => { delete c["dependency:renovate"].tags; }, /dependency:renovate.tags/);
mutation("Renovate moves to the owned-light runner", (c) => { c["dependency:renovate"].tags = ["owned-light"]; }, /dependency:renovate.tags/);
mutation("Renovate image loses its digest pin (the job carries the Renovate token)", (c) => { c["dependency:renovate"].image = c["dependency:renovate"].image.replace(/@sha256:[0-9a-f]{64}$/, ""); }, /dependency:renovate.image/);
mutation("Renovate stops failing on a counted out-of-memory kill", (c) => { c["dependency:renovate"].script = c["dependency:renovate"].script.filter((l) => !l.includes("oom-kills")); }, /dependency:renovate/);
mutation("Renovate becomes a deployment action", (c) => { c["dependency:renovate"].environment.action = "start"; }, /dependency:renovate.environment/);

test("actual shell proves early success suppresses a failing production command", async () => {
  const temporary = mkdtempSync(join(tmpdir(), "harvey-gitlab-shell-test-"));
  try {
    const bin = join(temporary, "bin"); mkdirSync(bin);
    const marker = join(temporary, "verify-ran");
    const bootstrapDir = join(temporary, "ci/gitlab"); mkdirSync(bootstrapDir, { recursive: true });
    const bootstrap = join(bootstrapDir, "bootstrap-runtime.sh");
    // This fixture isolates shell sequencing; the real bootstrap is exercised in the ARM job image.
    writeFileSync(bootstrap, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(bootstrap, 0o755);
    const prepare = join(bootstrapDir, "prepare-unprivileged.sh");
    writeFileSync(prepare, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(prepare, 0o755);
    const unprivileged = join(bootstrapDir, "run-unprivileged.sh");
    writeFileSync(unprivileged, '#!/usr/bin/env bash\nexec "$@"\n'); chmodSync(unprivileged, 0o755);
    // GitLab #2145: the real readout, pointed at made-up cgroup figures of a container that was killed for memory.
    writeFileSync(join(bootstrapDir, "cgroup-memory-readout.sh"), readFileSync(join(root, "ci/gitlab/cgroup-memory-readout.sh"))); chmodSync(join(bootstrapDir, "cgroup-memory-readout.sh"), 0o755);
    const cgroup = join(temporary, "cgroup"); mkdirSync(cgroup);
    writeFileSync(join(cgroup, "memory.max"), "3221225472\n");
    writeFileSync(join(cgroup, "memory.stat"), "anon 3000000000\nfile 1\n");
    writeFileSync(join(cgroup, "memory.events"), "low 0\nhigh 0\nmax 5\noom 1\noom_kill 1\n");
    const pnpm = join(bin, "pnpm");
    writeFileSync(pnpm, '#!/usr/bin/env bash\nif [[ "$*" == "verify" ]]; then touch "$GATE_MARKER"; [[ -n "${VERIFY_DRAINS_STDIN:-}" ]] && cat > /dev/null; exit 37; fi\n'); chmodSync(pnpm, 0o755);
    const corepack = join(bin, "corepack"); writeFileSync(corepack, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(corepack, 0o755);
    const yarn = join(bin, "yarn"); writeFileSync(yarn, "#!/usr/bin/env bash\nprintf '1.22.22\\n'\n"); chmodSync(yarn, 0o755);
    const realpath = join(bin, "realpath"); writeFileSync(realpath, "#!/usr/bin/env bash\nprintf '/opt/yarn-v1.22.22/bin/yarn\\n'\n"); chmodSync(realpath, 0o755);
    const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, GATE_MARKER: marker, HARVEY_CGROUP_DIR: cgroup };
    const normal = [...original.default.before_script, ...original["light:verify"].script].join("\n");
    const good = spawnSync("bash", ["-e", "-c", normal], { cwd: temporary, env, encoding: "utf8" });
    assert.equal(good.status, 37, good.stderr); assert.equal(existsSync(marker), true);
    // GitLab #2145: verify's status survives, and the memory line and the kill verdict were printed after it ran.
    assert.match(good.stdout, /light:verify: container memory limit 3072 MiB/);
    assert.match(good.stdout, /light:verify: this job reached its own memory limit and the kernel ended 1 process\(es\) of it; the command exited 37\./);
    rmSync(marker);
    // GitLab #2145 (security review 341-S1-1): bash reads this body from the heredoc on stdin, so a verify step that
    // drained stdin would swallow the lines after it and the job would exit 0 on a red verify.
    const drained = spawnSync("bash", ["-e", "-c", normal], { cwd: temporary, env: { ...env, VERIFY_DRAINS_STDIN: "1" }, encoding: "utf8", timeout: 20000, killSignal: "SIGKILL" });
    assert.equal(drained.status, 37, "a verify that reads stdin must not eat the rest of the job body: " + drained.stderr);
    assert.match(drained.stdout, /light:verify: container memory limit 3072 MiB/);
    rmSync(marker);
    const bypass = ["exit 0", ...original["light:verify"].script].join("\n");
    const bad = spawnSync("bash", ["-e", "-c", bypass], { cwd: temporary, env, encoding: "utf8" });
    assert.equal(bad.status, 0, bad.stderr); assert.equal(existsSync(marker), false);
    const candidate = globalThis.structuredClone(original); candidate["light:verify"].before_script = ["exit 0"];
    assert.equal((await check(candidate)).status, 1);
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});

// GitLab #2216: Renovate reports a failed lockfile update as a WARN artifactErrors block and exits 0, so the job's
// own script must turn that into a failure, keep a real Renovate failure's status, and pass a clean run.
test("actual shell: the Renovate job fails on artifactErrors, keeps Renovate's own status, and passes a clean run", () => {
  const temporary = mkdtempSync(join(tmpdir(), "harvey-renovate-shell-test-"));
  try {
    const bin = join(temporary, "bin"); mkdirSync(bin);
    const scripts = join(temporary, "ci/gitlab"); mkdirSync(scripts, { recursive: true });
    writeFileSync(join(scripts, "cgroup-memory-readout.sh"), readFileSync(join(root, "ci/gitlab/cgroup-memory-readout.sh"))); chmodSync(join(scripts, "cgroup-memory-readout.sh"), 0o755);
    const git = join(bin, "git"); writeFileSync(git, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(git, 0o755);
    const renovate = join(bin, "renovate");
    writeFileSync(renovate, '#!/usr/bin/env bash\ncat "$RENOVATE_STUB_OUTPUT"\nexit "${RENOVATE_STUB_STATUS:-0}"\n'); chmodSync(renovate, 0o755);
    const warn = join(temporary, "warn.txt"); writeFileSync(warn, ' INFO: PR created\n WARN: artifactErrors (repository=x)\n       "artifactErrors": [{"fileName": "pnpm-lock.yaml", "stderr": "Killed"}]\n');
    const clean = join(temporary, "clean.txt"); writeFileSync(clean, " INFO: PR created\n INFO: Repository finished\n");
    const script = original["dependency:renovate"].script.join("\n");
    const run = (output, status = "0") => spawnSync("bash", ["-e", "-c", script], { cwd: temporary, encoding: "utf8", env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, RENOVATE_TOKEN: "t", CI_PROJECT_PATH: "g/p", CI_API_V4_URL: "https://example.invalid", RENOVATE_STUB_OUTPUT: output, RENOVATE_STUB_STATUS: status, HARVEY_CGROUP_DIR: join(temporary, "none") } });
    const bad = run(warn);
    assert.equal(bad.status, 1, bad.stdout + bad.stderr);
    assert.match(bad.stdout, /WARN: artifactErrors/, "Renovate's own log is still printed");
    assert.match(bad.stdout, /dependency:renovate: Renovate reported artifactErrors/);
    const ok = run(clean);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /Repository finished/);
    assert.doesNotMatch(ok.stdout, /Renovate reported artifactErrors/);
    assert.equal(run(clean, "7").status, 7, "a Renovate failure keeps its own status");
    // GitLab #2216: a run the kernel killed a process of, with exit 0 and no artifactErrors, must still fail.
    const cg = join(temporary, "cg"); mkdirSync(cg);
    writeFileSync(join(cg, "memory.max"), "4294967296\n"); writeFileSync(join(cg, "memory.stat"), "anon 1048576\n");
    const runWithEvents = (events) => { writeFileSync(join(cg, "memory.events"), events); return spawnSync("bash", ["-e", "-c", script], { cwd: temporary, encoding: "utf8", env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, RENOVATE_TOKEN: "t", CI_PROJECT_PATH: "g/p", CI_API_V4_URL: "https://example.invalid", RENOVATE_STUB_OUTPUT: clean, RENOVATE_STUB_STATUS: "0", HARVEY_CGROUP_DIR: cg } }); };
    const killedRun = runWithEvents("oom 1\noom_kill 1\n");
    assert.equal(killedRun.status, 1, killedRun.stdout + killedRun.stderr);
    assert.match(killedRun.stdout, /dependency:renovate: the kernel ended 1 process\(es\) of this container for memory/);
    const healthyRun = runWithEvents("oom 0\noom_kill 0\n");
    assert.equal(healthyRun.status, 0, healthyRun.stdout + healthyRun.stderr);
    assert.doesNotMatch(healthyRun.stdout, /failing the job/);
    // GitLab #2145 (defect review 341-R1-2): Renovate's output reaches the job log while it runs, so a job ended
    // mid-run (timeout, cancel) still shows it. The stub prints one line and then outlives the job shell's kill.
    writeFileSync(renovate, '#!/usr/bin/env bash\necho STREAMED-BEFORE-KILL\nsleep 4\n'); chmodSync(renovate, 0o755);
    const killed = spawnSync("bash", ["-e", "-c", script], { cwd: temporary, encoding: "utf8", timeout: 1500, killSignal: "SIGKILL", env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, RENOVATE_TOKEN: "t", CI_PROJECT_PATH: "g/p", CI_API_V4_URL: "https://example.invalid", HARVEY_CGROUP_DIR: join(temporary, "none") } });
    assert.match(killed.stdout, /STREAMED-BEFORE-KILL/, "output printed before the job was killed is in the job log");
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});

// GitLab #1635: the CPU bound must still fail a genuinely hung or spinning child, and must not fail a slow one.
test("CPU-bounded runner kills a hung child that makes no CPU progress", async () => {
  const result = await runCpuBounded(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { cwd: root, stallMs: 1500 });
  assert.equal(result.killed, "stall");
  assert.equal(result.signal, "SIGKILL");
});
test("CPU-bounded runner kills a child that hung in a grandchild", async () => {
  const result = await runCpuBounded("bash", ["-c", "sleep 600 & wait"], { cwd: root, stallMs: 1500 });
  assert.equal(result.killed, "stall");
});
test("CPU-bounded runner kills a spinning child at its wall ceiling", async () => {
  const result = await runCpuBounded(process.execPath, ["-e", "for (;;);"], { cwd: root, wallCeilingMs: 1000 });
  assert.equal(result.killed, "wall-ceiling");
  assert.equal(result.signal, "SIGKILL");
});
test("CPU-bounded runner lets a child that is slow but still computing finish", async () => {
  // About 1.5 s of CPU against a 400 ms stall window: finishing proves the bound reads CPU progress, not wall time.
  const result = await runCpuBounded(process.execPath, ["-e", "const end = process.cpuUsage().user + 1_500_000; while (process.cpuUsage().user < end); console.log('done')"], { cwd: root, stallMs: 400 });
  assert.equal(result.killed, null);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /done/);
});
// The two tests below pass `cpuBudgetMs`, the option the pre-#1669 runner honoured as a total-CPU kill.
// The current runner ignores it on purpose: that is what makes each test go red when the old design is
// restored, instead of passing because its child burns less than the old default of 120 s.
test("CPU-bounded runner does not treat total CPU as a bound (#1669)", async () => {
  // About 3 s of CPU against a 1 s budget: total CPU alone must never stop a child that keeps making
  // progress, since a VM guest over-reports CPU.
  const result = await runCpuBounded(process.execPath, ["-e", "const end = process.cpuUsage().user + 3_000_000; while (process.cpuUsage().user < end); console.log('done')"], { cwd: root, stallMs: 400, cpuBudgetMs: 1000 });
  assert.equal(result.killed, null);
  assert.equal(result.status, 0);
  assert.ok(result.cpuMs >= 2000, `expected the child's CPU to be counted, got ${result.cpuMs} ms`);
});
test("CPU-bounded runner lets work finish at 4x the validator's measured quiet-host CPU (#1669)", async () => {
  // MEASURED 2026-10-31 in the gitlab-light VM with the host as it was: 12 to 15 s of validator CPU.
  // 4x the 13 s midpoint is 52 s of CPU against a budget of 13 s, the figure the old runner would have
  // enforced at the measured CPU. Slow-but-progressing work must pass, since the gitlab-light VM
  // reports host contention as guest CPU (about 10x under host load).
  const result = await runCpuBounded(process.execPath, ["-e", "const end = process.cpuUsage().user + 52_000_000; while (process.cpuUsage().user < end); console.log('done')"], { cwd: root, stallMs: 5_000, cpuBudgetMs: 13_000 });
  assert.equal(result.killed, null);
  assert.equal(result.status, 0);
  assert.ok(result.cpuMs >= 50_000, `expected about 52 s of CPU, got ${result.cpuMs} ms`);
});
