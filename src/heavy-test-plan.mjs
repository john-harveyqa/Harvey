import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

const DEFAULT_REGISTRY = fileURLToPath(new URL("./heavy-test-workloads.json", import.meta.url));
const SAFE_TEST_FILE = /^src\/(?:[a-z0-9_.-]+\/)*[a-z0-9_.-]+\.test\.ts$/;
const SAFE_ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SAFE_SHA = /^[0-9a-f]{40}$/;
const REQUIRED_GATES = ["calibration", "source-recall", "m2-coverage", "shared-source-match"];

function matches(path, rule) {
  return rule.endsWith("/") || rule.endsWith("-") ? path.startsWith(rule) : path === rule;
}

export function loadHeavyRegistry(path = DEFAULT_REGISTRY) {
  const parsed = JSON.parse(readFileSync(path, "utf8"));
  if (parsed?.version !== 1 || !Array.isArray(parsed.globalPaths) || !Array.isArray(parsed.workloads) || parsed.workloads.length === 0) {
    throw new Error(`invalid heavy workload registry: ${path}`);
  }

  const ids = new Set();
  const files = new Set();
  for (const workload of parsed.workloads) {
    if (!SAFE_ID.test(workload.id ?? "") || ids.has(workload.id)) throw new Error(`invalid or duplicate heavy workload id: ${String(workload.id)}`);
    if (!SAFE_TEST_FILE.test(workload.testFile ?? "") || files.has(workload.testFile)) {
      throw new Error(`invalid or duplicate heavy test file: ${String(workload.testFile)}`);
    }
    if (!existsSync(workload.testFile)) throw new Error(`registered heavy test file does not exist: ${workload.testFile}`);
    if (!Number.isFinite(workload.weightSeconds) || workload.weightSeconds <= 0) {
      throw new Error(`heavy workload ${workload.id} has no positive weightSeconds`);
    }
    if (!Array.isArray(workload.paths) || workload.paths.length === 0 || workload.paths.some((entry) => typeof entry !== "string" || entry.length === 0)) {
      throw new Error(`heavy workload ${workload.id} has no valid path ownership rules`);
    }
    ids.add(workload.id);
    files.add(workload.testFile);
  }
  if (!Array.isArray(parsed.gates)
    || parsed.gates.length !== REQUIRED_GATES.length
    || REQUIRED_GATES.some((id) => parsed.gates.filter((gate) => gate.id === id).length !== 1)
    || parsed.gates.some((gate) => !Number.isFinite(gate.weightSeconds) || gate.weightSeconds <= 0)) {
    throw new Error("heavy workload registry must budget every required scored gate exactly once");
  }
  const provenance = parsed.weightProvenance;
  if (provenance?.version !== 1 || provenance.kind !== "hosted-observation" || !SAFE_SHA.test(provenance.head ?? "")
    || !Array.isArray(provenance.jobs) || provenance.jobs.length === 0
    || !Array.isArray(provenance.workloads) || !Array.isArray(provenance.gates)) {
    throw new Error("heavy workload registry must carry versioned exact-head hosted weight evidence");
  }
  const jobIds = new Set(provenance.jobs.map((job) => job.id));
  const validateReceipts = (population, receipts, label) => {
    const expected = population.map((entry) => entry.id).sort();
    const actual = receipts.map((entry) => entry.id).sort();
    if (JSON.stringify(expected) !== JSON.stringify(actual) || new Set(actual).size !== actual.length) {
      throw new Error(`heavy weight evidence must cover every ${label} exactly once`);
    }
    for (const item of population) {
      const receipt = receipts.find((entry) => entry.id === item.id);
      if (!Number.isFinite(receipt?.observedSeconds) || receipt.observedSeconds <= 0 || !jobIds.has(receipt.jobId)) {
        throw new Error(`heavy weight evidence for ${label} ${item.id} is incomplete`);
      }
      if (item.weightSeconds < Math.ceil(receipt.observedSeconds)) {
        throw new Error(`heavy scheduling weight for ${label} ${item.id} underweights its hosted observation`);
      }
    }
  };
  validateReceipts(parsed.workloads, provenance.workloads, "workload");
  validateReceipts(parsed.gates, provenance.gates, "gate");
  return parsed;
}

export function weightEvidenceStatus(registry, head, { dirty = false } = {}) {
  const evidenceHead = registry.weightProvenance.head;
  const current = !dirty && head === evidenceHead;
  return {
    status: current ? "current" : "stale",
    evidenceHead,
    reason: current
      ? `hosted observations are bound to planned head ${head}`
      : dirty
        ? `working tree differs from hosted evidence head ${evidenceHead}`
        : `planned head ${head} differs from hosted evidence head ${evidenceHead}`,
  };
}

export function selectHeavyWorkloads(registry, changedPaths, { forceFull = false, reason = "non-pull-request event" } = {}) {
  const all = registry.workloads.map((workload) => workload.id);
  const paths = [...new Set(changedPaths.filter(Boolean))].sort();
  if (forceFull) return { mode: "full", selected: all, changedPaths: paths, reasons: [reason], unmatched: [] };
  if (paths.length === 0) {
    return { mode: "skipped", selected: [], changedPaths: [], reasons: ["no changed paths require a heavy workload"], unmatched: [] };
  }

  const global = paths.filter((path) => registry.globalPaths.some((rule) => matches(path, rule)));
  if (global.length > 0) {
    return {
      mode: "full",
      selected: all,
      changedPaths: paths,
      reasons: global.map((path) => `${path} controls the heavy-test planner or shared runtime`),
      unmatched: [],
    };
  }

  const selected = new Set();
  const reasons = [];
  const unmatched = [];
  for (const path of paths) {
    const owners = registry.workloads.filter((workload) => workload.testFile === path || workload.paths.some((rule) => matches(path, rule)));
    if (owners.length === 0) {
      unmatched.push(path);
      continue;
    }
    for (const owner of owners) {
      selected.add(owner.id);
      reasons.push(`${path} -> ${owner.id}`);
    }
  }

  if (unmatched.length > 0) {
    reasons.push(...unmatched.map((path) => `${path} has no mapped heavy workload; the full post-merge run remains the backstop`));
  }
  if (selected.size === 0) {
    return { mode: "skipped", selected: [], changedPaths: paths, reasons, unmatched };
  }
  return { mode: "scoped", selected: all.filter((id) => selected.has(id)), changedPaths: paths, reasons, unmatched };
}

export function shardSelectedWorkloads(registry, selectedIds, maxShards = 3) {
  if (!Number.isInteger(maxShards) || maxShards < 1) throw new Error(`maxShards must be a positive integer, got ${maxShards}`);
  const selected = selectedIds.map((id) => {
    const workload = registry.workloads.find((candidate) => candidate.id === id);
    if (!workload) throw new Error(`unknown selected workload: ${id}`);
    return workload;
  });
  if (selected.length === 0) throw new Error("refusing to create an empty heavy-test matrix");

  const count = Math.min(maxShards, selected.length);
  const bins = Array.from({ length: count }, (_, index) => ({ shard: index + 1, weight: 0, workloads: [] }));
  const ordered = [...selected].sort((a, b) => b.weightSeconds - a.weightSeconds || a.testFile.localeCompare(b.testFile));
  // The inventory suite expanded beyond the population behind its historical scheduling sample.
  // Give it its own lane without displacing run-audit or treating that sample as an upper bound.
  const reserved = [
    ...(count >= 3 ? ordered.filter((workload) => workload.id === "run-audit") : []),
    ...(count >= 4 ? ordered.filter((workload) => workload.id === "quick-scan-inventory") : []),
  ];
  reserved.forEach((workload, index) => {
    bins[index].workloads.push(workload);
    bins[index].weight = Number.POSITIVE_INFINITY;
  });
  for (const workload of ordered) {
    if (reserved.includes(workload)) continue;
    let lightest = 0;
    for (let index = 1; index < bins.length; index += 1) {
      if (bins[index].weight < bins[lightest].weight) lightest = index;
    }
    bins[lightest].workloads.push(workload);
    bins[lightest].weight += workload.weightSeconds;
  }

  // With both long suites isolated, put independent scored gates on the other populated lanes.
  // For smaller plans retain the original weighted gate assignment, including reserved run-audit.
  const scheduled = bins.map((bin) => ({
    ...bin,
    weight: bin.workloads.reduce((sum, workload) => sum + workload.weightSeconds, 0),
    gates: [],
  }));
  const gateLanes = reserved.some((workload) => workload.id === "quick-scan-inventory")
    ? scheduled.filter((bin) => !bin.workloads.some((workload) => reserved.includes(workload)))
    : scheduled;
  for (const gate of [...registry.gates].sort((a, b) => b.weightSeconds - a.weightSeconds || a.id.localeCompare(b.id))) {
    const lightest = gateLanes.reduce((candidate, bin) => bin.weight < candidate.weight ? bin : candidate);
    lightest.gates.push(gate.id);
    lightest.weight += gate.weightSeconds;
  }

  return {
    include: scheduled.map((bin) => ({
      shard: bin.shard,
      total: bins.length,
      files: bin.workloads.map((workload) => workload.testFile),
      workloadIds: bin.workloads.map((workload) => workload.id),
      gates: bin.gates,
      estimatedSeconds: bin.weight,
    })),
  };
}

export function buildHeavyPlan(registry, changedPaths, options = {}) {
  const selection = selectHeavyWorkloads(registry, changedPaths, options);
  const maxShards = options.maxShards ?? 3;
  if (selection.selected.length === 0) {
    const matrix = { include: [] };
    const digest = createHash("sha256").update(JSON.stringify({ selection, matrix })).digest("hex");
    return { ...selection, matrix, digest };
  }
  // A scoped population pays one runner per useful parallel lane, not one runner per test file.
  // Four or fewer workloads still fit in two lanes. Larger inventory selections need a fourth
  // lane to preserve both long-suite isolations while distributing the remaining files and gates.
  const scopedLimit = selection.selected.length === 1 ? 1 : selection.selected.length <= 4 ? 2
    : selection.selected.includes("quick-scan-inventory") ? 4 : 3;
  const plannedShards = selection.mode === "full" ? maxShards : Math.min(maxShards, scopedLimit);
  const matrix = shardSelectedWorkloads(registry, selection.selected, plannedShards);
  const digest = createHash("sha256").update(JSON.stringify({ selection, matrix })).digest("hex");
  return { ...selection, matrix, digest };
}

function value(args, flag, fallback) {
  const index = args.indexOf(flag);
  return index === -1 ? fallback : args[index + 1];
}

function main() {
  const args = process.argv.slice(2);
  const known = new Set(["--base", "--event", "--github-output", "--head", "--max-shards", "--registry"]);
  for (let index = 0; index < args.length; index += 2) {
    if (!known.has(args[index]) || args[index + 1] === undefined) throw new Error(`unknown or incomplete argument: ${args[index] ?? "<missing>"}`);
  }
  const event = value(args, "--event", "pull_request");
  const base = value(args, "--base", "");
  const head = value(args, "--head", "HEAD");
  const maxShards = Number(value(args, "--max-shards", "3"));
  const registry = loadHeavyRegistry(value(args, "--registry", DEFAULT_REGISTRY));
  const forceFull = event !== "pull_request";
  let paths = [];
  if (!forceFull && base) {
    paths = execFileSync("git", ["diff", "--name-only", base, head], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] })
      .split("\n")
      .filter(Boolean);
  }
  const plan = buildHeavyPlan(registry, paths, { forceFull, maxShards, reason: `${event} events run the full heavy suite` });
  const exactHead = execFileSync("git", ["rev-parse", head], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();
  // #1427 — this answers a BOOLEAN, so it must not depend on the size of the listing. With
  // `--untracked-files=all` it enumerated every untracked file individually: MEASURED 2026-10-17 on
  // a working tree carrying a local pnpm store, 34,921 lines / 5,350,630 bytes, against
  // execFileSync's 1 MiB default maxBuffer. The planner died with `spawnSync git ENOBUFS` and took
  // four "budgets the complete <event> population" tests with it.
  //
  // `--untracked-files=normal` collapses an untracked directory to one entry and gives the same
  // answer in 215 bytes. maxBuffer is still set explicitly: the default is a cliff this already
  // fell off once, and a planner that cannot read git should say so rather than throw ENOBUFS.
  const dirty =
    execFileSync("git", ["status", "--porcelain", "--untracked-files=normal"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).trim().length > 0;
  const evidence = weightEvidenceStatus(registry, exactHead, { dirty });
  const summary = `heavy plan: ${plan.mode}; ${plan.selected.length}/${registry.workloads.length} workload(s); ${plan.matrix.include.length} runner(s); digest ${plan.digest.slice(0, 12)}`;
  console.log(summary);
  console.log(`heavy weight evidence: ${evidence.status}; ${evidence.reason}`);
  for (const reason of plan.reasons) console.log(`  ${reason}`);
  for (const group of plan.matrix.include) {
    console.log(`  shard ${group.shard}/${group.total}: ${group.workloadIds.join(", ")}; gates: ${group.gates.join(", ") || "none"}; estimated work: ${group.estimatedSeconds}s`);
  }

  const githubOutput = value(args, "--github-output", "");
  if (githubOutput) {
    appendFileSync(
      githubOutput,
      [
        `matrix=${JSON.stringify(plan.matrix)}`,
        `mode=${plan.mode}`,
        `run=${plan.selected.length > 0}`,
        `digest=${plan.digest}`,
        `selected=${plan.selected.join(",")}`,
        `summary=${summary}`,
        `weight_evidence=${evidence.status}`,
        `weight_evidence_head=${evidence.evidenceHead}`,
      ].join("\n") + "\n",
    );
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
