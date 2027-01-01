import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import ts from "typescript";
import { parse } from "yaml";
import { describe, expect, it } from "vitest";
import { HEAVY_CLI_TESTS, shardHeavyTests } from "./heavy-cli-tests.js";
import { buildHeavyPlan, loadHeavyRegistry, selectHeavyWorkloads, shardSelectedWorkloads, weightEvidenceStatus } from "./heavy-test-plan.mjs";
import { MEASURED_OUTSIDE_DISCOVERY, SCORED_GATES } from "./scored-gates.js";
import { readNamesSafe } from "./fs-walk.js";

const registry = loadHeavyRegistry();
const allIds = registry.workloads.map((workload) => workload.id);
const censusOwners = ["effectiveness-registry", "effectiveness-delivery"];
const quickScanOwners = ["quick-scan", "quick-scan-inventory", "quick-scan-inventory-boundary", "quick-scan-workspace", "quick-scan-python", "quick-scan-data-evidence"];
// GitLab #2338: the inventory suite is two files, and no lane may carry both.
const INVENTORY_FILES = ["src/cli/quick-scan-inventory.test.ts", "src/cli/quick-scan-inventory-boundary.test.ts"];
const quickScanFiles = readNamesSafe("src/cli").filter((name) => /^quick-scan.*\.test\.ts$/.test(name)
  && readFileSync(`src/cli/${name}`, "utf8").includes("describe.skipIf(!MECHANICAL_BINARIES_PRESENT)")).map((name) => `src/cli/${name}`).sort();

function assertQuickScanCoverage(candidate: typeof registry): void {
  const selected = selectHeavyWorkloads(candidate, ["src/cli/quick-scan-test-support.ts"]).selected;
  expect(candidate.workloads.filter((workload) => selected.includes(workload.id) && workload.id.startsWith("quick-scan")).map((workload) => workload.testFile).sort()).toEqual(quickScanFiles);
}

// GitLab #2014: the heavy:cli job limit and shard count come from .gitlab-ci.yml each time, so a
// later CI change moves the guard with it instead of leaving a copy of "30m" and "3" behind.
const TIMEOUT_UNIT_SECONDS: Record<string, number> = { h: 3600, hr: 3600, hrs: 3600, hour: 3600, hours: 3600, m: 60, min: 60, mins: 60, minute: 60, minutes: 60, s: 1, sec: 1, secs: 1, second: 1, seconds: 1 };

function timeoutSeconds(text: string): number {
  const parts = [...text.matchAll(/(\d+)\s*([a-z]+)/gi)];
  const leftover = text.replace(/(\d+)\s*([a-z]+)/gi, "").trim();
  if (parts.length === 0 || leftover !== "" || parts.some((part) => !Object.hasOwn(TIMEOUT_UNIT_SECONDS, part[2]!.toLowerCase()))) {
    throw new Error(`cannot read the heavy:cli job timeout ${JSON.stringify(text)}`);
  }
  return parts.reduce((sum, part) => sum + Number(part[1]) * TIMEOUT_UNIT_SECONDS[part[2]!.toLowerCase()]!, 0);
}

function heavyCliJob(ciText: string): { limitSeconds: number; shardCount: number; scriptTotal: number } {
  const job = (parse(ciText) as Record<string, { timeout?: string; parallel?: { matrix?: { SHARD?: string[] }[] }; script?: string[] }>)["heavy:cli"];
  if (!job?.timeout) throw new Error("heavy:cli has no timeout in .gitlab-ci.yml");
  return {
    limitSeconds: timeoutSeconds(job.timeout),
    shardCount: job.parallel?.matrix?.[0]?.SHARD?.length ?? 0,
    scriptTotal: Number(/ci\/gitlab\/run-heavy-shard\.sh "\$SHARD" (\d+)/.exec(job.script?.join("\n") ?? "")?.[1]),
  };
}

const HEAVY_CLI_JOB = heavyCliJob(readFileSync(".gitlab-ci.yml", "utf8"));
// GitLab #2014 criterion 2 asks for every shard at or under 75% of the limit. The 25% left over is
// what absorbs host speed: the same shard's test window moved by up to 20% between nights (shard 3,
// 1014 s to 1219 s), a shard of the first three-way split ran 1387 s against 1184 s planned (+17%,
// job 18189546654), and the CI machine is a virtual machine on a shared host.
const HEAVY_SHARD_BUDGET_FRACTION = 0.75;

/**
 * Planned seconds per shard are the registry weights of its files plus the largest fixed job
 * overhead measured in a hosted job (checkout, install, tool setup, artifact upload). The scored
 * gates are not added: heavy:cli never runs them (they belong to heavy:calibration-and-recall).
 */
function heavyShardBudgetBreaches(candidate: typeof registry, shards: string[][], limitSeconds: number, fraction: number): string[] {
  const overheads = candidate.weightProvenance.jobs.flatMap((job) => (job.overheadSeconds === undefined ? [] : [job.overheadSeconds]));
  if (overheads.length === 0) throw new Error("no hosted job overhead is recorded in weightProvenance");
  const overhead = Math.max(...overheads);
  const weights = new Map(candidate.workloads.map((workload) => [workload.testFile, workload.weightSeconds]));
  return shards.flatMap((files, index) => {
    const planned = files.reduce((sum, file) => sum + (weights.get(file) ?? Number.POSITIVE_INFINITY), 0) + overhead;
    return planned > fraction * limitSeconds
      ? [`shard ${index + 1}/${shards.length} plans ${planned} s (weights plus ${overhead} s job overhead), above ${fraction * 100}% of the ${limitSeconds} s job limit`]
      : [];
  });
}

function assertRunnerBudget(matrix: ReturnType<typeof shardSelectedWorkloads>): void {
  // Reserve three minutes for setup, Vitest/file startup, publication, and runner teardown.
  // n=1 workload samples are estimates, so hosted completion remains the acceptance proof.
  for (const group of matrix.include) expect(group.estimatedSeconds + 180).toBeLessThan(HEAVY_CLI_JOB.limitSeconds);
}


// A command that hands off to ANOTHER command is a wrapper, not an inventory producer: through a pnpm
// script (#1429), or through a tools/ wrapper's `-- <command>` (GitLab #2375: tools/local-yield.mjs runs
// `vitest run` or `pnpm verify:guarded` at background priority and produces nothing itself).
const HANDS_OFF = /(?:^|\s)(?:pnpm\s+[A-Za-z0-9:._-]+|--\s+\S)/;

function inventorySourceInputs(): string[] {
  const root = process.cwd();
  const manifest = JSON.parse(readFileSync("package.json", "utf8")) as { scripts: Record<string, string> };
  const pending = ["src/cli/detector-census.ts", "src/cli/run-audit.ts"];
  const bindings = ts.createSourceFile("src/audit-runners.ts", readFileSync("src/audit-runners.ts", "utf8"), ts.ScriptTarget.Latest, true);
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteralLike(node) && /^(?:src|tools)\/[^#]+\.[cm]?[jt]sx?$/.test(node.text)
      && existsSync(node.text)) pending.push(node.text);
    ts.forEachChild(node, visit);
  };
  visit(bindings);
  pending.push(...SCORED_GATES.filter((gate) => gate.cadence.kind !== "none").map((gate) => `src/cli/${gate.id}.ts`));
  const inputs = new Set<string>();
  while (pending.length > 0) {
    const file = pending.pop()!;
    if (inputs.has(file)) continue;
    inputs.add(file);
    const source = readFileSync(file, "utf8");
    const commands = (node: ts.Node): void => {
      if (ts.isStringLiteralLike(node) && (ts.isCallExpression(node.parent) || ts.isArrayLiteralExpression(node.parent))) {
        // Own keys only: a string literal such as "toString" must not resolve to Object.prototype's method.
        const command = Object.hasOwn(manifest.scripts, node.text) ? manifest.scripts[node.text] : undefined;
        // A command that hands off to another pnpm script contributes only its WRAPPER path, which
        // is not part of the inventory closure — see the note on `delegates` below. #1429.
        const handsOff = command !== undefined && HANDS_OFF.test(command);
        for (const match of handsOff ? [] : (command?.matchAll(/(?:src|tools)\/[\w/.-]+\.[cm]?[jt]sx?\b/g) ?? [])) {
          if (existsSync(match[0])) pending.push(match[0]);
        }
      }
      ts.forEachChild(node, commands);
    };
    commands(ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true));
    for (const imported of ts.preProcessFile(source, true, true).importedFiles) {
      if (!imported.fileName.startsWith(".")) continue;
      const path = resolve(dirname(file), imported.fileName);
      const stem = path.replace(/\.[cm]?jsx?$/, "");
      const candidates = [path, ...[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"].flatMap((extension) => [stem + extension, join(path, `index${extension}`)])];
      const found = candidates.find((candidate) => existsSync(candidate));
      expect(found, `${file} imports ${imported.fileName}`).toBeDefined();
      pending.push(relative(root, found!).split("\\").join("/"));
    }
  }
  for (const command of Object.values(manifest.scripts)) {
    const entry = /^(?:pnpm exec )?(?:node|tsx)\s+((?:src|tools)\/[\w/.-]+\.[cm]?[jt]sx?)(?:\s|$)/.exec(command)?.[1];
    // A command that hands off to another pnpm script is a WRAPPER, not an inventory producer, and
    // the file it names is the wrapper rather than the thing being wrapped. #1429's verify-guard is
    // the first of these: `node tools/verify-guard.mjs pnpm verify:steps` matched the entry shape
    // (it is now the shared `verify-guard` bin, which does not) and was then required to own census workloads it has nothing to do with. Shell chaining was
    // already excluded for the same reason; delegation is the same idea through a different token.
    const delegates = HANDS_OFF.test(command.slice(entry ? command.indexOf(entry) + entry.length : 0));
    if (entry && !/(?:&&|\|\||[|;])/.test(command) && !delegates) inputs.add(entry);
  }
  return [...inputs].sort();
}

describe("heavy PR impact planner", () => {
  it("routes the census import, producer implementation, and scored-venue source closure to both owners", () => {
    const inputs = inventorySourceInputs();
    expect(inputs).toEqual(expect.arrayContaining(["src/sbom.ts", "src/scan/mechanical-dependency-registry.ts", "src/scan/calibration/b2-deps.entries.ts", "src/quick-scan.ts", "tools/pii-classify.mjs"]));
    for (const path of inputs) {
      expect(selectHeavyWorkloads(registry, [path]).selected, path).toEqual(expect.arrayContaining(censusOwners));
    }
  });

  it("routes discovered input classes and scored cadence files without selecting unrelated workloads", () => {
    const cadenceFiles = [...SCORED_GATES, ...MEASURED_OUTSIDE_DISCOVERY].flatMap((gate) =>
      gate.cadence.kind === "workflow" ? [gate.cadence.file]
        : gate.cadence.kind === "none" && gate.cadence.alarmedBy ? [gate.cadence.alarmedBy.file] : []);
    for (const path of [
      "src/scan/new-producer.ts", "src/scan/calibration/new-batch.entries.ts",
      "src/scan/rules/semgrep/new-family.yml", "src/detectors/new-detector.ts",
      "src/pentest/new-probe.ts", "src/cli/validate-new-venue.ts", ...cadenceFiles,
      "src/__fixtures__/effectiveness-delivery/worker.mjs",
      "src/__fixtures__/effectiveness-delivery/validation-worker.mjs",
      "src/__fixtures__/effectiveness-delivery/validation-worker.d.mts",
    ]) {
      const selection = selectHeavyWorkloads(registry, [path]);
      expect(selection.mode, path).toBe("scoped");
      expect(selection.selected, path).toEqual(expect.arrayContaining(censusOwners));
      expect(selection.selected, path).not.toContain("run-audit");
    }
  });

  it("uses the same registry as Vitest's heavy exclusion — no second file list can drift", () => {
    expect(registry.workloads.map((workload) => workload.testFile)).toEqual(HEAVY_CLI_TESTS);
    expect(new Set(HEAVY_CLI_TESTS).size).toBe(HEAVY_CLI_TESTS.length);
  });

  it("routes the preflight process suite and its shipping cache inputs to a heavy shard", () => {
    for (const path of [
      "src/corpus-cache-preflight.test.ts", "src/__fixtures__/corpus-cache-preflight/binary.mjs",
      "src/cli/corpus-drift.ts", "src/corpus-scanner-runner.ts", "src/corpus-scanner-cache.ts",
      "src/scan/semgrep.ts", "src/scan/semgrep-family-cache.ts", "src/scan/mechanical-phase-cache.ts",
    ]) {
      const plan = buildHeavyPlan(registry, [path]);
      expect(plan.selected, path).toContain("corpus-cache-preflight");
      const shards = shardSelectedWorkloads(registry, plan.selected, 2);
      expect(shards.include.flatMap((shard) => shard.workloadIds).filter((id) => id === "corpus-cache-preflight"), path).toHaveLength(1);
    }
  });

  it("scopes a mutation change to its CLI, cache, orchestrator, and inventory consumers", () => {
    expect(selectHeavyWorkloads(registry, ["src/mutation-scan.ts"])).toMatchObject({
      mode: "scoped",
      selected: ["run-audit", "mutation-scan", "corpus-scanner-cross-process", ...censusOwners, "corpus-cache-preflight"],
      unmatched: [],
    });
  });

  it("scopes independent module-local changes to their owned workloads", () => {
    expect(selectHeavyWorkloads(registry, ["src/lighthouse.ts"]).selected).toEqual(["lighthouse-scan", ...censusOwners]);
    expect(selectHeavyWorkloads(registry, ["src/quality-scan.ts"]).selected).toEqual([
      "run-audit",
      ...quickScanOwners,
      "quality-scan",
      "corpus-scanner-cross-process",
      ...censusOwners,
      "corpus-cache-preflight",
    ]);
    // GitLab#3179: src/cli/quality-scan.test.ts assembles the document for its M4 and M5 rows.
    expect(selectHeavyWorkloads(registry, ["src/audit-report.ts"]).selected).toEqual(["run-audit", "quick-scan", "quick-scan-inventory", "mutation-scan", "quality-scan", ...censusOwners]);
    expect(selectHeavyWorkloads(registry, ["src/health-scorecard.ts"]).selected).toEqual(["run-audit", ...quickScanOwners, ...censusOwners]);
    // GitLab #2325: the CLI tests that pin the duplication pass's refusals and M4 rows.
    expect(selectHeavyWorkloads(registry, ["src/scan/duplication.ts"]).selected).toEqual(["quick-scan-inventory", "quick-scan-inventory-boundary", "quality-scan", ...censusOwners]);
    // 370-R1-2: the CLI tests that pin the #2354 linked-node_modules rule and the inventory's alias gaps.
    expect(selectHeavyWorkloads(registry, ["src/source-inventory.ts"]).selected).toEqual(["quick-scan-inventory", "quick-scan-inventory-boundary", "mutation-scan", "quality-scan", ...censusOwners]);
    for (const path of ["src/scan/knip-settings.ts", "src/scan/glob-spelling-bound.ts", "src/scan/knip-sandbox.ts"]) {
      expect(selectHeavyWorkloads(registry, [path]).selected, path).toEqual(["quick-scan-inventory", "quick-scan-inventory-boundary", "quality-scan", ...censusOwners]);
    }
    expect(selectHeavyWorkloads(registry, ["src/fix/schedule.ts"]).selected).toEqual([
      "fix-calibration-acceptance",
      "fix-detector-rerun",
      "fix-execute",
    ]);
  });

  it("includes every child-process consumer of a shared corpus scanner contract", () => {
    expect(selectHeavyWorkloads(registry, ["src/corpus-scanner-scope.ts"]).selected).toEqual([
      "run-audit",
      "mutation-scan",
      "quality-scan",
      "corpus-scanner-cross-process",
      ...censusOwners,
      "corpus-cache-preflight",
    ]);
  });

  it("takes the union for a mixed but fully-owned PR", () => {
    const selection = selectHeavyWorkloads(registry, ["src/lighthouse.ts", "src/mutation-scan.ts"]);
    expect(selection.mode).toBe("scoped");
    expect(selection.selected).toEqual(["run-audit", "mutation-scan", "lighthouse-scan", "corpus-scanner-cross-process", ...censusOwners, "corpus-cache-preflight"]);
  });

  it("runs mapped owners and reports unmapped paths without upgrading the PR to full", () => {
    const selection = selectHeavyWorkloads(registry, ["src/lighthouse.ts", "src/new-shared-runtime.ts"]);
    expect(selection.mode).toBe("scoped");
    expect(selection.selected).toEqual(["lighthouse-scan", ...censusOwners]);
    expect(selection.unmatched).toEqual(["src/new-shared-runtime.ts"]);
    expect(selection.reasons.join("\n")).toContain("full post-merge run remains the backstop");
  });

  it("skips empty, non-venue workflow, docs, planner, and otherwise unmapped PRs", () => {
    for (const paths of [
      [],
      ["ci/gitlab/deploy-production.sh"],
      ["docs/design/heavy-routing.md"],
      ["src/heavy-test-plan.mjs"],
      ["src/unmapped-local-helper.ts"],
    ]) {
      expect(selectHeavyWorkloads(registry, paths)).toMatchObject({ mode: "skipped", selected: [] });
    }
    expect(buildHeavyPlan(registry, ["docs/design/heavy-routing.md"])).toMatchObject({
      mode: "skipped",
      selected: [],
      matrix: { include: [] },
    });
  });

  it("runs ALL workloads when a PR changes a genuinely shared heavy runtime input", () => {
    expect(selectHeavyWorkloads(registry, ["package.json"])).toMatchObject({ mode: "full", selected: allIds });
    expect(selectHeavyWorkloads(registry, ["src/cli/sync-stdio.ts"])).toMatchObject({ mode: "full", selected: allIds });
    // GitLab #2143: the launch guards .pnpmfile.mjs imports, beside launch-diagnostics.ts.
    for (const guard of ["src/launch-diagnostics.ts", "src/symlinked-modules-guard.ts"]) expect(selectHeavyWorkloads(registry, [guard])).toMatchObject({ mode: "full", selected: allIds });
  });

  it("runs ALL workloads on every non-PR event", () => {
    for (const reason of ["push", "merge_group", "schedule", "workflow_dispatch"]) {
      expect(selectHeavyWorkloads(registry, ["src/lighthouse.ts"], { forceFull: true, reason })).toMatchObject({
        mode: "full",
        selected: allIds,
        reasons: [reason],
      });
    }
  });

  it("partitions only the selected population, with no drop, duplicate, or empty runner", () => {
    const selected = ["mutation-scan", "quality-scan", "lighthouse-scan", "corpus-scanner-cross-process"];
    const matrix = shardSelectedWorkloads(registry, selected, 3);
    const flattened = matrix.include.flatMap((group) => group.workloadIds);
    expect([...flattened].sort()).toEqual([...selected].sort());
    expect(new Set(flattened).size).toBe(selected.length);
    expect(matrix.include).toHaveLength(3);
    for (const group of matrix.include) {
      expect(group.files.length).toBeGreaterThan(0);
      expect(group.files).toHaveLength(group.workloadIds.length);
      expect(group.total).toBe(3);
    }
    expect(matrix.include.flatMap((group) => group.gates).sort()).toEqual(registry.gates.map((gate) => gate.id).sort());
    // Gates are placed heaviest first on the lightest lane, so a lane without its lightest gate is no heavier than any lane.
    const lightestLane = Math.min(...matrix.include.map((group) => group.estimatedSeconds));
    for (const group of matrix.include.filter((entry) => entry.gates.length > 0)) {
      const lastGate = Math.min(...registry.gates.filter((gate) => group.gates.includes(gate.id)).map((gate) => gate.weightSeconds));
      expect(group.estimatedSeconds - lastGate, `shard ${group.shard}`).toBeLessThanOrEqual(lightestLane);
    }
  });

  it("uses one runner for one selected workload and refuses an empty matrix", () => {
    expect(shardSelectedWorkloads(registry, ["lighthouse-scan"], 3).include).toEqual([
      {
        shard: 1,
        total: 1,
        files: ["src/cli/lighthouse-scan.test.ts"],
        workloadIds: ["lighthouse-scan"],
        gates: ["calibration", "source-recall", "shared-source-match", "m2-coverage"],
        estimatedSeconds: registry.workloads.find((workload) => workload.id === "lighthouse-scan")!.weightSeconds
          + registry.gates.reduce((sum, gate) => sum + gate.weightSeconds, 0),
      },
    ]);
    expect(() => shardSelectedWorkloads(registry, [], 3)).toThrow(/empty heavy-test matrix/);
  });

  it("uses two runners for a scoped multi-workload plan instead of paying for the full three-runner setup", () => {
    const plan = buildHeavyPlan(registry, ["src/mutation-scan.test.ts"], { maxShards: 3 });
    expect(plan.mode).toBe("scoped");
    expect(plan.matrix.include).toHaveLength(2);
    expect(plan.matrix.include.flatMap((group) => group.workloadIds).sort()).toEqual([
      "corpus-cache-preflight",
      "corpus-scanner-cross-process",
      "mutation-scan",
      "run-audit",
    ]);
  });

  // GitLab #2014: with run-audit at its hosted 730 s, a runner of its own at three runners left the
  // other two at 80% of the job limit. It is reserved only where a fourth runner pays for that.
  it("packs run-audit by weight at three runners and keeps it alone only from four", () => {
    const three = buildHeavyPlan(registry, ["package.json"], { maxShards: 3 });
    expect(three.mode).toBe("full");
    expect(three.matrix.include.find((group) => group.workloadIds.includes("run-audit"))?.workloadIds.length).toBeGreaterThan(1);
    const four = buildHeavyPlan(registry, ["package.json"], { maxShards: 4 });
    expect(four.matrix.include.find((group) => group.workloadIds.includes("run-audit"))?.workloadIds).toEqual(["run-audit"]);
  });

  it.each(["scoped", "full"])("isolates run-audit, splits the inventory across lanes and conserves the four-lane %s population", (mode) => {
    const plan = buildHeavyPlan(registry, ["src/health-scorecard.ts", "src/corpus-cache-preflight.test.ts"], {
      maxShards: 4, ...(mode === "full" ? { forceFull: true } : {}),
    });
    expect(plan.mode).toBe(mode);
    expect(plan.matrix.include).toHaveLength(4);
    expect(plan.matrix.include.find((group) => group.workloadIds.includes("run-audit"))?.workloadIds).toEqual(["run-audit"]);
    for (const group of plan.matrix.include) expect(group.files.filter((file) => INVENTORY_FILES.includes(file)).length, `shard ${group.shard}`).toBeLessThanOrEqual(1);
    const ids = plan.matrix.include.flatMap((group) => group.workloadIds);
    expect(ids.sort()).toEqual([...plan.selected].sort());
    expect(new Set(ids).size).toBe(plan.selected.length);
    expect(plan.matrix.include.every((group) => group.files.length > 0)).toBe(true);
    expect(plan.matrix.include.flatMap((group) => group.gates).sort()).toEqual(registry.gates.map((gate) => gate.id).sort());
    assertRunnerBudget(plan.matrix);
    expect(buildHeavyPlan(registry, ["src/health-scorecard.ts", "src/corpus-cache-preflight.test.ts"], {
      maxShards: 4, ...(mode === "full" ? { forceFull: true } : {}),
    }).matrix).toEqual(plan.matrix);
    if (mode === "full") expect(plan.matrix.include.map((group) => group.files)).toEqual(shardHeavyTests(4));
  });

  it("keeps small scoped plans unchanged when four runners are available", () => {
    expect(buildHeavyPlan(registry, ["src/mutation-scan.test.ts"], { maxShards: 4 }).matrix)
      .toEqual(buildHeavyPlan(registry, ["src/mutation-scan.test.ts"], { maxShards: 3 }).matrix);
  });

  it("discovers every quick-scan heavy file and routes all shared inputs to every owner", () => {
    expect(quickScanFiles).toHaveLength(6);
    assertQuickScanCoverage(registry);
    expect(HEAVY_CLI_TESTS).toEqual(expect.arrayContaining(quickScanFiles));
    expect(HEAVY_CLI_TESTS).not.toContain("src/cli/quick-scan-test-support.test.ts");
    for (const path of [
      "src/cli/quick-scan.ts", "src/quick-scan.ts", "src/health-scorecard.ts", "src/quality-scan.ts",
      "src/cli/quick-scan-test-support.ts", "src/guard-mutation-process.ts", "src/python-child.ts", ...quickScanFiles,
    ]) {
      expect(selectHeavyWorkloads(registry, [path]).selected, path).toEqual(expect.arrayContaining(quickScanOwners));
    }
    const missing = { ...registry, workloads: registry.workloads.filter((workload) => workload.id !== "quick-scan-inventory") };
    expect(() => assertQuickScanCoverage(missing)).toThrow();
    const orphaned = { ...registry, workloads: registry.workloads.map((workload) => workload.id === "quick-scan-workspace"
      ? { ...workload, paths: workload.paths.filter((path) => path !== "src/cli/quick-scan-") } : workload) };
    expect(() => assertQuickScanCoverage(orphaned)).toThrow();
  });

  it("schedules independent quick-scan files below the existing runner budget (#2171)", () => {
    // The width CI runs (GitLab #2047): at three lanes the refreshed weights plan above the job limit.
    const width = HEAVY_CLI_JOB.shardCount;
    const plan = buildHeavyPlan(registry, [], { forceFull: true, maxShards: width });
    expect(plan.mode).toBe("full");
    expect(plan.matrix.include).toHaveLength(width);
    assertRunnerBudget(plan.matrix);
    expect(plan.matrix.include.filter((group) => group.workloadIds.some((id) => quickScanOwners.includes(id))).length).toBeGreaterThanOrEqual(2);
    expect(plan.matrix.include.flatMap((group) => group.files).filter((file) => quickScanFiles.includes(file)).sort()).toEqual(quickScanFiles);
    expect(plan.matrix.include.flatMap((group) => group.gates).sort()).toEqual(registry.gates.map((gate) => gate.id).sort());
    expect(shardHeavyTests(width).flat().filter((file) => quickScanFiles.includes(file)).sort()).toEqual(quickScanFiles);
    const monolith = { ...registry, workloads: registry.workloads.filter((workload) => !quickScanOwners.slice(1).includes(workload.id))
      .map((workload) => workload.id === "quick-scan" ? { ...workload, weightSeconds: 1758 } : workload) };
    expect(() => assertRunnerBudget(buildHeavyPlan(monolith, [], { forceFull: true, maxShards: width }).matrix)).toThrow();
  });

  it("conserves files and every scored gate for every nonempty quick-scan subset", () => {
    for (let mask = 1; mask < 2 ** quickScanOwners.length; mask += 1) {
      const selected = quickScanOwners.filter((_, index) => mask & (1 << index));
      const matrix = shardSelectedWorkloads(registry, selected, selected.length <= 4 ? 2 : 3);
      expect(matrix.include.flatMap((group) => group.workloadIds).sort()).toEqual([...selected].sort());
      expect(matrix.include.flatMap((group) => group.files).sort()).toEqual(registry.workloads.filter((workload) => selected.includes(workload.id)).map((workload) => workload.testFile).sort());
      expect(matrix.include.flatMap((group) => group.gates).sort()).toEqual(registry.gates.map((gate) => gate.id).sort());
      assertRunnerBudget(matrix);
    }
  });

  it("budgets scored gates by workload rather than shard ordinal in scoped plans", () => {
    const plan = buildHeavyPlan(registry, ["src/health-scorecard.ts"], { maxShards: 3 });
    expect(plan.mode).toBe("scoped");
    expect(plan.matrix.include).toHaveLength(3);
    assertRunnerBudget(plan.matrix);
    expect(plan.matrix.include.flatMap((group) => group.gates).sort()).toEqual(registry.gates.map((gate) => gate.id).sort());
    for (const group of plan.matrix.include) {
      const testSeconds = registry.workloads.filter((workload) => group.workloadIds.includes(workload.id)).reduce((sum, workload) => sum + workload.weightSeconds, 0);
      const gateSeconds = registry.gates.filter((gate) => group.gates.includes(gate.id)).reduce((sum, gate) => sum + gate.weightSeconds, 0);
      expect(group.estimatedSeconds).toBe(testSeconds + gateSeconds);
    }
  });

  it.each(["missing", "duplicate", "unbudgeted"])("refuses a %s scored gate in the registry", (shape) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-heavy-gate-registry-"));
    const path = join(dir, "registry.json");
    try {
      const gates = registry.gates.map((gate) => ({ ...gate }));
      if (shape === "missing") gates.pop();
      if (shape === "duplicate") gates[1] = { ...gates[0]! };
      if (shape === "unbudgeted") gates[0]!.weightSeconds = 0;
      writeFileSync(path, JSON.stringify({ ...registry, gates }));
      expect(() => loadHeavyRegistry(path)).toThrow(/every required scored gate exactly once/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("binds every workload and scored gate weight to exact-head hosted evidence", () => {
    expect(registry.weightProvenance).toMatchObject({
      version: 1,
      kind: "hosted-observation",
      head: "b28da071c884ea06e323c470af13a0e81dea6f8b",
      event: "push",
      selectedPopulation: "full 17/17 workloads and 4/4 scored gates",
    });
    expect(registry.weightProvenance.workloads.map((entry) => entry.id).sort()).toEqual(allIds.sort());
    expect(registry.weightProvenance.gates.map((entry) => entry.id).sort()).toEqual(registry.gates.map((entry) => entry.id).sort());
    for (const workload of registry.workloads) {
      const observation = registry.weightProvenance.workloads.find((entry) => entry.id === workload.id)!;
      expect(workload.weightSeconds).toBe(Math.ceil(observation.observedSeconds));
    }
    for (const gate of registry.gates) {
      const observation = registry.weightProvenance.gates.find((entry) => entry.id === gate.id)!;
      expect(gate.weightSeconds).toBe(Math.ceil(observation.observedSeconds));
    }
  });

  // GitLab #2047: a run that failed or was killed is never a timing sample, so it is also invisible to
  // the weights. The record is what keeps the fact that it happened: this returns what is missing.
  function runRecordProblems(candidate: typeof registry, limitSeconds: number): string[] {
    const provenance = candidate.weightProvenance;
    const evidence = provenance.workloadEvidence;
    if (!evidence?.excludedSamples || !evidence.killedJobs || !evidence.population) return ["workloadEvidence lacks excludedSamples, killedJobs or population"];
    const problems: string[] = [];
    const { failedRuns } = evidence.excludedSamples;
    const { population, killedJobs } = evidence;
    if (failedRuns.length !== population.failedFileRuns) problems.push(`${failedRuns.length} failed file runs are recorded but population counts ${population.failedFileRuns}`);
    for (const run of failedRuns) {
      const where = `failed run ${run.file} in job ${run.jobId}`;
      if (!run.cause || !["child-process-timeout", "test-timeout", "test-failure", "unknown"].includes(run.cause.kind)) problems.push(`${where} has no cause kind`);
      else if (run.cause.detail.trim() === "") problems.push(`${where} has a cause kind ${run.cause.kind} with no detail (an unknown cause carries its reason)`);
      if (provenance.workloads.some((receipt) => receipt.jobId === run.jobId && receipt.observedSeconds === run.seconds)) problems.push(`${where} is a weight receipt`);
    }
    if (killedJobs.length !== population.killedAtJobLimit) problems.push(`${killedJobs.length} jobs are named as killed at the job limit but population counts ${population.killedAtJobLimit}`);
    const runnerFailures = (evidence.otherFailedJobs ?? []).filter((job) => job.timings.startsWith("none")).length;
    if (population.withTimings + killedJobs.length + runnerFailures !== population.jobs) problems.push(`population ${population.jobs} jobs is not ${population.withTimings} with timings plus ${killedJobs.length} killed`);
    for (const job of killedJobs) {
      const where = `killed job ${job.jobId}`;
      if (job.failureReason !== "job_execution_timeout") problems.push(`${where} is not recorded as a job-limit kill (${job.failureReason})`);
      if (job.durationSeconds < limitSeconds) problems.push(`${where} ran ${job.durationSeconds} s, under the ${limitSeconds} s limit`);
      if (!Number.isInteger(job.pipelineId) || job.ref === "" || Number.isNaN(Date.parse(job.startedAt))) problems.push(`${where} lacks its pipeline, ref or date`);
      if (!evidence.method.includes(String(job.jobId))) problems.push(`${where} is not named in workloadEvidence.method`);
    }
    return problems;
  }

  it("records a cause for every failed file run and names every job killed at the job limit", () => {
    const evidence = registry.weightProvenance.workloadEvidence!;
    expect(runRecordProblems(registry, HEAVY_CLI_JOB.limitSeconds)).toEqual([]);
    // GitLab #2702: the current window holds twelve failed file runs and no job killed at the limit.
    expect(evidence.excludedSamples!.failedRuns).toHaveLength(12);
    expect(evidence.killedJobs).toEqual([]);
  });

  it("fails when a failed run loses its cause or its entry, or a job-limit kill is not named", () => {
    // The committed window has no job killed at the limit, so one is planted to hold that half of the record.
    const withKill = structuredClone(registry);
    const planted = withKill.weightProvenance.workloadEvidence!;
    planted.killedJobs = [{ jobId: 999000111, pipelineId: 2, ref: "main", shard: 1, startedAt: "2026-01-01T00:00:00Z", durationSeconds: HEAVY_CLI_JOB.limitSeconds + 5, failureReason: "job_execution_timeout", timings: "none" }];
    planted.population = { ...planted.population!, jobs: planted.population!.jobs + 1, killedAtJobLimit: 1 };
    planted.method += " Killed: job 999000111.";
    expect(runRecordProblems(withKill, HEAVY_CLI_JOB.limitSeconds)).toEqual([]);
    const mutate = (change: (candidate: typeof registry) => void): string[] => {
      const candidate = structuredClone(withKill);
      change(candidate);
      return runRecordProblems(candidate, HEAVY_CLI_JOB.limitSeconds);
    };
    const evidence = (candidate: typeof registry) => candidate.weightProvenance.workloadEvidence!;
    expect(mutate((c) => { delete (evidence(c).excludedSamples!.failedRuns[0] as { cause?: unknown }).cause; })).toEqual([expect.stringMatching(/has no cause kind/)]);
    expect(mutate((c) => { evidence(c).excludedSamples!.failedRuns[0]!.cause.detail = " "; })).toEqual([expect.stringMatching(/no detail/)]);
    expect(mutate((c) => { evidence(c).excludedSamples!.failedRuns.pop(); })).toEqual([expect.stringMatching(/11 failed file runs are recorded but population counts 12/)]);
    expect(mutate((c) => { evidence(c).killedJobs!.pop(); })).toEqual([expect.stringMatching(/0 jobs are named as killed/), expect.stringMatching(/is not 70 with timings plus 0 killed/)]);
    expect(mutate((c) => { evidence(c).method = evidence(c).method.replaceAll("999000111", "<job>"); })).toEqual([expect.stringMatching(/killed job 999000111 is not named in workloadEvidence.method/)]);
    expect(mutate((c) => { evidence(c).killedJobs![0]!.failureReason = "script_failure"; })).toEqual([expect.stringMatching(/not recorded as a job-limit kill/)]);
    const run = evidence(registry).excludedSamples!.failedRuns[0]!;
    expect(mutate((c) => { c.weightProvenance.workloads[0] = { ...c.weightProvenance.workloads[0]!, jobId: run.jobId, observedSeconds: run.seconds }; })).toEqual([expect.stringMatching(/is a weight receipt/)]);
  });

  it("rejects a materially underweighted expensive suite", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-heavy-underweight-"));
    const path = join(dir, "registry.json");
    try {
      const candidate = structuredClone(registry);
      candidate.workloads.find((workload) => workload.id === "run-audit")!.weightSeconds = 60;
      writeFileSync(path, JSON.stringify(candidate));
      expect(() => loadHeavyRegistry(path)).toThrow(/run-audit underweights its hosted observation/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("makes exact-head and dirty-tree scheduling evidence staleness machine-visible", () => {
    const head = registry.weightProvenance.head;
    expect(weightEvidenceStatus(registry, head)).toMatchObject({ status: "current", evidenceHead: head });
    expect(weightEvidenceStatus(registry, "0".repeat(40))).toMatchObject({ status: "stale", evidenceHead: head });
    expect(weightEvidenceStatus(registry, head, { dirty: true })).toMatchObject({ status: "stale", evidenceHead: head });
  });

  it.each(["push", "merge_group", "schedule", "workflow_dispatch"])("the shipped CLI budgets the complete %s population", (event) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-heavy-event-plan-"));
    const output = join(dir, "github-output");
    try {
      const result = spawnSync(process.execPath, ["src/heavy-test-plan.mjs", "--event", event, "--max-shards", String(HEAVY_CLI_JOB.shardCount), "--github-output", output], { encoding: "utf8" });
      expect(result.status, result.stderr).toBe(0);
      const matrixLine = readFileSync(output, "utf8").split("\n").find((line) => line.startsWith("matrix="))!;
      const matrix = JSON.parse(matrixLine.slice("matrix=".length)) as ReturnType<typeof shardSelectedWorkloads>;
      expect(matrix.include).toHaveLength(HEAVY_CLI_JOB.shardCount);
      expect(matrix.include.flatMap((group) => group.workloadIds).sort()).toEqual([...allIds].sort());
      expect(matrix.include.flatMap((group) => group.gates).sort()).toEqual(registry.gates.map((gate) => gate.id).sort());
      expect(matrix.include.flatMap((group) => group.files).sort()).toEqual([...HEAVY_CLI_TESTS].sort());
      assertRunnerBudget(matrix);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("produces a stable digest for the same exact plan", () => {
    const first = buildHeavyPlan(registry, ["src/lighthouse.ts"]);
    const second = buildHeavyPlan(registry, ["src/lighthouse.ts"]);
    expect(first.digest).toBe(second.digest);
  });

  it.each([
    { name: "quick-scan shared helper", paths: ["src/cli/quick-scan-test-support.ts"], selected: [...quickScanOwners, ...censusOwners] },
    { name: "quick-scan output file", paths: ["src/cli/quick-scan-workspace.test.ts"], selected: [...quickScanOwners, ...censusOwners] },
    { name: "independent test", paths: ["src/lighthouse.test.ts"], selected: ["lighthouse-scan"] },
    { name: "SBOM producer input", paths: ["src/sbom.ts"], selected: censusOwners },
    { name: "new corpus batch", paths: ["src/scan/calibration/new-batch.entries.ts"], selected: ["validate-calibration", ...censusOwners] },
    { name: "scored-gate venue", paths: [".gitlab-ci.yml"], selected: censusOwners },
    {
      name: "dependency-range PR",
      paths: [
        "dry-run/findings-report.json", "dry-run/findings.json", "src/findings.test.ts", "src/findings.ts",
        "src/render-fidelity.test.ts", "src/sbom.test.ts", "src/sbom.ts", "src/scan/calibration/b2-deps.entries.ts",
        "src/scan/mechanical-dependency-registry.ts", "src/scan/mechanical.test.ts", "src/scan/supply-chain.test.ts",
        "src/scan/supply-chain.ts", "src/unstructured-claims-baseline.ts", "targets/calibration/GROUND-TRUTH.md",
        "targets/calibration/package-lock.json",
      ],
      selected: ["quick-scan", "quick-scan-inventory", "quick-scan-inventory-boundary", "validate-calibration", ...censusOwners, "corpus-cache-preflight"],
    },
    { name: "unrelated documentation", paths: ["docs/design/operator-notes.md"], selected: [] },
  ])("the shipped CLI routes $name from git into GITHUB_OUTPUT", ({ paths, selected }) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-heavy-plan-cli-"));
    try {
      const git = join(dir, "git");
      const output = join(dir, "github-output");
      writeFileSync(git, `#!/bin/sh\nprintf '%s\\n' ${paths.map((path) => `'${path}'`).join(" ")}\n`);
      chmodSync(git, 0o755);
      const result = spawnSync(
        process.execPath,
        ["src/heavy-test-plan.mjs", "--event", "pull_request", "--base", "base", "--head", "HEAD", "--max-shards", "3", "--github-output", output],
        { cwd: process.cwd(), encoding: "utf8", env: { ...process.env, PATH: `${dir}:${process.env.PATH ?? ""}` } },
      );
      expect(result.status, `${result.stdout}${result.stderr}`).toBe(0);
      const values = new Map(readFileSync(output, "utf8").trim().split("\n").map((line) => line.split("=", 2) as [string, string]));
      expect(values.get("mode")).toBe(selected.length > 0 ? "scoped" : "skipped");
      expect(values.get("selected")).toBe(selected.join(","));
      const matrix = JSON.parse(values.get("matrix") ?? "null") as { include: { workloadIds: string[]; files: string[] }[] };
      expect(matrix.include.flatMap((group) => group.workloadIds).sort()).toEqual([...selected].sort());
      expect(matrix.include.flatMap((group) => group.files).sort()).toEqual(registry.workloads.filter((workload) => selected.includes(workload.id)).map((workload) => workload.testFile).sort());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("the shipped CLI fails the routing job when git cannot provide a trustworthy diff", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-heavy-plan-diff-failure-"));
    try {
      const git = join(dir, "git");
      const output = join(dir, "github-output");
      writeFileSync(git, "#!/bin/sh\nprintf '%s\\n' 'fatal: missing base' >&2\nexit 42\n");
      chmodSync(git, 0o755);
      const result = spawnSync(
        process.execPath,
        ["src/heavy-test-plan.mjs", "--event", "pull_request", "--base", "missing-base", "--head", "HEAD", "--max-shards", "3", "--github-output", output],
        { cwd: process.cwd(), encoding: "utf8", env: { ...process.env, PATH: `${dir}:${process.env.PATH ?? ""}` } },
      );
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("fatal: missing base");
      expect(() => readFileSync(output, "utf8")).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// #1480: the GitHub planner contract this block used to hold (ci.yml's dynamic matrix fed by
// src/heavy-test-plan.mjs) went with the GitHub tree. The heavy venue that runs is GitLab's
// heavy:cli: a fixed matrix of shards, each running ci/gitlab/run-heavy-shard.sh, which takes its
// files from src/cli/heavy-shard.ts. The planner above has no GitLab consumer.
describe("GitLab heavy:cli shard contract", () => {
  const pipeline = parse(readFileSync(".gitlab-ci.yml", "utf8")) as Record<string, { timeout?: string; parallel?: { matrix?: { SHARD?: string[] }[] }; script?: string[] }>;
  const job = pipeline["heavy:cli"]!;
  const helper = readFileSync("ci/gitlab/run-heavy-shard.sh", "utf8");
  const shards = job.parallel?.matrix?.[0]?.SHARD ?? [];

  it("runs one shard per matrix entry, and every shard is told the same total the matrix has", () => {
    expect(shards).toEqual(shards.map((_, index) => String(index + 1)));
    expect(shards.length).toBeGreaterThan(1);
    const call = /ci\/gitlab\/run-heavy-shard\.sh "\$SHARD" (\d+)/.exec(job.script?.join("\n") ?? "");
    expect(Number(call?.[1])).toBe(shards.length);
  });

  it("the helper takes its files from the shared sharder and keeps the JSON reporter its receipt reads", () => {
    expect(helper).toContain('pnpm exec tsx src/cli/heavy-shard.ts --shard "$shard" --of "$total"');
    expect(helper).toContain("--reporter=verbose --reporter=json");
  });

  it("the matrix width partitions every heavy file exactly once, inside the job timeout", () => {
    const groups = shardHeavyTests(shards.length);
    expect(groups.flat().sort()).toEqual([...HEAVY_CLI_TESTS].sort());
    expect(groups.every((group) => group.length > 0)).toBe(true);
    assertRunnerBudget(buildHeavyPlan(registry, [], { forceFull: true, maxShards: shards.length }).matrix);
  });

  it("reads the job limit and shard count from .gitlab-ci.yml, so a CI change moves the guard", () => {
    expect(HEAVY_CLI_JOB.shardCount).toBe(shards.length);
    expect(HEAVY_CLI_JOB.scriptTotal).toBe(shards.length);
    expect(HEAVY_CLI_JOB.limitSeconds).toBe(timeoutSeconds(job.timeout ?? ""));
    const original = readFileSync(".gitlab-ci.yml", "utf8");
    const edited = original.replace(/(\nheavy:cli:\n(?:.*\n)*? {2}timeout: )[^\n]+/, (_, head: string) => `${head}1h 15m`);
    expect(edited).not.toBe(original);
    expect(heavyCliJob(edited).limitSeconds).toBe(4500);
    expect(() => timeoutSeconds("a while")).toThrow(/cannot read the heavy:cli job timeout/);
  });

  it("records the fixed job overhead from hosted jobs of every shard", () => {
    const measured = registry.weightProvenance.jobs.filter((entry) => entry.overheadSeconds !== undefined);
    expect([...new Set(measured.map((entry) => entry.shard))].sort()).toEqual(shards.map((_, index) => index + 1));
    for (const entry of measured) {
      expect(entry.overheadSeconds, `job ${entry.id}`).toBeGreaterThan(0);
      expect(entry.overheadSeconds).toBe(entry.wallSeconds - entry.suiteSeconds);
    }
  });

  it("every planned shard, plus the measured fixed job overhead, is at most 75% of the job limit", () => {
    expect(heavyShardBudgetBreaches(registry, shardHeavyTests(HEAVY_CLI_JOB.shardCount), HEAVY_CLI_JOB.limitSeconds, HEAVY_SHARD_BUDGET_FRACTION)).toEqual([]);
  });

  // GitLab #2338: the inventory suite as one file held a shard alone and still hit the job limit under load.
  it("puts the two inventory files on different shards at the CI width", () => {
    const shards = shardHeavyTests(HEAVY_CLI_JOB.shardCount);
    expect(INVENTORY_FILES.every((file) => HEAVY_CLI_TESTS.includes(file))).toBe(true);
    expect(shards.map((files) => files.filter((file) => INVENTORY_FILES.includes(file)).length).filter((count) => count > 0)).toEqual([1, 1]);
  });

  it("fails when a plan does not fit: fewer shards, a shorter limit, or a heavier file", () => {
    const limit = HEAVY_CLI_JOB.limitSeconds;
    expect(heavyShardBudgetBreaches(registry, shardHeavyTests(2), limit, HEAVY_SHARD_BUDGET_FRACTION)).not.toEqual([]);
    // GitLab #2047: the refreshed weights do not fit one shard fewer than CI runs, which is why CI runs this many.
    expect(heavyShardBudgetBreaches(registry, shardHeavyTests(HEAVY_CLI_JOB.shardCount - 1), limit, HEAVY_SHARD_BUDGET_FRACTION)).not.toEqual([]);
    expect(heavyShardBudgetBreaches(registry, shardHeavyTests(HEAVY_CLI_JOB.shardCount), limit / 2, HEAVY_SHARD_BUDGET_FRACTION)).not.toEqual([]);
    const heavier = structuredClone(registry);
    heavier.workloads.find((workload) => workload.id === "validate-calibration")!.weightSeconds += 400;
    expect(heavyShardBudgetBreaches(heavier, shardHeavyTests(HEAVY_CLI_JOB.shardCount), limit, HEAVY_SHARD_BUDGET_FRACTION)).not.toEqual([]);
  });
});
