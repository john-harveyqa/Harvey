import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CORPUS_CACHE_MAX_PAYLOAD_BYTES,
  invalidateCorpusCacheScoring,
  writeCorpusCacheScoringReceipt,
  corpusCacheOwnershipScope,
  corpusCacheScopeSha256,
  corpusCacheTransportKey,
  decideCorpusCacheRestore,
  rejectCorpusCacheTransport,
  validateCorpusCacheTransport,
  writeCorpusCacheTransport,
  type CorpusCacheOwnershipScope,
  type CorpusCacheTransportManifest,
} from "./corpus-cache-transport.js";
import { buildQuickScanReport } from "./quick-scan.js";
import { EXTERNAL_CORPUS, FREE_TIER_EXPECTATIONS, scoreExternalBaseline, isMutationBaseline, scoreFreeTierExpectation } from "./scan/external-corpus.js";
import { compareUtf8Bytes, CORPUS_SHARD_JOB_BUDGET_SECONDS, CORPUS_SHARD_OVERHEAD_SECONDS, TARGET_SCAN_SECONDS } from "./scan/corpus-shards.js";

const targets = EXTERNAL_CORPUS.map((target) => ({
  slug: target.slug,
  repo: target.repo,
  commit: target.commit,
  vendoredSubtrees: target.vendoredSubtrees,
  scanRoots: target.scanRoots,
  installFlags: target.m8?.installFlags,
}));
const scope = (
  namespace = 1,
  input: Parameters<typeof corpusCacheOwnershipScope>[0] = targets,
  weights: Readonly<Record<string, number>> = TARGET_SCAN_SECONDS,
): CorpusCacheOwnershipScope => corpusCacheOwnershipScope(input, namespace, weights);
const EMPTY_INVENTORY_SHA = createHash("sha256").update("[]").digest("hex");

function stableUtf8(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableUtf8).join(",")}]`;
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort(compareUtf8Bytes).map((key) => `${JSON.stringify(key)}:${stableUtf8(object[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

const source = (overrides: Partial<CorpusCacheTransportManifest> = {}, namespace = 1): CorpusCacheTransportManifest => {
  const ownership = overrides.scope ?? scope(namespace);
  const scopeSha256 = overrides.scopeSha256 ?? corpusCacheScopeSha256(ownership);
  const manifest = {
    schema: 5 as const,
    family: (overrides.family ?? "main") as "run" | "main",
    event: "push",
    ref: "refs/heads/main",
    runId: "100",
    runAttempt: "1",
    headSha: "a".repeat(40),
    runHeadSha: "a".repeat(40),
    jobId: "107531560982",
    jobName: `corpus shard ${namespace}`,
    writtenAt: "2026-08-22T01:00:00.000Z",
    scoring: { policy: "completed-scoring-v1" as const, receiptSha256: "c".repeat(64), checks: 1, targets: ownership.owners },
    scope: ownership,
    scopeSha256,
    payload: { bytes: 0, files: 0, inventorySha256: EMPTY_INVENTORY_SHA, classes: [], maxBytes: CORPUS_CACHE_MAX_PAYLOAD_BYTES, symlinks: 0 as const },
    ...overrides,
  };
  return {
    ...manifest,
    key: overrides.key ?? corpusCacheTransportKey({ family: manifest.family, platform: "Linux", namespace: String(namespace), scopeSha256: manifest.scopeSha256, runId: manifest.runId, runAttempt: manifest.runAttempt, headSha: manifest.headSha }),
  };
};

const current = (manifest: CorpusCacheTransportManifest, overrides: Partial<Parameters<typeof decideCorpusCacheRestore>[1]> = {}): Parameters<typeof decideCorpusCacheRestore>[1] => ({
  matchedKey: manifest.key,
  event: "pull_request",
  ref: "refs/pull/200/merge",
  runId: "2000",
  runAttempt: "2",
  defaultRef: "refs/heads/main",
  platform: "Linux",
  namespace: String(manifest.scope.namespace),
  headSha: "b".repeat(40),
  runHeadSha: manifest.runHeadSha,
  scope: manifest.scope,
  ...overrides,
});

function successfulScorecard(ownership: CorpusCacheOwnershipScope) {
  const owners = EXTERNAL_CORPUS.filter((target) => ownership.owners.includes(target.slug));
  const rows = owners.flatMap((target) => [
    ...scoreExternalBaseline(target, []).map((row) => ({ slug: row.slug, check: `${row.module} baseline`, pass: true, detail: "fixture passing baseline" })),
    ...(isMutationBaseline(target.modules.M8) ? [{ slug: target.slug, check: "M8 mutation baseline", pass: true, detail: "deferred" }] : []),
    ...FREE_TIER_EXPECTATIONS.filter((expectation) => expectation.slug === target.slug).flatMap((expectation) => scoreFreeTierExpectation(expectation, buildQuickScanReport([])).map((row) => ({ ...row, check: `free tier: ${row.check}`, pass: true }))),
  ]);
  return { rows, findings: Object.fromEntries(owners.map((target) => [target.slug, []])), detectors: Object.fromEntries(owners.map((target) => [target.slug, []])), mechanicalContexts: Object.fromEntries(owners.map((target) => [target.slug, {}])), dependencyPreparations: Object.fromEntries(owners.map((target) => [target.slug, []])) };
}

function publish(dir: string, manifest: CorpusCacheTransportManifest) {
  writeCorpusCacheScoringReceipt(dir, manifest, manifest.scope, successfulScorecard(manifest.scope));
  return writeCorpusCacheTransport(dir, manifest, "refs/heads/main");
}

function transportArgs(command: string, dir: string, manifest: CorpusCacheTransportManifest): string[] {
  return ["--import", "tsx", join(process.cwd(), "src/cli/corpus-cache-transport.ts"), command, "--dir", dir, "--family", manifest.family, "--event", manifest.event, "--ref", manifest.ref, "--run-id", manifest.runId, "--run-attempt", manifest.runAttempt, "--head-sha", manifest.headSha, "--run-head-sha", manifest.runHeadSha, "--job-id", manifest.jobId, "--job-name", manifest.jobName, "--default-ref", "refs/heads/main", "--platform", "Linux", "--namespace", String(manifest.scope.namespace), "--matched-key", manifest.key];
}

describe("ownership-bound corpus cache transport", () => {
  const dirs: string[] = [];
  const temporary = (label: string): string => {
    const dir = mkdtempSync(join(tmpdir(), `harvey-${label}-`));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));

  it("rejects missing completion and byte receipts even when the other manifest claims are valid", () => {
    const dir = temporary("cache-incomplete");
    const manifest = source();
    expect(() => writeCorpusCacheTransport(dir, manifest, "refs/heads/main")).toThrow("receipt is missing");
    for (const field of ["scoring", "payload"] as const) {
      const incomplete = structuredClone(manifest);
      Reflect.deleteProperty(incomplete, field);
      expect(decideCorpusCacheRestore(incomplete, current(incomplete)).accepted).toBe(false);
    }
    publish(dir, manifest);
    invalidateCorpusCacheScoring(dir);
    expect(existsSync(join(dir, "transport-provenance.json"))).toBe(false);
    expect(existsSync(join(dir, "scoring-complete.json"))).toBe(false);
    expect(() => writeCorpusCacheTransport(dir, manifest, "refs/heads/main")).toThrow("receipt is missing");
  });

  it("rejects failed, omitted, duplicate, unknown and incomplete scored populations", () => {
    const manifest = source();
    const good = successfulScorecard(manifest.scope);
    const variants = [
      { ...good, rows: [] },
      { ...good, rows: good.rows.map((row, index) => ({ ...row, pass: index !== 0 })) },
      { ...good, rows: good.rows.slice(1) },
      { ...good, rows: [...good.rows, good.rows[0]] },
      { ...good, rows: good.rows.map((row, index) => ({ ...row, check: index === 0 ? "unexpected check" : row.check })) },
      ...["findings", "detectors", "mechanicalContexts", "dependencyPreparations"].map((field) => ({ ...good, [field]: {} })),
    ];
    for (const card of variants) {
      const dir = temporary("cache-scoring-invalid");
      expect(() => writeCorpusCacheScoringReceipt(dir, manifest, manifest.scope, card)).toThrow(/completed-scoring/);
      expect(existsSync(join(dir, "scoring-complete.json"))).toBe(false);
    }
  });

  it("independently rejects missing, corrupt, or incomplete completion even under self-consistent byte receipts", () => {
    const dir = temporary("cache-scoring-resealed");
    const manifest = publish(dir, source());
    const complete = readFileSync(join(dir, "scoring-complete.json"));
    const incomplete = JSON.parse(complete.toString("utf8")) as { scorecard: { rows: unknown[] } };
    incomplete.scorecard.rows.pop();
    for (const body of [null, Buffer.from("{invalid JSON"), Buffer.from(JSON.stringify(incomplete))]) {
      const next = structuredClone(manifest);
      const inventory = body ? [{ path: "scoring-complete.json", type: "file", bytes: body.length, sha256: createHash("sha256").update(body).digest("hex") }] : [];
      if (body) writeFileSync(join(dir, "scoring-complete.json"), body);
      else rmSync(join(dir, "scoring-complete.json"));
      next.scoring.receiptSha256 = body ? createHash("sha256").update(body).digest("hex") : next.scoring.receiptSha256;
      next.payload = { bytes: body?.length ?? 0, files: body ? 1 : 0, inventorySha256: createHash("sha256").update(stableUtf8(inventory)).digest("hex"), classes: body ? [{ name: "scoring-complete.json", files: 1, bytes: body.length }] : [], maxBytes: CORPUS_CACHE_MAX_PAYLOAD_BYTES, symlinks: 0 };
      writeFileSync(join(dir, "transport-provenance.json"), JSON.stringify(next));
      const rejected = validateCorpusCacheTransport(dir, current(next));
      expect(rejected.accepted).toBe(false);
      expect(rejected.reason).not.toContain("inventory");
    }
  });

  it("binds completion to exact producer run, attempt, job, head and scope at publication", () => {
    const dir = temporary("cache-scoring-identity");
    const manifest = source();
    publish(dir, manifest);
    for (const override of [{ runId: "101" }, { runAttempt: "2" }, { jobId: "107531560983" }, { headSha: "b".repeat(40) }, { runHeadSha: "b".repeat(40) }, { jobName: "corpus shard 2" }]) {
      expect(() => writeCorpusCacheTransport(dir, { ...manifest, ...override }, "refs/heads/main")).toThrow(/producer/);
    }
    const stale = structuredClone(manifest.scope);
    stale.population[0]!.commit = "f".repeat(40);
    expect(() => writeCorpusCacheTransport(dir, { ...manifest, scope: stale }, "refs/heads/main")).toThrow(/ownership/);
    expect(() => writeCorpusCacheTransport(dir, { ...manifest, ref: "refs/heads/feature" }, "refs/heads/main")).toThrow(/default-branch push/);
  });

  // A receipt written under another eligibility policy or schema is a claim about a different
  // boundary; the matching producer and scope must not carry it across (GitLab #1332).
  it("refuses a completed-scoring receipt from another policy, schema, or without a completion time", () => {
    for (const mutate of [
      (receipt: Record<string, unknown>) => { receipt.policy = "completed-scoring-v0"; },
      (receipt: Record<string, unknown>) => { receipt.schema = 2; },
      (receipt: Record<string, unknown>) => { receipt.completedAt = "not a timestamp"; },
    ]) {
      const dir = temporary("cache-scoring-policy");
      const manifest = source();
      writeCorpusCacheScoringReceipt(dir, manifest, manifest.scope, successfulScorecard(manifest.scope));
      const path = join(dir, "scoring-complete.json");
      const receipt = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
      mutate(receipt);
      writeFileSync(path, JSON.stringify(receipt));
      expect(() => writeCorpusCacheTransport(dir, manifest, "refs/heads/main")).toThrow(/receipt policy, producer identity, or ownership disagrees/);
    }
  });

  it("admits a complete published seed after deterministic late producer cancellation through the shipping CLI", () => {
    const dir = temporary("cache-late-cancellation");
    const restoredDir = temporary("cache-published-snapshot");
    const manifest = source();
    writeFileSync(join(dir, "phase-artifact.json"), "fixture phase bytes");
    writeCorpusCacheScoringReceipt(dir, manifest, manifest.scope, successfulScorecard(manifest.scope));
    // The child is the producer job: real manifest/byte validation, publication boundary, then
    // an actual signal, ordered after the publication command completes.
    const producer = spawnSync("bash", ["-c", '"$@" || exit $?; cp -R "$CACHE_SOURCE/." "$CACHE_PUBLISHED/"; printf "published before cancellation\\n"; kill -TERM $$', "producer", process.execPath, ...transportArgs("save", dir, manifest)], { encoding: "utf8", env: { ...process.env, CACHE_SOURCE: dir, CACHE_PUBLISHED: restoredDir } });
    expect(producer.signal).toBe("SIGTERM");
    expect(producer.stdout).toContain("published before cancellation");
    expect(producer.stdout).toContain(`run=${manifest.runId} attempt=${manifest.runAttempt} job=${manifest.jobId} (${manifest.jobName}) sha=${manifest.headSha}`);
    const restored = spawnSync(process.execPath, transportArgs("restore", restoredDir, manifest), { encoding: "utf8" });
    expect(restored.status, restored.stderr).toBe(0);
    expect(restored.stdout).toContain("CACHE TRANSPORT ACCEPT");
    expect(restored.stdout).toContain("final job success is not cache eligibility");
    expect(existsSync(join(restoredDir, "phase-artifact.json"))).toBe(true);

    writeFileSync(join(restoredDir, "phase-artifact.json"), "corrupted phase bytes");
    const rejected = spawnSync(process.execPath, transportArgs("restore", restoredDir, manifest), { encoding: "utf8" });
    expect(rejected.status).toBe(0);
    expect(rejected.stderr).toContain("CACHE TRANSPORT REJECT");
    expect(rejected.stderr).toContain("restored bytes will not be reused");
    expect(existsSync(join(restoredDir, "phase-artifact.json"))).toBe(false);
  });

  it("limits retry admission to an earlier attempt of the exact run/ref/head/event", () => {
    const retry = source({ family: "run", event: "pull_request", ref: "refs/pull/200/merge", runId: "2000", runHeadSha: "d".repeat(40) });
    const context = current(retry, { headSha: retry.headSha });
    expect(decideCorpusCacheRestore(retry, context).accepted).toBe(true);
    for (const override of [{ runAttempt: "1" }, { runAttempt: "0" }, { headSha: "f".repeat(40) }, { event: "push" }, { runHeadSha: "f".repeat(40) }, { ref: "refs/pull/199/merge" }, { runId: "1990" }]) {
      expect(decideCorpusCacheRestore(retry, { ...context, ...override }).accepted).toBe(false);
    }
  });

  it("accepts only a same-scope trusted-main seed or exact current-run retry", () => {
    const main = source();
    expect(decideCorpusCacheRestore(main, current(main))).toMatchObject({ accepted: true, reason: expect.stringContaining("trusted default-branch") });

    const retry = source({ family: "run", event: "pull_request", ref: "refs/pull/200/merge", runId: "2000", runHeadSha: "d".repeat(40) });
    expect(decideCorpusCacheRestore(retry, current(retry, { ref: retry.ref, runId: retry.runId, headSha: retry.headSha })).accepted).toBe(true);

    const otherPr = source({ family: "run", event: "pull_request", ref: "refs/pull/199/merge", runId: "1990" });
    expect(decideCorpusCacheRestore(otherPr, current(otherPr)).reason).toContain("untrusted cache scope");
    const nonDefault = source({ event: "push", ref: "refs/heads/feature" });
    expect(decideCorpusCacheRestore(nonDefault, current(nonDefault)).accepted).toBe(false);
  });

  it("rejects the old/shared ownership class even when platform and numeric namespace match", () => {
    const oldOwners = targets.map((target) => target.slug === "tanstack-com" ? { ...target, commit: "f".repeat(40) } : target);
    const stale = source({}, 3);
    const expected = scope(3, oldOwners);
    expect(corpusCacheScopeSha256(stale.scope)).not.toBe(corpusCacheScopeSha256(expected));
    expect(decideCorpusCacheRestore(stale, current(stale, { scope: expected })).reason).toContain("is not current scope");
  });

  it("rotates every owner scope when the complete weight table changes without moving membership", () => {
    const changedWeights = { ...TARGET_SCAN_SECONDS, carbon: TARGET_SCAN_SECONDS.carbon! + 1 };
    const before = [1, 2, 3, 4].map((namespace) => scope(namespace));
    const after = [1, 2, 3, 4].map((namespace) => scope(namespace, targets, changedWeights));
    expect(after.map((ownership) => ownership.partitions)).toEqual(before.map((ownership) => ownership.partitions));
    after.forEach((ownership, index) => {
      expect(corpusCacheScopeSha256(ownership)).not.toBe(corpusCacheScopeSha256(before[index]!));
      expect(ownership.weights.find((row) => row.slug === "carbon")?.seconds).toBe(TARGET_SCAN_SECONDS.carbon! + 1);
    });

    const stale = source({}, 4);
    expect(decideCorpusCacheRestore(stale, current(stale, { scope: after[3]! })).reason).toContain("is not current scope");
  });

  it("binds every owner's capacity and publication reserve and rejects the prior partition policy", () => {
    for (const namespace of [1, 2, 3, 4]) {
      const canonical = source({}, namespace);
      expect(canonical.scope.executionBudgets).toEqual(CORPUS_SHARD_JOB_BUDGET_SECONDS.map((jobSeconds, index) => ({
        namespace: index + 1, jobSeconds, reservedSeconds: CORPUS_SHARD_OVERHEAD_SECONDS,
      })));
      for (const field of ["jobSeconds", "reservedSeconds"] as const) {
        const altered = structuredClone(canonical.scope);
        altered.executionBudgets[0]![field] += 1;
        expect(altered.partitions).toEqual(canonical.scope.partitions);
        expect(corpusCacheScopeSha256(altered)).not.toBe(canonical.scopeSha256);
        const stale = source({ scope: altered, scopeSha256: corpusCacheScopeSha256(altered) }, namespace);
        expect(decideCorpusCacheRestore(stale, current(stale, { scope: canonical.scope })).reason).toContain("is not current scope");
      }
      const legacy = structuredClone(canonical.scope);
      Object.assign(legacy, { policy: "corpus-lpt-four-owner-v1" });
      Reflect.deleteProperty(legacy, "executionBudgets");
      const stale = source({ scope: legacy, scopeSha256: corpusCacheScopeSha256(legacy) }, namespace);
      expect(decideCorpusCacheRestore(stale, current(stale, { scope: canonical.scope })).reason).toContain("policy");
    }
  });

  it("uses one POSIX UTF-8 order for scope construction and scope hashing", () => {
    const trapTargets = [
      { slug: "path/a.ts", repo: "owner/a", commit: "a".repeat(40), scanRoots: { "path/a.ts": "a", "path/\u{10000}.ts": "astral", "path/\uE000.ts": "private", "path/A.ts": "A" } },
      { slug: "path/\u{10000}.ts", repo: "owner/astral", commit: "b".repeat(40) },
      { slug: "path/\uE000.ts", repo: "owner/private", commit: "c".repeat(40) },
      { slug: "path/A.ts", repo: "owner/A", commit: "d".repeat(40) },
    ];
    const trapWeights = Object.fromEntries(trapTargets.map((target) => [target.slug, 1]));
    const ownership = scope(1, trapTargets, trapWeights);
    const expectedOrder = ["path/A.ts", "path/a.ts", "path/\uE000.ts", "path/\u{10000}.ts"];
    expect(ownership.population.map((target) => target.slug)).toEqual(expectedOrder);
    expect(ownership.weights.map((row) => row.slug)).toEqual(expectedOrder);
    expect(Object.keys(ownership.population.find((target) => target.slug === "path/a.ts")!.scanRoots)).toEqual(expectedOrder);
    expect(corpusCacheScopeSha256(ownership)).toBe(createHash("sha256").update(stableUtf8(ownership)).digest("hex"));
  });

  it("fails closed on incomplete, duplicate, unknown, or repartitioned ownership", () => {
    expect(() => corpusCacheOwnershipScope([...targets, targets[0]!], 1)).toThrow("duplicate target slug");
    const canonical = source({}, 2);
    const variants = [
      corpusCacheOwnershipScope(targets.slice(1), 2),
      corpusCacheOwnershipScope([...targets, { slug: "unknown", repo: "owner/unknown", commit: "f".repeat(40) }], 2),
      { ...canonical.scope, partitions: canonical.scope.partitions.map((row, index) => index === 0 ? { ...row, targets: row.targets.slice(1) } : row) },
      { ...canonical.scope, owners: [...canonical.scope.owners, canonical.scope.partitions[0]!.targets[0]!] },
    ];
    for (const ownership of variants) {
      const stale = source({ scope: ownership, scopeSha256: corpusCacheScopeSha256(ownership) }, 2);
      expect(decideCorpusCacheRestore(stale, current(stale, { scope: canonical.scope })).accepted).toBe(false);
    }
  });

  it("rejects cross-shard namespace use and forged matched keys", () => {
    const shard1 = source({}, 1);
    expect(decideCorpusCacheRestore(shard1, current(shard1, { namespace: "2", scope: scope(2) })).reason).toContain("shard2");
    expect(decideCorpusCacheRestore(shard1, current(shard1, { matchedKey: "different-key" })).reason).toContain("disagrees with provenance key");
  });

  it("round-trips every regular byte with a file/content/class inventory", () => {
    const dir = temporary("cache-transport-roundtrip");
    mkdirSync(join(dir, "semgrep-family-timeout-telemetry"), { recursive: true });
    mkdirSync(join(dir, "dependency-preparation", "receipts"), { recursive: true });
    writeFileSync(join(dir, "semgrep-family-timeout-telemetry", "raw.json"), "raw evidence\n");
    writeFileSync(join(dir, "dependency-preparation", "receipts", "one.json"), "{}\n");
    const written = publish(dir, source());
    expect(written.payload).toMatchObject({ bytes: 16 + readFileSync(join(dir, "scoring-complete.json")).length, files: 3, symlinks: 0 });
    expect(written.payload.classes.map((row) => row.name)).toEqual(["dependency-preparation", "scoring-complete.json", "semgrep-family-timeout-telemetry"]);
    expect(validateCorpusCacheTransport(dir, current(written))).toMatchObject({ accepted: true });
  });

  it("bounds hashing scratch space across large inventories without changing canonical byte identity", () => {
    const dir = temporary("cache-transport-bounded-hashing");
    const chunkBytes = 1024 * 1024;
    const contents = new Map<string, Buffer>([
      ["A-large", Buffer.alloc(chunkBytes * 2 + 17, 0x61)],
      ["a-short", Buffer.from("different bytes after a partial final chunk")],
      ["\u{10000}", Buffer.alloc(chunkBytes, 0x62)],
      ["\uE000", Buffer.alloc(chunkBytes - 1, 0x63)],
      ["empty", Buffer.alloc(0)],
      ...Array.from({ length: 128 }, (_, n): [string, Buffer] => [`store-${n}`, Buffer.from(`package ${n}`)]),
    ]);
    for (const [path, bytes] of contents) writeFileSync(join(dir, path), bytes);
    const manifest = source();
    writeCorpusCacheScoringReceipt(dir, manifest, manifest.scope, successfulScorecard(manifest.scope));
    const receipt = readFileSync(join(dir, "scoring-complete.json"));
    contents.set("scoring-complete.json", receipt);
    const inventory = [...contents].sort(([a], [b]) => compareUtf8Bytes(a, b)).map(([path, bytes]) => ({
      path, type: "file", bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex"),
    }));
    const allocation = vi.spyOn(Buffer, "allocUnsafe");
    try {
      const written = writeCorpusCacheTransport(dir, manifest, "refs/heads/main");
      const expectedDigest = createHash("sha256").update(stableUtf8(inventory)).digest("hex");
      expect(written.payload.inventorySha256).toBe(expectedDigest);
      expect(written.payload.files).toBe(contents.size);
      expect(written.payload.bytes).toBe([...contents.values()].reduce((total, bytes) => total + bytes.length, 0));
      // Bound the resource directly instead of using a runner-dependent elapsed-time assertion.
      expect(allocation.mock.calls.reduce((total, [size]) => total + size, 0)).toBeLessThanOrEqual(chunkBytes + receipt.length);
      allocation.mockClear();
      expect(validateCorpusCacheTransport(dir, current(written))).toMatchObject({ accepted: true });
      expect(allocation.mock.calls.reduce((total, [size]) => total + size, 0)).toBeLessThanOrEqual(chunkBytes + receipt.length);
    } finally {
      allocation.mockRestore();
    }
  });

  it("detects undercount, omission, rename, and same-size content mutation", () => {
    const dir = temporary("cache-transport-inventory");
    writeFileSync(join(dir, "artifact.json"), "alpha\n");
    const written = publish(dir, source());
    writeFileSync(join(dir, "artifact.json"), "bravo\n");
    expect(validateCorpusCacheTransport(dir, current(written)).reason).toContain("inventory");

    writeFileSync(join(dir, "artifact.json"), "alpha\n");
    const fresh = publish(dir, source());
    renameSync(join(dir, "artifact.json"), join(dir, "renamed.json"));
    expect(validateCorpusCacheTransport(dir, current(fresh)).reason).toContain("inventory");

    const forged = { ...fresh, payload: { ...fresh.payload, bytes: fresh.payload.bytes - 1 } };
    writeFileSync(join(dir, "transport-provenance.json"), `${JSON.stringify(forged)}\n`);
    expect(validateCorpusCacheTransport(dir, current(forged)).reason).toMatch(/class census|inventory/);
  });

  it("refuses oversize, symlink, special-file, and pnpm path-bound payloads", () => {
    const oversized = temporary("cache-transport-oversized");
    writeFileSync(join(oversized, "sparse"), "");
    truncateSync(join(oversized, "sparse"), CORPUS_CACHE_MAX_PAYLOAD_BYTES + 1);
    expect(() => publish(oversized, source())).toThrow(`${CORPUS_CACHE_MAX_PAYLOAD_BYTES}-byte ceiling`);

    const linked = temporary("cache-transport-linked");
    writeFileSync(join(linked, "content"), "portable\n");
    symlinkSync(join(linked, "content"), join(linked, "link"));
    expect(() => publish(linked, source())).toThrow("path-bound link");

    const special = temporary("cache-transport-special");
    execFileSync("mkfifo", [join(special, "pipe")]);
    expect(() => publish(special, source())).toThrow("special file");

    const pnpm = temporary("cache-transport-pnpm");
    mkdirSync(join(pnpm, "dependency-preparation", "stores", "linux-x64", "pnpm", "v10", "projects"), { recursive: true });
    writeFileSync(join(pnpm, "dependency-preparation", "stores", "linux-x64", "pnpm", "v10", "projects", "root"), "/tmp/checkout\n");
    expect(() => publish(pnpm, source())).toThrow("path-bound pnpm data");
  });

  it("rejects legacy schema/key, corrupt provenance, and a changed scope claim", () => {
    const dir = temporary("cache-transport-corrupt");
    writeFileSync(join(dir, "transport-provenance.json"), JSON.stringify({ ...source(), schema: 4, key: source().key.replace("-v7-", "-v6-") }));
    expect(validateCorpusCacheTransport(dir, current(source())).reason).toContain("unsupported transport provenance schema");
    writeFileSync(join(dir, "transport-provenance.json"), "{not-json");
    expect(validateCorpusCacheTransport(dir, current(source())).reason).toContain("invalid transport provenance");

    const changed = source();
    changed.scope.population[0]!.commit = "e".repeat(40);
    writeFileSync(join(dir, "transport-provenance.json"), `${JSON.stringify(changed)}\n`);
    expect(validateCorpusCacheTransport(dir, current(source())).reason).toContain("scope digest disagrees");
  });

  it("treats a miss as recomputable and clears only the rejected namespace", () => {
    const parent = temporary("cache-transport-local-reject");
    const shard1 = join(parent, "shard1");
    const shard2 = join(parent, "shard2");
    mkdirSync(shard1);
    mkdirSync(shard2);
    writeFileSync(join(shard1, "untrusted"), "bad\n");
    writeFileSync(join(shard2, "trusted"), "good\n");
    expect(validateCorpusCacheTransport(shard1, current(source(), { matchedKey: "" }))).toMatchObject({ accepted: true, reason: expect.stringContaining("miss") });
    rejectCorpusCacheTransport(shard1);
    expect(existsSync(join(shard1, "untrusted"))).toBe(false);
    expect(existsSync(join(shard2, "trusted"))).toBe(true);
  });

  it("fails key construction on invalid identity fields", () => {
    const valid = source();
    expect(() => corpusCacheTransportKey({ family: "main", platform: "Linux", namespace: "1", scopeSha256: "bad", runId: "1", runAttempt: "1", headSha: valid.headSha })).toThrow("scopeSha256");
    expect(() => corpusCacheTransportKey({ family: "main", platform: "Linux", namespace: "1", scopeSha256: valid.scopeSha256, runId: "1", runAttempt: "1", headSha: "forged" })).toThrow("headSha");
  });
});
