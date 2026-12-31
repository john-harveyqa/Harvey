export interface HeavyExcludedSample { file: string; seconds: number; jobId: number }

/** Why a file run that was not a pass is not a timing sample; `unknown` carries the reason in `detail`. */
export interface HeavyFailureCause {
  kind: "child-process-timeout" | "test-timeout" | "test-failure" | "unknown";
  detail: string;
  failedTests: number;
}

/** A job that ended at the job limit and left no per-file timings. */
export interface HeavyKilledJob {
  jobId: number;
  pipelineId: number;
  ref: string;
  shard: number;
  startedAt: string;
  durationSeconds: number;
  failureReason: string;
  timings: string;
}

/** A failed job that is neither a job-limit kill nor the job of a recorded failed file run (GitLab#2649). */
export interface HeavyOtherFailedJob {
  jobId: number;
  pipelineId: number;
  ref: string;
  failureReason: string;
  timings: string;
}

export interface HeavyWorkload {
  id: string;
  testFile: string;
  weightSeconds: number;
  paths: string[];
}

export interface HeavyRegistry {
  version: 1;
  globalPaths: string[];
  workloads: HeavyWorkload[];
  gates: { id: string; weightSeconds: number }[];
  weightProvenance: {
    version: 1;
    kind: "hosted-observation";
    head: string;
    capturedAt: string;
    event: string;
    selectedPopulation: string;
    planDigest: string;
    run: string;
    method: string;
    jobs: { id: number; shard: number; wallSeconds: number; suiteSeconds: number; overheadSeconds?: number; source?: string; note?: string }[];
    workloadEvidence?: {
      pipelines: number[];
      head: string;
      capturedAt: string;
      event: string;
      method: string;
      excludedSamples?: {
        outliers: HeavyExcludedSample[];
        failedRuns: (HeavyExcludedSample & { cause: HeavyFailureCause })[];
        unsplitInventory: HeavyExcludedSample[];
      };
      killedJobs?: HeavyKilledJob[];
      otherFailedJobs?: HeavyOtherFailedJob[];
      population?: { jobs: number; withTimings: number; killedAtJobLimit: number; failedFileRuns: number };
    };
    workloads: { id: string; observedSeconds: number; jobId: number }[];
    gates: { id: string; observedSeconds: number; jobId: number }[];
  };
}

export interface HeavySelection {
  mode: "full" | "scoped" | "skipped";
  selected: string[];
  changedPaths: string[];
  reasons: string[];
  unmatched: string[];
}

export interface HeavyMatrix {
  include: { shard: number; total: number; files: string[]; workloadIds: string[]; gates: string[]; estimatedSeconds: number }[];
}

export interface HeavyPlan extends HeavySelection {
  matrix: HeavyMatrix;
  digest: string;
}

export function loadHeavyRegistry(path?: string): HeavyRegistry;
export function selectHeavyWorkloads(
  registry: HeavyRegistry,
  changedPaths: string[],
  options?: { forceFull?: boolean; reason?: string },
): HeavySelection;
export function shardSelectedWorkloads(registry: HeavyRegistry, selectedIds: string[], maxShards?: number): HeavyMatrix;
export function buildHeavyPlan(
  registry: HeavyRegistry,
  changedPaths: string[],
  options?: { forceFull?: boolean; reason?: string; maxShards?: number },
): HeavyPlan;
export function weightEvidenceStatus(
  registry: HeavyRegistry,
  head: string,
  options?: { dirty?: boolean },
): { status: "current" | "stale"; evidenceHead: string; reason: string };
