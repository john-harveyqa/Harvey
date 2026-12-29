// GitLab #3877. A reader list is only as current as the manifest it comes from: GitLab's copy went
// unpublished for two weeks and the reader-report check still exited 0 on it. So the manifest must be
// at least as new as main's newest push run that published one, read from GitHub and never from a checkout.
// A run that failed without publishing does not count against it (441-R1-1: the change that repairs main
// has to pass this check while main is red), and is reported so its untraced test files are accounted for.

/** Runs one page of the run list looks back over. */
const RUNS = 100;
const ARTIFACT = "test-deps-manifest.json.gz";
/** Conclusions under which a run with no manifest artifact is a red main rather than a fault to refuse on. */
const FAILED = new Set(["failure", "timed_out", "startup_failure"]);

/** Main's push runs newer than the manifest, every one of which failed without publishing. */
export interface RedMain {
  branch: string;
  /** Commits the manifest is behind the branch's tip. */
  behind: number;
  /** Newest first. */
  runs: Array<{ id: number; commit: string; conclusion: string }>;
}

/** `unjudged`: the refusal says the age could not be read, not that a newer manifest exists. */
export type Freshness = { refusal: string; unjudged?: true; newer?: NewerPublication } | { red: RedMain | null };

/** The push run that makes a manifest old: its commit, and how many commits the manifest's is behind it. */
interface NewerPublication {
  run: number;
  commit: string;
  behind: unknown;
}

/**
 * GitLab#3881: fetch quotes a header value it rejects in its error, so a credential like this never reaches a
 * header. Every authorization header built from the environment for a manifest read goes through here first.
 * Only printable ASCII passes (GitLab#2736).
 */
export function credentialRefusal(name: string, value: string): string | null {
  return /[^\x21-\x7e]/.test(value) ? `${name} holds whitespace or a control character, or another character outside printable ASCII; set it to the token alone` : null;
}

/** What a red main means for a manifest answered from anyway (GitLab#3880). */
export function redMainNotice(commit: string, red: RedMain): string {
  const runs = red.runs.map((run) => `${run.id} (${run.conclusion} at ${run.commit.slice(0, 12)})`).join(", ");
  return `MAIN IS RED: push run(s) ${runs} of ${red.branch} failed without publishing; the manifest at ${commit} is ${red.behind} commit(s) behind ${red.branch}, so test files and imports added since are not in it`;
}

export async function manifestFreshness(env: NodeJS.ProcessEnv, commit: string): Promise<Freshness> {
  const unjudged = (why: string): Freshness => ({ refusal: `the age of the manifest at ${commit} cannot be judged: ${why}`, unjudged: true });
  const repository = env.HARVEY_GITHUB_REPOSITORY;
  const token = env.GH_TOKEN || env.GITHUB_TOKEN;
  if (!repository || !/^[\w.-]+\/[\w.-]+$/.test(repository) || !token) return unjudged("set HARVEY_GITHUB_REPOSITORY=owner/name and GH_TOKEN, so main's push runs are read from GitHub");
  const malformed = credentialRefusal(env.GH_TOKEN ? "GH_TOKEN" : "GITHUB_TOKEN", token);
  if (malformed) return unjudged(malformed);
  const repo = `${(env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "")}/repos/${repository}`;
  const headers = { Accept: "application/vnd.github+json", Authorization: `Bearer ${token}`, "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "harvey-reader-report" };
  const get = async <T>(url: string): Promise<T> => {
    const response = await fetch(url, { headers });
    if (!response.ok) throw new Error(`GET ${url} returned HTTP ${response.status}`);
    return (await response.json()) as T;
  };
  type Compare = { status?: unknown; behind_by?: unknown; ahead_by?: unknown; base_commit?: { commit?: { committer?: { date?: unknown } } } };
  try {
    const branch = (await get<{ default_branch?: unknown }>(repo)).default_branch;
    if (typeof branch !== "string") throw new Error(`GET ${repo} names no default branch`);
    const url = `${repo}/actions/workflows/ci.yml/runs?branch=${encodeURIComponent(branch)}&event=push&status=completed&per_page=${RUNS}`;
    const listed = (await get<{ workflow_runs?: Array<{ id?: unknown; head_sha?: unknown; conclusion?: unknown }> }>(url)).workflow_runs ?? [];
    // A run superseded while queued is `completed` with `cancelled` and published nothing.
    const ran = listed.filter((run) => run.conclusion !== "cancelled" && run.conclusion !== "skipped");
    const behindTip = (): Promise<Compare> => get<Compare>(`${repo}/compare/${commit}...${encodeURIComponent(branch)}?per_page=1`);
    const failed: RedMain["runs"] = [];
    for (const run of ran) {
      if (typeof run.id !== "number" || typeof run.head_sha !== "string" || !/^[0-9a-f]{40}$/.test(run.head_sha)) throw new Error(`GET ${url} lists a run with no id and commit`);
      const since = await get<Compare>(`${repo}/compare/${run.head_sha}...${commit}?per_page=1`);
      if ((since.status === "identical" || since.status === "ahead") && since.behind_by === 0) {
        if (failed.length === 0) return { red: null };
        const behind = (await behindTip()).ahead_by;
        if (typeof behind !== "number") throw new Error(`GitHub gives no distance from ${commit} to ${branch}`);
        return { red: { branch, behind, runs: failed } };
      }
      // Whether this run published is read from its own artifact list (an expired artifact stays listed), not from
      // its conclusion: a run can fail in a later job after the upload.
      const uploaded = (await get<{ artifacts?: unknown }>(`${repo}/actions/runs/${run.id}/artifacts?name=${ARTIFACT}`)).artifacts;
      if (!Array.isArray(uploaded)) throw new Error(`GitHub lists no artifacts for run ${run.id}`);
      if (uploaded.length > 0 || !FAILED.has(String(run.conclusion))) {
        const behind = await behindTip();
        return { newer: { run: run.id, commit: run.head_sha, behind: since.behind_by }, refusal: `the manifest was traced at ${commit}, committed ${String(behind.base_commit?.commit?.committer?.date)}, ${String(behind.ahead_by)} commit(s) behind ${branch}; push run ${run.id} (${String(run.conclusion)}) at ${run.head_sha} is newer and ${uploaded.length > 0 ? "published a manifest" : "did not fail, so it should have published one"}, so this one can miss test files and imports added since. Run again with main's published manifest` };
      }
      failed.push({ id: run.id, commit: run.head_sha, conclusion: String(run.conclusion) });
    }
    throw new Error(`none of the newest ${ran.length} push runs of ${branch} that ran to a result is at a commit the manifest holds`);
  } catch (error) {
    return unjudged(error instanceof Error ? error.message : String(error));
  }
}
