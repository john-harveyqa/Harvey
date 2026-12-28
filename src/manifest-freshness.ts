// GitLab #3877. A reader list is only as current as the manifest it comes from: GitLab's copy went
// unpublished for two weeks and the reader-report check still exited 0 on it. So main's manifest must be
// at least as new as main's latest completed push run, read from GitHub and never from a checkout.

/** Runs one page of the run list looks back over for one that ran to a result. */
const RUNS = 100;

/** Undefined when `commit` is new enough, otherwise why it is refused or could not be judged. */
export async function manifestStaleness(env: NodeJS.ProcessEnv, commit: string): Promise<string | undefined> {
  const repository = env.HARVEY_GITHUB_REPOSITORY;
  const token = env.GH_TOKEN || env.GITHUB_TOKEN;
  if (!repository || !/^[\w.-]+\/[\w.-]+$/.test(repository) || !token) {
    return `the age of the manifest at ${commit} cannot be judged: set HARVEY_GITHUB_REPOSITORY=owner/name and GH_TOKEN, so main's latest push run is read from GitHub`;
  }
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
    const latest = listed.find((run) => run.conclusion !== "cancelled" && run.conclusion !== "skipped");
    if (!latest || typeof latest.head_sha !== "string" || !/^[0-9a-f]{40}$/.test(latest.head_sha)) throw new Error(`none of the newest ${listed.length} completed push runs of ${branch} ran to a result`);
    const since = await get<Compare>(`${repo}/compare/${latest.head_sha}...${commit}?per_page=1`);
    if ((since.status === "identical" || since.status === "ahead") && since.behind_by === 0) return undefined;
    const behind = await get<Compare>(`${repo}/compare/${commit}...${encodeURIComponent(branch)}?per_page=1`);
    return `the manifest was traced at ${commit}, committed ${String(behind.base_commit?.commit?.committer?.date)}, ${String(behind.ahead_by)} commit(s) behind ${branch}; it is older than ${branch}'s latest completed push run ${String(latest.id)} (${String(latest.conclusion)}) at ${latest.head_sha}, so it can miss test files and imports added since. Run again once a push run of ${branch} has published its manifest; if that run failed, ${branch} has to pass first`;
  } catch (error) {
    return `the age of the manifest at ${commit} cannot be judged: ${error instanceof Error ? error.message : String(error)}`;
  }
}
