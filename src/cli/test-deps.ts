import "./sync-stdio.js";
// Light-suite dependency manifest and test selection (GitLab #1603, #1688).
//
//   test-deps [--full]          trace the stale rows (or all) and write .harvey-verify/test-deps-manifest.json
//   test-deps --check           recompute every receipt from the tree and report any difference
//   test-deps fetch             download main's latest published manifest (GitHub artifact or GitLab package registry)
//   test-deps publish           publish .harvey-verify/test-deps-manifest.json: upload it to the GitLab package
//                               registry, or on GitHub stage it gzipped beside itself for the workflow to upload
//   test-deps select [--base R] print the selection the run would make, without running anything
//   test-deps readers <path>    list the light-suite files whose measured inputs include <path> (GitLab #2375);
//                               <path> is read against the working directory and must be in the manifest
//                               or known to git (tracked, or untracked and unignored), else exit 1
//   test-deps run    [--base R] print the selection, then run exactly those files (or the full suite)
//   test-deps plan --shards N [--base R]
//                               make the selection `run` would make and split its files over N shards, longest first
//                               by the time main measured; writes .harvey-verify/shards/plan.json (GitLab #3778)
//   test-deps shard <n>         run shard n of that plan and leave shard-<n>.json beside it: the files it ran and, on a
//                               run that publishes, their traced rows
//   test-deps merge             print the selection, hold the shards' records against the plan (every selected file ran
//                               in exactly one shard) and the jobs in VERIFY_NEEDS to success, then, on a run that
//                               publishes, assemble and publish the manifest from the shards' rows
//   test-deps diff-base         print the commit a CI job diffs against (a pull request's base, or a gh-ci
//                               push's merge base with origin/main); exit 1 naming why when none resolves
//
// The manifest is never committed. A run whose selection is FULL on main or a schedule (or with
// HARVEY_TEST_DEPS_TRACE=1) traces the suite while running it, writes the manifest (the CI job also
// uploads it as an artifact for review) and publishes it, gzipped, to the project's generic package
// registry as test-deps-manifest/<version>/test-deps-manifest.json.gz. A selecting run in CI always
// fetches it from there by job token (CI_JOB_TOKEN) and never selects from a copy already on disk
// (GitLab #2676); a local run with no manifest on disk fetches it by private token (GITLAB_TOKEN), and
// one with a manifest on disk prints where it came from and how old it is, from the record a fetch or
// a trace writes beside it. A fetched manifest
// is used only when GitLab records its exact bytes as published by a pipeline on the default branch
// at the commit the manifest names, and lists that commit on the default branch (GitLab #2647).
//
// GitLab#3880: outside GitHub Actions a manifest is also judged against main's newest published one
// (src/manifest-freshness.ts). `fetch` and `readers` refuse an older one. `select` and `run` keep a copy on
// disk that HEAD descends from and say how far behind it is; one HEAD does not descend from is fetched over.
// A copy on disk whose age was not read (no GitHub credential) is used and said to be unjudged; a fetched
// one in that state is refused. While main's newer runs failed without publishing, the last published
// manifest is used and the output says main is red. Where the artifact download is refused, the copy the run
// printed in its job log is read (src/manifest-log.ts). GitLab#3881: a credential holding anything but printable
// ASCII is refused by name before any header is built.
//
// On GitHub (GitLab #2722) a push or manual run of the default branch stages the gzipped manifest and the
// workflow uploads it as artifact test-deps-manifest.json.gz of that run (.github/workflows/ci.yml): the
// job's commands run as an unprivileged user with the runner's command files cleared, so the upload is the
// workflow's step, and a missing file fails it. A selecting GitHub run fetches with the run's read-only
// GITHUB_TOKEN (actions: read; a fork's pull request gets the same read-only token) and uses the bytes only
// when GitHub's digest of the artifact is their SHA-256 and GitHub records the run that uploaded it as a
// push or manual run of ci.yml in this repository on the default branch, at the commit the manifest names,
// and that commit on the default branch. Locally, HARVEY_GITHUB_REPOSITORY with GH_TOKEN selects GitHub
// first, then GitLab while HARVEY_GITLAB_PROJECT_ID is set; `pnpm test-deps:fetch` sets all four from gh
// and glab. GitLab's registry, not a
// job artifact, because artifact download by job token is a Premium feature (MEASURED 2026-10-31:
// HTTP 401 from a merge-request pipeline on the by-ref raw endpoint; GitLab docs list `job_token`
// there as Premium and Ultimate only) and the project drops to Free on 2026-11-10, while the
// generic package registry documents JOB-TOKEN for publish and download on Free. Whatever fails to
// fetch, parse, or explain itself is FULL.
//
// Selection diffs against the manifest's own commit: the tree the receipts describe, so the diff is
// exactly what this tree differs in from the trace, main's later merges included (GitLab #3224). HEAD
// descends from that commit, or (GitLab #3824) the commit is on main's first-parent history ahead of what
// HEAD holds of main, the manifest was fetched and verified in this run, and no toolchain or CI path differs
// between the two; else FULL. The change's own paths are the diff against the base: `--base`,
// else HARVEY_TEST_SELECTION_BASE, else the merge-request diff base on a merge-request pipeline, else
// on GitHub the pull request's base from the event payload, or for a run of another branch its
// merge base with the default branch.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import {
  assembleManifest, checkManifest, classifyTrace, formatMainOnly, formatSelection, githubManifestCandidate, isPullRequestRun, mainOnlyLeftOut, MANIFEST_PATH, manifestJson, parseManifest, parseNameStatus,
  publishFreshRows, PUBLISHED_VERSION, publishReason, publishVersion, selectionBase, selectTests, testReaders, trustedGithubPublication, trustedPublication, tracedRows, unexplainedStaleness,
  type ChangedPath, type GithubArtifactRecord, type GithubRunRecord, type Manifest, type PackageFileRecord, type TestRow, type TraceRecord,
} from "../test-deps.js";
import { expectedSeconds, partition, shardProblems, unmetNeeds, type FileResult, type ShardPlan, type ShardRecord } from "../test-shards.js";
import { runInOwnGroup } from "../grouped-spawn.js";
import { ciDiffBase, githubRun, VERIFY_ARTIFACT_DIR } from "../verify-artifacts.js";
import { isCliEntryPoint } from "../cli-entry-point.js";
import { credentialRefusal, manifestFreshness, redMainNotice } from "../manifest-freshness.js";
import { withJobLogFallback } from "../manifest-log.js";
import { alwaysFullReason, DECLARED_NON_INPUT_MARKERS, MAIN_ONLY_TESTS, packageJsonSuiteChange } from "../test-selection-policy.js";

const GENERATOR = "tools/harvey-tsx src/cli/test-deps.ts";
const TRACE_CONFIG = "tools/test-deps.vitest.config.ts";
/** Exit status of a process ended by SIGKILL (128 + 9), the signal the kernel's out-of-memory killer sends. */
const SIGKILL_STATUS = 137;
/** The base config's reporter that names a worker death; the --reporter flags in traceRun replace the config's own list, so it is named again here. */
const INFRASTRUCTURE_REPORTER = fileURLToPath(new URL("../../vitest.infrastructure-errors.ts", import.meta.url));
/**
 * GitLab #2145: the retry after a memory kill runs the suite on one vitest worker. The owned runner's job
 * container holds 3 GiB and a job-container kill of 2026-11-25 (schedule:coverage-light) found the vitest main
 * process and its two workers at about 0.94, 0.95 and 1.04 GiB of anonymous memory when the container's own limit
 * was reached, so dropping a worker is the cut that moves the peak by about a gigabyte.
 */
const SINGLE_WORKER = ["--poolOptions.forks.maxForks=1"] as const;
/** Generic package the published manifest lives in; the version names the publishing ref (HARVEY_TEST_DEPS_PACKAGE_VERSION overrides, for probes; `publishVersion` keeps `main` to the default branch). */
const PACKAGE_NAME = "test-deps-manifest";
const PACKAGE_FILE = "test-deps-manifest.json.gz";

function git(root: string, args: string[]): string {
  return execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
}

/** The artifact directory is ignored here and skipped regardless: a tree without the ignore rule must not count this CLI's own output. */
const isArtifact = (path: string): boolean => path.startsWith(`${VERIFY_ARTIFACT_DIR}/`);

/** Tracked plus unignored paths: the same universe the environment census reads in check mode. */
function gitUniverse(root: string): Set<string> {
  return new Set(git(root, ["ls-files", "--cached", "--others", "--exclude-standard", "-z"]).split("\0").filter((path) => path && !isArtifact(path)));
}

function head(root: string): string {
  return git(root, ["rev-parse", "--verify", "HEAD^{commit}"]).trim();
}

/** The merge base of HEAD and `ref`, or null when it does not resolve. */
function mergeBaseWith(root: string, ref: string): string | null {
  try {
    return git(root, ["merge-base", "--end-of-options", ref, "HEAD"]).trim() || null;
  } catch {
    return null;
  }
}

/** GitLab #2722: on GitHub the run's token reaches this process for the manifest fetch alone; the test processes it starts do not get it. */
function testEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  if (env.GITHUB_ACTIONS === "true") {
    delete env.GITHUB_TOKEN;
    delete env.GH_TOKEN;
  }
  return env;
}

function isAncestor(root: string, commit: string): boolean {
  try {
    git(root, ["merge-base", "--is-ancestor", commit, "HEAD"]);
    return true;
  } catch {
    return false;
  }
}

/**
 * GitLab #3824: the newest commit HEAD shares with a manifest traced at a main commit HEAD does not hold, or why that
 * manifest may not select. `mainRef` is the default branch as this checkout has it. Two trees that agree on a test's
 * recorded inputs give it the same result whichever of them is older, so what is asked here is only that the trace was
 * main's: a commit of `mainRef`'s own line, not one a merge brought in.
 */
function sharedWithMain(root: string, commit: string, mainRef: string): { shared: string } | { reason: string } {
  try {
    if (!git(root, ["rev-list", "--first-parent", "--end-of-options", mainRef, "^HEAD"]).split("\n").includes(commit)) return { reason: `it is not on the first-parent history of ${mainRef} in this checkout` };
  } catch {
    return { reason: `this checkout has no readable ${mainRef}` };
  }
  const shared = mergeBaseWith(root, commit);
  return shared ? { shared } : { reason: "the two share no commit" };
}

const PACKAGE_JSON = "package.json";

/** What the package.json edits between each of `commits` and the working tree change of the suite's toolchain, or null for nothing (GitLab #3824). */
function packageJsonChange(root: string, commits: readonly string[]): string | null {
  try {
    if (!lstatSync(join(root, PACKAGE_JSON)).isFile()) return "it is not a regular file, so what it reads as can change without it";
    const now = readFileSync(join(root, PACKAGE_JSON), "utf8");
    for (const commit of commits) {
      const change = packageJsonSuiteChange(git(root, ["show", "--end-of-options", `${commit}:${PACKAGE_JSON}`]), now);
      if (change !== null) return change;
    }
    return null;
  } catch {
    return "it was not read on both sides";
  }
}

function vitestBin(root: string): string {
  return join(root, "node_modules", ".bin", "vitest");
}

/** What the ordinary light config collects today, from vitest itself rather than a restated glob. */
function lightSuite(root: string): string[] {
  const env = { ...process.env };
  delete env.HARVEY_HEAVY_CLI_TESTS;
  const out = execFileSync(vitestBin(root), ["list", "--filesOnly"], { cwd: root, encoding: "utf8", env, maxBuffer: 64 * 1024 * 1024 });
  return out.split("\n").map((line) => line.trim()).filter((line) => line.endsWith(".test.ts")).sort();
}

function readManifest(path: string): Manifest | null {
  if (!existsSync(path)) return null;
  return parseManifest(readFileSync(path, "utf8"));
}

/** Missing, unparseable or older-version manifests all read as "none", with the reason. */
function readManifestOrReason(path: string): { manifest: Manifest; text: string } | { reason: string } {
  try {
    if (!existsSync(path)) return { reason: `${path} is missing` };
    const text = readFileSync(path, "utf8");
    return { manifest: parseManifest(text), text };
  } catch (error) {
    return { reason: `${path} is unreadable: ${error instanceof Error ? error.message : String(error)}` };
  }
}

// GitLab #2676: a fetch or a trace records, beside the manifest it wrote, the SHA-256 of the bytes and where they came
// from, so a local run that selects from a manifest already on disk can say where it came from and how old it is.
const provenancePath = (manifestPath: string): string => `${manifestPath}.provenance.json`;
const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

function recordProvenance(manifestPath: string, text: string, source: string): void {
  writeFileSync(provenancePath(manifestPath), `${JSON.stringify({ sha256: sha256(text), recordedAt: new Date().toISOString(), source }, null, 2)}\n`);
}

/** The line a local run prints before it selects from a manifest it did not fetch and verify itself. */
function provenanceLine(manifestPath: string, text: string): string {
  const age = (at: number): string => `${((Date.now() - at) / 3_600_000).toFixed(1)} h ago`;
  let record: { sha256?: unknown; recordedAt?: unknown; source?: unknown } = {};
  try {
    record = JSON.parse(readFileSync(provenancePath(manifestPath), "utf8")) as typeof record;
  } catch { /* no record: the bytes' origin is unknown, said below */ }
  const head = `test selection: ${manifestPath} was already on disk and is not re-verified in this run`;
  if (record.sha256 === sha256(text) && typeof record.recordedAt === "string" && typeof record.source === "string") return `${head}: ${record.source}, recorded ${record.recordedAt} (${age(Date.parse(record.recordedAt))})`;
  const modified = lstatSync(manifestPath).mtime;
  return `${head}: no fetch or trace record matches its bytes (written by hand, by an older Harvey, or edited since), so where it came from is unknown; last modified ${modified.toISOString()} (${age(modified.getTime())})`;
}

function isSuiteTestIn(suite: readonly string[]): (path: string) => boolean {
  const set = new Set(suite);
  return (path) => set.has(path);
}

/**
 * The published manifest's registry URL and credential, from the pipeline's own variables or a
 * private token. The same name/version/file is published on every main run (duplicates are allowed
 * by default, and a download returns the most recently published file: MEASURED 2026-10-31,
 * `~/.cache/claude-raw-logs/Harvey/2026-10-31-sweep-1688-registry-probe-local.log`), so a selecting
 * run always reads main's latest and lets the receipts decide whether that tree is close enough.
 */
interface RegistrySource { kind: "gitlab"; url: string; project: string; version: string; headers: Record<string, string> }

function registrySource(env: NodeJS.ProcessEnv): RegistrySource | { reason: string } {
  const api = env.CI_API_V4_URL ?? "https://gitlab.com/api/v4";
  const projectId = env.CI_PROJECT_ID ?? env.HARVEY_GITLAB_PROJECT_ID;
  if (!projectId) return { reason: "no project id (CI_PROJECT_ID or HARVEY_GITLAB_PROJECT_ID)" };
  const project = `${api}/projects/${encodeURIComponent(projectId)}`;
  const version = env.HARVEY_TEST_DEPS_PACKAGE_VERSION ?? PUBLISHED_VERSION;
  const url = `${project}/packages/generic/${PACKAGE_NAME}/${encodeURIComponent(version)}/${PACKAGE_FILE}`;
  const name = env.CI_JOB_TOKEN ? "CI_JOB_TOKEN" : "GITLAB_TOKEN";
  const malformed = credentialRefusal(name, env[name] ?? "");
  if (malformed) return { reason: malformed };
  if (env.CI_JOB_TOKEN) return { kind: "gitlab", url, project, version, headers: { "JOB-TOKEN": env.CI_JOB_TOKEN } };
  // Bearer, not PRIVATE-TOKEN: glab's login stores an OAuth token, which GitLab accepts only as Bearer (`pnpm test-deps:fetch`).
  if (env.GITLAB_TOKEN) return { kind: "gitlab", url, project, version, headers: { Authorization: `Bearer ${env.GITLAB_TOKEN}` } };
  return { reason: "no credential (CI_JOB_TOKEN or GITLAB_TOKEN); locally run `pnpm test-deps:fetch`" };
}

/** The artifact name a GitHub main run uploads the gzipped manifest under (ci.yml uploads the staged file unarchived, so its name is the file's). */
const GITHUB_ARTIFACT = PACKAGE_FILE;

interface GithubSource { kind: "github"; api: string; repository: string; headers: Record<string, string> }

/**
 * GitLab #2722: GitHub's API and credential. In GitHub Actions the repository is the run's own and the
 * token is the run's GITHUB_TOKEN, which ci.yml passes to the verify step with `actions: read`; locally
 * HARVEY_GITHUB_REPOSITORY names it and GH_TOKEN (gh's token, `pnpm test-deps:fetch`) authenticates. An
 * artifact download needs a token even from a public repository (MEASURED 2026-12-09: HTTP 401 without
 * one, 200 with one, on a public repository's artifact).
 */
function githubSource(env: NodeJS.ProcessEnv): GithubSource | { reason: string } {
  const actions = env.GITHUB_ACTIONS === "true";
  const repository = actions ? env.GITHUB_REPOSITORY : env.HARVEY_GITHUB_REPOSITORY;
  if (!repository || !/^[\w.-]+\/[\w.-]+$/.test(repository)) return { reason: `no GitHub repository (${actions ? "GITHUB_REPOSITORY" : "HARVEY_GITHUB_REPOSITORY"} names none of the form owner/name)` };
  const token = actions ? env.GITHUB_TOKEN : env.GH_TOKEN || env.GITHUB_TOKEN;
  if (!token) return { reason: actions ? "no GITHUB_TOKEN: ci.yml passes the run's read-only token (actions: read) to the verify step, and GitHub serves no artifact download without one" : "no GitHub credential (GH_TOKEN or GITHUB_TOKEN); locally run `pnpm test-deps:fetch`" };
  const malformed = credentialRefusal(actions || !env.GH_TOKEN ? "GITHUB_TOKEN" : "GH_TOKEN", token);
  if (malformed) return { reason: malformed };
  const api = (env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "");
  return { kind: "github", api, repository, headers: { Accept: "application/vnd.github+json", Authorization: `Bearer ${token}`, "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "harvey-test-deps" } };
}

type ManifestSource = RegistrySource | GithubSource;

/**
 * Where this run fetches main's manifest from. A CI run reads only its own host's: GitHub Actions the
 * GitHub artifact, any other run with a job token the GitLab registry. A developer machine reads GitHub
 * first when HARVEY_GITHUB_REPOSITORY names it, then GitLab when a project id is set, so the GitLab
 * manifest stays usable until GitHub's main publishes one (GitLab #2722).
 */
function manifestSources(env: NodeJS.ProcessEnv): { sources: ManifestSource[]; unusable: string[] } | { reason: string } {
  if (env.GITHUB_ACTIONS === "true") {
    const github = githubSource(env);
    return "reason" in github ? github : { sources: [github], unusable: [] };
  }
  const gitlab = registrySource(env);
  if (!env.HARVEY_GITHUB_REPOSITORY || env.CI_JOB_TOKEN) return "reason" in gitlab ? gitlab : { sources: [gitlab], unusable: [] };
  const github = githubSource(env);
  const sources: ManifestSource[] = [];
  const unusable: string[] = [];
  if ("reason" in github) unusable.push(`GitHub: ${github.reason}`);
  else sources.push(github);
  if (!("reason" in gitlab)) sources.push(gitlab);
  else if (env.CI_PROJECT_ID ?? env.HARVEY_GITLAB_PROJECT_ID) unusable.push(`GitLab: ${gitlab.reason}`);
  return sources.length > 0 ? { sources, unusable } : { reason: unusable.join("; ") };
}

/** Pages a provenance list may span before the run gives up and is FULL: 500 entries, far above the package's file count. */
const MAX_PAGES = 5;

/** Every entry of a paginated GitLab list, following X-Next-Page, or the reason it was not read in full. */
async function listAll(url: string, headers: Record<string, string>): Promise<{ items: unknown[] } | { reason: string }> {
  const items: unknown[] = [];
  let page = "1";
  for (let read = 0; read < MAX_PAGES; read++) {
    const pageUrl = `${url}${url.includes("?") ? "&" : "?"}per_page=100&page=${page}`;
    let response: Response;
    try {
      response = await fetch(pageUrl, { headers });
    } catch (error) {
      return { reason: `GET ${pageUrl} failed: ${error instanceof Error ? error.message : String(error)}` };
    }
    if (!response.ok) return { reason: `GET ${pageUrl} returned HTTP ${response.status}` };
    const body: unknown = await response.json().catch(() => null);
    if (!Array.isArray(body)) return { reason: `GET ${pageUrl} did not return a JSON list` };
    items.push(...body);
    const next = response.headers.get("x-next-page");
    if (!next) return { items };
    page = next;
  }
  return { reason: `GET ${url} has more than ${MAX_PAGES} pages` };
}

/**
 * GitLab #2647: the pipeline that published the downloaded bytes, when it is a pipeline on the
 * default branch at the manifest's own commit and GitLab places that commit on the default branch.
 * Everything else, including a list this run was not allowed to read, is a reason and the run is FULL.
 */
async function publicationProvenance(source: RegistrySource, body: Buffer, commit: string): Promise<{ pipeline: number } | { reason: string }> {
  const defaultBranch = process.env.CI_DEFAULT_BRANCH ?? PUBLISHED_VERSION;
  const packages = await listAll(`${source.project}/packages?package_type=generic&package_name=${PACKAGE_NAME}&package_version=${encodeURIComponent(source.version)}`, source.headers);
  if ("reason" in packages) return packages;
  // package_name is a fuzzy filter on GitLab's side, so the exact name and version are matched here.
  const ids = packages.items.filter((p): p is { id: number } => {
    const record = p as { id?: unknown; name?: unknown; version?: unknown };
    return record.name === PACKAGE_NAME && record.version === source.version && typeof record.id === "number";
  }).map((p) => p.id);
  if (ids.length !== 1) return { reason: `${ids.length} packages named ${PACKAGE_NAME}/${source.version}; expected exactly one` };
  const files = await listAll(`${source.project}/packages/${ids[0]!}/package_files?order_by=created_at&sort=desc`, source.headers);
  if ("reason" in files) return files;
  const bodySha = createHash("sha256").update(body).digest("hex");
  const trusted = trustedPublication(files.items as PackageFileRecord[], PACKAGE_FILE, bodySha, commit, defaultBranch);
  if ("reason" in trusted) return trusted;
  const refs = await listAll(`${source.project}/repository/commits/${encodeURIComponent(commit)}/refs?type=branch`, source.headers);
  if ("reason" in refs) return refs;
  if (!refs.items.some((ref) => (ref as { type?: unknown; name?: unknown }).type === "branch" && (ref as { name?: unknown }).name === defaultBranch)) {
    return { reason: `GitLab does not list ${commit}, published by pipeline ${trusted.pipeline}, on branch ${defaultBranch}` };
  }
  return trusted;
}

type Fetched = { manifest: Manifest; text: string; gzipped: number; origin: string };

/** GET `url` and the gunzipped, parsed manifest in its body, or the reason there is none. */
async function download(url: string, headers: Record<string, string>, get: typeof fetch = fetch): Promise<{ body: Buffer; text: string; manifest: Manifest } | { reason: string }> {
  let body: Buffer;
  try {
    const response = await get(url, { headers });
    if (!response.ok) return { reason: `GET ${url} returned HTTP ${response.status}` };
    // GitLab #2722 (521-R1-2): the body is read inside the try, so a connection that drops after a 2xx is a reason too.
    body = Buffer.from(await response.arrayBuffer());
  } catch (error) {
    return { reason: `GET ${url} failed: ${error instanceof Error ? error.message : String(error)}` };
  }
  try {
    const text = gunzipSync(body).toString("utf8");
    return { body, text, manifest: parseManifest(text) };
  } catch (error) {
    return { reason: `GET ${url} returned ${body.length} bytes that are not a gzipped manifest: ${error instanceof Error ? error.message : String(error)}` };
  }
}

async function fetchFromGitlab(source: RegistrySource): Promise<Fetched | { reason: string }> {
  const got = await download(source.url, source.headers);
  if ("reason" in got) return got;
  const provenance = await publicationProvenance(source, got.body, got.manifest.commit);
  if ("reason" in provenance) return { reason: `UNTRUSTED manifest from GET ${source.url}, not used: ${provenance.reason}` };
  return { ...got, gzipped: got.body.length, origin: `fetched from GET ${source.url}, published by pipeline ${provenance.pipeline} on ${process.env.CI_DEFAULT_BRANCH ?? PUBLISHED_VERSION} at ${got.manifest.commit}` };
}

/** One GitHub API read as JSON, or the reason it was not read. */
async function githubJson(url: string, headers: Record<string, string>): Promise<{ body: Record<string, unknown> } | { reason: string }> {
  let response: Response;
  try {
    response = await fetch(url, { headers });
  } catch (error) {
    return { reason: `GET ${url} failed: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (!response.ok) return { reason: `GET ${url} returned HTTP ${response.status}` };
  const body: unknown = await response.json().catch(() => null);
  return body && typeof body === "object" && !Array.isArray(body) ? { body: body as Record<string, unknown> } : { reason: `GET ${url} did not return a JSON object` };
}

/**
 * GitLab #2722: the artifact of the newest run of the default branch that uploaded one, downloaded, and trusted only on
 * GitHub's own records (trustedGithubPublication) and GitHub placing the manifest's commit on the default
 * branch. Every failure is a reason, and the run is FULL.
 */
async function fetchFromGithub(source: GithubSource): Promise<Fetched | { reason: string }> {
  const repo = `${source.api}/repos/${source.repository}`;
  const info = await githubJson(repo, source.headers);
  if ("reason" in info) return info;
  const repositoryId = info.body.id;
  const defaultBranch = info.body.default_branch;
  if (typeof repositoryId !== "number" || typeof defaultBranch !== "string") return { reason: `GET ${repo} names no repository id and default branch` };
  let artifact: GithubArtifactRecord | null = null;
  for (let page = 1; page <= MAX_PAGES && !artifact; page++) {
    const list = await githubJson(`${repo}/actions/artifacts?name=${encodeURIComponent(GITHUB_ARTIFACT)}&per_page=100&page=${page}`, source.headers);
    if ("reason" in list) return list;
    const artifacts = Array.isArray(list.body.artifacts) ? (list.body.artifacts as GithubArtifactRecord[]) : [];
    artifact = githubManifestCandidate(artifacts, GITHUB_ARTIFACT, repositoryId, defaultBranch);
    if (artifacts.length < 100) break;
  }
  if (!artifact) return { reason: `GitHub lists no unexpired ${GITHUB_ARTIFACT} artifact uploaded by a run of ${source.repository}'s ${defaultBranch} (within ${MAX_PAGES} pages of the newest)` };
  const url = artifact.archive_download_url as string;
  // The token goes only to this repository's artifact endpoint; GitHub redirects the download to storage that needs none.
  if (!url.startsWith(`${repo}/actions/artifacts/`)) return { reason: `artifact ${String(artifact.id)} names download URL ${url}, outside ${repo}/actions/artifacts/` };
  // GitLab#3880: a cloud session is refused the storage a download redirects to, so the run's job log is read instead.
  const got = await download(url, source.headers, withJobLogFallback(fetch, console.error));
  if ("reason" in got) return got;
  const runId = artifact.workflow_run!.id as number;
  const run = await githubJson(`${repo}/actions/runs/${runId}`, source.headers);
  if ("reason" in run) return { reason: `UNTRUSTED manifest from GET ${url}, not used: ${run.reason}` };
  const trusted = trustedGithubPublication(artifact, run.body as GithubRunRecord, sha256(got.body), got.manifest.commit, repositoryId, defaultBranch);
  if ("reason" in trusted) return { reason: `UNTRUSTED manifest from GET ${url}, not used: ${trusted.reason}` };
  const compare = await githubJson(`${repo}/compare/${got.manifest.commit}...${encodeURIComponent(defaultBranch)}?per_page=1`, source.headers);
  if ("reason" in compare) return { reason: `UNTRUSTED manifest from GET ${url}, not used: ${compare.reason}` };
  if (!["identical", "ahead"].includes(String(compare.body.status)) || compare.body.behind_by !== 0) {
    return { reason: `UNTRUSTED manifest from GET ${url}, not used: GitHub compares ${got.manifest.commit}, uploaded by run ${trusted.run}, with ${defaultBranch} as ${String(compare.body.status)} (behind by ${String(compare.body.behind_by)}), so the commit is not on ${defaultBranch}` };
  }
  return { ...got, gzipped: got.body.length, origin: `fetched from GET ${url}, uploaded by run ${trusted.run} of .github/workflows/ci.yml on ${defaultBranch} at ${got.manifest.commit}` };
}

/**
 * Download the published manifest to `manifestPath` and return the verified manifest. Returns the reason when nothing was
 * written. GitLab#3880: one older than main's newest published manifest, or whose age GitHub did not give, is not used.
 * GitHub Actions takes the newest artifact of main's runs, so it is not asked again there. `judgeAge: false` is for a
 * caller that judges the age itself.
 */
export async function fetchManifest(manifestPath: string, { judgeAge = true }: { judgeAge?: boolean } = {}): Promise<{ manifest: Manifest } | { reason: string }> {
  const plan = manifestSources(process.env);
  if ("reason" in plan) return plan;
  const reasons = [...plan.unusable];
  const labelled = plan.sources.length + plan.unusable.length > 1;
  for (const source of plan.sources) {
    const host = source.kind === "github" ? "GitHub" : "GitLab";
    let fetched: Fetched | { reason: string };
    // Every failure of a source is a reason and the run is FULL; a throw no read inside it caught still is one (521-R1-2).
    try {
      fetched = source.kind === "github" ? await fetchFromGithub(source) : await fetchFromGitlab(source);
    } catch (error) {
      fetched = { reason: `the ${host} fetch failed: ${error instanceof Error ? error.message : String(error)}` };
    }
    let red: string | null = null;
    if (!("reason" in fetched) && judgeAge && process.env.GITHUB_ACTIONS !== "true") {
      const age = await manifestFreshness(process.env, fetched.manifest.commit);
      if ("refusal" in age) fetched = { reason: `the manifest ${fetched.origin} is not used: ${age.refusal}` };
      else if (age.red) red = redMainNotice(fetched.manifest.commit, age.red);
    }
    if ("reason" in fetched) {
      reasons.push(labelled ? `${host}: ${fetched.reason}` : fetched.reason);
      continue;
    }
    mkdirSync(dirname(manifestPath), { recursive: true });
    writeFileSync(manifestPath, fetched.text);
    recordProvenance(manifestPath, fetched.text, fetched.origin);
    for (const reason of reasons) console.log(`test-deps: not used: ${reason}`);
    console.log(`test-deps: ${manifestPath} (${fetched.text.length} bytes, ${fetched.gzipped} gzipped) ${fetched.origin}`);
    if (red) console.log(`test-deps: ${red}`);
    return { manifest: fetched.manifest };
  }
  return { reason: reasons.join("; ") };
}

/**
 * GitLab #2722: on GitHub the upload is the workflow's own step, because the job's commands run unprivileged
 * with the runner's command files cleared. Publishing writes the gzipped manifest beside itself and ci.yml's
 * next step uploads that file as the run's artifact, failing the run when it is missing.
 */
function stageGithubArtifact(manifestPath: string): { published: true } | { reason: string } {
  const manifest = readManifest(manifestPath);
  if (!manifest) return { reason: `${manifestPath} is missing` };
  const body = gzipSync(readFileSync(manifestPath));
  const staged = join(dirname(manifestPath), GITHUB_ARTIFACT);
  writeFileSync(staged, body);
  console.log(`test-deps: staged ${staged} traced at ${manifest.commit} (${body.length} bytes gzipped, SHA-256 ${sha256(body)}) for the workflow to upload as artifact ${GITHUB_ARTIFACT} of run ${process.env.GITHUB_RUN_ID ?? "(no GITHUB_RUN_ID)"}`);
  return { published: true };
}

/** Upload the manifest on disk to the registry. Returns the reason when nothing was published. */
async function publishManifest(manifestPath: string): Promise<{ published: true } | { reason: string }> {
  // Refused in code, not by the absence of a trace variable: a traced merge-request pipeline must
  // never overwrite the version every selecting run trusts.
  const target = publishVersion(process.env);
  if ("reason" in target) return target;
  if (process.env.GITHUB_ACTIONS === "true") return stageGithubArtifact(manifestPath);
  const source = registrySource(process.env);
  if ("reason" in source) return source;
  const manifest = readManifest(manifestPath);
  if (!manifest) return { reason: `${manifestPath} is missing` };
  const body = gzipSync(readFileSync(manifestPath));
  let response: Response;
  try {
    response = await fetch(source.url, { method: "PUT", headers: { ...source.headers, "Content-Type": "application/octet-stream" }, body });
  } catch (error) {
    return { reason: `PUT ${source.url} failed: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (!response.ok) return { reason: `PUT ${source.url} returned HTTP ${response.status}` };
  console.log(`test-deps: published ${manifestPath} traced at ${manifest.commit} (${body.length} bytes gzipped) with PUT ${source.url} (HTTP ${response.status})`);
  return { published: true };
}

/** This process was signalled while a trace run was in flight: stop, do not read the child's 128+n exit as a failed test. */
class TraceSignalled extends Error {
  constructor(readonly status: number, signal: NodeJS.Signals) { super(`test-deps: stopped by ${signal}; nothing was written`); }
}

/** What the reporter wrote at the run's end; all empty when the run died before it. */
interface ReportedRun { status: number; received: NodeJS.Signals | null; ran: FileResult[]; unhandled: string[]; unfinished: string[] }

/** One vitest run over `files`, with what its reporter wrote to `results`. */
async function reportedRun(root: string, files: readonly string[], results: string, args: readonly string[] = [], env: NodeJS.ProcessEnv = {}): Promise<ReportedRun> {
  const { status, received } = await runInOwnGroup(vitestBin(root), ["run", "--reporter=default", `--reporter=${INFRASTRUCTURE_REPORTER}`, ...args, ...files.map((f) => join(root, f))], {
    cwd: root,
    stdio: "inherit",
    env: { ...testEnv(), HARVEY_FILE_RESULTS: results, ...env },
  });
  const wrote = existsSync(results) ? (JSON.parse(readFileSync(results, "utf8")) as { files: FileResult[]; unhandled: string[]; unfinished: string[] }) : { files: [], unhandled: [], unfinished: [] };
  return { status, received, ran: wrote.files, unhandled: wrote.unhandled, unfinished: wrote.unfinished };
}

/** One traced vitest run over `files`; `failed` names the test files that did not pass. */
async function traceRun(root: string, files: readonly string[], out: string, results: string, extraArgs: readonly string[] = []): Promise<Omit<ReportedRun, "received"> & { failed: string[]; workerDied: boolean }> {
  // GitLab #2145: the reporter in vitest.infrastructure-errors.ts writes this file when the run ended on a worker death.
  const workerDeath = `${results}.worker-death`;
  const { status, received, ran, unhandled, unfinished } = await reportedRun(root, files, results, ["--config", TRACE_CONFIG, ...extraArgs], { HARVEY_TEST_DEPS_ROOT: root, HARVEY_TEST_DEPS_OUT: out, HARVEY_WORKER_DEATH_MARKER: workerDeath });
  if (received) throw new TraceSignalled(status, received);
  // A marker with a zero status is another vitest's (a test that runs one on purpose), not this run's death.
  return { status, failed: ran.filter((result) => !result.passed).map((result) => result.file), workerDied: status !== 0 && existsSync(workerDeath), ran, unhandled, unfinished };
}

/**
 * GitLab#4354: what a non-zero exit of a run over `files` holds beyond its failed files. Any line here means rerunning
 * those files alone cannot clear the run: an unhandled error names no test, and a file with no result was not judged.
 */
function unexplained(files: readonly string[], run: Awaited<ReturnType<typeof traceRun>>): string[] {
  const reported = new Set(run.ran.map((result) => result.file));
  const unfinished = new Set([...run.unfinished, ...files.filter((file) => !reported.has(file))]);
  return [...run.unhandled.map((error) => `unhandled error: ${error}`), ...[...unfinished].map((file) => `no final state: ${file}`)];
}

/** A run that died before its end has no result for any file, so the failure names this many lines and counts the rest. */
const UNEXPLAINED_LINES = 20;

/** A traced run of `files`: its records, and what each file did. `ran` is filled as the run goes, so a caller that catches a failure still has it. */
async function trace(root: string, files: readonly string[], ran: FileResult[] = []): Promise<TraceRecord[]> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-"));
  const out = join(dir, "trace.jsonl");
  try {
    writeFileSync(out, "");
    console.log(`test-deps: tracing ${files.length} test file(s) under ${TRACE_CONFIG}`);
    let first = await traceRun(root, files, out, join(dir, "results-1.json"));
    // A run that got to report an unhandled error or a lost result is not retried: the retry would discard it.
    if ((first.status === SIGKILL_STATUS || first.workerDied) && first.failed.length === 0 && first.unhandled.length === 0 && first.unfinished.length === 0) {
      // GitLab #2145: a kill with no failed test is a memory kill, not a test result, and it turned main red
      // with no defect behind it. The kernel ends the largest process: the vitest main process (exit 137) or a
      // worker (vitest exits 1 on `Channel closed`, #1573). One retry, on one worker and from an empty trace,
      // said here so the job log shows it.
      const killed = first.status === SIGKILL_STATUS ? `was killed (exit ${SIGKILL_STATUS} is SIGKILL, the signal of the kernel's out-of-memory killer)` : `lost a worker (exit ${String(first.status)} with \`Channel closed\`, the shape of a worker killed from outside, #1573)`;
      console.log(`test-deps: the trace run ${killed} and no test failed, so this is a memory kill and not a test result; retrying the whole run once on one vitest worker (${SINGLE_WORKER.join(" ")}) to lower its peak memory. The container-memory line the job prints after verify says whether it was the container's own limit (GitLab #2145).`);
      writeFileSync(out, "");
      first = await traceRun(root, files, out, join(dir, "results-retry.json"), SINGLE_WORKER);
    }
    ran.push(...first.ran);
    if (first.status !== 0) {
      // A file that fails only under the load of the whole suite is a load artifact, not a defect
      // (CLAUDE.md: re-run the failed file isolated before reading a timeout as a failure). Its
      // second run appends to the same trace, so its edge set is the union of both attempts.
      const other = unexplained(files, first);
      const shown = other.length > UNEXPLAINED_LINES ? [...other.slice(0, UNEXPLAINED_LINES), `and ${other.length - UNEXPLAINED_LINES} more`] : other;
      const detail = shown.map((line) => `\n  ${line}`).join("");
      if (first.failed.length === 0) throw new Error(`test-deps: the trace run exited ${String(first.status)}${first.status === SIGKILL_STATUS || first.workerDied ? " (a memory kill, again after the one-worker retry)" : ""} without naming a failed file; nothing was written${detail}`);
      if (other.length > 0) throw new Error(`test-deps: the trace run exited ${String(first.status)} and its failed file(s) (${first.failed.join(", ")}) do not explain all of it, so passing alone would not clear the run; nothing was written${detail}`);
      console.log(`test-deps: ${first.failed.length} file(s) failed under full load; re-running each one alone: ${first.failed.join(", ")}`);
      // One file per vitest invocation: re-running the failed files together re-created the
      // contention (MEASURED 2026-10-29: a first-byte timing test failed in a four-file re-run at
      // load ~8 and passed alone under the same trace config).
      const stillFailing: string[] = [];
      for (const [index, file] of first.failed.entries()) {
        const again = await traceRun(root, [file], out, join(dir, `results-${index + 2}.json`));
        if (again.status !== 0) stillFailing.push(file);
        else ran.splice(0, ran.length, ...ran.map((result) => (result.file === file ? { ...result, passed: true } : result)));
      }
      if (stillFailing.length > 0) throw new Error(`test-deps: ${stillFailing.join(", ")} failed alone too; a failing test's edge set is partial, so nothing was written`);
      console.log(`test-deps: forgiven as load flakes, each passed alone: ${first.failed.join(", ")}`);
    }
    const records: TraceRecord[] = [];
    for (const line of readFileSync(out, "utf8").split("\n")) {
      if (!line) continue;
      records.push(JSON.parse(line) as TraceRecord);
    }
    return records;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * `previous` is set only by the publishing run: the manifest fetchManifest verified, or the reason it could
 * not. A local `--full` passes null and unions with nothing, because its edges describe one machine's
 * trace and only the published manifest is a shared record worth carrying edges across (GitLab #1612).
 */
async function generate(root: string, manifestPath: string, full: boolean, previous: { manifest: Manifest } | { reason: string } | null = null): Promise<void> {
  const universe = gitUniverse(root);
  const suite = lightSuite(root);
  const ran: FileResult[] = [];
  const read = full ? null : readManifestOrReason(manifestPath);
  const existing = read && "manifest" in read ? read.manifest : null;
  if (read && "reason" in read) console.log(`test-deps: ${read.reason}; tracing everything`);
  let rows: Record<string, TestRow> = {};
  let toTrace: string[] = suite;
  if (existing) {
    const check = checkManifest(existing, root, universe, suite);
    toTrace = suite.filter((test) => check.stale.has(test));
    rows = Object.fromEntries(Object.entries(existing.tests).filter(([test]) => !check.stale.has(test) && !check.removed.has(test)));
    console.log(`test-deps: ${check.stale.size} stale row(s), ${check.removed.size} removed, ${Object.keys(rows).length} kept`);
  }
  let traced: { rows: Record<string, TestRow>; fresh: Record<string, TestRow> } = { rows: {}, fresh: {} };
  if (toTrace.length > 0) {
    const records = await trace(root, toTrace, ran);
    const out = tracedRows(full, existing, previous, records, root, universe, toTrace);
    for (const line of out.lines) console.log(line);
    traced = out;
  } else console.log("test-deps: every row is current; nothing to trace");
  writeManifest(root, manifestPath, universe, rows, traced, { ...existing?.seconds, ...secondsOf(ran) });
}

const secondsOf = (ran: readonly FileResult[]): Record<string, number> => Object.fromEntries(ran.map(({ file, seconds }) => [file, seconds]));

/** Assemble and write the manifest of a finished trace, or throw and write nothing. */
function writeManifest(root: string, manifestPath: string, universe: ReadonlySet<string>, kept: Record<string, TestRow>, traced: { rows: Record<string, TestRow>; fresh: Record<string, TestRow> }, seconds: Readonly<Record<string, number>>): void {
  const assembled = assembleManifest(kept, traced, root, universe, GENERATOR, head(root));
  if ("problems" in assembled) throw new Error(`test-deps: the traced manifest fails its controls, so nothing was written:\n${assembled.problems.join("\n")}`);
  const manifest: Manifest = { ...assembled.manifest, seconds: Object.fromEntries(Object.entries(seconds).filter(([test]) => Object.hasOwn(assembled.manifest.tests, test)).sort(([a], [b]) => (a < b ? -1 : 1))) };
  mkdirSync(dirname(manifestPath), { recursive: true });
  const text = manifestJson(manifest);
  writeFileSync(manifestPath, text);
  recordProvenance(manifestPath, text, `traced by ${GENERATOR} at ${manifest.commit}`);
  console.log(`test-deps: wrote ${manifestPath} at ${manifest.commit}: ${Object.keys(manifest.tests).length} tests, ${Object.keys(manifest.paths).length} files, ${Object.keys(manifest.listings).length} listings`);
}

function check(root: string, manifestPath: string): boolean {
  const manifest = readManifest(manifestPath);
  if (!manifest) {
    console.error(`test-deps: ${manifestPath} is missing; run \`pnpm test-deps --full\` or \`pnpm test-deps:fetch\``);
    return false;
  }
  const result = checkManifest(manifest, root, gitUniverse(root), lightSuite(root));
  console.log(`test-deps: ${Object.keys(manifest.tests).length} tests, ${Object.keys(manifest.paths).length} files, ${Object.keys(manifest.listings).length} listings (traced at ${manifest.commit}) checked against the working tree`);
  if (result.ok) {
    console.log("test-deps: manifest is current");
    return true;
  }
  console.error(result.problems.join("\n"));
  console.error(`test-deps: manifest is stale (${result.stale.size} row(s) to re-trace, ${result.removed.size} to drop). Run \`pnpm test-deps\`; check mode never rewrites it.`);
  return false;
}

function changedPaths(root: string, base: string): ChangedPath[] | null {
  try {
    const diff = parseNameStatus(git(root, ["diff", "--name-status", "--no-renames", "--end-of-options", base]));
    const untracked = git(root, ["ls-files", "--others", "--exclude-standard", "-z"]).split("\0").filter((path) => path && !isArtifact(path));
    const seen = new Set(diff.map((c) => c.path));
    for (const path of untracked) if (!seen.has(path)) diff.push({ path, status: "A" });
    return diff;
  } catch {
    return null;
  }
}

/**
 * The main commit a pull request's checkout merged its head into: HEAD's first parent, when its second
 * is that head. Null otherwise. The payload's base lags it (MEASURED 2026-12-26: runs 52000289461 and
 * 51997726278 counted every one of main's later merges as the pull request's own, 39 of 39 and 24 of 24).
 */
function mergedBase(root: string, head: string): string | null {
  try {
    const [first, second] = git(root, ["rev-parse", "HEAD^1", "HEAD^2"]).split("\n");
    return second === head ? first! : null;
  } catch {
    return null;
  }
}

/** `exclude` names what a FULL run leaves out (GitLab #3782); a selecting run's left-out files are simply not in `files`. */
async function select(root: string, manifestPath: string, baseFlag: string | undefined): Promise<{ files: string[] | null; exclude?: string[]; text: string }> {
  const github = githubRun(process.env);
  const where = baseFlag ? { base: baseFlag } : selectionBase(process.env, github, (ref) => mergeBaseWith(root, ref));
  if ("full" in where) return { files: null, text: `test selection: FULL: ${where.full}` };
  const merged = !baseFlag && github?.pullRequestHead && where.base === github.pullRequestBase ? mergedBase(root, github.pullRequestHead) : null;
  const base = merged ?? where.base;
  const notes: string[] = [];
  let manifest!: Manifest;
  let verifiedHere = true;
  if (process.env.CI) {
    // GitLab #2676: in CI only a manifest this run fetched and verified (GitLab #2647) selects tests. A copy already on
    // disk can only be one the merge request committed past .gitignore, and it would choose the MR's own tests.
    const onDisk = existsSync(manifestPath) ? `; the copy already at ${manifestPath} is not used` : "";
    const fetched = await fetchManifest(manifestPath);
    if ("reason" in fetched) return { files: null, text: `test selection: FULL: in CI only a manifest fetched and verified in this run is used${onDisk}; ${fetched.reason}` };
    manifest = fetched.manifest;
  } else {
    const read = readManifestOrReason(manifestPath);
    let onDisk = "reason" in read ? null : read;
    let unused = "reason" in read ? read.reason : null;
    // GitLab#3880: a copy HEAD descends from stays, however old, because everything changed since its commit is selected
    // on (GitLab #3224). Only one HEAD does not descend from, or an unreadable or missing one, is fetched over.
    if (onDisk && !isAncestor(root, onDisk.manifest.commit)) unused = `the copy at ${manifestPath} was traced at ${onDisk.manifest.commit}, which is not an ancestor of HEAD`;
    if (unused !== null) {
      const fetched = await fetchManifest(manifestPath);
      if (!("reason" in fetched)) {
        if (onDisk) notes.push(`test selection: ${unused}; main's published one was fetched in its place`);
        onDisk = null;
        manifest = fetched.manifest;
      } else if (onDisk) notes.push(`test selection: ${unused}, and none was fetched in its place: ${fetched.reason}`);
      else return { files: null, text: `test selection: FULL: ${unused}; ${fetched.reason}` };
    }
    if (onDisk) {
      manifest = onDisk.manifest;
      verifiedHere = false;
      notes.push(provenanceLine(manifestPath, onDisk.text));
      const age = await manifestFreshness(process.env, manifest.commit);
      if (!("refusal" in age)) {
        if (age.red) notes.push(`test selection: ${redMainNotice(manifest.commit, age.red)}`);
      } else if (age.newer) notes.push(`test selection: this copy is ${String(age.newer.behind)} commit(s) behind the manifest main's push run ${age.newer.run} published at ${age.newer.commit}; \`pnpm test-deps:fetch\` gets that one, which selects for a HEAD that holds its commit`);
      else notes.push(`test selection: age NOT judged: ${age.refusal}`);
    }
  }
  const suite = lightSuite(root);
  const checked = checkManifest(manifest, root, gitUniverse(root), suite);
  // The manifest's own commit is the tree its receipts describe: a published one was traced by a green push run of main
  // (the trace writes nothing when a test fails, and ci.yml uploads only after `pnpm verify` passed).
  const full = (reason: string): { files: null; text: string } => ({ files: null, text: [...notes, `test selection: FULL: ${reason}`].join("\n") });
  // GitLab #3824: main published a manifest for a commit HEAD does not hold (a branch behind main, or one on another branch).
  let shared: string | null = null;
  if (!isAncestor(root, manifest.commit)) {
    const found = verifiedHere ? sharedWithMain(root, manifest.commit, `origin/${github?.defaultBranch ?? PUBLISHED_VERSION}`) : { reason: "it was not fetched and verified in this run" };
    if ("reason" in found) return full(`manifest traced at ${manifest.commit}, which is not an ancestor of HEAD, and ${found.reason} (rebase onto main, or fetch a manifest HEAD descends from)`);
    shared = found.shared;
  }
  // GitLab #3224: everything the tree differs in from the manifest's commit is selected on, because a row whose inputs
  // moved has edges the manifest may no longer describe, whoever moved them. The change's own paths, against the base,
  // are the ones the uncovered-path rule holds; main's merges after the trace no longer make every pull request FULL.
  const changed = changedPaths(root, manifest.commit);
  const againstBase = changedPaths(root, base);
  if (changed === null || againstBase === null) return full(`could not diff against ${changed === null ? manifest.commit : base}`);
  // Ahead of HEAD, a path is main's alone only when the tree holds it as the shared commit does: the base may be another
  // pull request's branch, and what that one changed is not on main either.
  const againstShared = shared === null ? [] : changedPaths(root, shared);
  if (againstShared === null) return full(`could not diff against ${shared}`);
  const own = [...againstBase, ...againstShared.filter((c) => !againstBase.some((b) => b.path === c.path))];
  const ownPaths = new Set(own.map((c) => c.path));
  notes.push(`test selection: manifest traced at ${manifest.commit}, ${shared === null ? "an ancestor of HEAD" : `a commit of main that HEAD does not hold (they share ${shared})`}; this tree differs from it in ${changed.length} path(s), ${changed.filter((c) => ownPaths.has(c.path)).length} of them in this change against ${baseFlag ? `--base ${base}` : base}`);
  if (!checked.ok) {
    const unexplained = unexplainedStaleness(checked, changed);
    if (unexplained) return full(`manifest is stale (${unexplained}${checked.problems.length > 1 ? `; ${checked.problems.length} problem(s) in all` : ""})`);
    notes.push(`test selection: manifest is stale for ${checked.stale.size} row(s), all through paths that differ from its commit; they are selected`);
  }
  // A path of this change that matches the manifest's commit (it undoes what main did after the trace) is still changed by it.
  const traced = new Set(changed.map((c) => c.path));
  const all = [...changed, ...own.filter((c) => !traced.has(c.path))];
  const suiteUntouched = new Set<string>();
  if (all.some((c) => c.path === PACKAGE_JSON)) {
    const change = packageJsonChange(root, [manifest.commit, base]);
    if (change === null) suiteUntouched.add(PACKAGE_JSON);
    notes.push(`test selection: ${PACKAGE_JSON} differs: ${change ?? "only in its description or in scripts that neither an install nor the verify job runs, so it selects the tests that read it (GitLab#3824)"}`);
  }
  // The other tree of a manifest ahead of HEAD ran under main's newer toolchain, so equal inputs no longer give an equal result.
  const newer = shared === null ? undefined : all.find((c) => !ownPaths.has(c.path) && !suiteUntouched.has(c.path) && alwaysFullReason(c.path));
  if (newer) return full(`the manifest's commit ${manifest.commit} is ahead of HEAD, and main changed ${newer.path} in between (${alwaysFullReason(newer.path)})`);
  // GitLab #3782: every FULL above this line runs the main-only files too, and so does a run that traces and publishes.
  const pullRequest = isPullRequestRun(process.env, github) && !publishReason(process.env, github);
  const mainOnly = pullRequest ? new Set(MAIN_ONLY_TESTS.map((t) => t.path)) : undefined;
  const declared = pullRequest ? new Map(DECLARED_NON_INPUT_MARKERS.map((entry) => [entry.path, new Set(entry.markers)])) : undefined;
  const selection = selectTests(manifest, all, isSuiteTestIn(suite), undefined, ownPaths, mainOnly, declared, suiteUntouched);
  const lines = [...notes, formatSelection(selection, manifest.commit, changed.length)];
  if (selection.kind === "full" && mainOnly) {
    const split = mainOnlyLeftOut(manifest, all, isSuiteTestIn(suite), ownPaths, mainOnly);
    return { files: null, exclude: split.leftOut, text: [...lines, ...formatMainOnly(split)].join("\n") };
  }
  const text = lines.join("\n");
  return { files: selection.kind === "full" ? null : [...selection.files.keys()].sort(), text };
}

async function run(root: string, manifestPath: string, baseFlag: string | undefined): Promise<number> {
  const { files, exclude = [], text } = await select(root, manifestPath, baseFlag);
  console.log(text);
  // The selection's own text says why nothing runs, and selectTests is FULL whenever no positive reason exists.
  if (files !== null && files.length === 0) return 0;
  if (files === null) {
    const publish = publishReason(process.env);
    if (publish) {
      // The full run doubles as the trace that publishes the manifest (GitLab #1688): the same
      // files run once, under the tracer, and a passing suite leaves the manifest on disk (the job
      // uploads it) and in the registry. A failing suite throws before anything is written. A
      // publish that fails on a run meant to publish fails the run: every selecting run would
      // otherwise silently fall back to FULL until someone noticed.
      console.log(`test selection: full run traces the suite and writes ${manifestPath} (${publish})`);
      // The previous published manifest comes through the same fetch-and-verify path selecting runs use;
      // any failure is a reason, printed by publishRows, and the fresh trace is published unchanged.
      const previous = await fetchManifest(manifestPath);
      await generate(root, manifestPath, true, previous);
      return publishStatus(manifestPath);
    }
  }
  const args = files === null ? ["run", "--passWithNoTests", ...exclude.flatMap((path) => ["--exclude", path])] : ["run", ...files.map((f) => join(root, f))];
  return (await runInOwnGroup(vitestBin(root), args, { cwd: root, stdio: "inherit", env: testEnv() })).status;
}

/** Publish the manifest just written; the exit status of a run that meant to publish it. */
async function publishStatus(manifestPath: string): Promise<number> {
  const published = await publishManifest(manifestPath);
  if (!("reason" in published)) return 0;
  if (process.env.CI) { console.error(`test-deps: NOT published: ${published.reason}`); return 1; }
  console.log(`test-deps: not published (${published.reason}); the manifest is on disk for local selection`);
  return 0;
}

/** Where the jobs of one run hand their shard files to each other (GitLab #3778). Ignored by git and by this CLI's own universe. */
const SHARD_DIR = `${VERIFY_ARTIFACT_DIR}/shards`;
const shardFile = (root: string, name: string): string => join(root, SHARD_DIR, name);
const universeSha = (universe: ReadonlySet<string>): string => sha256([...universe].sort().join("\n"));

async function plan(root: string, manifestPath: string, baseFlag: string | undefined, shards: number): Promise<number> {
  const { files: selected, exclude = [], text } = await select(root, manifestPath, baseFlag);
  const publish = selected === null ? publishReason(process.env) : null;
  const left = new Set(exclude);
  const files = selected ?? lightSuite(root).filter((file) => !left.has(file));
  // The times only balance the shards, so a manifest no selection may use is good enough, and so is none.
  if (!existsSync(manifestPath)) await fetchManifest(manifestPath);
  const read = readManifestOrReason(manifestPath);
  const measured = "reason" in read ? {} : (read.manifest.seconds ?? {});
  const seconds = expectedSeconds(files.map((file) => ({ file, bytes: lstatSync(join(root, file)).size })), measured);
  const made: ShardPlan = { commit: head(root), publish, text, files, shards: partition(files, seconds, shards) };
  mkdirSync(join(root, SHARD_DIR), { recursive: true });
  writeFileSync(shardFile(root, "plan.json"), `${JSON.stringify(made, null, 1)}\n`);
  const headline = text.split("\n").find((line) => /^test selection: (?:FULL: |\d+ of \d+ )/.test(line)) ?? text.split("\n")[0]!;
  console.log(`test-shards: planned ${files.length} file(s) over ${shards} shard(s), ${files.filter((file) => Object.hasOwn(measured, file)).length} of them by a measured time and the rest by size (${headline.replace("test selection: ", "")}); the \`verify\` job prints the whole selection`);
  for (const [index, own] of made.shards.entries()) console.log(`test-shards: shard ${index + 1}: ${own.length} file(s), about ${Math.round(own.reduce((sum, file) => sum + seconds.get(file)!, 0))} s of test time`);
  return 0;
}

function readPlan(root: string): { plan: ShardPlan; sha: string } | null {
  const path = shardFile(root, "plan.json");
  if (!existsSync(path)) return null;
  const text = readFileSync(path, "utf8");
  return { plan: JSON.parse(text) as ShardPlan, sha: sha256(text) };
}

/** Run one shard of the plan. Its record is written whatever the tests did, so the verdict can name what failed. */
async function shard(root: string, index: number): Promise<number> {
  const read = readPlan(root);
  if (!read) throw new Error(`test-deps: ${shardFile(root, "plan.json")} is missing; \`test-deps plan\` writes it`);
  const own = read.plan.shards[index - 1];
  if (!own) throw new Error(`test-deps: the plan has ${read.plan.shards.length} shard(s), so there is no shard ${index}`);
  if (read.plan.commit !== head(root)) throw new Error(`test-deps: the plan was made at ${read.plan.commit}, and this checkout is at ${head(root)}`);
  const universe = gitUniverse(root);
  const record: ShardRecord = { plan: read.sha, universe: universeSha(universe), shard: index, status: 0, files: [] };
  const write = (): void => writeFileSync(shardFile(root, `shard-${index}.json`), JSON.stringify(record));
  console.log(`test-shards: shard ${index} of ${read.plan.shards.length} runs ${own.length} of ${read.plan.files.length} file(s)`);
  if (own.length === 0) { write(); return 0; }
  if (read.plan.publish !== null) {
    try {
      record.rows = classifyTrace(await trace(root, own, record.files), universe, own);
    } catch (error) {
      record.status = error instanceof TraceSignalled ? error.status : 1;
      throw error;
    } finally {
      write();
    }
    return 0;
  }
  const dir = mkdtempSync(join(tmpdir(), "harvey-test-shard-"));
  try {
    const { status, ran } = await reportedRun(root, own, join(dir, "results.json"));
    record.status = status;
    record.files = ran;
    write();
    return status;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The verdict of the run: 0 only when every job before it succeeded and the shards together ran the selection. */
async function merge(root: string, manifestPath: string): Promise<number> {
  const read = readPlan(root);
  if (read) console.log(read.plan.text);
  const universe = gitUniverse(root);
  const records = (read?.plan.shards ?? []).flatMap((_, index) => {
    const path = shardFile(root, `shard-${index + 1}.json`);
    return existsSync(path) ? [JSON.parse(readFileSync(path, "utf8")) as ShardRecord] : [];
  });
  const unmet = unmetNeeds(process.env.VERIFY_NEEDS);
  const problems = read ? shardProblems(read.plan, read.sha, universeSha(universe), records) : ["the plan is missing, so which tests had to run is not known"];
  for (const record of records) console.log(`test-shards: shard ${record.shard}: ${record.files.length} file(s), ${Math.round(record.files.reduce((sum, { seconds }) => sum + seconds, 0))} s of test time, exit ${record.status}`);
  if (read && problems.length === 0) console.log(`test-shards: all ${read.plan.files.length} selected file(s) ran and passed, each in exactly one of ${read.plan.shards.length} shard(s)`);
  if (unmet.length + problems.length > 0) {
    for (const problem of [...problems, ...unmet]) console.error(`test-shards:   ${problem}`);
    if (problems.length === 0) console.error("test-shards: the tests passed but are NOT JUDGED: another job of this run did not succeed, and its own log says why");
    console.error(`test-shards: FAILED: ${problems.length + unmet.length} problem(s)`);
    return 1;
  }
  const { plan: made } = read!;
  if (made.publish === null) return 0;
  console.log(`test-shards: assembling ${manifestPath} from the shards' traces (${made.publish})`);
  const traced = publishFreshRows(await fetchManifest(manifestPath), Object.assign({}, ...records.map((record) => record.rows)) as Record<string, TestRow>, root, universe);
  for (const line of traced.lines) console.log(line);
  writeManifest(root, manifestPath, universe, {}, traced, secondsOf(records.flatMap((record) => record.files)));
  return publishStatus(manifestPath);
}

/**
 * GitLab #2375: the light-suite files whose measured inputs include one path, one per line on
 * stdout (why on stderr), so an executor runs exactly those one at a time. No manifest on disk is
 * exit 1 naming the fetch and the `git grep -l` fallback; it never fetches or traces by itself.
 * The path is read against the working directory, so an absolute path and a relative one name the
 * same file. A path that leaves the repository, or that neither the manifest nor git knows (tracked
 * or untracked-and-unignored, file or directory), is exit 1: a misspelling must not read as a new
 * file with a short list. A genuinely new file is asked about once it exists in the tree. A manifest older than main's
 * newest published one is exit 1 (GitLab#3880: its list omits newer tests); one whose age was not read is answered
 * from, and stderr says so.
 */
async function readers(root: string, manifestPath: string, arg: string): Promise<number> {
  const read = readManifestOrReason(manifestPath);
  if ("reason" in read) {
    console.error(`test-deps readers: ${read.reason}. Fetch main's with \`pnpm test-deps:fetch\`, or fall back to \`git grep -l\` for the file's name.`);
    return 1;
  }
  // The working directory is reported through its realpath (/var -> /private/var on macOS), so the root is tried both ways.
  const target = resolve(process.cwd(), arg);
  const path = [root, realpathSync.native(root)].map((base) => relative(base, target).split(sep).join("/")).find((rel) => rel !== "" && rel !== ".." && !rel.startsWith("../") && !isAbsolute(rel));
  if (path === undefined) {
    console.error(`test-deps readers: ${arg} is not a path inside the repository ${root}`);
    return 1;
  }
  const universe = gitUniverse(root);
  if (!Object.hasOwn(read.manifest.paths, path) && !universe.has(path) && ![...universe].some((known) => known.startsWith(`${path}/`))) {
    console.error(`test-deps readers: ${path} is in neither the manifest nor git's tracked and unignored files; check the spelling, or create a new file first and ask again`);
    return 1;
  }
  const age = await manifestFreshness(process.env, read.manifest.commit);
  if ("refusal" in age && !age.unjudged) {
    console.error(`test-deps readers: ${age.refusal}. Fetch it with \`pnpm test-deps:fetch\`.`);
    return 1;
  }
  if ("refusal" in age) console.error(`test-deps readers: WARNING: AGE NOT JUDGED: ${age.refusal}. The list below can omit tests main has added since.`);
  else if (age.red) console.error(`test-deps readers: ${redMainNotice(read.manifest.commit, age.red)}`);
  const found = testReaders(read.manifest, path, true, !existsSync(target));
  console.error(`test-deps readers: ${found.size} light-suite file(s) read ${path} (manifest traced at ${read.manifest.commit})`);
  for (const [test, why] of [...found].sort(([a], [b]) => a.localeCompare(b))) {
    console.log(test);
    console.error(`  ${test} <- ${[...new Set(why)].join("; ")}`);
  }
  return 0;
}

async function main(argv: string[]): Promise<number> {
  const options: Record<string, string> = {};
  const flags = new Set<string>();
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--root" || arg === "--manifest" || arg === "--base" || arg === "--shards") {
      const value = argv[++i];
      if (!value || value.startsWith("--") || options[arg]) throw new Error(`${arg} needs one value`);
      options[arg] = value;
    } else if (arg === "--check" || arg === "--full") {
      if (flags.has(arg)) throw new Error(`duplicate ${arg}`);
      flags.add(arg);
    } else if (arg.startsWith("--")) throw new Error(`unknown argument ${arg}`);
    else positional.push(arg);
  }
  const root = resolve(options["--root"] ?? fileURLToPath(new URL("../..", import.meta.url)));
  const manifestPath = resolve(root, options["--manifest"] ?? MANIFEST_PATH);
  const command = positional[0];
  if (command === "readers") {
    if (positional.length !== 2 || flags.size > 0 || options["--base"]) throw new Error("readers takes exactly one repository path and no --check, --full or --base");
    return readers(root, manifestPath, positional[1]!);
  }
  if (options["--shards"] && command !== "plan") throw new Error("--shards is only valid with plan");
  if (command === "shard") {
    if (positional.length !== 2 || !/^[1-9]\d*$/.test(positional[1]!) || flags.size > 0 || options["--base"]) throw new Error("shard takes exactly one shard number and no --check, --full or --base");
    return shard(root, Number(positional[1]));
  }
  if (positional.length > 1) throw new Error(`unexpected arguments ${positional.slice(1).join(" ")}`);
  if (flags.has("--check")) {
    if (command || flags.has("--full") || options["--base"]) throw new Error("--check takes no command, --full or --base");
    return check(root, manifestPath) ? 0 : 1;
  }
  if (command === "fetch" || command === "publish") {
    if (flags.has("--full") || options["--base"]) throw new Error(`${command} takes no --full or --base`);
    const result = command === "fetch" ? await fetchManifest(manifestPath) : await publishManifest(manifestPath);
    if ("reason" in result) { console.error(`test-deps: nothing ${command === "fetch" ? "fetched" : "published"}: ${result.reason}`); return 1; }
    return 0;
  }
  if (command === "diff-base") {
    if (flags.size > 0 || options["--base"]) throw new Error("diff-base takes no --check, --full or --base");
    const found = ciDiffBase(process.env, githubRun(process.env), (ref) => mergeBaseWith(root, ref));
    if ("none" in found) { console.error(`test-deps diff-base: no diff base (${found.none}); refusing to compare against nothing`); return 1; }
    console.error(`test-deps diff-base: ${found.base} (${found.why})`);
    console.log(found.base);
    return 0;
  }
  if (command === "select") {
    console.log((await select(root, manifestPath, options["--base"])).text);
    return 0;
  }
  if (command === "plan") {
    if (flags.size > 0 || !/^[1-9]\d*$/.test(options["--shards"] ?? "")) throw new Error("plan takes --shards <count>, and no --check or --full");
    return plan(root, manifestPath, options["--base"], Number(options["--shards"]));
  }
  if (command === "merge") {
    if (flags.size > 0 || options["--base"]) throw new Error("merge takes no --check, --full or --base");
    return merge(root, manifestPath);
  }
  if (command === "run") return run(root, manifestPath, options["--base"]);
  if (command === undefined || command === "generate") {
    if (options["--base"]) throw new Error("--base is only valid with select, run or plan");
    await generate(root, manifestPath, flags.has("--full"));
    return 0;
  }
  throw new Error(`unknown command ${command}`);
}

// GitLab #2695: src/cli/reader-report.ts imports fetchManifest, so the command runs only when this file is the entry point.
if (isCliEntryPoint(import.meta.url)) {
  try {
    process.exitCode = await main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = error instanceof TraceSignalled ? error.status : 1;
  }
}
