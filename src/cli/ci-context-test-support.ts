// GitLab #2722 (review finding 521-R1-1): the environment for a test's child process that runs a Harvey CLI.
// The test-deps, census, reader-report and local-verify CLIs decide what kind of run they are in from the
// variables a CI host hands its jobs: a pipeline or push on the default branch traces the suite and publishes
// the manifest, a merge request or pull request compares with its base, and a token picks the fetch source.
// A child that inherits the runner's own context makes those decisions as the hosted job does, so a test
// that passes on every branch run takes main's publish path on main alone (the #1856/#1857 shape). A test
// names the run it means through `set`; everything else of the host's run context is removed.

const RUN_CONTEXT_PREFIXES = ["CI_", "GITHUB_", "GITLAB_", "HARVEY_TEST_SELECTION"] as const;
const RUN_CONTEXT_NAMES = [
  "CI",
  "GH_TOKEN",
  "HARVEY_GITHUB_REPOSITORY",
  "HARVEY_GITLAB_PROJECT_ID",
  "HARVEY_TEST_DEPS_TRACE",
  "HARVEY_TEST_DEPS_PACKAGE_VERSION",
  "HARVEY_VERIFY_BASE",
] as const;

/** Whether `name` is part of a CI host's run context or a credential a fetch would use. */
export function isRunContextVariable(name: string): boolean {
  return RUN_CONTEXT_PREFIXES.some((prefix) => name.startsWith(prefix)) || (RUN_CONTEXT_NAMES as readonly string[]).includes(name);
}

/** `from` without any run-context variable, then `set` on top; a `set` value of undefined removes that name. */
export function cleanCiEnv(set: Record<string, string | undefined> = {}, from: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [name, value] of Object.entries(from)) if (!isRunContextVariable(name)) env[name] = value;
  for (const [name, value] of Object.entries(set)) {
    if (value === undefined) delete env[name];
    else env[name] = value;
  }
  return env;
}
