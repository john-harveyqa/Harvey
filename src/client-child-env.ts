// GitLab #2350: a child that runs the client's own code by design (its test suite, build, start command, install,
// Prisma CLI, or a package resolved from its node_modules) must not see the operator's environment: HARVEY_* tokens,
// engagement credentials and whatever else the operator's shell carries. MEASURED before this change: the fix tier's
// client verification printed a fake engagement token set in the parent. Every such child builds its environment here
// (or, for knip, in knipChildEnv), and src/client-child-env.test.ts fails when a spawn that runs client code does not.
//
// What this does not do: the child still runs as the operator's user, so any file the operator can read stays readable
// to the client's code. Only the environment is bounded here.

/**
 * The parent variables every client-code child keeps: where programs are, who and where the user is, the locale and
 * terminal, and the Node, package-manager, version-manager and browser-cache settings an install, build or test run
 * reads. Each holds a path, a name or a switch, never a credential. Not listed, so not passed unless the operator names
 * them: proxies (their URL can hold a password), SSH_AUTH_SOCK, DOCKER_HOST, npm_config_* (an npm auth token can be one),
 * GIT_*, NODE_ENV, and every application variable.
 */
const INHERITED = [
  "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP", "TERM", "TZ",
  "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME",
  "CI", "NO_COLOR", "FORCE_COLOR",
  "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
  // The package-manager selector settings src/corpus-dependency-preparation.ts already hands its installs.
  "COREPACK_HOME", "COREPACK_DEFAULT_TO_LATEST", "COREPACK_ENABLE_PROJECT_SPEC", "COREPACK_ENABLE_STRICT",
  "COREPACK_ENABLE_NETWORK", "COREPACK_ENABLE_AUTO_PIN", "COREPACK_NPM_REGISTRY", "COREPACK_INTEGRITY_KEYS",
  "COREPACK_ENV_FILE", "PNPM_HOME",
  "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
  // Node version managers whose shims on PATH read their own home.
  "NVM_DIR", "VOLTA_HOME", "FNM_DIR", "FNM_MULTISHELL_PATH", "ASDF_DIR", "ASDF_DATA_DIR",
  // Browser caches a client's end-to-end suite or build reads.
  "PLAYWRIGHT_BROWSERS_PATH", "CYPRESS_CACHE_FOLDER", "PUPPETEER_CACHE_DIR", "CHROME_PATH",
  // Windows process basics.
  "SystemRoot", "ComSpec", "PATHEXT", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
] as const;

/**
 * The operator's lever: a comma-separated list of further parent variable names every client-code child receives, for
 * an engagement whose own suite or build needs one (a proxy, a client database URL). Nothing is passed by default.
 */
export const CLIENT_ENV_PASSTHROUGH = "HARVEY_CLIENT_ENV_PASSTHROUGH";

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

function passthroughNames(parent: Readonly<Record<string, string | undefined>>): string[] {
  const listed = parent[CLIENT_ENV_PASSTHROUGH];
  if (!listed) return [];
  const names = listed.split(",").map((name) => name.trim()).filter((name) => name !== "");
  const invalid = names.filter((name) => !NAME.test(name));
  if (invalid.length) throw new Error(`${CLIENT_ENV_PASSTHROUGH} lists ${invalid.map((name) => JSON.stringify(name)).join(", ")}, which is not an environment variable name; set ${CLIENT_ENV_PASSTHROUGH} to variable names separated by commas`);
  return names;
}

/** What the operator passes through to client-code children, by name, for a caller that must replace one of them. */
export function passedThrough(parent: Readonly<Record<string, string | undefined>>): Record<string, string> {
  return Object.fromEntries(passthroughNames(parent).flatMap((name) => (parent[name] ? [[name, parent[name]]] : [])));
}

/**
 * The whole environment of a child that runs client code: the INHERITED names and any the operator listed in
 * HARVEY_CLIENT_ENV_PASSTHROUGH, read from `parent`, then `grants` verbatim. A grant is a value Harvey means the client's
 * code to see (the stand-up's database URL, the mint's signing secret, the suite's declared TZ); it wins over a
 * parent value of the same name. An undefined value is left out.
 *
 * `parent` is the operator's own environment (process.env), never an environment this function already built: the
 * list itself is not passed on, so a second cut would drop every name the operator listed (review 380-R1-1). Where a
 * Harvey program sits between Harvey and the client's code and cuts again in its own process (the workspace runner's
 * nested mutation CLI), that program is granted the list. A child that runs client code directly does not get it.
 * Two callers own their environment by design and take no lever: the journey runner (admission's approved names) and
 * corpus dependency preparation (a bounded, receipt-bound environment). src/client-child-env.test.ts holds every
 * production call to this rule.
 */
export function clientChildEnv(parent: Readonly<Record<string, string | undefined>>, grants: Readonly<Record<string, string | undefined>> = {}): Record<string, string> {
  const env = Object.create(null) as Record<string, string>;
  for (const name of [...INHERITED, ...passthroughNames(parent)]) {
    const value = parent[name];
    if (value !== undefined) env[name] = value;
  }
  for (const [name, value] of Object.entries(grants)) if (value !== undefined) env[name] = value;
  return env;
}
