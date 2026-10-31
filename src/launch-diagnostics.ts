// GitLab #1359, second layer. tools/harvey-tsx refuses unsafe Node diagnostics before the first
// Node process exists, and the root .pnpmfile.mjs (GitLab #1459) imports this function to refuse
// inside pnpm before pnpm's first spawn; those are the layers that keep the INHERITED environment
// off stderr. Launches that bypass both (node_modules/.bin/tsx, node --import tsx, pnpm with its
// pnpmfile skipped) have already disclosed the inherited environment by the time any Harvey module
// runs, and nothing here can retract those bytes. What this layer still prevents is Harvey's OWN later disclosure: under
// NODE_DEBUG=child_process every Harvey spawn prints its options, including environment values
// built at runtime that were never inherited (pentest's minted NEXTAUTH secret, for one), and a
// diagnostic report writes the whole environment again. src/cli/sync-stdio.ts refuses on it first.
//
// The rules mirror tools/harvey-tsx exactly; src/launcher-diagnostics.test.ts holds the shell
// launcher, this function and .pnpmfile.mjs to the same verdict over one matrix. Node runs this
// file unbuilt for .pnpmfile.mjs, so it must stay erasable TypeScript (types only, no enums).
const SAFE_NODE_DEBUG = new Set(["module", "timer"]);

// GitLab #1460: Node options are DENY BY DEFAULT. A hand-kept denylist missed --tls-keylog (writes
// TLS session secrets to a file) and --abort-on-uncaught-exception (a core dump holds the
// environment), and every Node release adds flags. Only the options below pass; every other flag
// Node accepts (process.allowedNodeEnvironmentFlags, which src/launcher-diagnostics.test.ts walks in
// full) is refused, including inspector, trace, report, profiler, heap-snapshot, perf-map,
// keylog, warning-redirect, snapshot and OpenSSL-config flags. `--no-X` passes only when `--X` does.
// tools/harvey-tsx carries the same list as SAFE_NODE_OPTIONS; the test holds the two to one verdict.
//
// Preloads (--require/-r, --import, --loader, --experimental-loader) are allowed deliberately: a
// preload is arbitrary code chosen by whoever controls the environment, and no flag rule can stop
// code that already runs with process.env in hand (that principal can equally replace PATH or
// node_modules). tsx itself launches Harvey with --require and --import, and the test suite injects
// observers the same way. Refusing them would break every launch and contain nothing.
const SAFE_NODE_OPTIONS = new Set([
  // Engine and memory tuning.
  "--max-old-space-size", "--max-old-space-size-percentage", "--max-semi-space-size", "--max-heap-size",
  "--stack-trace-limit", "--v8-pool-size", "--max-http-header-size", "--jitless", "--zero-fill-buffers",
  "--secure-heap", "--secure-heap-min",
  // Module resolution and preloads (see above).
  "--require", "-r", "--import", "--loader", "--experimental-loader", "--conditions", "-C", "--input-type",
  "--preserve-symlinks", "--preserve-symlinks-main", "--enable-source-maps", "--entry-url",
  "--experimental-strip-types", "--strip-types", "--experimental-transform-types", "--experimental-require-module",
  "--require-module", "--experimental-detect-module", "--experimental-vm-modules", "--experimental-import-meta-resolve",
  "--experimental-json-modules", "--experimental-wasm-modules", "--experimental-specifier-resolution",
  "--es-module-specifier-resolution", "--experimental-modules", "--experimental-top-level-await",
  // Warnings and deprecations (printed messages carry no environment).
  "--warnings", "--deprecation", "--disable-warning", "--pending-deprecation", "--throw-deprecation", "--unhandled-rejections",
  // Network and CA selection.
  "--dns-result-order", "--use-openssl-ca", "--use-system-ca", "--use-bundled-ca", "--network-family-autoselection",
  "--enable-network-family-autoselection", "--network-family-autoselection-attempt-timeout",
  // Hardening, globals and process identity.
  "--title", "--expose-gc", "--frozen-intrinsics", "--disable-proto", "--disallow-code-generation-from-strings",
  "--disable-sigusr1", "--force-context-aware", "--permission", "--allow-fs-read", "--allow-fs-write",
  "--allow-child-process", "--allow-worker", "--allow-wasi", "--allow-addons", "--addons", "--icu-data-dir",
  "--napi-modules", "--async-context-frame", "--experimental-fetch", "--experimental-global-webcrypto",
  "--experimental-global-customevent", "--experimental-global-navigator", "--experimental-websocket",
  "--experimental-eventsource", "--experimental-abortcontroller", "--experimental-worker", "--experimental-sqlite",
  "--experimental-shadow-realm", "--experimental-repl-await", "--experimental-import-text",
]);

// Node strips `"` quoting and `\` escapes from NODE_OPTIONS and accepts `_` for `-` in option names,
// so `"--report-uncaught-exception"` and `--cpu_prof` are the same flags as their plain spellings.
// A token that does not start with `-` is the value of the option before it (`--require ./x`).
// Returns the refused option's NAME only: a value can be a path or a secret and is never echoed.
function unsafeNodeFlag(token: string, alsoSafe: ReadonlySet<string>): string | null {
  const normalized = token.replace(/["\\]/g, "").replace(/_/g, "-");
  if (!normalized.startsWith("-")) return null;
  const name = normalized.split("=", 1)[0]!;
  const base = name.startsWith("--no-") ? `--${name.slice(5)}` : name;
  return SAFE_NODE_OPTIONS.has(base) || alsoSafe.has(name) ? null : name;
}

function firstUnsafe(tokens: readonly string[], alsoSafe: ReadonlySet<string>): string | null {
  for (const token of tokens) {
    const unsafe = unsafeNodeFlag(token, alsoSafe);
    if (unsafe !== null) return unsafe;
  }
  return null;
}

// One rule for NODE_OPTIONS and pnpm's nodeOptions setting (GitLab #1572), which pnpm hands its
// children as their whole NODE_OPTIONS.
export function unsafeNodeOption(options: string | undefined): string | null {
  return firstUnsafe((options ?? "").split(/\s+/), new Set());
}

// The same rule for a command line's process.execArgv (GitLab #1460), plus the inline-script options
// Node accepts only there (`node --input-type=module -e '…'`; NODE_OPTIONS refuses them itself).
// Their script is the next token, which does not start with `-`.
const COMMAND_LINE_ONLY = new Set(["-e", "--eval", "-p", "--print"]);
export function unsafeNodeArgument(execArgv: readonly string[]): string | null {
  return firstUnsafe(execArgv, COMMAND_LINE_ONLY);
}

type UnsafeNodeDiagnostic = "NODE_DEBUG_NATIVE" | "NODE_DEBUG" | "NODE_OPTIONS";

export function unsafeNodeDiagnostic(env: NodeJS.ProcessEnv): UnsafeNodeDiagnostic | null {
  if (env.NODE_DEBUG_NATIVE) return "NODE_DEBUG_NATIVE";
  const channels = (env.NODE_DEBUG ?? "").split(/[,\s]+/).filter(Boolean);
  if (channels.some((channel) => !SAFE_NODE_DEBUG.has(channel.toLowerCase()))) return "NODE_DEBUG";
  if (unsafeNodeOption(env.NODE_OPTIONS) !== null) return "NODE_OPTIONS";
  return null;
}
