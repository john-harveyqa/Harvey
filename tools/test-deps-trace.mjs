// Light-suite dependency tracer (GitLab #1603). One implementation, loaded two ways:
//
//   - as a vitest setup file's import (tools/test-deps-trace-setup.ts), where the running test file
//     is read from the worker and every repo path the test touches is attributed to it;
//   - as `--import` in NODE_OPTIONS of every child process the traced test spawns, where the test is
//     read from HARVEY_TEST_DEPS_TEST. Children inherit the variable, so grandchildren are traced too.
//
// Every path under the repo root that any patched call touches is appended as one JSON line to
// HARVEY_TEST_DEPS_OUT, except text that is neither on disk nor path-shaped (an inline program passed
// to a child, GitLab #3248). The CLI (src/cli/test-deps.ts) decides which of those are tracked files,
// directories, or probes of absent paths, so this file needs no knowledge of git and no state beyond a
// per-process dedup set. Plain JS with no imports from src/: a child may be a bare `node`, with no tsx
// loader in front of it.
//
// Three surfaces are patched, and the ESM facades re-synced so named imports see the patches:
//   fs             sync, callback and promise forms of every read/list/probe call, plus globs;
//   child_process  the spawn family, to (1) inject this tracer into Node children through
//                  NODE_OPTIONS, (2) classify git commands run inside the repo, (3) record file and
//                  directory arguments of every child, and (4) disclose children it does not enter;
//   module         resolve/load hooks (children only) so the modules a CLI loads are recorded; in the
//                  vitest worker the setup file reads vite-node's module cache instead. A specifier that
//                  does not resolve is recorded too, in both (GitLab #3248).
import { Buffer } from "node:buffer";
import childProcess from "node:child_process";
import fs from "node:fs";
import module from "node:module";
import path from "node:path";
import { fileURLToPath, URL } from "node:url";

const INSTALLED = Symbol.for("harvey.test-deps-trace");
const SELF_URL = import.meta.url;

/** Git subcommands whose result depends on tracked paths' NAMES under their pathspecs. */
const GIT_LISTING = new Set(["ls-files", "ls-tree"]);
/** Git subcommands whose result depends on tracked CONTENT under their pathspecs. */
const GIT_CONTENT = new Set(["grep"]);
/** Git subcommands that read no tracked path: repository metadata only. */
const GIT_METADATA = new Set([
  "rev-parse", "config", "remote", "var", "version", "--version", "symbolic-ref", "merge-base",
  "rev-list", "for-each-ref", "branch", "tag", "describe", "worktree", "init", "clone", "fetch",
  "show-ref", "name-rev", "check-ref-format", "help", "--help",
]);

// The absent-edge rule (GitLab #3248): what a look that found nothing may put into the manifest. The manifest is a
// public artifact and the tracer sees every argument of a child process, so an inline program, a message or a machine
// path would otherwise be published. A dropped look leaves no edge, which is what the manifest held before #3248.
// This block stands in src/test-deps.ts and tools/test-deps-trace.mjs, the same but for the types: the tracer runs in a
// bare `node` and loads nothing from src/, and the review tooling follows the selector's imports only inside src/.
// src/test-deps.test.ts compares the two.
const ABSENT_MAX_LENGTH = 4096;
/** Shorter for text with a wildcard, because what a match costs grows with the pattern. */
const ABSENT_MAX_GLOB_LENGTH = 256;
/** Letters, digits and the punctuation of ordinary file names and globs. No whitespace, control character, quote, colon, semicolon, parenthesis, equals sign or backslash. */
const PATH_TEXT = /^[\p{L}\p{N}_.\-@+~$/[\]{},*?]+$/u;
/** A slash straight after one of these starts an absolute path inside a list, a flag or a home shorthand. */
const EMBEDDED_ABSOLUTE = /[,@+~${]\//;
/** A `..` segment, or any `..` inside a glob with braces: a numeric range expands to as many patterns as it counts. */
const CLIMBS_OR_RANGES = /(?:^|\/)\.\.(?:\/|$)|\{.*\.\./;

/** Whether `text`, as the caller wrote it (absolute and `..` forms included), reads as one path or glob. */
function isPathText(text) {
  return text.length <= ABSENT_MAX_LENGTH && PATH_TEXT.test(text) && !EMBEDDED_ABSOLUTE.test(text);
}

/**
 * Whether `path` may be an `absent` edge: repository-relative path or glob text whose match against one added path has a
 * bounded cost. MEASURED 2026-12-26 on Node 24.19.0 with node:path's matchesGlob: the slowest accepted pattern found (two
 * groups of five alternatives, eight opening brackets, one star, 256 characters) took about 10 ms a path, 48 s for 5,000
 * added paths; the searches that found it prove no maximum. A third star took one path to 50 ms, and 2,000 opening
 * brackets took it to 15.7 s.
 */
function isAbsentEdge(path) {
  if (!isPathText(path) || /^[-/]/.test(path) || CLIMBS_OR_RANGES.test(path)) return false;
  const count = (character) => path.split(character).length - 1;
  const segments = path.split("/");
  const globstars = segments.filter((segment) => segment === "**").length;
  if (/[*?[{]/.test(path) && path.length > ABSENT_MAX_GLOB_LENGTH) return false;
  return globstars <= 3 && count("*") - 2 * globstars <= 2 && count("{") <= 2 && count(",") <= 8 && count("[") <= 8;
}
// End of the absent-edge rule.

/** Whether an argument of a child that names nothing on disk still reads as a file: it has a slash or a file extension. A bare word may be any value. */
const namesFile = (text) => text.includes("/") || /[^.]\.[A-Za-z0-9]{1,10}$/.test(text);

function toPathString(value) {
  if (typeof value === "string") return value;
  if (value instanceof URL) return value.protocol === "file:" ? fileURLToPath(value) : null;
  if (Buffer.isBuffer(value)) return value.toString();
  return null;
}

/** This module as an `--import` flag that carries its own configuration in the URL query. */
export function tracerImportFlag({ out, root, test }) {
  const url = new URL(SELF_URL);
  url.search = "";
  url.searchParams.set("out", out);
  url.searchParams.set("root", root);
  url.searchParams.set("test", test);
  // Must stay last, and must not end in a TypeScript-looking suffix. tsx scans NODE_OPTIONS
  // `--import` specifiers with /\.(?:[cm]?ts|tsx)(?:[?#].*)?$/ and, on a match, decides a TypeScript
  // preload is present and abandons its in-thread registerHooks path for the loader-worker thread,
  // where esbuild starts a service child process. A `test=...x.test.ts` query tail matched (#1616).
  url.searchParams.set("end", "1");
  return `--import=${url.href}`;
}

export function installTestDepsTrace({ root, out, test, child = false }) {
  const existing = globalThis[INSTALLED];
  if (existing) { existing.test = test; return existing; }
  const state = { root, out, test, child, seen: new Set() };
  globalThis[INSTALLED] = state;
  const { appendFileSync: append, lstatSync } = fs;
  const prefix = root.endsWith("/") ? root : `${root}/`;

  function emit(kind, rel) {
    let testFile;
    try { testFile = state.test(); } catch { testFile = null; }
    if (!testFile) return;
    const key = `${testFile}\0${kind}\0${rel}`;
    if (state.seen.has(key)) return;
    state.seen.add(key);
    const line = child ? { test: testFile, kind, path: rel, child: true } : { test: testFile, kind, path: rel };
    try { append(out, `${JSON.stringify(line)}\n`); } catch { /* tracing never fails the traced test */ }
  }

  /** Repo-relative form of `value` resolved against `cwd`, or null when it is outside the repo. */
  function relative(value, cwd = process.cwd()) {
    const raw = toPathString(value);
    if (raw === null) return null;
    const abs = path.resolve(cwd, raw);
    if (abs === root) return "";
    if (!abs.startsWith(prefix)) return null;
    const rel = abs.slice(prefix.length);
    if (rel === "node_modules" || rel.startsWith("node_modules/") || rel.includes("/node_modules/")) return null;
    if (rel === ".git" || rel.startsWith(".git/")) return null;
    return rel;
  }

  /** What stands at a repository path (a symlink itself, not its target), or null, read without recording a look. */
  function present(rel) {
    try { return rel === null ? null : lstatSync(path.join(root, rel)); } catch { return null; }
  }

  function record(kind, value, cwd) {
    try {
      const rel = relative(value, cwd);
      if (rel === null) return;
      const raw = toPathString(value);
      if (isAbsentEdge(rel) && isPathText(raw.startsWith(prefix) ? raw.slice(prefix.length) : raw)) emit(kind, rel);
      else if (present(rel)) emit(kind, rel);
    } catch { /* never throw into the caller */ }
  }
  state.record = record;

  // ---- fs -------------------------------------------------------------------------------------
  // The wrapper keeps the original's own properties: graceful-fs (under pnpm) calls
  // `fs.realpath.native`, and a wrapper without it fails every pnpm child with "is not a function".
  const wrapped = (original, kind) => {
    const wrapper = function (first, ...rest) { record(kind, first); return original.call(this, first, ...rest); };
    for (const key of Object.keys(original)) wrapper[key] = typeof original[key] === "function" ? wrapped(original[key], kind) : original[key];
    return wrapper;
  };
  const patch = (target, name, kind) => {
    const original = target[name];
    if (typeof original !== "function") return;
    target[name] = wrapped(original, kind);
  };
  // A glob takes one pattern or several, against options.cwd.
  const patchGlob = (target, name) => {
    const original = target[name];
    if (typeof original !== "function") return;
    target[name] = Object.assign(function (patterns, options, ...rest) {
      for (const pattern of [patterns].flat()) record("list", pattern, toPathString(options?.cwd) ?? undefined);
      return original.call(this, patterns, options, ...rest);
    }, original);
  };
  for (const name of ["readFileSync", "openSync", "realpathSync", "readlinkSync", "createReadStream", "copyFileSync", "watch", "watchFile"]) patch(fs, name, "read");
  for (const name of ["readdirSync", "opendirSync"]) patch(fs, name, "list");
  patchGlob(fs, "globSync"); patchGlob(fs, "glob"); patchGlob(fs.promises, "glob");
  for (const name of ["existsSync", "statSync", "lstatSync", "accessSync", "statfsSync"]) patch(fs, name, "probe");
  for (const name of ["readFile", "open", "realpath", "readlink", "copyFile"]) { patch(fs, name, "read"); patch(fs.promises, name, "read"); }
  for (const name of ["readdir", "opendir"]) { patch(fs, name, "list"); patch(fs.promises, name, "list"); }
  for (const name of ["stat", "lstat", "access", "statfs"]) { patch(fs, name, "probe"); patch(fs.promises, name, "probe"); }

  // ---- child_process ---------------------------------------------------------------------------
  const currentTest = () => { try { return state.test() || null; } catch { return null; } };

  const tracerImport = (testFile) => tracerImportFlag({ out, root, test: testFile });

  /**
   * Environment a non-Node launcher (tsx, pnpm, bash, ...) hands on: the caller's choice plus this
   * tracer in NODE_OPTIONS, so whichever Node process it eventually starts is traced. A sealed
   * environment (no PATH) is left exactly as given: a child without PATH is not reaching for repo
   * tooling, and its argument files are still recorded.
   */
  function childEnv(env) {
    const base = env ?? process.env;
    if (env && !("PATH" in env)) return env;
    const testFile = currentTest();
    if (!testFile) return base;
    const flag = tracerImport(testFile);
    const options = String(base.NODE_OPTIONS ?? "");
    if (options.includes(flag)) return base;
    return { ...base, NODE_OPTIONS: options ? `${options} ${flag}` : flag };
  }

  const isNode = (command) => command === process.execPath || path.basename(command) === "node";
  // GitLab #2321: a Python child keeps the environment its caller built, as a Node child does. Harvey starts every
  // Python child through src/python-child.ts with an environment built from scratch, and the tests of that seam assert
  // the exact variable names the child receives; NODE_OPTIONS added here made them fail only under this tracer.
  // MEASURED 2026-11-28 (git grep over the light-suite tests): no Python program a test starts runs Node, so this
  // tracer has no descendant to reach through it.
  const isPython = (command) => /^python(?:[23](?:\.\d+)*)?$/.test(path.basename(command));
  // GitLab #2424: the same rule for a git child, by the program started (`git` or a path ending in `/git`), and only when no shell
  // starts it: a shell line or `shell: true` runs /bin/sh, whose first word says nothing about what a later command in the
  // line starts, so those keep the tracer. The
  // launcher in src/client-git.ts builds git's whole environment and its test asserts the exact names, so NODE_OPTIONS
  // added here turned main red in the traced run only. What is lost: a fake `git` written in Node is not traced.
  // MEASURED 2026-11-30 (git grep '#!${process.execPath}' over the light-suite tests, each file read): 5 files start
  // one (src/client-git.test.ts, src/corpus-drift-relevance.test.ts, src/cli/corpus-drift-relevance.test.ts,
  // src/scan/corpus-clone.test.ts, src/cli/validate-source-recall.test.ts); each is written to a scratch directory and
  // reads no repository file, so no dependency edge is lost. Real git runs no Node.
  const isGit = (command) => path.basename(command) === "git";

  function cwdOf(options) {
    const cwd = options && typeof options === "object" ? toPathString(options.cwd) : null;
    return cwd ? path.resolve(process.cwd(), cwd) : process.cwd();
  }

  /** Git pathspecs after the subcommand: positional arguments, or everything after `--`. */
  function gitPathspecs(args) {
    const dash = args.indexOf("--");
    const positional = dash >= 0 ? args.slice(dash + 1) : args.filter((a) => !a.startsWith("-"));
    return positional;
  }

  function recordGit(args, cwd) {
    let dir = cwd;
    let index = 0;
    while (index < args.length && args[index].startsWith("-")) {
      const flag = args[index];
      if (flag === "-C" && args[index + 1] !== undefined) { dir = path.resolve(dir, args[index + 1]); index += 2; continue; }
      if (flag === "-c" || flag === "--git-dir" || flag === "--work-tree") { index += 2; continue; }
      index += 1;
    }
    const sub = args[index];
    const rest = args.slice(index + 1);
    const relCwd = relative(dir);
    if (relCwd === null || sub === undefined) return;
    if (GIT_METADATA.has(sub)) return;
    if (GIT_LISTING.has(sub) || GIT_CONTENT.has(sub)) {
      const kind = GIT_LISTING.has(sub) ? "list" : "content";
      const specs = gitPathspecs(rest);
      if (specs.length === 0) emit(kind, relCwd);
      for (const spec of specs) {
        const text = spec.replace(/[*?[].*$/, "");
        // `git grep` takes its search text without `--` too, and that is any text, like a bare argument of another child.
        if (namesFile(text) || present(relative(text, dir))) record(kind, text, dir);
      }
      return;
    }
    emit("repo", `git ${sub}`);
  }

  /** Whether `command` names a program that can start: a test probing a missing binary reads nothing. */
  function resolvable(command, cwd, env) {
    if (command.includes("/")) return fs.existsSync(path.resolve(cwd, command));
    const dirs = String((env ?? process.env).PATH ?? "").split(path.delimiter).filter(Boolean);
    return dirs.some((dir) => fs.existsSync(path.join(dir, command)));
  }

  function recordChild(file, args, options) {
    try {
      const cwd = cwdOf(options);
      const command = toPathString(file) ?? "";
      const base = path.basename(command);
      const argv = (args ?? []).map((a) => toPathString(a) ?? "");
      if (base === "git") { recordGit(argv, cwd); return; }
      // The command itself and every argument that names a repo file or directory: a shell script
      // run from the repo is an input even though its own reads are invisible from here.
      let touchesRepo = relative(cwd) !== null;
      for (const arg of [command, ...argv]) {
        const candidate = arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : arg;
        if (candidate.startsWith("-") || candidate === "") continue;
        const rel = relative(candidate, cwd);
        if (rel === null) continue;
        const stat = present(rel);
        if (stat?.isFile()) { emit("read", rel); touchesRepo = true; }
        else if (stat?.isDirectory()) { emit("content", rel); touchesRepo = true; }
        else if (stat) emit("probe", rel); // a symlink, FIFO, socket or device is there, however it was named
        // Nothing is there. Neither the value of an assignment (it may be anything, a secret included) nor a bare command name, which is looked up on PATH.
        else if (!arg.includes("=") && (arg !== command || command.includes("/")) && namesFile(arg)) record("probe", arg, cwd);
      }
      // A child this tracer does not enter (not a Node or shell launcher) is disclosed as opaque when
      // it runs in the repo or was handed a repo path; src/test-selection-policy.ts names the few
      // such programs that read nothing (sysctl, ps, ...). A child confined to a scratch directory
      // with scratch arguments depends on nothing here.
      const launcher = ["node", "tsx", "harvey-tsx", "pnpm", "npx", "npm", "corepack", "bash", "sh", "zsh", "env"].includes(base) || command === process.execPath;
      if (!launcher && touchesRepo && resolvable(command, cwd, options?.env)) emit("opaque", base);
    } catch { /* never throw into the caller */ }
  }

  function splitShell(command) {
    const text = toPathString(command) ?? "";
    const tokens = text.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
    return tokens.map((t) => t.replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1"));
  }

  const isOptions = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

  /**
   * The call with this tracer attached and the child recorded. A Node child gets the tracer as its
   * first argument (`--import=<this module>?out=..&root=..&test=..`) and its environment untouched:
   * the environment-hygiene tests assert the exact variable names a child receives, and Node reads
   * its own options from argv before the program sees `process.argv`. `fork` has no argv slot for
   * Node options, so it gets `execArgv`. A Python interpreter or git started without a shell keeps its environment too (isPython, isGit). Every other
   * launcher gets NODE_OPTIONS in its environment.
   */
  const traced = (shape, callArgs) => {
    const { file, args, optionsIndex, fork, shell } = shape(callArgs);
    const next = [...callArgs];
    const command = toPathString(file) ?? "";
    const testFile = currentTest();
    // `execFile(file, undefined, options)` and `execFile(file, args, callback)` are both legal:
    // the options object is the first one after the args slot, else one is inserted there, ahead
    // of any callback.
    let at = optionsIndex;
    while (at < next.length && next[at] === undefined) at++;
    if (!(at < next.length && isOptions(next[at]))) {
      at = optionsIndex;
      if (at < next.length && next[at] === undefined) next[at] = {}; else next.splice(at, 0, {});
    }
    const options = { ...next[at] };
    if (fork && testFile) options.execArgv = [...(options.execArgv ?? process.execArgv), tracerImport(testFile)];
    else if (isNode(command) && testFile && !fork && !shell) {
      const injected = [tracerImport(testFile), ...args];
      if (Array.isArray(next[1])) next[1] = injected; else next.splice(1, 0, injected);
      if (!Array.isArray(callArgs[1])) at += 1;
    } else if (shell || options.shell || !(isPython(command) || isGit(command))) options.env = childEnv(options.env);
    next[at] = options;
    recordChild(file, args, options);
    return next;
  };

  const cp = childProcess;
  const custom = Symbol.for("nodejs.util.promisify.custom");
  const wrap = (name, shape) => {
    const original = cp[name];
    if (typeof original !== "function") return;
    const wrapper = function (...callArgs) {
      let next = callArgs;
      try { next = traced(shape, callArgs); } catch { next = callArgs; }
      return original.apply(this, next);
    };
    // `promisify(execFile)` resolves `{ stdout, stderr }` only through this symbol; a wrapper
    // without it resolves a bare string and every `const { stdout } = await ...` reads undefined
    // (MEASURED 2026-10-28: 15 light files red under trace, all through promisified execFile).
    if (typeof original[custom] === "function") {
      wrapper[custom] = function (...callArgs) {
        let next = callArgs;
        try { next = traced(shape, callArgs); } catch { next = callArgs; }
        return original[custom].apply(this, next);
      };
    }
    cp[name] = wrapper;
  };
  // spawn/spawnSync/execFile/execFileSync: (file, args?, options?) — args optional.
  const fileArgs = (callArgs) => {
    const hasArgs = Array.isArray(callArgs[1]);
    return { file: callArgs[0], args: hasArgs ? callArgs[1] : [], optionsIndex: hasArgs ? 2 : 1 };
  };
  // exec/execSync: (command, options?) — a shell line.
  const shellArgs = (callArgs) => {
    const [first, ...rest] = splitShell(callArgs[0]);
    return { file: first ?? "", args: rest, optionsIndex: 1, shell: true };
  };
  const forkArgs = (callArgs) => {
    const hasArgs = Array.isArray(callArgs[1]);
    return { file: process.execPath, args: [callArgs[0], ...(hasArgs ? callArgs[1] : [])], optionsIndex: hasArgs ? 2 : 1, fork: true };
  };
  wrap("spawn", fileArgs); wrap("spawnSync", fileArgs); wrap("execFile", fileArgs); wrap("execFileSync", fileArgs);
  wrap("exec", shellArgs); wrap("execSync", shellArgs); wrap("fork", forkArgs);

  // GitLab #3248: a require() or require.resolve() that finds nothing goes through no patched fs call.
  const resolveFilename = module._resolveFilename;
  module._resolveFilename = function (request, parent, ...rest) {
    try {
      return resolveFilename.call(this, request, parent, ...rest);
    } catch (error) {
      recordMissingModule(request, parent?.filename);
      throw error;
    }
  };

  module.syncBuiltinESMExports();
  return state;
}

/**
 * GitLab #3248: a module specifier that did not resolve, as a probe of the path it names; meetsAbsent in
 * src/test-deps.ts knows which files would satisfy it. A bare specifier names a package, not a repository path.
 * `importer` is a file URL or path; without one the specifier is read against the repository root, as vite-node does.
 */
export function recordMissingModule(specifier, importer) {
  const state = globalThis[INSTALLED];
  if (!state || typeof specifier !== "string") return;
  try {
    const local = (value) => (value.startsWith("file://") ? fileURLToPath(value) : value.replace(/^\/@fs\//, "/")).replace(/[?#].*$/, "");
    const wanted = local(specifier);
    if (!path.isAbsolute(wanted) && !/^\.\.?(?:\/|$)/.test(wanted)) return;
    state.record("probe", path.resolve(importer ? path.dirname(local(importer)) : state.root, wanted));
  } catch { /* never throw into the caller */ }
}

/** Record a loaded module URL as an import edge (children: from the loader hooks; workers: from vite-node's cache). */
export function recordModule(id) {
  const state = globalThis[INSTALLED];
  if (!state) return;
  let value = id;
  if (typeof value === "string" && value.startsWith("file://")) { try { value = fileURLToPath(value); } catch { return; } }
  if (typeof value !== "string") return;
  value = value.replace(/^\/@fs\//, "/").replace(/[?#].*$/, "");
  const prefix = state.root.endsWith("/") ? state.root : `${state.root}/`;
  if (!value.startsWith(prefix)) return;
  const rel = value.slice(prefix.length);
  if (rel.startsWith("node_modules/") || rel.includes("/node_modules/")) return;
  const key = `${state.test()}\0import\0${rel}`;
  if (state.seen.has(key)) return;
  state.seen.add(key);
  const line = state.child ? { test: state.test(), kind: "import", path: rel, child: true } : { test: state.test(), kind: "import", path: rel };
  try { fs.appendFileSync(state.out, `${JSON.stringify(line)}\n`); } catch { /* never fail the traced process */ }
}

// Child-process mode: installed from the environment, with loader hooks for the module graph.
//
// The hooks are the synchronous, in-thread `registerHooks` form on purpose. `module.register` runs
// hooks on a separate thread, and MEASURED 2026-10-28 that thread leaks into the traced program:
// `--cpu-prof` writes a second profile for it, and a module-not-found error crossing the thread
// boundary loses its `code`, so pnpm reported "Error during pnpmfile execution" instead of treating
// an absent pnpmfile as absent (3 launcher-diagnostics tests red under trace, green without).
const query = new URL(SELF_URL).searchParams;
const childConfig = query.get("out") && query.get("root") && query.get("test") ? { out: query.get("out"), root: query.get("root"), test: query.get("test") } : null;
// A process whose environment names a different trace file is the subject of its own trace: an
// inner test-deps run started by a traced test (GitLab #1857). Installing the outer tracer here
// would let the inner setup file re-point the outer state's attribution at the inner tests, and
// their records (`a.test.ts`, `b.test.ts` from a fixture) would reach the outer manifest.
const nested = childConfig !== null && process.env.HARVEY_TEST_DEPS_OUT !== undefined && process.env.HARVEY_TEST_DEPS_OUT !== childConfig.out;
if (childConfig && !nested && !globalThis[INSTALLED]) {
  installTestDepsTrace({ root: childConfig.root, out: childConfig.out, test: () => childConfig.test, child: true });
  module.registerHooks({
    resolve(specifier, context, nextResolve) {
      let result;
      try {
        result = nextResolve(specifier, context);
      } catch (error) {
        recordMissingModule(specifier, context.parentURL);
        throw error;
      }
      recordModule(result.url);
      return result;
    },
    load(url, context, nextLoad) {
      recordModule(url);
      return nextLoad(url, context);
    },
  });
}
