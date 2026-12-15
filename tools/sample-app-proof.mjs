#!/usr/bin/env node
// The recorded way to prove that targets/sample-app installs from its lockfile, builds and passes its own tests, without
// ever running the app's unsafe code in the operator's environment (GitLab #2986). The app plants command execution,
// file reads and code evaluation on purpose, and its next.config.js inlines whatever service key the caller's shell
// holds, so it is never installed, built or started by hand, and never in place.
//
// What this does: copies the tracked files of the app into a fresh temporary directory, then runs four commands there:
// `npm ci --ignore-scripts` (no install script of any package runs), `npm run build`, a load of every built route module
// (a small loader the proof writes into the copy: a route whose top level throws fails the proof) and `npm test`, each with an
// environment built from nothing: a PATH of absolute entries, a fresh HOME, no credential and no inherited variable. It
// starts no server. It is not Harvey's client-code sandbox: the build still evaluates the app's own source, which is
// why nothing of the operator's is in that environment. The sandboxed stand-up (`dynamic-validate --execute`) is the
// path that boots the app; this one is the build-only proof.
//
// Usage: node tools/sample-app-proof.mjs
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { trackedSampleFiles } from "./sample-app-history.mjs";

const SOURCE = resolve(dirname(fileURLToPath(import.meta.url)), "..", "targets", "sample-app");

/** The environment of every command here: built from nothing, never from the caller's. */
export function proofEnvironment(home) {
  const path = (process.env.PATH ?? "").split(delimiter).filter((entry) => isAbsolute(entry));
  return {
    PATH: path.length > 0 ? path.join(delimiter) : "/usr/bin:/bin",
    HOME: home,
    TMPDIR: home,
    LC_ALL: "C",
    CI: "1",
    NEXT_TELEMETRY_DISABLED: "1",
    npm_config_cache: join(home, ".npm"),
    npm_config_audit: "false",
    npm_config_fund: "false",
  };
}

/** The built module of every route the app tracks: a Pages Router API file and an App Router route handler. */
export function builtRoutes(files) {
  return files.flatMap((file) => {
    const pages = /^(pages\/api\/.+)\.(?:js|jsx|ts|tsx)$/.exec(file);
    if (pages) return [`.next/server/${pages[1]}.js`];
    const app = /^(app\/.+\/route)\.(?:js|ts)$/.exec(file);
    return app ? [`.next/server/${app[1]}.js`] : [];
  });
}

/**
 * The source of the loader the proof writes into the copy: one `require` per built route module, written with the path as a
 * literal. It runs each module's top level only (no handler is called, no server starts) and exits 1 if any throws, so a
 * route that cannot load under the supported install (`npm ci --ignore-scripts`) fails the proof.
 */
export function loaderSource(routes) {
  const loads = routes.map((route) => `  [${JSON.stringify(route)}, () => require(${JSON.stringify(`./${route}`)})],`).join("\n");
  return `const failures = [];\nconst loads = [\n${loads}\n];\nfor (const [route, load] of loads) {\n  try {\n    load();\n  } catch (error) {\n    failures.push(route + ": " + (error instanceof Error ? error.message.split("\\n")[0] : String(error)));\n  }\n}\nfor (const line of failures) process.stderr.write("load failed: " + line + "\\n");\nprocess.stdout.write("loaded " + (loads.length - failures.length) + " of " + loads.length + " route modules\\n");\nprocess.exit(failures.length === 0 ? 0 : 1);\n`;
}

/** Runs the proof; returns one { step, ok } per command and stops at the first failure. */
export function proveSampleApp({ source = SOURCE, log = () => undefined } = {}) {
  const files = trackedSampleFiles(source);
  const work = mkdtempSync(join(tmpdir(), "sample-app-proof-"));
  const app = join(work, "app");
  const env = proofEnvironment(work);
  const results = [];
  try {
    for (const file of files) {
      mkdirSync(dirname(join(app, file)), { recursive: true });
      copyFileSync(join(source, file), join(app, file));
    }
    const loader = ".sample-app-load-routes.cjs";
    const step = (name, command, args) => {
      log(`${name}: ${command} ${args.join(" ")}`);
      try {
        execFileSync(command, args, { cwd: app, env, stdio: ["ignore", "inherit", "inherit"], timeout: 600_000 });
        results.push({ step: name, ok: true });
      } catch {
        results.push({ step: name, ok: false });
        return false;
      }
      return true;
    };
    const loadRoutes = () => {
      writeFileSync(join(app, loader), loaderSource(builtRoutes(files)));
      return step("load", process.execPath, [loader]);
    };
    if (step("install", "npm", ["ci", "--ignore-scripts"]) && step("build", "npm", ["run", "build"]) && loadRoutes()) step("test", "npm", ["test"]);
    return results;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const results = proveSampleApp({ log: (line) => process.stdout.write(`${line}\n`) });
    for (const { step, ok } of results) process.stdout.write(`${step}: ${ok ? "ok" : "FAILED"}\n`);
    process.exit(results.length === 4 && results.every((r) => r.ok) ? 0 : 1);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
