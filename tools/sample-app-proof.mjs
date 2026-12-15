#!/usr/bin/env node
// The recorded way to prove that targets/sample-app installs from its lockfile, builds and passes its own tests, without
// ever running the app's unsafe code in the operator's environment (GitLab #2986). The app plants command execution,
// file reads and code evaluation on purpose, and its next.config.js inlines whatever service key the caller's shell
// holds, so it is never installed, built or started by hand, and never in place.
//
// What this does: copies the tracked files of the app into a fresh temporary directory, then runs three commands there:
// `npm ci --ignore-scripts` (no install script of any package runs), `npm run build` and `npm test`, each with an
// environment built from nothing: a PATH of absolute entries, a fresh HOME, no credential and no inherited variable. It
// starts no server. It is not Harvey's client-code sandbox: the build still evaluates the app's own source, which is
// why nothing of the operator's is in that environment. The sandboxed stand-up (`dynamic-validate --execute`) is the
// path that boots the app; this one is the build-only proof.
//
// Usage: node tools/sample-app-proof.mjs
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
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
    const step = (name, args) => {
      log(`${name}: npm ${args.join(" ")}`);
      try {
        execFileSync("npm", args, { cwd: app, env, stdio: ["ignore", "inherit", "inherit"] });
        results.push({ step: name, ok: true });
      } catch {
        results.push({ step: name, ok: false });
        return false;
      }
      return true;
    };
    if (step("install", ["ci", "--ignore-scripts"]) && step("build", ["run", "build"])) step("test", ["test"]);
    return results;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const results = proveSampleApp({ log: (line) => process.stdout.write(`${line}\n`) });
    for (const { step, ok } of results) process.stdout.write(`${step}: ${ok ? "ok" : "FAILED"}\n`);
    process.exit(results.length === 3 && results.every((r) => r.ok) ? 0 : 1);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
