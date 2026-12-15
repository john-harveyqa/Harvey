import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { builtRoutes, loaderSource, proofEnvironment, proveSampleApp } from "./sample-app-proof.mjs";

// GitLab #2986: the sample app is never installed, built or run with the operator's environment, because it plants
// command execution on purpose and its config inlines the caller's service key into the client bundle.
const saved = { ...process.env };
const scratch: string[] = [];
const temp = (label: string): string => {
  const dir = mkdtempSync(join(tmpdir(), `sample-proof-${label}-`));
  scratch.push(dir);
  return dir;
};
afterEach(() => {
  for (const path of scratch.splice(0)) rmSync(path, { recursive: true, force: true });
  for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
  Object.assign(process.env, saved);
});

describe("tools/sample-app-proof.mjs", () => {
  it("builds the environment of the install, build and test commands from nothing: no inherited variable, no relative PATH entry", () => {
    Object.assign(process.env, {
      SUPABASE_SERVICE_ROLE_KEY: "planted-service-key",
      GITHUB_TOKEN: "planted-token",
      NODE_OPTIONS: "--inspect",
      NPM_CONFIG_REGISTRY: "https://example.invalid/",
      PATH: `relative/bin${process.platform === "win32" ? ";" : ":"}/usr/bin${process.platform === "win32" ? ";" : ":"}.`,
    });
    const env = proofEnvironment("/work/home") as Record<string, string>;
    expect(Object.keys(env).sort()).toEqual(["CI", "HOME", "LC_ALL", "NEXT_TELEMETRY_DISABLED", "PATH", "TMPDIR", "npm_config_audit", "npm_config_cache", "npm_config_fund"]);
    expect(env.HOME).toBe("/work/home");
    expect(env.PATH).toBe("/usr/bin");
    expect(JSON.stringify(env)).not.toMatch(/planted|inspect|example\.invalid/);
  });

  it("runs `npm ci --ignore-scripts`, the build, the route load and the tests in a temporary copy, under the exact environment key set, with no network and no real npm", () => {
    const gitEnv = { PATH: process.env.PATH ?? "", HOME: tmpdir(), GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
    const git = (cwd: string, ...args: string[]): string => execFileSync("git", ["-C", cwd, ...args], { env: gitEnv, encoding: "utf8" });
    const source = temp("source");
    git(source, "init", "-q", "-b", "main");
    for (const [path, text] of Object.entries({ "package.json": '{"name":"fixture"}\n', "package-lock.json": "{}\n", "pages/api/ping.js": "export default 1;\n" })) {
      mkdirSync(dirname(join(source, path)), { recursive: true });
      writeFileSync(join(source, path), text);
    }
    git(source, "add", "-A");
    git(source, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "-m", "fixture");

    // A fake npm first on PATH: it records its argv, working directory and exact environment, and starts nothing.
    const bin = temp("bin");
    const record = join(temp("record"), "calls.jsonl");
    writeFileSync(
      join(bin, "npm"),
      `#!/usr/bin/env node\nrequire("node:fs").appendFileSync(${JSON.stringify(record)}, JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd(), env: process.env }) + "\\n");\n` +
        // The fake build writes the one built route module the fixture has, so the load step has something to load.
        `if (process.argv[2] === "run") { const fs = require("node:fs"); fs.mkdirSync(".next/server/pages/api", { recursive: true }); fs.writeFileSync(".next/server/pages/api/ping.js", "module.exports = {};"); }\n`,
    );
    chmodSync(join(bin, "npm"), 0o755);
    Object.assign(process.env, {
      PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`,
      SUPABASE_SERVICE_ROLE_KEY: "planted-service-key",
      NODE_OPTIONS: "--max-old-space-size=64",
      NPM_CONFIG_REGISTRY: "https://example.invalid/",
    });

    const results = proveSampleApp({ source }) as { step: string; ok: boolean }[];
    expect(results).toEqual([
      { step: "install", ok: true },
      { step: "build", ok: true },
      { step: "load", ok: true },
      { step: "test", ok: true },
    ]);

    const calls = readFileSync(record, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { argv: string[]; cwd: string; env: Record<string, string> });
    expect(calls.map((c) => c.argv)).toEqual([["ci", "--ignore-scripts"], ["run", "build"], ["test"]]);
    for (const call of calls) {
      // macOS adds __CF_USER_TEXT_ENCODING to every process it starts; the proof does not pass it. The light-suite
      // dependency tracer (tools/test-deps-trace.mjs) adds its own preload to every child of a traced test, which is
      // how main's run reads this file; NODE_OPTIONS is set aside only when it holds that one flag and nothing else,
      // so an inherited value still fails here.
      const tracerOnly = /^--import=\S*\/tools\/test-deps-trace\.mjs\S*$/;
      expect(Object.keys(call.env).filter((key) => key !== "__CF_USER_TEXT_ENCODING" && !(key === "NODE_OPTIONS" && tracerOnly.test(call.env[key]!))).sort()).toEqual(["CI", "HOME", "LC_ALL", "NEXT_TELEMETRY_DISABLED", "PATH", "TMPDIR", "npm_config_audit", "npm_config_cache", "npm_config_fund"]);
      expect(JSON.stringify(call.env)).not.toMatch(/planted|max-old-space|example\.invalid/);
      // Compared by folder names: macOS reports the working directory through /private, the temporary folder does not.
      expect(basename(call.cwd)).toBe("app");
      expect(basename(dirname(call.cwd))).toBe(basename(call.env.HOME!));
      expect(basename(call.env.HOME!)).toMatch(/^sample-app-proof-/);
      expect(call.cwd).not.toContain(basename(source));
    }
    expect(existsSync(join(source, "node_modules"))).toBe(false);
    expect(existsSync(calls[0]!.env.HOME!), "the temporary copy is removed afterwards").toBe(false);
  });

  it("names the built module of every Pages Router API file and App Router route handler, and of nothing else", () => {
    expect(builtRoutes(["pages/api/a.js", "pages/api/b/c.ts", "pages/index.tsx", "app/api/x/route.ts", "app/page.tsx", "lib/z.ts"])).toEqual([
      ".next/server/pages/api/a.js",
      ".next/server/pages/api/b/c.js",
      ".next/server/app/api/x/route.js",
    ]);
  });

  it("writes a loader that requires each built route by a literal path and fails when one throws", () => {
    const dir = temp("loader");
    mkdirSync(join(dir, ".next/server/pages/api"), { recursive: true });
    writeFileSync(join(dir, ".next/server/pages/api/ok.js"), "module.exports = {};");
    writeFileSync(join(dir, ".next/server/pages/api/bad.js"), 'throw new Error("cannot open a connection at load");');
    const run = (routes: string[]): { code: number; stderr: string } => {
      writeFileSync(join(dir, "loader.cjs"), loaderSource(routes) as string);
      try {
        execFileSync(process.execPath, ["loader.cjs"], { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
        return { code: 0, stderr: "" };
      } catch (error) {
        const failed = error as { status: number; stderr: Buffer };
        return { code: failed.status, stderr: failed.stderr.toString() };
      }
    };
    expect(run([".next/server/pages/api/ok.js"])).toEqual({ code: 0, stderr: "" });
    const bad = run([".next/server/pages/api/ok.js", ".next/server/pages/api/bad.js"]);
    expect(bad.code).toBe(1);
    expect(bad.stderr).toContain("load failed: .next/server/pages/api/bad.js: cannot open a connection at load");
    expect(run([".next/server/pages/api/bad.js", ".next/server/pages/api/ok.js"]).code).toBe(1);
  });
});
