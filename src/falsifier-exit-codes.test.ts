// #1426 — A FALSIFIER THAT COULD NOT RUN MUST SAY SO, NOT SAY "THE BLOCKER HOLDS".
//
// `revalidateReasons` maps 127 (and a signal/timeout) to UNVERIFIABLE and every other non-zero to
// "holds". That contract is only safe if the commands themselves reserve 127 for "I could not look",
// and MEASURED 2026-07-31 over the whole population they did not. The population is 34 offline
// empirical falsifiers under `offlineFalsifiers()`'s own filter; 3 are the pure-existence rows
// exempted below, leaving 31 non-existence-test falsifiers of which **19 returned something other
// than 127** when the path they read was absent (22 of 34 counting the exempt three). THREE of the 19
// returned **0** — a lookup that read nothing reporting the blocker GONE. Two are the real defect
// (src/disclosure-venue.ts:77, src/test-only-exports.ts:32); the third, src/alert-paths.ts:50, is a
// NETWORK lookup whose 0 was correct — the self-retiring `gh api` row #1422 discharges. Derivation
// and the re-run recipe: docs/design/recorded-reasons.md.
//
// The two ways it happens, both boring and both silent:
//   • a bare `grep PATTERN FILE` exits **2** when FILE is renamed or deleted, not 1;
//   • a pipeline exits with its LAST stage's code, and `set -o pipefail` is not portable here —
//     `revalidateReasons` runs `spawnSync("sh", …)` and `/bin/sh` on a Linux runner is dash.
//
// Two arms, because neither alone is enough. The STRUCTURAL arm is cheap and total. The EMPIRICAL arm
// actually runs each command with its input absent, which is the only thing that can catch a guard
// that is present but wrong (the #1345 shape: a `grep -q CLOSED` over an API answering lowercase
// `closed` exits 1 in both directions and re-tests nothing).
//
// Two categories are exempt and both are DERIVED from the command, not listed by hand — a hand-kept
// list is the suppression the reason registry refuses everywhere else:
//   • a PURE EXISTENCE TEST (`test -f X`, `ls X`) has no cannot-run state distinct from its answer.
//     The file's absence IS the claim ("no live-captured fixture exists yet").
//   • a NETWORK falsifier reads the world, not the checkout, so an empty cwd reproduces no state it
//     could report on. Those carry their own `command -v curl … || exit 127` guards, which the
//     structural arm still holds them to.

import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_ROOTS, collectReasons, reasonKind } from "./recorded-reasons.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** The command's whole body is an existence check, so absence is its answer rather than its failure. */
const PURE_EXISTENCE = /^(?:test\s+-[a-z]\s|ls\s)[^;|&]*$/;
const READS_NETWORK = /\bcurl\b|\bgh\s|\bnpm\s+pack\b/;

interface Falsifier {
  at: string;
  command: string;
}

function offlineFalsifiers(): Falsifier[] {
  return collectReasons(DEFAULT_ROOTS, REPO_ROOT).flatMap((r) => {
    const command = r.fields.FALSIFIER;
    if (reasonKind(r) !== "empirical" || !command) return [];
    // A live-tier command names targets nobody stands up here, and its <placeholder>s are not bound
    // on this run — `revalidateReasons` reports both as SKIPPED-LIVE/UNVERIFIABLE without running it.
    if (r.fields["FALSIFIER-TIER"] || /<[a-z][a-z0-9-]*>/.test(command)) return [];
    return [{ at: `${r.file}:${r.line}`, command }];
  });
}

function exitCodeInEmptyDir(command: string): number {
  const dir = mkdtempSync(resolve(tmpdir(), "harvey-falsifier-"));
  try {
    execFileSync("sh", ["-c", command], { cwd: dir, stdio: "ignore", timeout: 60_000 });
    return 0;
  } catch (e) {
    return (e as { status?: number }).status ?? -1;
  }
}

describe("a falsifier that cannot run exits 127, never 'the blocker holds' (#1426)", () => {
  // Read in a hook, not while collecting (#1490): a throw at collection leaves no test to fail.
  let all: Falsifier[];
  beforeAll(() => { all = offlineFalsifiers(); });

  // A rule with a population of zero is a guess (#1345). These counts also stop a future refactor
  // from emptying the two arms below by narrowing what offlineFalsifiers() returns.
  it("has a population to score", () => {
    expect(all.length).toBeGreaterThan(20);
    expect(all.filter((f) => !PURE_EXISTENCE.test(f.command) && !READS_NETWORK.test(f.command)).length).toBeGreaterThan(15);
  });

  it("every non-existence-test falsifier carries an explicit exit-127 branch", () => {
    const unguarded = all.filter((f) => !PURE_EXISTENCE.test(f.command) && !f.command.includes("exit 127"));
    expect(unguarded.map((f) => `${f.at}  ${f.command.slice(0, 100)}`)).toEqual([]);
  });

  // The 30s is not padding, it is the measurement. This arm spawns one `sh -c` per falsifier and its
  // wall time straddles vitest's 5s default: MEASURED 2026-07-31 on `origin/main` with NO local
  // changes, three consecutive runs of this file alone gave 2755ms, then 5597ms FAIL, then 6091ms
  // FAIL. A gate that goes red on scheduling noise is read as noise, which is how a real 127
  // regression would get re-run away. Well inside #1120's standing 60s ceiling for the light suite.
  it("every checkout-reading falsifier exits 127 with its input absent, not 1 or 2", () => {
    const wrong = all
      .filter((f) => !PURE_EXISTENCE.test(f.command) && !READS_NETWORK.test(f.command))
      .map((f) => ({ at: f.at, code: exitCodeInEmptyDir(f.command) }))
      .filter((r) => r.code !== 127);
    expect(wrong).toEqual([]);
  });

  // Both arms have to be able to fail, and on the exact shapes that shipped — a bare grep (exit 2)
  // and an unguarded pipeline whose first stage dies (the last stage's exit 1 wins).
  it("both arms reject the two shapes this issue found", () => {
    const bareGrep = "grep -q HARVEY_CONSERVATION_E2E .github/workflows/ci.yml";
    const pipeline = 'grep -E "^export const SOURCE_FILE" src/detectors/load-sources.ts | grep -Eq "svelte"';
    for (const command of [bareGrep, pipeline]) {
      expect(PURE_EXISTENCE.test(command), `${command} is not an existence test`).toBe(false);
      expect(command.includes("exit 127"), `${command} carries no 127 branch`).toBe(false);
      expect(exitCodeInEmptyDir(command), `${command} does not report cannot-run`).not.toBe(127);
    }
    expect(exitCodeInEmptyDir(bareGrep)).toBe(2);
    expect(exitCodeInEmptyDir(pipeline)).toBe(1);
  });

  // The exemptions are derived, so they need their own control: a rule that exempted everything would
  // pass both arms above while proving nothing.
  it("exempts an existence test and a network lookup, and nothing else", () => {
    expect(PURE_EXISTENCE.test("test -f src/pentest/__fixtures__/postgrest-gotrue-live-responses.json")).toBe(true);
    expect(PURE_EXISTENCE.test("test -f a.json || exit 127; grep -q x a.json")).toBe(false);
    expect(READS_NETWORK.test("command -v curl >/dev/null 2>&1 || exit 127; curl -fsS https://example.test")).toBe(true);
    expect(READS_NETWORK.test("d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination \"$d\" cypress) || exit 127")).toBe(true);
    expect(READS_NETWORK.test("grep -q x src/a.ts")).toBe(false);
  });
});

// GitLab #1421 — A FALSIFIER THAT READS node_modules/<pkg> FOR A PACKAGE HARVEY DOES NOT INSTALL IS
// PERMANENTLY UNVERIFIABLE. Two shipped that way on 2026-10-20 (src/journey-run-registry.ts, Cypress and
// @wdio/cli): pnpm links only DIRECT dependencies into the root node_modules, so `test -d
// node_modules/cypress/dist || exit 127` answered 127 on every run, on every machine, and the reason it
// guarded could never go STALE. The 127 guard was correct; the input it guarded could not exist.
// A package Harvey does not depend on is read from the registry (`npm pack`), not from node_modules.
const NODE_MODULES_PACKAGE = /\bnode_modules\/(@[a-z0-9._-]+\/[a-z0-9._-]+|[a-z0-9_-][a-z0-9._-]*)/gi;

function declaredDependencies(): Set<string> {
  const manifest = JSON.parse(readFileSync(resolve(REPO_ROOT, "package.json"), "utf8")) as Record<string, Record<string, string> | undefined>;
  return new Set(["dependencies", "devDependencies", "optionalDependencies"].flatMap((k) => Object.keys(manifest[k] ?? {})));
}

/** Packages a command reads from node_modules that the root manifest does not declare. `.bin` is a link farm, not a package. */
function undeclaredNodeModules(command: string, declared: Set<string>): string[] {
  return [...command.matchAll(NODE_MODULES_PACKAGE)].map((m) => m[1]!).filter((pkg) => pkg !== ".bin" && !declared.has(pkg));
}

describe("a falsifier reads node_modules only for a package Harvey installs (GitLab #1421)", () => {
  const declared = declaredDependencies();
  let readers: Falsifier[];
  beforeAll(() => {
    readers = collectReasons(DEFAULT_ROOTS, REPO_ROOT).flatMap((r) => {
      const command = r.fields.FALSIFIER;
      return reasonKind(r) === "empirical" && command && /node_modules\//.test(command) ? [{ at: `${r.file}:${r.line}`, command }] : [];
    });
  });

  it("has a population to score", () => {
    expect(readers.length).toBeGreaterThan(0);
  });

  it("names no undeclared package", () => {
    const dead = readers.flatMap((f) => undeclaredNodeModules(f.command, declared).map((pkg) => `${f.at}  ${pkg}`));
    expect(dead).toEqual([]);
  });

  it("rejects the two shapes that shipped and accepts a declared package", () => {
    expect(undeclaredNodeModules("test -d node_modules/cypress/dist || exit 127; grep -rqiE -- '--(repeat|shuffle)' node_modules/cypress/dist", declared)).toEqual(["cypress", "cypress"]);
    expect(undeclaredNodeModules("test -f node_modules/@wdio/cli/build/index.js || exit 127", declared)).toEqual(["@wdio/cli"]);
    expect(undeclaredNodeModules("test -x node_modules/.bin/vitest || exit 127; test -f node_modules/vitest/package.json", declared)).toEqual([]);
  });
});

// GitLab #1421: a falsifier runs unattended with its caller's environment, so a reply that reaches
// the next command's arguments can add curl options. `curl` and `jq` are stand-ins that answer every
// lookup with the same hostile text; nothing here touches the network.
const POISON = "HARVEYPOISON";
const HOSTILE_REPLY = `1.0.0 http://poison.invalid/${POISON}`;

function argumentsUnderHostileReplies(command: string): { calls: string[]; status: number } {
  const dir = mkdtempSync(resolve(tmpdir(), "harvey-hostile-reply-"));
  const log = resolve(dir, "argv.log");
  try {
    writeFileSync(log, "");
    for (const [tool, drain] of [["curl", ""], ["jq", "cat >/dev/null\n"]] as const) {
      writeFileSync(resolve(dir, tool), `#!/bin/sh\nprintf '%s\\n' "$@" >> "$HARVEY_ARGV_LOG"\n${drain}printf '%s\\n' "$HARVEY_HOSTILE_REPLY"\n`);
      chmodSync(resolve(dir, tool), 0o700);
    }
    let status = 0;
    try {
      execFileSync("sh", ["-c", command], {
        cwd: REPO_ROOT,
        stdio: "ignore",
        timeout: 30_000,
        env: { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH}`, HARVEY_ARGV_LOG: log, HARVEY_HOSTILE_REPLY: HOSTILE_REPLY },
      });
    } catch (e) {
      status = (e as { status?: number }).status ?? -1;
    }
    return { calls: readFileSync(log, "utf8").split("\n").filter(Boolean), status };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("text a falsifier fetched does not reach a later command unchecked (GitLab #1421)", () => {
  let lookups: Falsifier[];
  beforeAll(() => { lookups = offlineFalsifiers().filter((f) => /\bcurl\s+-/.test(f.command)); });

  it("keeps a hostile reply out of every curl and jq argument", () => {
    expect(lookups.length).toBeGreaterThan(5);
    const runs = lookups.map((f) => ({ at: f.at, ...argumentsUnderHostileReplies(f.command) }));
    expect(runs.filter((r) => r.calls.length === 0).map((r) => r.at)).toEqual([]);
    expect(runs.filter((r) => r.calls.some((a) => a.includes(POISON))).map((r) => r.at)).toEqual([]);
  }, 30_000);

  it("catches a fetched value used unquoted, or quoted and unchecked, and passes a checked one", () => {
    const fetch = "v=$(curl -fsS https://example.test/v) || exit 127; ";
    const reaches = (rest: string) => argumentsUnderHostileReplies(fetch + rest).calls.some((a) => a.includes(POISON));
    expect(reaches("curl -fsS https://example.test/$v")).toBe(true);
    expect(reaches('curl -fsS "https://example.test/$v"')).toBe(true);
    const checked = 'case "$v" in ""|*[!0-9A-Za-z.+-]*) exit 127;; esac; curl -fsS "https://example.test/$v"';
    expect(reaches(checked)).toBe(false);
    expect(argumentsUnderHostileReplies(fetch + checked).status).toBe(127);
  });
});
