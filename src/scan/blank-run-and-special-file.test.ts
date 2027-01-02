// GitLab #2129: a long run of blanks on a client line must not stall the scan, and the shared admitted-file
// reader must not open a FIFO or a link that leaves the target. The old trailing-blank regexes cost
// O(n^2) on `<blanks>x` (MEASURED: 400,000 blanks took 91 s in the reviewer's run), so the bound below is
// seconds against the old regex's minutes: it separates linear from quadratic without a tight wall-clock cut.
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import ts from "typescript";
import { afterEach, describe, expect, it, vi } from "vitest";
import { diffCatalog } from "../brief-freshness.js";
import { inspectCorpusDependencyInputs } from "../corpus-dependency-preparation.js";
import { detectM8VacuousAssertionFindings } from "../detectors/m8-vacuous-assertion.js";
import { readGitCheckoutIdentity } from "../git-checkout-identity.js";
import { readTargetIdentity, redactUrl } from "../lighthouse-provenance.js";
import { parseEnvExample } from "../pentest/prisma-standup.js";
import { buildSbom } from "../sbom.js";
import { productSourceInventory, productSourceInventoryForScope, productSourceInventoryForTarget, readStaticConfigObject } from "../source-inventory.js";
import { discoverWorkspaceInventory } from "../workspaces.js";
import { curatedAdvisoryIds, inventoryOsvInputs, lockfileSyncUnits } from "./dependencies.js";
import { devOnlyIdentities } from "./dep-review-queue.js";
import { finalStageCommands } from "./dockerfile-stages.js";
import { checkRuntimeVersions } from "./runtime-version.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { checkUnassessedAliases } from "./path-identity-coverage.js";
import { parseDataflowText } from "./semgrep-evidence.js";
import { clip } from "./source-excerpt.js";
import { probeExposedSchemas } from "./supabase.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const BLANKS = 400_000;
const BOUND_MS = 5_000;

function timed<T>(run: () => T): { value: T; ms: number } {
  const started = performance.now();
  const value = run();
  return { value, ms: performance.now() - started };
}

describe("trailing-blank trims are linear (GitLab #2129)", () => {
  it("finalStageCommands handles a 400,000-blank continuation check followed by a character", () => {
    const { value, ms } = timed(() => finalStageCommands(`FROM node\nCMD ["node"]${" ".repeat(BLANKS)}x\n`));
    expect(value.cmd?.keyword).toBe("CMD");
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("finalStageCommands still joins a continuation whose backslash is followed by blanks and honours a trimmed escape directive", () => {
    expect(finalStageCommands("FROM node\nCMD node \\   \t\n  server.js\n").cmd?.args).toBe("node   server.js");
    expect(finalStageCommands("# escape = `   \nFROM node\nCMD node `\n server.js\n").cmd?.args).toBe("node  server.js");
  });

  it("clip trims trailing blanks linearly and keeps its result", () => {
    const { value, ms } = timed(() => clip(`a${" ".repeat(BLANKS)}x`));
    expect(value.endsWith("…")).toBe(true);
    expect(ms).toBeLessThan(BOUND_MS);
    expect(clip("keep   \t ")).toBe("keep");
  });

  it("parseDataflowText reads a path line with a long blank run linearly and trims its end", () => {
    const trace = "    ❯❱ r\n          m\n\n            4┆ sink(x);\n\n          Taint comes from:\n\n            2┆ const x = s;\n\n                This is how taint reaches the sink:\n\n            4┆ sink(x);\n";
    const text = `    src/a.ts${" ".repeat(BLANKS)}x\n    src/b.ts   \n${trace}`;
    const { value, ms } = timed(() => parseDataflowText(text));
    expect(ms).toBeLessThan(BOUND_MS);
    expect([...value.keys()]).toEqual(["src/b.ts\0r\x004"]);
  });
});

// GitLab #2179: the remainder of #2129's class. Each input reaches its regex through the caller a scan uses.
describe("line regexes over client text are linear (GitLab #2179)", () => {
  const blanks = " ".repeat(BLANKS);
  const cleanups: string[] = [];
  afterEach(() => {
    while (cleanups.length) rmSync(cleanups.pop()!, { recursive: true, force: true });
  });
  const scratch = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-2179-"));
    cleanups.push(dir);
    return dir;
  };

  it("finalStageCommands reads a parser directive whose value is a long blank run before U+2028 or a carriage return", () => {
    const continued = "FROM node\nCMD node `\n server.js\n";
    // The blank run sits right after `=`, where the old `[ \t]*(.+)$` retried every split of it.
    for (const terminator of ["\u2028", "\rx"]) {
      const { value, ms } = timed(() => finalStageCommands(`# escape=${blanks}${terminator}\n${continued}`));
      expect(ms).toBeLessThan(BOUND_MS);
      // A value holding a line terminator is not a directive, as before: the escape stays a backslash.
      expect(value.cmd?.args).toBe("node `");
    }
    const { value, ms } = timed(() => finalStageCommands(`# escape=\`${blanks}\n${continued}`));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value.cmd?.args).toBe("node  server.js");
  });

  it("checkRuntimeVersions reads a Dockerfile ARG whose default is followed by a long blank run", () => {
    const root = scratch();
    writeFileSync(join(root, "Dockerfile"), `ARG NODE_VERSION=18${blanks}x\nFROM node:\${NODE_VERSION}\n`);
    const { value, ms } = timed(() => checkRuntimeVersions(root, ["Dockerfile"]));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value.map((finding) => finding.location)).toContain("Dockerfile (line 2: FROM node:${NODE_VERSION} (build-argument default: node:18))");
    writeFileSync(join(root, "Dockerfile"), `ARG NODE_VERSION=18${blanks}\u2028y\nFROM node:\${NODE_VERSION}\n`);
    const unresolved = timed(() => checkRuntimeVersions(root, ["Dockerfile"]));
    expect(unresolved.ms).toBeLessThan(BOUND_MS);
    // A line terminator inside the value never matched the ARG pattern, so the default stays unresolved.
    expect(unresolved.value.map((finding) => finding.evidence).join("\n")).toContain("unresolved build argument");
  });

  it("the M8 vacuous-assertion detector reads a Python assert, comparison and assertEqual with a long blank run", () => {
    const detect = (text: string) => timed(() => detectM8VacuousAssertionFindings([{ path: "tests/test_a.py", text }]));
    const cases: [string, number][] = [
      [`assert 1 == 1${blanks}, "why"\n`, 1],
      [`assert True${blanks}\u2028y\n`, 0],
      [`assert a${blanks}b\n`, 0],
      [`self.assertEqual(${",".repeat(BLANKS)}x\n`, 0],
      [`self.assertEqual(1,${blanks}1)${blanks}\n`, 1],
    ];
    for (const [text, expected] of cases) {
      const { value, ms } = detect(text);
      expect(ms).toBeLessThan(BOUND_MS);
      expect(value).toHaveLength(expected);
    }
  });

  it("diffCatalog reads a target class title with a long blank run and still drops a trailing issue reference", () => {
    const { value, ms } = timed(() => diffCatalog("## 1. Other\n", `## 1. Title${blanks}x\n## 2. Other (#12)${blanks}\n## 3. Dots${blanks}x.  .\n`));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value.missing).toEqual(["title x", "dots x"]);
  });

  it("readGitCheckoutIdentity reads an origin url line with a long blank run", () => {
    const root = scratch();
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, ".git", "HEAD"), `${"a".repeat(40)}\n`);
    writeFileSync(join(root, ".git", "config"), `[remote "origin"]\n\turl = a${blanks}b   \n`);
    const { value, ms } = timed(() => readGitCheckoutIdentity(root));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value.repo).toBe(`a${blanks}b`);
  });

  // Found while listing #2179's class: the same retry-from-every-start shape in three dependency readers.
  it("curatedAdvisoryIds, devOnlyIdentities and the .npmrc legacy-peer-deps read handle a long run linearly", () => {
    const hashes = "#".repeat(BLANKS);
    const advisory = timed(() => curatedAdvisoryIds(`DEP-X${hashes}\r`));
    expect(advisory.ms).toBeLessThan(BOUND_MS);
    expect([...advisory.value]).toEqual([`X${hashes}\r`]);
    expect([...curatedAdvisoryIds("DEP-X#rest")]).toEqual(["X"]);

    const key = `/a@1.0.0${"(".repeat(BLANKS)}\\u2028`;
    const peers = timed(() => devOnlyIdentities("pnpm-lock.yaml", `lockfileVersion: '6.0'\npackages:\n  ? "${key}"\n  : dev: true\n  "/b@2.0.0(react@18.0.0)":\n    dev: true\n`));
    expect(peers.ms).toBeLessThan(BOUND_MS);
    expect([...peers.value!].map((identity) => identity.slice(0, 12)).sort()).toEqual(["a@1.0.0(((((", "b@2.0.0"]);

    const root = scratch();
    writeFileSync(join(root, "package.json"), `${JSON.stringify({ name: "x", dependencies: { a: "1.0.0" }, peerDependencies: { p: "1.0.0" } })}\n`);
    writeFileSync(join(root, "package-lock.json"), `${JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x", dependencies: { a: "1.0.0" }, peerDependencies: { p: "1.0.0" } }, "node_modules/a": { version: "1.0.0" } } })}\n`);
    // Its parse is held by src/scan/lockfile-sync.test.ts (legacy-peer-deps); this holds its cost.
    writeFileSync(join(root, ".npmrc"), `legacy-peer-deps = false${blanks}x\n`);
    const npmrc = timed(() => lockfileSyncUnits(root, inventoryOsvInputs(root)));
    expect(npmrc.ms).toBeLessThan(BOUND_MS);
  });

  it("productSourceInventory reads a shell variable assignment with a long blank run", () => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{}\n");
    mkdirSync(join(root, "scripts"));
    writeFileSync(join(root, "scripts", "a.sh"), `A=a${blanks}x\n`);
    const { ms } = timed(() => productSourceInventory(root));
    expect(ms).toBeLessThan(BOUND_MS);
  });
});

// GitLab #2220: the rest of #2179's class, each through the caller a scan uses. MEASURED on 74c32620e at 40,000 blanks:
// 1.0 to 2.3 s each and quadratic, so 400,000 is minutes; the reverse assignment chain took 13.4 s at 8,000 lines.
describe("the remaining line regexes and the copy-step passes are linear (GitLab #2220)", () => {
  const blanks = " ".repeat(BLANKS);
  const separator = String.fromCharCode(0x2028);
  const cleanups: string[] = [];
  afterEach(() => {
    while (cleanups.length) rmSync(cleanups.pop()!, { recursive: true, force: true });
  });
  const scratch = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-2220-"));
    cleanups.push(dir);
    return dir;
  };
  const restReply = (hint: unknown) => (async () => new Response(JSON.stringify({ hint }), { status: 404, headers: { "content-type": "application/json" } })) as typeof fetch;

  it("probeExposedSchemas reads a PostgREST hint with a long blank run before a line terminator", async () => {
    const started = performance.now();
    const refused = await probeExposedSchemas("http://rest", restReply(`Only the following schemas are exposed:${blanks}${separator}`));
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
    expect(refused).toMatchObject({ unavailable: expect.stringContaining("without a PGRST106 schema hint") });
  });

  // The pattern the reader replaced is the oracle: on short inputs, every shape it treats specially gives the same list.
  it("reads the schema hint exactly as the pattern it replaced did", async () => {
    const replaced = /Only the following schemas are exposed:\s*(.+)$/;
    const phrase = "Only the following schemas are exposed:";
    const hints = [
      `${phrase} public, graphql_public`, `${phrase}public`, `${phrase}   `, `${phrase}`, `${phrase} a${separator}b`, `${phrase}\n public`,
      `${phrase} a\r${phrase} b, c`, `prefix ${phrase} x ${phrase} y`, `${phrase} \n`, `${phrase}  x  `, "no hint here", `${phrase} a\n${phrase}`,
    ];
    for (const hint of hints) {
      const expected = replaced.exec(hint)?.[1];
      const result = await probeExposedSchemas("http://rest", restReply(hint));
      expect(result, JSON.stringify(hint)).toEqual(expected ? { schemas: expected.split(",").map((s) => s.trim()).filter(Boolean) } : { unavailable: expect.any(String) });
    }
  });

  it("productSourceInventory reads a cd-pwd value and a store-dir with long blank runs", () => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{}\n");
    mkdirSync(join(root, "scripts"));
    writeFileSync(join(root, "scripts", "a.sh"), `A=$(cd a${blanks}x\n`);
    writeFileSync(join(root, ".npmrc"), `store-dir=${blanks}x${separator}y\n`);
    const { ms } = timed(() => productSourceInventory(root));
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("readTargetIdentity reads an origin url, and readGitCheckoutIdentity a gitdir pointer, with a long blank run", () => {
    const repo = scratch();
    mkdirSync(join(repo, ".git"));
    writeFileSync(join(repo, ".git", "HEAD"), `${"a".repeat(40)}\n`);
    writeFileSync(join(repo, ".git", "config"), `[remote "origin"]\n\turl =${blanks}x\ry\n`);
    const identity = timed(() => readTargetIdentity(repo));
    expect(identity.ms).toBeLessThan(BOUND_MS);
    // GitLab !348 348-S1-2: the run INSIDE the value, where the comment strip and redactUrl both met it (MEASURED on
    // e7ca36c18: 103 / 434 / 1522 ms at 10k / 20k / 40k). Past the bound the remote is named as not read, never cut.
    writeFileSync(join(repo, ".git", "config"), `[remote "origin"]\n\turl = https://h/x${blanks}b\n`);
    const inside = timed(() => readTargetIdentity(repo));
    expect(inside.ms).toBeLessThan(BOUND_MS);
    expect(inside.value.gitRemote).toBe("[remote url not read: longer than 2048 characters]");
    const pointer = scratch();
    writeFileSync(join(pointer, ".git"), `gitdir:${blanks}x${separator}y\n`);
    const refused = timed(() => (() => { try { readGitCheckoutIdentity(pointer); return "read"; } catch (error) { return (error as Error).message; } })());
    expect(refused.ms).toBeLessThan(BOUND_MS);
    expect(refused.value).toContain("is not a Git directory pointer");
  });

  // The inline-comment strip it replaced is the oracle, on values under the bound.
  it("strips a git-config inline comment exactly as the pattern it replaced did", () => {
    const repo = scratch();
    mkdirSync(join(repo, ".git"));
    writeFileSync(join(repo, ".git", "HEAD"), `${"a".repeat(40)}\n`);
    const values = [
      "https://h/o/r.git ; comment", "https://h/o/r.git # c", "https://h/o/r.git;c", "https://h/o/r.git  \t; a ; b", "https://h/a#b ; c",
      `https://h/x${" ".repeat(1000)};c`, `https://h/x${" ".repeat(1000)}b`, "https://u:pa ;ss@h/o", "git@h:o/r.git", "https://h/o/r.git",
    ];
    for (const value of values) {
      writeFileSync(join(repo, ".git", "config"), `[remote "origin"]\n\turl = ${value}\n`);
      expect(readTargetIdentity(repo).gitRemote, JSON.stringify(value)).toBe(redactUrl(value.trim().replace(/\s+[;#].*$/, "")));
    }
  });

  it("the .env.example readers take a long blank run linearly and read a CRLF file", () => {
    const { value, ms } = timed(() => parseEnvExample(`KEY=${blanks}x${separator}y\nOTHER=1\n`));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value).toEqual({ OTHER: "1" });
    // MEASURED on 74c32620e: {} — the "\r" each CRLF line kept made `$` refuse it.
    expect(parseEnvExample("NEXTAUTH_SECRET=placeholder\r\nAPP_URL=http://localhost:3000\r\n")).toEqual({ NEXTAUTH_SECRET: "placeholder", APP_URL: "http://localhost:3000" });
  });

  it("the corpus pnpmfile reader takes a long blank run linearly", () => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{}\n");
    writeFileSync(join(root, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    writeFileSync(join(root, ".npmrc"), `pnpmfile=a${blanks}x\n`);
    const { ms } = timed(() => inspectCorpusDependencyInputs(root, "pnpm", "9.0.0"));
    expect(ms).toBeLessThan(BOUND_MS);
  });

  // The install overlay of src/source-inventory.test.ts, its overlay directory reached through 8,000 assignments
  // written in reverse order, so the old loop needed 8,000 passes over every line.
  it("staticCopySteps resolves a long reverse-order assignment chain and still finds the overlay", () => {
    const count = 8_000;
    const chain = Array.from({ length: count }, (_, i) => i === count - 1 ? `V${i}="$SCRIPT_DIR/overlay"` : `V${i}="$V${i + 1}"`);
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{}\n");
    for (const path of ["optional/overlay/live", "live"]) mkdirSync(join(root, path), { recursive: true });
    for (const name of ["one", "two"]) {
      writeFileSync(join(root, "optional", "overlay", "live", `${name}.ts`), `export const optional_${name} = true;\n`);
      writeFileSync(join(root, "live", `${name}.ts`), `export const live_${name} = true;\n`);
    }
    writeFileSync(join(root, "optional", "install.sh"), [
      'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"',
      'OVERLAY_DIR="$V0"',
      ...chain,
      'BACKUP_DIR="$ROOT_DIR/.optional-backup"',
      'cp "$ROOT_DIR/live/one.ts" "$BACKUP_DIR/live/one.ts"',
      'cp "$ROOT_DIR/live/two.ts" "$BACKUP_DIR/live/two.ts"',
      'cp "$OVERLAY_DIR/live/one.ts" "$ROOT_DIR/live/one.ts"',
      'cp "$OVERLAY_DIR/live/two.ts" "$ROOT_DIR/live/two.ts"',
      "",
    ].join("\n"));
    const { value, ms } = timed(() => productSourceInventory(root));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value.excludedDirectoryFor("optional/overlay/live/one.ts")?.path).toBe("optional/overlay");
  });

  // The passes' order decides which of two assignments to one name wins. Here `Z` is set in pass 2, and the line after
  // it reads `Z` in that same pass, ahead of a later line that would set OVERLAY_DIR to a directory that is not there.
  it("staticCopySteps keeps the passes' order: a variable set in a pass serves later lines in that pass", () => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{}\n");
    for (const path of ["optional/overlay/live", "live"]) mkdirSync(join(root, path), { recursive: true });
    for (const name of ["one", "two"]) {
      writeFileSync(join(root, "optional", "overlay", "live", `${name}.ts`), `export const optional_${name} = true;\n`);
      writeFileSync(join(root, "live", `${name}.ts`), `export const live_${name} = true;\n`);
    }
    writeFileSync(join(root, "optional", "install.sh"), [
      'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"',
      'Z="$W"',
      'OVERLAY_DIR="$Z/overlay"',
      'W="$SCRIPT_DIR"',
      'OVERLAY_DIR="$LATER"',
      'LATER="$ROOT_DIR/no-such-overlay"',
      'BACKUP_DIR="$ROOT_DIR/.optional-backup"',
      'cp "$ROOT_DIR/live/one.ts" "$BACKUP_DIR/live/one.ts"',
      'cp "$ROOT_DIR/live/two.ts" "$BACKUP_DIR/live/two.ts"',
      'cp "$OVERLAY_DIR/live/one.ts" "$ROOT_DIR/live/one.ts"',
      'cp "$OVERLAY_DIR/live/two.ts" "$ROOT_DIR/live/two.ts"',
      "",
    ].join("\n"));
    expect(productSourceInventory(root).excludedDirectoryFor("optional/overlay/live/one.ts")?.path).toBe("optional/overlay");
  });

  // GitLab #2220 criterion 3: an assignment was requeued each time one of its references was set and re-read in full
  // each time, so one line of k references set later cost k reads of k references. Here it never resolves (10,000 one-
  // character values exceed SHELL_PATH_MAX), so every read paid. The overlay after it proves the rest still resolves.
  const overlayTarget = (assignments: readonly string[], overlayDir: string): string => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{}\n");
    for (const path of ["optional/overlay/live", "live"]) mkdirSync(join(root, path), { recursive: true });
    for (const name of ["one", "two"]) {
      writeFileSync(join(root, "optional", "overlay", "live", `${name}.ts`), `export const optional_${name} = true;\n`);
      writeFileSync(join(root, "live", `${name}.ts`), `export const live_${name} = true;\n`);
    }
    writeFileSync(join(root, "optional", "install.sh"), [
      'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"',
      ...assignments,
      `OVERLAY_DIR="${overlayDir}"`,
      'cp "$ROOT_DIR/live/one.ts" "$ROOT_DIR/.optional-backup/live/one.ts"',
      'cp "$ROOT_DIR/live/two.ts" "$ROOT_DIR/.optional-backup/live/two.ts"',
      'cp "$OVERLAY_DIR/live/one.ts" "$ROOT_DIR/live/one.ts"',
      'cp "$OVERLAY_DIR/live/two.ts" "$ROOT_DIR/live/two.ts"',
      "",
    ].join("\n"));
    return root;
  };

  it("staticCopySteps reads an assignment of many references set later once, not once per reference", () => {
    const count = 10_000;
    const values = Array.from({ length: count }, (_, i) => `v${i}=/`);
    const root = overlayTarget([`X="${values.map((_, i) => `$v${i}`).join("")}"`, ...values], "$SCRIPT_DIR/overlay");
    const { value, ms } = timed(() => productSourceInventory(root));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value.excludedDirectoryFor("optional/overlay/live/one.ts")?.path).toBe("optional/overlay");
  });

  // The sibling shape: many assignments reading the same many variables set later. Those that also read a name never
  // set were read once per reference before; the one that resolves (to `/`) leads to the overlay.
  it("staticCopySteps reads many assignments that share many later references once each", () => {
    const [lines, refs] = [30, 2_000];
    const values = Array.from({ length: refs }, (_, i) => `v${i}=/`);
    const reads = values.map((_, i) => `$v${i}`).join("");
    const shared = Array.from({ length: lines }, (_, j) => `Y${j}="$NEVER_SET${reads}"`);
    const root = overlayTarget([...shared, `X="${reads}"`, ...values], "$SCRIPT_DIR/overlay$X");
    const { value, ms } = timed(() => productSourceInventory(root));
    expect(ms).toBeLessThan(BOUND_MS);
    expect(value.excludedDirectoryFor("optional/overlay/live/one.ts")?.path).toBe("optional/overlay");
  });

  // Main's passes, kept here as the oracle the (pass, line) queue must agree with, over generated scripts that re-assign
  // names, read names never set, read themselves and form cycles. Each script's answer is the overlay its `$T` names.
  it("staticCopySteps resolves every generated script as main's passes did", () => {
    const mainPasses = (lines: readonly string[], scriptDir: string): Map<string, string> => {
      const variables = new Map<string, string>();
      const shellPath = (token: string): string | undefined => {
        let value = token.trim();
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
        value = value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_match, braced: string | undefined, plain: string | undefined) => {
          return variables.get(braced ?? plain ?? "") ?? "\0";
        });
        return value.includes("\0") || /[$`*?{}[\]]/.test(value) ? undefined : resolve(value);
      };
      for (let pass = 0; pass < lines.length; pass += 1) {
        let changed = false;
        for (const line of lines) {
          const assignment = /^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
          if (!assignment || variables.has(assignment[1]!)) continue;
          if (/dirname\s+["']?\$\{?BASH_SOURCE\[0\]\}?/.test(assignment[2]!)) {
            variables.set(assignment[1]!, scriptDir);
            changed = true;
            continue;
          }
          let expression = assignment[2]!.trim();
          if (expression.startsWith('"') && expression.endsWith('"')) expression = expression.slice(1, -1);
          const physicalDir = /^\$\(cd\s+["']?(.+?)["']?\s+&&\s+pwd\)$/.exec(expression);
          const resolved = shellPath(physicalDir?.[1] ?? expression);
          if (resolved) {
            variables.set(assignment[1]!, resolved);
            changed = true;
          }
        }
        if (!changed) break;
      }
      return variables;
    };
    let seed = 2220;
    const random = (below: number): number => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return Math.floor((seed / 2_147_483_648) * below);
    };
    const pool = ["V0", "V1", "V2", "V3", "V4"];
    const pick = (): string => pool[random(pool.length)]!;
    const forms = [
      () => `$SCRIPT_DIR/o${random(2)}`,
      () => `$${pick()}`,
      () => `$${pick()}/../o${random(2)}`,
      () => `\${${pick()}}/../o${random(2)}`,
      () => `$NEVER_SET/o${random(2)}`,
      () => `$${pick()}/../$${pick()}`,
      () => `$(cd "$${pick()}/../o${random(2)}" && pwd)`,
    ];
    const root = realpathSync(scratch());
    writeFileSync(join(root, "package.json"), "{}\n");
    mkdirSync(join(root, "live"));
    for (const name of ["one", "two"]) writeFileSync(join(root, "live", `${name}.ts`), `export const live_${name} = true;\n`);
    const scripts = 300;
    const expected: (string | undefined)[] = [];
    for (let i = 0; i < scripts; i += 1) {
      for (let o = 0; o < 2; o += 1) {
        mkdirSync(join(root, `s${i}`, `o${o}`, "live"), { recursive: true });
        for (const name of ["one", "two"]) writeFileSync(join(root, `s${i}`, `o${o}`, "live", `${name}.ts`), `export const s${i}_o${o}_${name} = true;\n`);
      }
      const lines = Array.from({ length: 3 + random(7) }, () => `${pick()}="${forms[random(forms.length)]!()}"`);
      lines.splice(random(lines.length + 1), 0, 'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"');
      lines.splice(random(lines.length + 1), 0, 'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"');
      const target = pick();
      lines.push(
        'cp "$ROOT_DIR/live/one.ts" "$ROOT_DIR/.backup/live/one.ts"',
        'cp "$ROOT_DIR/live/two.ts" "$ROOT_DIR/.backup/live/two.ts"',
        `cp "$${target}/live/one.ts" "$ROOT_DIR/live/one.ts"`,
        `cp "$${target}/live/two.ts" "$ROOT_DIR/live/two.ts"`,
      );
      writeFileSync(join(root, `s${i}`, "install.sh"), `${lines.join("\n")}\n`);
      const value = mainPasses(lines, join(root, `s${i}`)).get(target);
      expected.push([0, 1].map((o) => `s${i}/o${o}`).find((overlay) => value === join(root, overlay)));
    }
    const inventory = productSourceInventory(root);
    const observed = expected.map((_, i) => [0, 1].map((o) => inventory.excludedDirectoryFor(`s${i}/o${o}/live/one.ts`)?.path).find(Boolean));
    expect(observed).toEqual(expected);
    // Not vacuous: both answers occur in quantity.
    expect(expected.filter(Boolean).length).toBeGreaterThan(scripts / 5);
    expect(expected.filter((overlay) => !overlay).length).toBeGreaterThan(scripts / 5);
  });
});

describe("MechanicalScanContext refuses what is not a regular file in the target (GitLab #2129)", () => {
  const cleanups: string[] = [];
  afterEach(() => {
    while (cleanups.length) rmSync(cleanups.pop()!, { recursive: true, force: true });
  });
  const scratch = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-2129-"));
    cleanups.push(dir);
    return dir;
  };

  it("does not read a symlink out of the root or open a FIFO, and discloses both in M1-ALIAS-00", () => {
    const outside = scratch();
    writeFileSync(join(outside, "package-lock.json"), '{"secret":true}\n');
    mkdirSync(join(outside, "dir"));
    writeFileSync(join(outside, "dir", "x.ts"), "export const x = 1;\n");
    const root = scratch();
    writeFileSync(join(root, "ok.json"), "{}\n");
    symlinkSync(join(outside, "package-lock.json"), join(root, "package-lock.json"));
    symlinkSync(join(outside, "dir"), join(root, "linkdir"));
    execFileSync("mkfifo", [join(root, "pipe.json")]);
    symlinkSync(join(root, "pipe.json"), join(root, "pipe-link.json"));
    const context = new MechanicalScanContext(root);
    try {
      expect(context.readAdmittedText("ok.json")).toBe("{}\n");
      expect(context.readAdmittedText("package-lock.json")).toBeUndefined();
      expect(context.readAdmittedText("pipe.json")).toBeUndefined();
      expect(context.readAdmittedText("pipe-link.json")).toBeUndefined();
      expect(context.readAdmittedText("linkdir/x.ts")).toBeUndefined();
      expect(context.paths).toEqual(["ok.json"]);
      expect(context.unassessedAliases.map((alias) => alias.path).sort()).toEqual(["linkdir", "package-lock.json", "pipe-link.json", "pipe.json"]);
      const [row] = checkUnassessedAliases(context.unassessedAliases);
      expect(row!.id).toBe("M1-ALIAS-00");
      expect(row!.title).toBe("4 entries the scan did not follow or open not assessed");
      expect(row!.evidence).toContain("pipe.json (not a regular file (a FIFO, socket or device))");
      expect(row!.evidence).toContain("package-lock.json (symbolic link resolves outside the scanned tree)");
    } finally {
      context.dispose();
    }
  });

  // GitLab #2174: the constructor-time readers (the dependency tree, the workspace manifests, the inventory, the
  // framework probe) opened the target's lockfiles by raw path. A FIFO lockfile with no writer would block the open,
  // so on the reverted code this test hangs rather than fails.
  it("builds no dependency tree from a lockfile linked out of the root, does not block on a FIFO lockfile, and discloses both", () => {
    const outside = scratch();
    writeFileSync(join(outside, "package-lock.json"), `${JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x", dependencies: { "left-pad": "1.3.0" } }, "node_modules/left-pad": { version: "1.3.0" } } })}\n`);
    const linked = scratch();
    writeFileSync(join(linked, "package.json"), "{\"name\":\"x\",\"dependencies\":{\"left-pad\":\"1.3.0\"}}\n");
    symlinkSync(join(outside, "package-lock.json"), join(linked, "package-lock.json"));
    const linkedContext = new MechanicalScanContext(linked);
    try {
      expect(linkedContext.dependencyTree?.versions.get("left-pad")).toBeUndefined();
      expect(linkedContext.unassessedAliases.map((alias) => alias.path)).toEqual(["package-lock.json"]);
    } finally {
      linkedContext.dispose();
    }
    const piped = scratch();
    writeFileSync(join(piped, "package.json"), "{\"name\":\"x\"}\n");
    execFileSync("mkfifo", [join(piped, "package-lock.json")]);
    execFileSync("mkfifo", [join(piped, "pnpm-lock.yaml")]);
    const pipedContext = new MechanicalScanContext(piped);
    try {
      expect(pipedContext.dependencyTree).toBeUndefined();
      const [row] = checkUnassessedAliases(pipedContext.unassessedAliases);
      expect(row!.evidence).toContain("package-lock.json (not a regular file (a FIFO, socket or device))");
      expect(row!.evidence).toContain("pnpm-lock.yaml (not a regular file (a FIFO, socket or device))");
    } finally {
      pipedContext.dispose();
    }
  });

  // GitLab !335 335-S1-1: a refusal or read error reached the client's SBOM note, the inventory gap reasons the
  // scorecard renders and the workspace declaration error with the operator's absolute paths in it. Three rounds of
  // rewriting the finished message each lost a family of paths (src/client-path-text.test.ts holds every family as a
  // row); these tests run the same families through the real entry points. The directory names are the ones round 3's
  // tokenizer split a path at (335-R3-2, 335-S3-1).
  const ODD = "Client Work, (old) John's ö";
  const gapLines = (inventory: { unresolvedConfigurations: readonly { path: string; reason: string }[] }): string[] => inventory.unresolvedConfigurations.map((gap) => `${gap.path}: ${gap.reason}`);
  const sbomNote = (dir: string): string => {
    const { bom } = buildSbom(dir, { targetName: "t", timestamp: "t" }) as { bom: { metadata: { properties: { name: string; value: string }[] } } };
    return bom.metadata.properties.find((property) => property.name === "harvey:note")?.value ?? "";
  };
  const INCOMPLETE = "TypeScript effective configuration is incomplete";
  const OUTSIDE = "<outside the scanned target>";

  it("names a file target-relative under a root with spaces, quotes, commas, parentheses and non-ASCII, in either spelling of the root", () => {
    const base = scratch();
    const target = join(base, ODD, "acme");
    mkdirSync(target, { recursive: true });
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(target, "tsconfig.json"), JSON.stringify({ extends: "./missing-base.json" }));
    const link = join(base, "rootlink");
    symlinkSync(target, link);
    for (const root of [target, realpathSync(target), link]) {
      expect(gapLines(productSourceInventory(root)), root).toEqual([`tsconfig.json: ${INCOMPLETE}: Cannot read file 'missing-base.json'.`]);
    }
    // quality-scan and the mutation workspace print this error after the file's own name, so it names the file alone.
    expect(readStaticConfigObject(join(target, "knip.json")).error).toBe("ENOENT: no such file or directory, open 'knip.json'");
    expect(readStaticConfigObject(join(target, "config", "stryker.config.mjs")).error).toBe("ENOENT: no such file or directory, open 'stryker.config.mjs'");
  });

  it.skipIf(process.getuid?.() === 0)("rebuilds a permission refusal with the target-relative name in the gap reasons, the SBOM note and the workspace error", () => {
    const target = join(scratch(), ODD, "acme");
    mkdirSync(target, { recursive: true });
    for (const [name, content] of [["package.json", "{\"name\":\"c\",\"dependencies\":{\"a\":\"1\"}}\n"], ["tsconfig.json", "{}\n"], ["package-lock.json", "{}\n"], ["pnpm-workspace.yaml", "packages: []\n"]] as const) {
      writeFileSync(join(target, name), content);
    }
    const lock = (name: string): void => chmodSync(join(target, name), 0);
    lock("tsconfig.json");
    expect(gapLines(productSourceInventory(target))).toEqual([
      "tsconfig.json: TypeScript configuration is not statically readable: EACCES: permission denied, open 'tsconfig.json'",
      `tsconfig.json: ${INCOMPLETE}: Cannot read file 'tsconfig.json'.`,
    ]);
    lock("package-lock.json");
    expect(sbomNote(target)).toContain("could not extract components from it (EACCES: permission denied, open 'package-lock.json'). ");
    lock("package.json");
    const note = sbomNote(target);
    expect(note).toContain("package.json is not valid JSON (EACCES: permission denied, open 'package.json'), so NO dependency inventory could be built");
    lock("pnpm-workspace.yaml");
    const observations = discoverWorkspaceInventory(target).observations;
    expect(observations).toContainEqual(expect.objectContaining({ reason: "pnpm-workspace.yaml could not be parsed: EACCES: permission denied, open 'pnpm-workspace.yaml'" }));
    for (const text of [note, JSON.stringify(observations)]) {
      for (const operatorName of ["Client Work", "John's", "acme"]) expect(text).not.toContain(operatorName);
    }
  });

  // 335-R3-1: round 3 wrote a member's reasons relative to the repository root, so `packages/web/missing-base.json`
  // sat under a member-relative gap path and a file two folders above the member read as inside it. 335-R2-1: round 2
  // wrote them relative to whichever inventory found them, so the merge kept each cause twice. GitLab #2223 criterion 3:
  // a config between the scope and the repository root.
  it("writes a workspace member's reasons for the member, once each, as the target and as a scope of the root", () => {
    const repo = join(scratch(), ODD, "repo");
    const web = join(repo, "packages", "web");
    const api = join(repo, "packages", "api");
    mkdirSync(web, { recursive: true });
    mkdirSync(api, { recursive: true });
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "r", private: true, workspaces: ["packages/*"] }));
    writeFileSync(join(repo, "packages", "tsconfig.json"), JSON.stringify({ extends: "../tsconfig.missing.json" }));
    writeFileSync(join(web, "package.json"), "{\"name\":\"web\"}\n");
    writeFileSync(join(web, "tsconfig.json"), JSON.stringify({ extends: "./missing-base.json" }));
    writeFileSync(join(api, "package.json"), "{\"name\":\"api\"}\n");
    writeFileSync(join(api, "tsconfig.json"), JSON.stringify({ extends: "../../tsconfig.base.json", references: [{ path: "../../../above-repo" }] }));
    const rootInventory = productSourceInventory(repo);
    expect(gapLines(rootInventory)).toEqual([
      `../above-repo/tsconfig.json: ${INCOMPLETE}: Cannot read file '${OUTSIDE}/tsconfig.json'.`,
      `packages/api/tsconfig.json: ${INCOMPLETE}: Cannot read file 'tsconfig.base.json'.; File '${OUTSIDE}/above-repo' not found.`,
      `packages/tsconfig.json: ${INCOMPLETE}: Cannot read file 'tsconfig.missing.json'.`,
      `packages/web/tsconfig.json: ${INCOMPLETE}: Cannot read file 'packages/web/missing-base.json'.`,
    ]);
    const webLines = [
      `../tsconfig.json: ${INCOMPLETE}: Cannot read file '../../tsconfig.missing.json'.`,
      `tsconfig.json: ${INCOMPLETE}: Cannot read file 'missing-base.json'.`,
    ];
    expect(gapLines(productSourceInventoryForTarget(web))).toEqual(webLines);
    expect(gapLines(productSourceInventoryForScope(repo, web, rootInventory))).toEqual(webLines);
    const apiLines = [
      `../../../above-repo/tsconfig.json: ${INCOMPLETE}: Cannot read file '${OUTSIDE}/tsconfig.json'.`,
      `../tsconfig.json: ${INCOMPLETE}: Cannot read file '../../tsconfig.missing.json'.`,
      `tsconfig.json: ${INCOMPLETE}: Cannot read file '../../tsconfig.base.json'.; File '${OUTSIDE}/above-repo' not found.`,
    ];
    expect(gapLines(productSourceInventoryForTarget(api))).toEqual(apiLines);
    expect(gapLines(productSourceInventoryForScope(repo, api, rootInventory))).toEqual(apiLines);
  });

  // GitLab #2223 criteria 1 and 2: a package handed over alone, whose tsconfig extends and references files above it.
  // Nothing above a plain target is known to be the client's, so those files are named without a directory; a sibling
  // sharing the target's leading characters is one of them (335-R2-2 printed it as `.-shared/...`).
  it("names a file above a plain target without any directory", () => {
    const base = scratch();
    const alone = join(base, ODD, "handover", "packages", "web");
    mkdirSync(alone, { recursive: true });
    writeFileSync(join(alone, "package.json"), "{\"name\":\"web\"}\n");
    writeFileSync(join(alone, "tsconfig.json"), JSON.stringify({ extends: "../../tsconfig.base.json", references: [{ path: "../shared" }] }));
    const aloneLines = [
      `../shared/tsconfig.json: ${INCOMPLETE}: Cannot read file '${OUTSIDE}/tsconfig.json'.`,
      `tsconfig.json: ${INCOMPLETE}: Cannot read file '${OUTSIDE}/tsconfig.base.json'.; File '${OUTSIDE}/shared' not found.`,
    ];
    expect(gapLines(productSourceInventory(alone))).toEqual(aloneLines);
    expect(gapLines(productSourceInventoryForTarget(alone))).toEqual(aloneLines);
    const app = join(base, "sib", "app");
    mkdirSync(app, { recursive: true });
    mkdirSync(join(base, "sib", "app-shared"));
    writeFileSync(join(app, "package.json"), "{}\n");
    writeFileSync(join(app, "tsconfig.json"), JSON.stringify({ extends: "../app-shared/tsconfig.base.json" }));
    expect(gapLines(productSourceInventory(app))).toEqual([`tsconfig.json: ${INCOMPLETE}: Cannot read file '${OUTSIDE}/tsconfig.base.json'.`]);
  });

  // 335-R4-1: the last check matched the operator's directories as substrings, so a file in the client's own tree
  // whose path passes through the same names lost its whole reason to "detail withheld", and two gaps on one
  // configuration became one line. The folder below repeats the first two names of the scratch directory's own path.
  const ancestorNamesInside = (target: string): string => join("src", ...target.split("/").filter(Boolean).slice(0, 2));

  it("names a file in the target whose path repeats the names of the folders above the target", () => {
    const target = join(scratch(), "acme");
    const inside = ancestorNamesInside(target);
    mkdirSync(target, { recursive: true });
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(target, "tsconfig.json"), JSON.stringify({ extends: `./${inside}/base.json` }));
    expect(gapLines(productSourceInventory(target))).toEqual([`tsconfig.json: ${INCOMPLETE}: Cannot read file '${inside}/base.json'.`]);
  });

  it.skipIf(process.getuid?.() === 0)("keeps two gaps on one such configuration as two lines", () => {
    const target = join(scratch(), "acme");
    const config = join(ancestorNamesInside(target), "tsconfig.json");
    mkdirSync(join(target, ancestorNamesInside(target)), { recursive: true });
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(target, config), "{}\n");
    chmodSync(join(target, config), 0);
    expect(gapLines(productSourceInventory(target))).toEqual([
      `${config}: TypeScript configuration is not statically readable: EACCES: permission denied, open '${config}'`,
      `${config}: ${INCOMPLETE}: Cannot read file '${config}'.`,
    ]);
  });

  // GitLab #2233 item 3: a folder name ending in `}` or `$` before the names of the folders above the target read as
  // the start of an absolute path, and the file's whole reason was withheld. A label is a path inside the target.
  it("names a file under a TanStack route folder whose path repeats the names of the folders above the target", () => {
    const target = join(scratch(), "acme");
    const inside = join("src", "routes", "{-$locale}", ...target.split("/").filter(Boolean).slice(0, 2));
    mkdirSync(target, { recursive: true });
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(target, "tsconfig.json"), JSON.stringify({ extends: `./${inside}/base.json` }));
    expect(gapLines(productSourceInventory(target))).toEqual([`tsconfig.json: ${INCOMPLETE}: Cannot read file '${inside}/base.json'.`]);
  });

  // GitLab !359 359-R1-1: the inventory wrote paths it computed into its own sentences, which are searched for the
  // operator's folders, so a configured output or a link in the target whose path repeats the folders above the target
  // withheld the whole reason. Each path is a path value now. The folder names below are the target's first two.
  it("names a configured output directory and a source alias whose paths repeat the names of the folders above the target", () => {
    const target = join(realpathSync(scratch()), "acme");
    const repeated = target.split("/").filter(Boolean).slice(0, 2);
    const out = ["lib", ...repeated].join("/");
    mkdirSync(join(target, out), { recursive: true });
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(target, out, "a.ts"), "export const a = 1;\n");
    writeFileSync(join(target, "tsconfig.json"), JSON.stringify({ include: ["lib/**/*.ts"] }));
    writeFileSync(join(target, "vite.config.ts"), `export default { build: { outDir: "${out}" } };\n`);
    const outside = scratch();
    const alias = ["src", ...repeated].join("/");
    mkdirSync(join(target, "src", repeated[0]!), { recursive: true });
    symlinkSync(outside, join(target, alias));
    const lines = gapLines(productSourceInventory(target));
    expect(lines).toContain(`${out}: Configured output ${out} overlaps 1 effective TypeScript compiler input file(s); the ambiguous directory is retained as candidate source`);
    expect(lines).toContain(`${alias}: Source alias ${alias} resolves outside the selected source tree; its external population is not assessed`);
    expect(lines.join("\n")).not.toContain("detail withheld");
  });

  // The configured-output disclosure stays out when the TypeScript output disclosure already names the same directory;
  // it was found by searching the written words for `output <path> overlaps`, and the path is a path value now.
  it("discloses an output directory shared by TypeScript and Vite once", () => {
    const target = scratch();
    for (const dir of ["build", "src", "other"]) mkdirSync(join(target, dir));
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(target, "build", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(target, "src", "b.ts"), "export const b = 1;\n");
    // The root config emits into build/, which another config reads as input; Vite declares build/ as its output too.
    writeFileSync(join(target, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "build" }, include: ["src/**/*.ts"] }));
    writeFileSync(join(target, "other", "tsconfig.json"), JSON.stringify({ compilerOptions: { noEmit: true }, include: ["../build/**/*.ts"] }));
    writeFileSync(join(target, "vite.config.ts"), "export default { build: { outDir: \"build\" } };\n");
    expect(gapLines(productSourceInventory(target))).toEqual([
      "tsconfig.json: TypeScript output build overlaps 1 effective compiler input file(s); exact emitted artifacts that are not compiler inputs are excluded and other paths are retained as candidate source",
    ]);
  });

  // GitLab #2233 item 1: a parser's excerpt of a client file that holds the target's path with a character glued onto
  // its front printed, because round 5 held a folder only where a path starts. GitLab#3801: a YAML error quotes no line of
  // the file any more, but one about an alias still names it.
  it("withholds a parser's message that holds the target's path after a glued character", () => {
    const target = realpathSync(scratch());
    const twoDown = `/${target.split("/").filter(Boolean).slice(0, 2).join("/")}`;
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    for (const glued of ["x", "../../..", "@", "\u001b"]) {
      writeFileSync(join(target, "pnpm-workspace.yaml"), `packages: [*${glued}${target} ]\n`);
      const reasons = JSON.stringify(discoverWorkspaceInventory(target).observations);
      expect(reasons, glued).toContain("pnpm-workspace.yaml could not be parsed: detail withheld, because");
      expect(reasons, glued).not.toContain(twoDown);
    }
    writeFileSync(join(target, "pnpm-workspace.yaml"), "packages: [*x/elsewhere/acme ]\n");
    expect(JSON.stringify(discoverWorkspaceInventory(target).observations)).toContain("before the alias): x/elsewhere/acme");
  });

  // A label is not searched for the operator's folders, so a TypeScript path argument must be the path and nothing
  // more. A client folder named with TS6059's own words, followed by folders that repeat the target's path, made the
  // rootDir argument start inside the file argument and carry the target's absolute path (GitLab #2233).
  it("withholds a compiler message whose path argument runs on over the message's own words", () => {
    const target = join(realpathSync(scratch()), "acme");
    const carried = join(target, "x' is not under 'rootDir' '", ...target.split("/").filter(Boolean));
    mkdirSync(carried, { recursive: true });
    mkdirSync(join(target, "src"));
    writeFileSync(join(target, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(carried, "y.ts"), "export const y = 1;\n");
    writeFileSync(join(target, "tsconfig.json"), JSON.stringify({ compilerOptions: { rootDir: "src", outDir: "dist" }, include: ["**/*.ts"] }));
    const lines = gapLines(productSourceInventory(target));
    expect(lines[0]).toMatch(/^tsconfig\.json: TypeScript effective configuration is incomplete: TS6059: detail withheld, because /);
    expect(lines.join("\n")).not.toContain(target);
  });

  // The guard above holds for the compiler's message table as installed (security review of !359): an argument cut at the
  // first match of the next literal can carry a later argument without holding its own preceding literal only when that
  // literal and an earlier one, two or more places back, end alike, and the argument is not the last. No template has
  // that shape on TypeScript 5.9.3; one added by an upgrade fails here, and the guard needs a fresh look.
  it("finds no compiler message template with a literal shape the run-on guard does not cover", () => {
    const unguarded = (messages: readonly string[]): string[] => messages.filter((message) => {
      const literals = message.split(/\{\d+\}/);
      const lastValue = literals.length - 2;
      for (let k = 1; k < lastValue; k++) {
        for (let j = 1; j + 2 <= k; j++) {
          const [a, b] = [literals[j]!, literals[k]!];
          if (a && b && (a.endsWith(b) || b.endsWith(a))) return true;
        }
      }
      return false;
    });
    const table = Object.values((ts as unknown as { Diagnostics: Record<string, { message?: unknown }> }).Diagnostics).flatMap((entry) => (typeof entry.message === "string" ? [entry.message] : []));
    expect(table.length).toBeGreaterThan(2000);
    expect(unguarded(table)).toEqual([]);
    // The shape the check looks for, so it is seen to fail: `' and '` before the second and the fourth argument, the fourth not the last.
    expect(unguarded(["File '{0}' and '{1}' and '{2}' and '{3}' and '{4}' were read."])).toHaveLength(1);
  });

  // Round 3's tokenizer rewrote the client's own content as if it were an operator path (`packages:
  // <outside the scanned target>/x`). GitLab#3801: a workspace file's row now says where the mistake is and quotes no line
  // of the file; a TypeScript argument that is not itself a path is withheld whole rather than edited.
  it("quotes no line of a client file that does not parse and withholds a compiler message it has no structure for", () => {
    const target = scratch();
    writeFileSync(join(target, "package.json"), "{\"a\": /api/users }");
    // GitLab#3712: a JSON parser's echo of a manifest or lockfile is not carried into the SBOM note at all.
    expect(sbomNote(target)).toContain("package.json is not valid JSON, so no dependency inventory could be built.");
    expect(sbomNote(target)).not.toContain("/api/users");
    writeFileSync(join(target, "package.json"), "{\"name\":\"l\",\"dependencies\":{\"a\":\"1\"}}\n");
    writeFileSync(join(target, "package-lock.json"), "{\"packages\": /srv/app }");
    expect(sbomNote(target)).toContain("package-lock.json is present but Harvey could not extract components from it. ");
    expect(sbomNote(target)).not.toContain("/srv/app");
    writeFileSync(join(target, "pnpm-workspace.yaml"), "packages: /x: [");
    expect(discoverWorkspaceInventory(target).observations).toContainEqual(expect.objectContaining({ reason: "pnpm-workspace.yaml could not be parsed: Nested mappings are not allowed in compact mappings at line 1, column 11" }));
    const config = scratch();
    writeFileSync(join(config, "package.json"), "{\"name\":\"c\"}\n");
    writeFileSync(join(config, "tsconfig.json"), JSON.stringify({ include: ["src /Users/elsewhere/**"] }));
    const lines = gapLines(productSourceInventory(config));
    expect(lines).toEqual([expect.stringMatching(/^tsconfig\.json: TypeScript effective configuration is incomplete: TS\d+: detail withheld, because /)]);
    expect(lines.join("\n")).not.toContain("elsewhere");
  });

  it("names no operator path in the SBOM note or the inventory gap reasons for a refused or unreadable input", () => {
    const rootSpellings = (dir: string): string[] => [dir, realpathSync(dir)];
    const note = sbomNote;
    const outside = scratch();
    writeFileSync(join(outside, "package-lock.json"), `${JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/left-pad": { version: "1.3.0" } } })}\n`);
    const linked = scratch();
    writeFileSync(join(linked, "package.json"), "{\"name\":\"a\",\"dependencies\":{\"left-pad\":\"^1.0.0\"}}\n");
    symlinkSync(join(outside, "package-lock.json"), join(linked, "package-lock.json"));
    const piped = scratch();
    execFileSync("mkfifo", [join(piped, "package.json")]);
    const pipedConfig = scratch();
    writeFileSync(join(pipedConfig, "package.json"), "{\"name\":\"c\"}\n");
    execFileSync("mkfifo", [join(pipedConfig, "tsconfig.json")]);
    const texts: [string, string, string][] = [
      ["linked lockfile, SBOM note", linked, note(linked)],
      ["FIFO package.json, SBOM note", piped, note(piped)],
      ["FIFO tsconfig.json, gap reasons", pipedConfig, productSourceInventory(pipedConfig).unresolvedConfigurations.map((gap) => gap.reason).join("\n")],
    ];
    if (process.getuid?.() !== 0) {
      const locked = scratch();
      writeFileSync(join(locked, "package.json"), "{\"name\":\"d\"}\n");
      writeFileSync(join(locked, "tsconfig.json"), "{}\n");
      chmodSync(join(locked, "package.json"), 0);
      chmodSync(join(locked, "tsconfig.json"), 0);
      texts.push(["mode-000 package.json, SBOM note", locked, note(locked)]);
      texts.push(["mode-000 tsconfig.json, gap reasons", locked, productSourceInventory(locked).unresolvedConfigurations.map((gap) => gap.reason).join("\n")]);
      const lockedWorkspace = scratch();
      writeFileSync(join(lockedWorkspace, "package.json"), "{\"name\":\"w\"}\n");
      writeFileSync(join(lockedWorkspace, "pnpm-workspace.yaml"), "packages: []\n");
      chmodSync(join(lockedWorkspace, "pnpm-workspace.yaml"), 0);
      texts.push(["mode-000 pnpm-workspace.yaml, workspace declaration error", lockedWorkspace, JSON.stringify(discoverWorkspaceInventory(lockedWorkspace).observations)]);
    }
    for (const [label, dir, text] of texts) {
      expect(text, label).toContain("not");
      for (const spelling of rootSpellings(dir)) expect(text, label).not.toContain(spelling);
    }
  });

  it("does not read an admitted file swapped for a link out of the root after construction (GitLab #2174)", () => {
    const outside = scratch();
    writeFileSync(join(outside, "secret.json"), "{\"secret\":true}\n");
    const root = scratch();
    writeFileSync(join(root, "ok.json"), "{}\n");
    const context = new MechanicalScanContext(root);
    try {
      expect(context.readAdmittedText("ok.json")).toBe("{}\n");
      rmSync(join(root, "ok.json"));
      symlinkSync(join(outside, "secret.json"), join(root, "ok.json"));
      expect(context.readAdmittedText("ok.json")).toBeUndefined();
    } finally {
      context.dispose();
    }
  });

  // GitLab #2219: the source inventory read package.json, an `extends` base, a referenced project and stryker.config.json
  // through a link out of the target and applied the exclusions they declare (MEASURED on 74c32620e: `coverage`, `dist`,
  // `.pnpm`, `.pnpm-store`, `base-out`, `ref/ref-out` and `stryker-tmp` came from outside). A tsconfig.json linked out
  // directly was already skipped by the inventory's own walk; it is held here so that stays true.
  it("applies nothing a configuration linked out of the root declares, and the scan names each link in M1-ALIAS-00", () => {
    const outside = scratch();
    writeFileSync(join(outside, "package.json"), JSON.stringify({ name: "o", workspaces: ["packages/*"], packageManager: "pnpm@9.0.0", scripts: { test: "vitest --coverage" }, devDependencies: { vite: "5.0.0" } }));
    writeFileSync(join(outside, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "direct-out" }, files: [] }));
    writeFileSync(join(outside, "base.json"), JSON.stringify({ compilerOptions: { outDir: "base-out" } }));
    mkdirSync(join(outside, "ref"));
    writeFileSync(join(outside, "ref", "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "ref-out", composite: true }, files: [] }));
    writeFileSync(join(outside, "stryker.config.json"), JSON.stringify({ tempDirName: "stryker-tmp" }));
    const root = scratch();
    symlinkSync(join(outside, "package.json"), join(root, "package.json"));
    symlinkSync(join(outside, "stryker.config.json"), join(root, "stryker.config.json"));
    symlinkSync(join(outside, "base.json"), join(root, "base.json"));
    symlinkSync(join(outside, "ref"), join(root, "ref"));
    mkdirSync(join(root, "app"));
    writeFileSync(join(root, "app", "tsconfig.json"), JSON.stringify({ extends: "../base.json", files: [], references: [{ path: "../ref" }] }));
    mkdirSync(join(root, "direct"));
    symlinkSync(join(outside, "tsconfig.json"), join(root, "direct", "tsconfig.json"));
    const inventory = productSourceInventory(root);
    // Each link is excluded as a source alias, and nothing it declares is.
    expect(inventory.excludedDirectories.map((entry) => entry.path).sort()).toEqual([".git", "base.json", "direct/tsconfig.json", "node_modules", "package.json", "ref", "stryker.config.json"]);
    expect(gapLines(inventory)).toEqual([
      // GitLab !348 348-R1-1: the cause names each link, not TypeScript's missing-file diagnostics (TS5083, TS6053) for it.
      `app/tsconfig.json: ${INCOMPLETE}: it reaches base.json, a symbolic link out of the target, which was not followed; it reaches ref, a symbolic link out of the target, which was not followed`,
      "base.json: Source alias base.json resolves outside the selected source tree; its external population is not assessed",
      "direct/tsconfig.json: Source alias direct/tsconfig.json resolves outside the selected source tree; its external population is not assessed",
      "package.json: Source alias package.json resolves outside the selected source tree; its external population is not assessed",
      "ref: Source alias ref resolves outside the selected source tree; its external population is not assessed",
      `ref/tsconfig.json: ${INCOMPLETE}: not read: it resolves outside the scanned target`,
      "stryker.config.json: Source alias stryker.config.json resolves outside the selected source tree; its external population is not assessed",
    ]);
    const context = new MechanicalScanContext(root);
    try {
      const [row] = checkUnassessedAliases(context.unassessedAliases);
      expect(row!.id).toBe("M1-ALIAS-00");
      for (const path of ["base.json", "direct/tsconfig.json", "package.json", "ref", "stryker.config.json"]) {
        expect(row!.evidence).toContain(`${path} (symbolic link resolves outside the scanned tree)`);
      }
    } finally {
      context.dispose();
    }
  });

  // Found under GitLab #2219: the inventory opened a shell script, an .npmrc and a Vite config with a blocking read, so
  // a FIFO of any of them hung it (on the reverted code this test hangs rather than fails, as the lockfile test above).
  it("does not block on a FIFO shell script, .npmrc or Vite config, and names the configurations it could not read", () => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{\"name\":\"f\"}\n");
    mkdirSync(join(root, "scripts"));
    for (const name of ["scripts/install.sh", ".npmrc", "vite.config.ts"]) execFileSync("mkfifo", [join(root, name)]);
    expect(gapLines(productSourceInventory(root))).toEqual([
      ".npmrc: pnpm configuration is not statically readable: not read: it is not a regular file (a FIFO, socket or device)",
      "vite.config.ts: configuration output paths are unresolved: not read: it is not a regular file (a FIFO, socket or device)",
    ]);
  });

  // The held compiler host opened a file above the target with TypeScript's own blocking read, so a tsconfig whose
  // `extends` names a FIFO there hung the inventory (on the reverted code this test hangs rather than fails).
  it("does not block on a FIFO a tsconfig extends from above the target", () => {
    const container = scratch();
    execFileSync("mkfifo", [join(container, "base.json")]);
    const root = join(container, "app");
    mkdirSync(root);
    writeFileSync(join(root, "package.json"), "{\"name\":\"f\"}\n");
    writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ extends: "../base.json", files: [] }));
    expect(gapLines(productSourceInventory(root))).toEqual([`tsconfig.json: ${INCOMPLETE}: Cannot read file '${OUTSIDE}/base.json'.`]);
  });

  // MEASURED on 74c32620e: a mode-000 .npmrc threw EACCES, with the operator's absolute path, out of the whole inventory.
  it.skipIf(process.getuid?.() === 0)("names a mode-000 .npmrc as a gap instead of ending the inventory", () => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{\"name\":\"n\"}\n");
    writeFileSync(join(root, ".npmrc"), "store-dir=x\n");
    chmodSync(join(root, ".npmrc"), 0);
    expect(gapLines(productSourceInventory(root))).toEqual([".npmrc: pnpm configuration is not statically readable: EACCES: permission denied, open '.npmrc'"]);
  });

  // GitLab #2218: TypeScript listed a mode-000 source file, failed to read it and called the whole configuration
  // incomplete, so quick-scan left M4 ungraded and the configured outDir unexcluded over one file M1-UNREAD-00 names.
  it.skipIf(process.getuid?.() === 0)("treats a source file the audit may not read as absent to the compiler, not as an incomplete configuration", () => {
    const root = scratch();
    writeFileSync(join(root, "package.json"), "{\"name\":\"u\"}\n");
    writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "built" } }));
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "src", "secret.ts"), "export const s = 1;\n");
    chmodSync(join(root, "src", "secret.ts"), 0);
    const inventory = productSourceInventory(root);
    expect(gapLines(inventory)).toEqual([]);
    expect(inventory.excludedDirectories.map((entry) => entry.path)).toContain("built");
  });

  // GitLab !348 348-R1-1. The rule: a path whose first component leaving the target is a dependency folder is read as
  // main read it: a package entry under node_modules (`node_modules/<name>`, `node_modules/@scope/<name>`: npm link, a
  // `file:` dependency, a store outside the root), or node_modules itself linked out (a shared or cached install; the
  // operator narrowed !348's hold on GitLab #2354). A link above node_modules is the target's own tree and stays held.
  // A `../` spelling leaves the target before any segment is looked at, so it is the read #2257 records, and a
  // node_modules segment in it changes nothing.
  describe("a tsconfig that extends through node_modules", () => {
    const sharedConfig = (outDir: string): string => {
      const shared = scratch();
      writeFileSync(join(shared, "base.json"), JSON.stringify({ compilerOptions: { outDir } }));
      writeFileSync(join(shared, "package.json"), JSON.stringify({ name: "@acme/tsconfig", version: "1.0.0" }));
      return shared;
    };
    const target = (tsconfig: object): string => {
      const root = scratch();
      writeFileSync(join(root, "package.json"), "{\"name\":\"t\"}\n");
      writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ files: [], ...tsconfig }));
      return root;
    };

    it("reads a linked package's base config as a dependency: no gap, its outDir kept", () => {
      const root = target({ extends: "@acme/tsconfig/base.json" });
      mkdirSync(join(root, "node_modules", "@acme"), { recursive: true });
      // A shared config names its output for the project that extends it; a bare outDir would sit beside the package.
      symlinkSync(sharedConfig("${configDir}/built"), join(root, "node_modules", "@acme", "tsconfig"));
      const inventory = productSourceInventory(root);
      expect(gapLines(inventory)).toEqual([]);
      expect(inventory.excludedDirectories.map((entry) => entry.path)).toContain("built");
    });

    // The same outside folder, reached once as node_modules and once as a source folder: only the source folder is held.
    it("reads a node_modules that is itself a link out as dependencies, and holds a source folder linked to the same place", () => {
      const home = scratch();
      mkdirSync(join(home, "x"));
      writeFileSync(join(home, "x", "base.json"), JSON.stringify({ compilerOptions: { outDir: "${configDir}/built" } }));
      const installed = target({ extends: "x/base.json" });
      symlinkSync(home, join(installed, "node_modules"));
      const asDependencies = productSourceInventory(installed);
      expect(gapLines(asDependencies)).toEqual([]);
      expect(asDependencies.excludedDirectories.map((entry) => entry.path)).toContain("built");

      const source = target({ extends: "./shared/x/base.json" });
      symlinkSync(home, join(source, "shared"));
      const held = productSourceInventory(source);
      const lines = gapLines(held);
      expect(held.excludedDirectories.map((entry) => entry.path)).not.toContain("built");
      expect(lines.join("\n")).not.toMatch(/not found|Cannot read file/);
      expect(lines).toContain("shared: Source alias shared resolves outside the selected source tree; its external population is not assessed");
      expect(lines).toContain(`tsconfig.json: ${INCOMPLETE}: it reaches shared, a symbolic link out of the target, which was not followed`);
    });

    it("gives a ../ spelling through node_modules exactly the result of the same file named without it", () => {
      const container = scratch();
      const results = ["./node_modules/x/../../../outside/base.json", "../outside/base.json"].map((spelling, index) => {
        mkdirSync(join(container, `app${index}`, "outside"), { recursive: true });
        writeFileSync(join(container, `app${index}`, "outside", "base.json"), JSON.stringify({ compilerOptions: { outDir: "above" } }));
        const root = join(container, `app${index}`, "app");
        mkdirSync(join(root, "node_modules", "x"), { recursive: true });
        writeFileSync(join(root, "package.json"), "{\"name\":\"t\"}\n");
        writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ files: [], extends: spelling }));
        const inventory = productSourceInventory(root);
        return { gaps: gapLines(inventory), excluded: inventory.excludedDirectories.map((entry) => entry.path) };
      });
      expect(results[0]).toEqual(results[1]);
    });
  });

  it("keeps a symlink that stays inside the root and a link-free target reports nothing", () => {
    const root = scratch();
    writeFileSync(join(root, "real.json"), "{}\n");
    symlinkSync(join(root, "real.json"), join(root, "alias.json"));
    const context = new MechanicalScanContext(root);
    try {
      expect(context.readAdmittedText("alias.json")).toBe("{}\n");
      expect(context.unassessedAliases).toEqual([]);
    } finally {
      context.dispose();
    }
  });
});
