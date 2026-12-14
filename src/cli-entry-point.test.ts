// GitLab #2948: a CLI started through a path that contains a link compared two spellings of its own file, found them
// different, and exited 0 having run nothing. The helper compares real paths and throws when it cannot resolve one.
// Failing direction: with the helper's comparison reverted to `resolve(argv1) === fileURLToPath(moduleUrl)`, the
// "linked prefix" rows and the real-CLI row fail (the CLI exits 0 with empty stderr instead of 2 with the flag error).
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { isCliEntryPoint } from "./cli-entry-point.js";
import { readEntriesSafe } from "./fs-walk.js";

const ROOT = new URL("..", import.meta.url).pathname;
const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

function scratch(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-entry-point-")));
  roots.push(root);
  return root;
}

describe("isCliEntryPoint", () => {
  it("matches a file started by its own path", () => {
    const root = scratch();
    const file = join(root, "cli.ts");
    writeFileSync(file, "");
    expect(isCliEntryPoint(pathToFileURL(file).href, file)).toBe(true);
  });

  it("matches when the start path goes through a linked folder and the module URL is the real file", () => {
    const root = scratch();
    mkdirSync(join(root, "real"));
    writeFileSync(join(root, "real", "cli.ts"), "");
    symlinkSync(join(root, "real"), join(root, "linked"));
    expect(isCliEntryPoint(pathToFileURL(join(root, "real", "cli.ts")).href, join(root, "linked", "cli.ts"))).toBe(true);
  });

  it("matches the other way round: a link as the module URL, the real path started", () => {
    const root = scratch();
    mkdirSync(join(root, "real"));
    writeFileSync(join(root, "real", "cli.ts"), "");
    symlinkSync(join(root, "real"), join(root, "linked"));
    expect(isCliEntryPoint(pathToFileURL(join(root, "linked", "cli.ts")).href, join(root, "real", "cli.ts"))).toBe(true);
  });

  it("does not match another file, and is false when there is no start path", () => {
    const root = scratch();
    writeFileSync(join(root, "a.ts"), "");
    writeFileSync(join(root, "b.ts"), "");
    expect(isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, join(root, "b.ts"))).toBe(false);
    expect(isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, undefined)).toBe(false);
    expect(isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, "")).toBe(false);
  });

  it("fails loud when a path cannot be resolved, instead of answering no", () => {
    const root = scratch();
    writeFileSync(join(root, "a.ts"), "");
    expect(() => isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, join(root, "missing.ts"))).toThrow(/Cannot tell whether .* was started as the program: its start path .*missing\.ts/);
    expect(() => isCliEntryPoint(pathToFileURL(join(root, "gone.ts")).href, join(root, "a.ts"))).toThrow(/its module path .*gone\.ts/);
  });
});

// A process started through a linked prefix. A small script of our own proves the helper in a real child; the real
// quick-scan proves the production seam. A full quick-scan takes about 25 s, so the real CLI row gives it a flag it
// refuses (exit 2 and a message), which a CLI that never ran could not do.
describe("a CLI started through a path that contains a link", () => {
  it("runs a script that asks the helper whether it is the entry point", () => {
    const root = scratch();
    mkdirSync(join(root, "real"));
    const out = join(root, "ran.txt");
    writeFileSync(join(root, "real", "probe.ts"), [
      `import { writeFileSync } from "node:fs";`,
      `import { isCliEntryPoint } from ${JSON.stringify(join(ROOT, "src", "cli-entry-point.ts"))};`,
      `if (isCliEntryPoint(import.meta.url)) writeFileSync(${JSON.stringify(out)}, "ran");`,
    ].join("\n"));
    symlinkSync(join(root, "real"), join(root, "linked"));
    const result = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(root, "linked", "probe.ts")], { encoding: "utf8" });
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(out, "utf8")).toBe("ran");
  });

  it("quick-scan started through a linked checkout runs its body and refuses an unknown flag with exit 2", () => {
    const root = scratch();
    symlinkSync(ROOT, join(root, "checkout"));
    const result = spawnSync(join(root, "checkout", "tools", "harvey-tsx"), [join(root, "checkout", "src", "cli", "quick-scan.ts"), "--dir", root, "--no-such-flag"], { encoding: "utf8" });
    expect(result.stderr).toContain("Unrecognized flag: --no-such-flag");
    expect(result.status).toBe(2);
  });
});

// Discovery ratchet (GitLab #2948): an entry check in src/cli that compares argv[1] with import.meta.url by hand
// repeats the defect. New CLIs use isCliEntryPoint. These entries still carry the bare comparison and are listed
// rather than fixed in the same change; the list may only shrink: a file fixed but still listed fails too.
const BARE_COMPARISON_STILL_TO_FIX = [
  "detect-deeper.ts", "discover-journeys.ts", "dry-run-scorecard.ts", "dry-run.ts", "fix-verify.ts", "grade-journeys.ts",
  "mechanical-scope.ts", "path-scope-census.ts", "pentest.ts", "run-journeys.ts", "scan.ts", "validate-alert-paths.ts", "verify-sync-stdio.ts",
];

describe("src/cli entry checks", () => {
  it("none outside the known list compares process.argv[1] with import.meta.url by hand", () => {
    const bare = readEntriesSafe(join(ROOT, "src", "cli")).entries
      .filter((entry) => entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts"))
      .filter((entry) => {
        const text = readFileSync(entry.path, "utf8");
        return text.includes("process.argv[1]") && text.includes("import.meta.url") && !text.includes("isCliEntryPoint") && !text.includes("realpathSync(process.argv[1])");
      })
      .map((entry) => entry.name)
      .sort();
    expect(bare).toEqual([...BARE_COMPARISON_STILL_TO_FIX].sort());
  });
});
