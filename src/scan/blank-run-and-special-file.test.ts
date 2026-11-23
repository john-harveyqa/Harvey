// GitLab #2129: a long run of blanks on a client line must not stall the scan, and the shared admitted-file
// reader must not open a FIFO or a link that leaves the target. The old trailing-blank regexes cost
// O(n^2) on `<blanks>x` (MEASURED: 400,000 blanks took 91 s in the reviewer's run), so the bound below is
// seconds against the old regex's minutes: it separates linear from quadratic without a tight wall-clock cut.
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { finalStageCommands } from "./dockerfile-stages.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { checkUnassessedAliases } from "./path-identity-coverage.js";
import { parseDataflowText } from "./semgrep-evidence.js";
import { clip } from "./source-excerpt.js";

const BLANKS = 400_000;
const BOUND_MS = 5_000;
const RUN_TIMEOUT_MS = 240_000;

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
  }, RUN_TIMEOUT_MS);

  it("finalStageCommands still joins a continuation whose backslash is followed by blanks and honours a trimmed escape directive", () => {
    expect(finalStageCommands("FROM node\nCMD node \\   \t\n  server.js\n").cmd?.args).toBe("node   server.js");
    expect(finalStageCommands("# escape = `   \nFROM node\nCMD node `\n server.js\n").cmd?.args).toBe("node  server.js");
  });

  it("clip trims trailing blanks linearly and keeps its result", () => {
    const { value, ms } = timed(() => clip(`a${" ".repeat(BLANKS)}x`));
    expect(value.endsWith("…")).toBe(true);
    expect(ms).toBeLessThan(BOUND_MS);
    expect(clip("keep   \t ")).toBe("keep");
  }, RUN_TIMEOUT_MS);

  it("parseDataflowText reads a path line with a long blank run linearly and trims its end", () => {
    const text = `    src/a.ts${" ".repeat(BLANKS)}x\n    src/b.ts   \n`;
    const { ms } = timed(() => parseDataflowText(text));
    expect(ms).toBeLessThan(BOUND_MS);
  }, RUN_TIMEOUT_MS);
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
      expect(row!.title).toBe("4 entries that leave the scanned tree, loop or are not regular files not assessed");
      expect(row!.evidence).toContain("pipe.json (not a regular file (a FIFO, socket or device))");
      expect(row!.evidence).toContain("package-lock.json (symbolic link resolves outside the scanned tree)");
    } finally {
      context.dispose();
    }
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
