import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createAuditReplayBinding } from "./audit-replay.js";

// GitLab #1710: `run-audit --retain-artifacts` aborted on any target holding one symlink, e.g. the
// committed `AGENTS.md -> CLAUDE.md` that agent-instruction conventions now put in real repositories.
const scratch: string[] = [];
afterEach(() => { for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function target(): { root: string; dir: string } {
  const root = mkdtempSync(join(tmpdir(), "harvey-replay-symlink-")); scratch.push(root);
  const dir = join(root, "target"); mkdirSync(join(dir, ".agents"), { recursive: true });
  writeFileSync(join(dir, "source.ts"), "export const measured = 1;\n");
  writeFileSync(join(dir, ".agents", "AGENTS.md"), "instructions v1\n");
  return { root, dir };
}
const digestOf = (dir: string): string => createAuditReplayBinding(dir, {}).target.sha256;

describe("replay binding over a target that holds symlinks (GitLab #1710)", () => {
  it("digests an in-tree symlink by its destination's content: changing the destination changes target.sha256", () => {
    const { dir } = target();
    symlinkSync(".agents/AGENTS.md", join(dir, "AGENTS.md"));
    const before = digestOf(dir);
    expect(digestOf(dir)).toBe(before);
    writeFileSync(join(dir, ".agents", "AGENTS.md"), "instructions v2\n");
    expect(digestOf(dir)).not.toBe(before);
  });

  it("records the link itself: the same bytes behind a different link text digest differently", () => {
    const first = target();
    symlinkSync(".agents/AGENTS.md", join(first.dir, "AGENTS.md"));
    const second = target();
    symlinkSync("./.agents/AGENTS.md", join(second.dir, "AGENTS.md"));
    expect(digestOf(second.dir)).not.toBe(digestOf(first.dir));
  });

  it("digests a symlinked directory by its contents", () => {
    const { dir } = target();
    symlinkSync(".agents", join(dir, "agents-link"));
    const before = digestOf(dir);
    writeFileSync(join(dir, ".agents", "AGENTS.md"), "instructions v3\n");
    expect(digestOf(dir)).not.toBe(before);
  });

  it("refuses a symlink that leaves the target root, naming the path and the reason", () => {
    const { root, dir } = target();
    writeFileSync(join(root, "outside.md"), "elsewhere\n");
    symlinkSync("../outside.md", join(dir, "ESCAPE.md"));
    expect(() => digestOf(dir)).toThrow(/Replay refuses symlink ESCAPE\.md -> \.\.\/outside\.md: it resolves outside the target root/);
  });

  it("refuses a dangling symlink, naming the path", () => {
    const { dir } = target();
    symlinkSync("missing.md", join(dir, "DANGLING.md"));
    expect(() => digestOf(dir)).toThrow(/Replay refuses symlink DANGLING\.md -> missing\.md: it dangles or loops/);
  });

  it("refuses a symlink that points back at a directory containing it, instead of recursing", () => {
    const { dir } = target();
    symlinkSync(".", join(dir, "loop"));
    expect(() => digestOf(dir)).toThrow(/Replay refuses symlink loop -> \./);
  });
});
