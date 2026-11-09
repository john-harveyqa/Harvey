import { mkdirSync, readFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readSourceRevision } from "./source-revision.js";

const SHA = "0123456789abcdef0123456789abcdef01234567";
const dirs: string[] = [];
const tmp = (): string => { const d = mkdtempSync(join(tmpdir(), "srcrev-")); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

describe("readSourceRevision (#1707)", () => {
  it("reads an ordinary clone, where .git is a directory", () => {
    const root = tmp();
    mkdirSync(join(root, ".git", "refs", "heads"), { recursive: true });
    writeFileSync(join(root, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFileSync(join(root, ".git", "refs", "heads", "main"), `${SHA}\n`);
    expect(readSourceRevision(root)).toBe(SHA);
  });

  it("reads a worktree, where .git is a file naming the gitdir and commondir holds the refs", () => {
    const root = tmp();
    const common = tmp();
    const wt = join(common, "worktrees", "w");
    mkdirSync(wt, { recursive: true });
    mkdirSync(join(common, "refs", "heads"), { recursive: true });
    writeFileSync(join(common, "refs", "heads", "feat"), `${SHA}\n`);
    writeFileSync(join(wt, "HEAD"), "ref: refs/heads/feat\n");
    writeFileSync(join(wt, "commondir"), "../..\n");
    writeFileSync(join(root, ".git"), `gitdir: ${wt}\n`);
    expect(readSourceRevision(root)).toBe(SHA);
  });

  it("reads a packed ref and a detached HEAD in a directory .git", () => {
    const root = tmp();
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFileSync(join(root, ".git", "packed-refs"), `# pack-refs\n${SHA} refs/heads/main\n`);
    expect(readSourceRevision(root)).toBe(SHA);
    writeFileSync(join(root, ".git", "HEAD"), `${SHA}\n`);
    expect(readSourceRevision(root)).toBe(SHA);
  });

  it("is undefined when the tree is not a git checkout", () => {
    expect(readSourceRevision(tmp())).toBeUndefined();
  });

  it("refuses a HEAD that is not a 40-character hex sha rather than following it", () => {
    const root = tmp();
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, ".git", "HEAD"), "../../etc/passwd\n");
    expect(() => readSourceRevision(root)).toThrow(/not a 40-character hex sha/);
  });

  it("is what the CLI calls when neither --revision nor CI_COMMIT_SHA is given", () => {
    const cli = readFileSync(new URL("./cli/effectiveness-result.ts", import.meta.url), "utf8");
    expect(cli).toMatch(/import \{ readSourceRevision \} from "\.\.\/source-revision\.js"/);
    expect(cli).toMatch(/arg\("--revision"\) \?\? process\.env\.CI_COMMIT_SHA \?\? readSourceRevision\(repoRoot\)/);
  });
});
