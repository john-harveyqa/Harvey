// GitLab#4037: the conservation gate's default target keeps its git history without the operator naming anything, and no
// other target gains one. Every checkout here is a real repository made for the row, and the read asserted is the one M3
// scores from (prepareVitalsRun).

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { REVIEWED_REPOSITORY_VARIABLE, runClientGit } from "./client-git.js";
import { openOwnFixtureHistory } from "./own-fixture-history.js";
import { prepareVitalsRun } from "./vitals-history.js";

let scratch: string;
let inherited: string | undefined;

beforeEach(() => {
  scratch = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-own-fixture-")));
  inherited = process.env[REVIEWED_REPOSITORY_VARIABLE];
  delete process.env[REVIEWED_REPOSITORY_VARIABLE];
});

afterEach(() => {
  if (inherited === undefined) delete process.env[REVIEWED_REPOSITORY_VARIABLE];
  else process.env[REVIEWED_REPOSITORY_VARIABLE] = inherited;
  rmSync(scratch, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]): string => execFileSync("git", ["-c", "user.name=a", "-c", "user.email=a@example.invalid", ...args], { cwd, encoding: "utf8" }).trim();

/** A repository laid out as Harvey's checkout is: the fixture is a sub-folder of it. */
function checkout(name: string): { root: string; fixture: string } {
  const root = join(scratch, name);
  const fixture = join(root, "targets", "calibration");
  mkdirSync(fixture, { recursive: true });
  git(root, "init", "-q");
  writeFileSync(join(fixture, "a.ts"), "export const a = 1;\n");
  git(root, "add", "-A");
  git(root, "commit", "-qm", "one");
  return { root, fixture };
}

/** What M3 scores from: the revision of the history its scratch copy was made from, undefined when it got none. */
function historyM3Reads(target: string): string | undefined {
  const run = prepareVitalsRun({ targetDir: target, toolVersion: "test", cacheRoot: join(scratch, "cache") });
  try {
    return run.binding.sourceRevision;
  } finally {
    run.cleanup();
  }
}

describe("the conservation gate's own fixture (GitLab#4037)", () => {
  it("has no history until the gate opens it, and reads it afterwards", () => {
    const own = checkout("harvey");
    expect(historyM3Reads(own.fixture)).toBeUndefined();

    expect(openOwnFixtureHistory(own.fixture, own.root)).toBeUndefined();
    expect(process.env[REVIEWED_REPOSITORY_VARIABLE]).toBe(own.root);
    expect(historyM3Reads(own.fixture)).toBe(git(own.root, "rev-parse", "HEAD"));
  });

  it("is the same folder when the target reaches it through a link", () => {
    const own = checkout("harvey");
    symlinkSync(own.fixture, join(scratch, "alias"));
    expect(openOwnFixtureHistory(join(scratch, "alias"), own.root)).toBeUndefined();
    expect(process.env[REVIEWED_REPOSITORY_VARIABLE]).toBe(own.root);
  });

  it("opens nothing for another repository laid out the same way, before or after the own fixture", () => {
    const own = checkout("harvey");
    const client = checkout("client");
    const refused = (): void => {
      expect(() => runClientGit(client.fixture, ["log", "-1"])).toThrow(/starts above it/);
      expect(historyM3Reads(client.fixture)).toBeUndefined();
    };

    expect(openOwnFixtureHistory(client.fixture, own.root)).toBeUndefined();
    expect(process.env[REVIEWED_REPOSITORY_VARIABLE]).toBeUndefined();
    refused();
    expect(openOwnFixtureHistory(own.fixture, own.root)).toBeUndefined();
    refused();
  });

  it("opens nothing for another folder of the own checkout, and leaves what the operator named", () => {
    const own = checkout("harvey");
    process.env[REVIEWED_REPOSITORY_VARIABLE] = "/named/by/the/operator";
    for (const target of [join(own.root, "targets"), own.root, join(scratch, "missing")]) {
      expect(openOwnFixtureHistory(target, own.root)).toBeUndefined();
      expect(process.env[REVIEWED_REPOSITORY_VARIABLE]).toBe("/named/by/the/operator");
    }
  });

  it("is not the fixture when targets/calibration is a link to another folder", () => {
    const own = checkout("harvey");
    const client = checkout("client");
    rmSync(own.fixture, { recursive: true });
    symlinkSync(client.fixture, own.fixture);
    expect(openOwnFixtureHistory(own.fixture, own.root)).toBeUndefined();
    expect(openOwnFixtureHistory(client.fixture, own.root)).toBeUndefined();
    expect(process.env[REVIEWED_REPOSITORY_VARIABLE]).toBeUndefined();
  });

  it("names the cause for a linked worktree instead of opening its main repository", () => {
    const main = checkout("harvey");
    const linked = join(scratch, "linked");
    git(main.root, "worktree", "add", "-q", "--detach", linked);
    const fixture = join(linked, "targets", "calibration");

    expect(openOwnFixtureHistory(fixture, linked)).toMatch(/linked worktree.*run from a plain clone/);
    expect(process.env[REVIEWED_REPOSITORY_VARIABLE]).toBeUndefined();
    expect(historyM3Reads(fixture)).toBeUndefined();
  });

  it("names the cause when the own checkout's git directory is not readable as its own", () => {
    const own = checkout("harvey");
    // An object store borrowed from outside the checkout, as `git clone --shared` leaves it: the rule still refuses it.
    const lender = checkout("lender");
    writeFileSync(join(own.root, ".git", "objects", "info", "alternates"), `${join(lender.root, ".git", "objects")}\n`);
    expect(openOwnFixtureHistory(own.fixture, own.root)).toMatch(/git did not read the history.*outside the folder/);
  });
});
