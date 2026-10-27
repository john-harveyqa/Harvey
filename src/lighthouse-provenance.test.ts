import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildLhrProvenance, lhrFileName, readTargetIdentity } from "./lighthouse-provenance.js";

const SHA = "bb2558441a6673ab76c89914c25018bffa27a2ba";

describe("lighthouse provenance (#274)", () => {
  let root: string;
  beforeEach(() => (root = mkdtempSync(join(tmpdir(), "harvey-lhprov-"))));
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function fakeRepo(opts: { packed?: boolean; url?: string } = {}): string {
    mkdirSync(join(root, ".git", "refs", "heads"), { recursive: true });
    writeFileSync(join(root, ".git", "HEAD"), "ref: refs/heads/main\n");
    if (opts.packed) writeFileSync(join(root, ".git", "packed-refs"), `# pack-refs\n${SHA} refs/heads/main\n`);
    else writeFileSync(join(root, ".git", "refs", "heads", "main"), `${SHA}\n`);
    writeFileSync(join(root, ".git", "config"), `[core]\n\tbare = false\n[remote "origin"]\n\turl = ${opts.url ?? "https://oauth2:SECRET@github.com/vercel/next-learn.git"}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n`);
    const app = join(root, "basics", "basics-final");
    mkdirSync(join(app, "node_modules", "next"), { recursive: true });
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "basics-final-app", dependencies: { next: "latest" } }));
    writeFileSync(join(app, "node_modules", "next", "package.json"), JSON.stringify({ version: "16.2.10" }));
    return app;
  }

  it("ties a subdirectory target to its repo remote, commit, package and installed next version", () => {
    const id = readTargetIdentity(fakeRepo());
    expect(id.gitCommit).toBe(SHA);
    expect(id.subdir).toBe(join("basics", "basics-final"));
    expect(id.packageName).toBe("basics-final-app");
    expect(id.dependencyVersions).toEqual({ next: "16.2.10" }); // resolved, not the `latest` range
  });

  it("strips credentials from the remote URL so the file is safe to share", () => {
    const id = readTargetIdentity(fakeRepo());
    expect(id.gitRemote).toBe("https://github.com/vercel/next-learn.git");
    expect(JSON.stringify(id)).not.toContain("SECRET");
  });

  // Every shape the verifier showed leaking through the original `^(https?://)[^/@]+@` regex.
  it.each([
    ["uppercase scheme", "HTTPS://user:SECRET@github.com/o/r.git", "HTTPS://github.com/o/r.git"],
    ["ssh scheme with token", "ssh://git:SECRET@github.com/o/r.git", "ssh://github.com/o/r.git"],
    ["ssh scheme with port", "ssh://user:SECRET@host.example:22/o/r.git", "ssh://host.example:22/o/r.git"],
    ["git+https scheme", "git+https://user:SECRET@github.com/o/r.git", "git+https://github.com/o/r.git"],
    ["private_token query", "https://github.com/o/r.git?private_token=SECRET", "https://github.com/o/r.git"],
    ["access_token query and fragment", "https://github.com/o/r.git?access_token=SECRET#frag", "https://github.com/o/r.git"],
    ["password containing @", "https://user:p@SECRET@github.com/o/r.git", "https://github.com/o/r.git"],
    ["password containing /", "https://user:SECRET/SECRET@github.com/o/r.git", "https://github.com/o/r.git"],
    ["git-config quoted value", '"https://user:SECRET@github.com/o/r.git"', "https://github.com/o/r.git"],
    ["scp-style with password", "user:SECRET@github.com:o/r.git", "github.com:o/r.git"],
    ["scp-style bare user is not a secret", "git@github.com:o/r.git", "git@github.com:o/r.git"],
    ["quoted password containing #", '"https://user:SE#SECRET@github.com/o/r.git"', "https://github.com/o/r.git"],
    ["quoted password containing ?", '"https://user:SE?SECRET@github.com/o/r.git"', "https://github.com/o/r.git"],
    ["@ in the path is not userinfo", "https://github.com/o/r@v2.git", "https://github.com/o/r@v2.git"],
    ["IPv6 host keeps its identity", "ssh://git:SECRET@[::1]:22/o/r.git", "ssh://[::1]:22/o/r.git"],
    ["inline comment", "https://u:SECRET@github.com/o/r.git ; mirror SECRET", "https://github.com/o/r.git"],
  ])("never writes a secret into gitRemote: %s", (_name, url, expected) => {
    const id = readTargetIdentity(fakeRepo({ url }));
    expect(JSON.stringify(id)).not.toContain("SECRET");
    expect(id.gitRemote).toBe(expected);
  });

  it("says why remote and commit are absent when .git is a file (worktree or submodule)", () => {
    mkdirSync(join(root, "app"), { recursive: true });
    writeFileSync(join(root, ".git"), "gitdir: /elsewhere/.git/worktrees/x\n");
    const id = readTargetIdentity(join(root, "app"));
    expect(id.gitCommit).toBeUndefined();
    expect(id.gitNote).toMatch(/\.git is a file/);
  });

  it("resolves a commit that only exists in packed-refs", () => {
    expect(readTargetIdentity(fakeRepo({ packed: true })).gitCommit).toBe(SHA);
  });

  it("reports no commit rather than inventing one outside a git checkout", () => {
    const id = readTargetIdentity(root);
    expect(id.gitCommit).toBeUndefined();
    expect(id.gitRemote).toBeUndefined();
    expect(id.gitNote).toMatch(/no \.git found/);
  });

  // A --url base is as shareable as the manifest, so it gets the same treatment as the git remote.
  it.each([
    ["userinfo", "http://u:TOKSECRET@localhost:1", "http://localhost:1"],
    ["query bypass token", "https://app.vercel.app/?x-vercel-protection-bypass=TOKSECRET", "https://app.vercel.app/"],
    ["userinfo, query and fragment", "http://u:TOKSECRET@localhost:3000/p?access_token=TOKSECRET#TOKSECRET", "http://localhost:3000/p"],
  ])("never writes a credentialed --url into baseUrl, failure or flags: %s", (_name, url, expected) => {
    const p = buildLhrProvenance({ baseUrl: url, lhrs: [], recordedAt: "2026-10-21T00:00:00.000Z", failure: `Lighthouse could not measure ${url}/x: NO_FCP` });
    expect(JSON.stringify(p)).not.toContain("SECRET");
    expect(p.baseUrl).toBe(expected);
    expect(p.failure).toMatch(/could not measure/);
    expect(p.rawLhrsMayContainCredentials).toBe(true);
  });

  it("does not flag a plain localhost base as credentialed", () => {
    const p = buildLhrProvenance({ baseUrl: "http://localhost:3000", lhrs: [], recordedAt: "2026-10-21T00:00:00.000Z" });
    expect(p.baseUrl).toBe("http://localhost:3000");
    expect(p.rawLhrsMayContainCredentials).toBeUndefined();
  });

  it("omits target for a --url run and keeps the LHR hashes", () => {
    const p = buildLhrProvenance({ baseUrl: "http://localhost:1", lhrs: [{ route: "/", attempt: 1, file: "lhr.root.json", sha256: "ab" }], recordedAt: "2026-10-21T00:00:00.000Z" });
    expect(p.target).toBeUndefined();
    expect(p.lhrs[0]!.sha256).toBe("ab");
  });

  it("gives distinct filesystem-safe names to distinct routes", () => {
    expect(lhrFileName("/", 1)).toMatch(/^lhr\.root\.[0-9a-f]{8}\.try1\.json$/);
    expect(lhrFileName("/a/b", 1)).toMatch(/^lhr\.a_b\.[0-9a-f]{8}\.try1\.json$/);
    expect(lhrFileName("/a/b", 1)).not.toBe(lhrFileName("/a_b", 1)); // same slug, different route
    expect(lhrFileName("/", 1)).not.toBe(lhrFileName("/", 2)); // a retried route must not overwrite its first LHR
  });
});
