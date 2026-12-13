import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { describeHolders, holdersOf, parseHolders } from "./path-holders.js";

describe("path holders (GitLab#2850)", () => {
  const out = "p100\ng90\ncnode\nfcwd\nf4\np200\ng91\ncsh\nf3\np300\ng92\ncself\nfcwd\n";

  it("parses lsof -F output into pid, process group, command and whether it is the working directory, leaving out the excluded pids", () => {
    expect(parseHolders(out, new Set([300]))).toEqual([{ pid: 100, pgid: 90, command: "node", cwd: true }, { pid: 200, pgid: 91, command: "sh", cwd: false }]);
  });

  it("names the holders found, and leaves out the calling process and lsof itself", () => {
    const found = holdersOf(process.cwd(), {}, () => ({ status: 0, stdout: `p${process.pid}\ncme\nfcwd\np100\ncnode\nfcwd\np555\nclsof\nf1\n`, stderr: "", pid: 555 }));
    expect(found).toEqual({ status: "found", holders: [{ pid: 100, command: "node", cwd: true }] });
    expect(describeHolders(found)).toBe("pid 100 (node, working directory)");
  });

  it("says none among this user's processes, never that nothing holds it", () => {
    const found = holdersOf(process.cwd(), {}, () => ({ status: 1, stdout: "", stderr: "" }));
    expect(found).toEqual({ status: "none" });
    expect(describeHolders(found)).toContain("no process of this user holds it");
    expect(describeHolders(found)).toContain("another user's processes are not listed");
  });

  it("reports lsof missing or unable to look as not obtainable, and prints no list for it", () => {
    const missing = holdersOf(process.cwd(), {}, () => ({ error: Object.assign(new Error("spawn lsof ENOENT"), { code: "ENOENT" }), status: null, stdout: "", stderr: "" }));
    expect(describeHolders(missing)).toBe("holders not obtainable: lsof is not installed");
    const refused = holdersOf(process.cwd(), {}, () => ({ status: 1, stdout: "", stderr: "lsof: status error on /x: Permission denied\nmore" }));
    expect(describeHolders(refused)).toBe("holders not obtainable: lsof could not look: lsof: status error on /x: Permission denied");
  });
});

// GitLab#2882: the rows above inject lsof's answer, so the real child, the unusual ways lsof fails to start and the wording of a holder
// with no command name ran in no test.
describe("path holders (GitLab#2882) — the real lsof and its failure shapes", () => {
  const hasLsof = spawnSync("lsof", ["-v"], { stdio: "ignore" }).error === undefined;

  it("reports lsof as not installed when the PATH it is looked up on holds none, whatever the host has", () => {
    expect(describeHolders(holdersOf(tmpdir(), { PATH: "/nonexistent-path-holders-bin" }))).toBe("holders not obtainable: lsof is not installed");
  });

  it.skipIf(!hasLsof)("names a process whose working directory is under the directory, through the real lsof", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "path-holders-")));
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { cwd: dir, stdio: "ignore" });
    try {
      await new Promise((done) => child.once("spawn", done));
      const found = holdersOf(dir, process.env);
      expect(found.status).toBe("found");
      const holder = found.status === "found" ? found.holders.find((h) => h.pid === child.pid) : undefined;
      expect(holder).toMatchObject({ pid: child.pid, cwd: true });
      expect(describeHolders(found)).toContain(`pid ${child.pid} (`);
    } finally {
      child.kill("SIGKILL");
      await new Promise((done) => child.once("close", done));
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("says why lsof did not run when the error carries another code, or none", () => {
    const failing = (error: NodeJS.ErrnoException) => describeHolders(holdersOf(tmpdir(), {}, () => ({ error, status: null, stdout: "", stderr: "" })));
    expect(failing(Object.assign(new Error("spawn lsof EACCES"), { code: "EACCES" }))).toBe("holders not obtainable: lsof did not run: EACCES");
    expect(failing(new Error("timed out"))).toBe("holders not obtainable: lsof did not run: timed out");
  });

  it("looks a path that does not resolve up as given, and words a holder with no command name as an open file", () => {
    const seen: string[] = [];
    const missing = join(tmpdir(), "path-holders-does-not-exist");
    const found = holdersOf(missing, {}, (dir) => { seen.push(dir); return { status: 0, stdout: "p4242\nf7\n", stderr: "" }; });
    expect(seen).toEqual([missing]);
    expect(describeHolders(found)).toBe("pid 4242 (unknown, open file)");
  });

  it("skips a process line that is not a whole number and the lines that follow it", () => {
    expect(parseHolders("pabc\ng1\ncghost\nfcwd\np5\ncreal\n", new Set())).toEqual([{ pid: 5, command: "real", cwd: false, pgid: undefined }]);
  });
});
