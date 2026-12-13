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
