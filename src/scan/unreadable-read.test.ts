import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { readUnlessUnreadable, unreadableClause } from "./unreadable-read.js";

describe("readUnlessUnreadable (GitLab #2597)", () => {
  const withFile = (mode: number, body: (file: string) => void): void => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-unreadable-read-"));
    const file = join(dir, "a.ts");
    try {
      writeFileSync(file, "export const a = 1;\n");
      chmodSync(file, mode);
      body(file);
    } finally {
      chmodSync(file, 0o644);
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const probe = (): boolean => {
    let readable = false;
    withFile(0, (file) => { readable = readUnlessUnreadable(() => readFileSync(file, "utf8")) !== undefined; });
    return readable;
  };
  const canReadMode000 = probe();
  if (canReadMode000) console.warn("readUnlessUnreadable mode-000 row skipped: this runner can read a mode-000 file (running as root)");

  it("returns the text of a readable file", () => {
    withFile(0o644, (file) => expect(readUnlessUnreadable(() => readFileSync(file, "utf8"))).toBe("export const a = 1;\n"));
  });

  it.skipIf(canReadMode000)("returns undefined for a file at mode 000", () => {
    withFile(0, (file) => expect(readUnlessUnreadable(() => readFileSync(file, "utf8"))).toBeUndefined());
  });

  it("returns undefined for an EACCES or EPERM refusal, whoever raised it", () => {
    for (const code of ["EACCES", "EPERM"]) {
      expect(readUnlessUnreadable(() => { throw Object.assign(new Error("refused"), { code }); })).toBeUndefined();
    }
  });

  it("rethrows an error that is not a permission refusal", () => {
    for (const code of ["ENOENT", "EISDIR", "ELOOP", "EMFILE"]) {
      expect(() => readUnlessUnreadable(() => { throw Object.assign(new Error("failed"), { code }); }), code).toThrow("failed");
    }
    expect(() => readUnlessUnreadable(() => readFileSync(join(tmpdir(), "harvey-unreadable-read-no-such-file")))).toThrow(/ENOENT/);
  });
});

describe("unreadableClause (GitLab #2597)", () => {
  it("words folders as listed and files as read, each counted, in either order", () => {
    expect(unreadableClause(["locked/"]).clause).toBe("list 1 folder");
    expect(unreadableClause(["src/b.ts"]).clause).toBe("read 1 file");
    expect(unreadableClause(["a/", "b/", "c.ts"]).clause).toBe("list 2 folders and read 1 file");
    expect(unreadableClause(["c.ts", "a/", "d.ts"])).toEqual({ folders: 1, files: 2, clause: "list 1 folder and read 2 files" });
    expect(unreadableClause([])).toEqual({ folders: 0, files: 0, clause: "" });
  });
});
