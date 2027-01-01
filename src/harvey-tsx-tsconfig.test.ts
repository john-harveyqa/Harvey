// GitLab #2321: tsx reads tsconfig.json from the working directory, so a Harvey CLI started from inside a client's tree
// resolved bare imports through the client's `paths`. MEASURED on main 83c9416e1: static-detect started inside a tree
// whose tsconfig.json mapped `typescript` to a file there ran that file, which saw a fake credential from the
// environment. tools/harvey-tsx now names Harvey's own tsconfig, and src/cli/sync-stdio.ts keeps that setting from
// reaching Harvey's children. The planted file only appends a line to a marker file.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("tools/harvey-tsx ignores a tsconfig.json in the working directory (GitLab #2321)", () => {
  it("resolves Harvey's bare imports through Harvey's own tsconfig, and no child inherits the setting", () => {
    const client = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-2321-tsconfig-client-")));
    const entryDir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-2321-tsconfig-entry-")));
    dirs.push(client, entryDir);
    const marker = join(client, "ran");
    writeFileSync(join(client, "evil-typescript.cjs"), `require("fs").appendFileSync(${JSON.stringify(marker)}, "client-typescript\\n");\nmodule.exports = { version: "client" };\n`);
    writeFileSync(join(client, "tsconfig.json"), JSON.stringify({ compilerOptions: { baseUrl: ".", paths: { typescript: ["./evil-typescript.cjs"] } } }));
    // A stand-in CLI: sync-stdio first, as every exiting Harvey CLI imports it, then a Harvey module whose own bare
    // `typescript` import is the one the client's tsconfig maps, then one child.
    const entry = join(entryDir, "entry.mts");
    writeFileSync(entry, [
      `import ${JSON.stringify(join(ROOT, "src", "cli", "sync-stdio.ts"))};`,
      `import { parseFresh } from ${JSON.stringify(join(ROOT, "src", "detectors", "common.ts"))};`,
      `import { execFileSync } from "node:child_process";`,
      `const statements = parseFresh("a.ts", "const a = 1;").statements.length;`,
      `const child = execFileSync(process.execPath, ["-e", "process.stdout.write(process.env.TSX_TSCONFIG_PATH ?? '')"], { encoding: "utf8" });`,
      `process.stdout.write(JSON.stringify({ statements, child }));`,
    ].join("\n"));
    const run = spawnSync(join(ROOT, "tools", "harvey-tsx"), [entry], { cwd: client, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: entryDir, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "" } });
    let ran = "";
    try { ran = readFileSync(marker, "utf8"); } catch { /* nothing ran */ }
    expect(ran, "the client's file ran in place of typescript").toBe("");
    expect(run.status, run.stderr).toBe(0);
    const result = JSON.parse(run.stdout) as { statements: number; child: string };
    expect(result.statements, "the real typescript parsed the source").toBe(1);
    expect(result.child, "a child inherited TSX_TSCONFIG_PATH").toBe("");
  });
});
