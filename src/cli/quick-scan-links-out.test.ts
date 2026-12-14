// GitLab #2618: a directory link out of the client's tree to a folder holding an entry the audit may not read ended
// quick-scan with `EACCES: permission denied, scandir '<target>/linkout/locked'` and no output (MEASURED on 93d96a209:
// exit 1, at src/scan/codebase-size.ts, the first walk past the mechanical scan that descends a folder link). Two walks
// do that, the size measure and the source loader; neither may list a folder whose real path is outside the target.
// The seam rows run those two walks on each link shape; the CLI row runs the real scan to the rendered free report.
// Failing direction: with the walks' check reverted the unreadable-entry rows throw EACCES and the readable-folder rows
// count the outside files; nothing outside the target is opened for the check, only the link is resolved.
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadSources } from "../detectors/load-sources.js";
import type { Finding } from "../findings.js";
import { measureCodebaseSize } from "../scan/codebase-size.js";
import { CLI, MECHANICAL_BINARIES_PRESENT, QUICK_SCAN_TEST_TIMEOUT_MS, createQuickScanTestHarness } from "./quick-scan-test-support.js";

const { run, cleanup } = createQuickScanTestHarness();
const cleanups: Array<() => void> = [];
afterEach(async () => {
  await cleanup();
  for (const undo of cleanups.splice(0)) undo();
});

const fn = (name: string) => `export function ${name}(a: number): number {\n  return a + 1;\n}\n`;
const NOT_ROOT = process.getuid?.() === 0;

interface Fixture { parent: string; target: string }

// `<parent>/app` is the target, with two source files of its own and a package.json. Everything else under `parent` is
// outside it, the look-alike `app-evil` included.
function fixture(): Fixture {
  const parent = realpathSync(mkdtempSync(join(tmpdir(), "harvey-links-out-")));
  cleanups.push(() => {
    chmodSync(join(parent, "outside", "locked"), 0o755);
    rmSync(parent, { recursive: true, force: true });
  });
  const target = join(parent, "app");
  const put = (path: string, text: string) => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  };
  put(join(target, "package.json"), JSON.stringify({ name: "x", version: "1.0.0" }));
  put(join(target, "src", "main.ts"), fn("main"));
  put(join(target, "lib", "shared.ts"), fn("shared"));
  put(join(parent, "outside", "readable", "canary.ts"), fn("canaryOutside"));
  put(join(parent, "outside", "canary-file.ts"), fn("canaryFile"));
  put(join(parent, "outside", "locked", "hidden.ts"), fn("hiddenOutside"));
  put(join(parent, "app-evil", "evil.ts"), fn("evilOutside"));
  chmodSync(join(parent, "outside", "locked"), 0);
  return { parent, target };
}

const linkShapes: Array<[string, (f: Fixture) => string]> = [
  ["a folder link to a readable outside folder", (f) => { symlinkSync(join(f.parent, "outside", "readable"), join(f.target, "src", "out")); return "src/out"; }],
  ["a folder link to an outside folder holding an unreadable entry", (f) => { symlinkSync(join(f.parent, "outside"), join(f.target, "src", "out")); return "src/out"; }],
  ["a file link to an outside file", (f) => { symlinkSync(join(f.parent, "outside", "canary-file.ts"), join(f.target, "src", "out.ts")); return "src/out.ts"; }],
  ["a link chain that ends outside (an in-target link to a link to the outside folder)", (f) => {
    symlinkSync(join(f.parent, "outside"), join(f.target, "hop"));
    symlinkSync("../hop", join(f.target, "src", "out"));
    return "src/out";
  }],
  ["a relative link to the look-alike sibling folder app-evil", (f) => { symlinkSync("../../app-evil", join(f.target, "src", "out")); return "src/out"; }],
];

describe.skipIf(NOT_ROOT)("free-scan walks past a link out of the target (#2618)", () => {
  it.each(linkShapes)("the size measure and the source loader leave out %s and open nothing beyond it", (_label, make) => {
    const f = fixture();
    const link = make(f);
    const size = measureCodebaseSize(f.target);
    // main.ts and shared.ts only: no canary, no evil file, and no EACCES from outside/locked.
    expect(size).toMatchObject({ files: 2, loc: 6 });
    const paths = loadSources(f.target).map((source) => source.path).sort();
    expect(paths).toEqual(["lib/shared.ts", "src/main.ts"]);
    expect(paths.some((path) => path.startsWith(link))).toBe(false);
  });

  it("still reads a link that stays inside the target, once under its own path", () => {
    const f = fixture();
    symlinkSync("../lib", join(f.target, "src", "inside"));
    expect(loadSources(f.target).map((source) => source.path).sort()).toEqual(["lib/shared.ts", "src/inside/shared.ts", "src/main.ts"]);
    expect(measureCodebaseSize(f.target)).toMatchObject({ files: 3, loc: 9 });
  });

  it.skipIf(!MECHANICAL_BINARIES_PRESENT)("quick-scan finishes on a tree linking to an outside folder with an unreadable entry and names each link in the free report", async () => {
    const f = fixture();
    symlinkSync(join(f.parent, "outside"), join(f.target, "src", "out"));
    symlinkSync(join(f.parent, "outside", "canary-file.ts"), join(f.target, "src", "out.ts"));
    const jsonOut = join(f.parent, "quick.json");
    const textOut = join(f.parent, "quick.txt");
    const findingsOut = join(f.parent, "raw.json");
    await run([CLI, "--dir", f.target, "--json", "--out", jsonOut, "--findings-out", findingsOut]);
    await run([CLI, "--dir", f.target, "--out", textOut]);
    const alias = (JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[]).find((finding) => finding.id === "M1-ALIAS-00");
    expect(alias?.evidence).toContain("src/out (Source alias src/out resolves outside the selected source tree");
    expect(alias?.evidence).toContain("src/out.ts (Source alias src/out.ts resolves outside the selected source tree");
    const report = JSON.parse(readFileSync(jsonOut, "utf8")) as { size: { files: number }; scorecard: { dimensions: Array<{ module: string; scope: string }> } };
    expect(report.size.files).toBe(2);
    // The free report's own text names the links, with the row that explains them.
    const text = readFileSync(textOut, "utf8");
    expect(text).toContain("M1-ALIAS-00");
    expect(text).toContain("src/out");
    for (const out of [text, readFileSync(jsonOut, "utf8")]) {
      expect(out).not.toContain(f.parent);
      expect(out).not.toContain("canaryOutside");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});
