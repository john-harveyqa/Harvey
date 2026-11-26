// #1044: the pricing page gates its price tiers on a codebase size it says is "measured
// automatically during the free scan", so the number is the quote mechanism, not decoration. These
// pin the count against a fixture whose generated/vendored/build directories are known, because the
// commercial claim being backed is "generated and vendored code doesn't count" — a claim that fails
// silently (an inflated invoice) rather than loudly if the exclusions stop matching M4's list.

import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { productSourceInventoryForTarget } from "../source-inventory.js";
import { measureCodebaseSize } from "./codebase-size.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

// 10 non-blank lines, plus blanks that must NOT be counted.
const body = (n: number): string => Array.from({ length: n }, (_, i) => `export const v${i} = ${i};`).join("\n\n");

function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-size-"));
  dirs.push(root);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

describe("measureCodebaseSize (#1044)", () => {
  const target = () =>
    fixture({
      "src/app.ts": body(10),
      "src/util.tsx": body(5),
      "src/app.test.ts": body(3), // tests are the client's code and M8 assesses them — counted
      "package.json": JSON.stringify({ devDependencies: { vite: "1" }, scripts: { test: "vitest --coverage" } }),
      "composer.json": "{}",
      "node_modules/dep/index.js": body(500),
      "dist/bundle.js": body(500),
      "src/generated/client.ts": body(400),
      "src/types_db.ts": body(300),
      "src/schema.gen.ts": body(200),
      "vendor/fork/lib.ts": body(100),
      "coverage/lcov-report/block.js": body(900),
      "README.md": "# not source\n",
    });

  it("counts non-blank application source lines, including authored output-like directories", () => {
    expect(measureCodebaseSize(target()).loc).toBe(418);
  });

  it("counts the application source files, not the excluded or non-source ones", () => {
    expect(measureCodebaseSize(target()).files).toBe(4);
  });

  // The exclusions are the commercial claim. Reporting HOW MANY files were left out is what makes
  // "you are not quoted on generated code" checkable instead of a promise.
  it("reports the generated/vendored files it excluded from the quote", () => {
    expect(measureCodebaseSize(target()).excludedFiles).toBe(5);
  });

  it("bands the result in the pricing table's own words", () => {
    const small = measureCodebaseSize(target());
    expect(small.band).toBe("small");
    expect(small.bandLabel).toBe("Small · under 10k lines");
  });

  it("crosses into the next band exactly at the published threshold", () => {
    // 10,000 lines is the boundary: "under 10k" is Small, so 10k itself is Medium.
    const atBoundary = fixture({ "src/big.ts": Array.from({ length: 10_000 }, (_, i) => `const a${i}=${i};`).join("\n") });
    expect(measureCodebaseSize(atBoundary).band).toBe("medium");
  });

  it("ships the measurement definition with the number, never separately", () => {
    const { definition } = measureCodebaseSize(target());
    expect(definition).toMatch(/Non-blank lines/);
    expect(definition).toMatch(/M4 duplication module/);
    // The site routes monorepo/regulated apps to Enterprise regardless of size; that is an operator
    // judgement, and saying so is what stops a small-LOC regulated app reading as a settled quote.
    expect(definition).toMatch(/operator judgement/);
  });

  it("shares the configured package-store boundary while retaining authored same-name directories", () => {
    const root = fixture({
      "package.json": JSON.stringify({ packageManager: "pnpm@10" }),
      "src/app/dist/authored.ts": body(4),
      ".pnpm-store/v3/pkg/index.ts": body(500),
    });
    expect(measureCodebaseSize(root)).toMatchObject({ loc: 4, files: 1, excludedFiles: 1 });
  });

  it("counts flat and nested files as excluded when the whole workspace is configured output", () => {
    const root = fixture({
      "package.json": JSON.stringify({ private: true, workspaces: ["apps/*"] }),
      "tsconfig.json": JSON.stringify({ compilerOptions: { outDir: "apps" } }),
      "apps/web/package.json": JSON.stringify({ name: "web", private: true }),
      "apps/web/generated.ts": body(2),
      "apps/web/src/generated.ts": body(3),
    });
    const app = join(root, "apps/web");
    expect(measureCodebaseSize(app, productSourceInventoryForTarget(app))).toMatchObject({ loc: 0, files: 0, excludedFiles: 2 });
  });

  // Found by the 2026-07-28 #899 breadth sweep, on 3 of 15 wild repos (liam, dub, cal-diy). This
  // walker runs at the END of quick-scan, so a throw here discarded a COMPLETED M1 pass — 118–235 s
  // of semgrep/secret/dependency work and every finding it produced. It is the same bug #944 fixed
  // in mutation-scan on 2026-07-24, reintroduced here on 2026-07-25 at a fresh call site.
  it("walks past a committed dangling symlink instead of throwing ENOENT", () => {
    const root = fixture({ "src/app.ts": body(10) });
    symlinkSync("../../nowhere/.env", join(root, "src/.env")); // dangling, as liam and cal-diy commit
    expect(() => measureCodebaseSize(root)).not.toThrow();
    expect(measureCodebaseSize(root).loc).toBe(10);
  });

  it("still follows a symlink that resolves to a real source tree", () => {
    const root = fixture({ "real/lib.ts": body(4), "src/app.ts": body(10) });
    symlinkSync(join(root, "real"), join(root, "src/linked"));
    expect(measureCodebaseSize(root).loc).toBe(18); // 10 + 4 + the 4 again through the link
  });

  // GitLab #2218: the size pass read each source file with a blocking read, so a FIFO named like one hung the free scan
  // (on the reverted code this test hangs rather than fails). A link out of the target never reached that read: the
  // inventory excludes it as a source alias.
  it("does not block on a FIFO named like a source file", () => {
    const root = fixture({ "src/app.ts": body(10) });
    execFileSync("mkfifo", [join(root, "src/pipe.ts")]);
    expect(measureCodebaseSize(root)).toMatchObject({ loc: 10, files: 1 });
  });

  // GitLab #2218: quick-scan measured the original target after its scan, and a mode-000 file or directory ended the
  // whole free scan with EACCES. One the caller's scan already disclosed is left out; any other still throws.
  it.skipIf(process.getuid?.() === 0)("leaves out a disclosed unreadable file and directory and still throws on an undisclosed one", () => {
    const root = fixture({ "src/app.ts": body(10), "src/secret.ts": body(5), "locked/hidden.ts": body(7) });
    chmodSync(join(root, "src/secret.ts"), 0);
    chmodSync(join(root, "locked"), 0);
    try {
      expect(measureCodebaseSize(root, undefined, new Set(["src/secret.ts", "locked/"]))).toMatchObject({ loc: 10, files: 1 });
      expect(() => measureCodebaseSize(root, undefined, new Set(["locked/"]))).toThrow(/EACCES/);
      expect(() => measureCodebaseSize(root, undefined, new Set(["src/secret.ts"]))).toThrow(/EACCES/);
    } finally {
      chmodSync(join(root, "locked"), 0o755);
    }
  });
});
