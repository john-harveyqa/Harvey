import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe, readRecursiveSafe } from "../fs-walk.js";
import { jscpdToFindings, matchesGlob } from "../quality-scan.js";
import { productSourceInventory, sourceExclusionGlob } from "../source-inventory.js";
import { CLONE_FILE_LIMIT, type CloneSource } from "../clone-evidence.js";
import { cloneSourceIn, isJscpdRuleFile, jscpdFailureReason, literalIgnoreGlobs, runJscpd } from "./duplication.js";
import { plantSteppingLink } from "../__tests__/client-links.js";
import { writeFakeJscpdPreload } from "../__tests__/fake-jscpd.js";

// GitLab #2469: the name rule throws for a path holding this word, so a test can make the credential-file listing fail. Every
// other path is answered by the real rule.
vi.mock("../credential-name.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../credential-name.js")>();
  return {
    ...real,
    credentialPathName: (path: string, meter?: { steps: number }): boolean => {
      if (path.includes("listing-throws")) throw new RangeError("the name rule threw (GitLab #2469 test)");
      return real.credentialPathName(path, meter);
    },
    // GitLab #2488: the listing asks this rule, which reads credentialPathName inside its own module.
    credentialFileName: (path: string): boolean => {
      if (path.includes("listing-throws")) throw new RangeError("the name rule threw (GitLab #2469 test)");
      return real.credentialFileName(path);
    },
  };
});
// GitLab #2469: realpath throws for a path holding this word, as it does when a listed file goes away before it is resolved.
vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>();
  const realpathSync = Object.assign(real.realpathSync.bind(null), {
    native: (path: Parameters<typeof real.realpathSync.native>[0]) => {
      if (String(path).includes("realpath-throws")) throw Object.assign(new Error("ENOENT: realpath failed (GitLab #2469 test)"), { code: "ENOENT" });
      return real.realpathSync.native(path);
    },
  }) as typeof real.realpathSync;
  return { ...real, default: { ...real, realpathSync }, realpathSync };
});

const dirs: string[] = [];
afterEach(() => {
  delete process.env.HARVEY_JSCPD_CAPTURE;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("runJscpd product-boundary transport (#2132)", () => {
  it("keeps target-derived output paths in the generated config file and off process argv", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-jscpd-transport-"));
    dirs.push(root);
    const target = join(root, "target");
    mkdirSync(join(target, "src"), { recursive: true });
    writeFileSync(join(target, "package.json"), "{}\n");
    writeFileSync(join(target, "vite.config.ts"), `export default { build: { outDir: "credential-shaped-output" } };\n`);
    writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(target, "src", "b.ts"), "export const b = 1;\n");

    const capture = join(root, "capture.json");
    const fake = join(root, "jscpd.cjs");
    writeFileSync(fake, `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const configPath = args[args.indexOf("--config") + 1];
const output = args[args.indexOf("--output") + 1];
fs.writeFileSync(process.env.HARVEY_JSCPD_CAPTURE, JSON.stringify({ args, config: JSON.parse(fs.readFileSync(configPath, "utf8")) }));
fs.writeFileSync(path.join(output, "jscpd-report.json"), JSON.stringify({ statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 2 } }, duplicates: [] }));
`);
    chmodSync(fake, 0o755);
    process.env.HARVEY_JSCPD_CAPTURE = capture;

    const inventory = productSourceInventory(target);
    runJscpd(target, { timeoutMs: 5_000, sourceFileCount: () => 2, jscpdBin: fake, ignoreGlobs: inventory.jscpdIgnoreGlobs });
    const observed = JSON.parse(readFileSync(capture, "utf8")) as { args: string[]; config: { ignore: string[] } };
    expect(observed.args).toContain("--config");
    expect(observed.args).not.toContain("--ignore");
    expect(observed.args.join(" ")).not.toContain("credential-shaped-output");
    expect(observed.config.ignore.some((glob) => glob.includes("credential-shaped-output"))).toBe(true);
  });

  it("applies anchored inventory exclusions before clone partitioning without excluding a nested lookalike", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-jscpd-anchored-"));
    dirs.push(root);
    const block = `export function summarize(values: number[]) {
  let subtotal = 0;
  for (const value of values) subtotal += value;
  const doubled = subtotal * 2;
  const rounded = Math.round(doubled * 100) / 100;
  return { subtotal, doubled, rounded, count: values.length };
}
`;
    for (const path of [
      "optional/overlay/one.ts",
      "optional/overlay/two.ts",
      "nested/optional/overlay/one.ts",
      "nested/optional/overlay/two.ts",
    ]) {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), block);
    }

    const report = runJscpd(root, {
      timeoutMs: 5_000,
      sourceFileCount: () => 2,
      ignoreGlobs: ["optional/overlay/**"],
    });
    expect(report.duplicates.some((duplicate) => {
      return duplicate.firstFile.name.startsWith("nested/optional/overlay/")
        && duplicate.secondFile.name.startsWith("nested/optional/overlay/");
    })).toBe(true);
    expect(report.duplicates.some((duplicate) => {
      return duplicate.firstFile.name.startsWith("optional/overlay/")
        || duplicate.secondFile.name.startsWith("optional/overlay/");
    })).toBe(false);
  });

  it("rejects an existing malformed jscpd config instead of replacing it with a valid generated config", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-jscpd-malformed-"));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), "{}\n");
    writeFileSync(join(root, ".jscpd.json"), '{"ignore": [ BROKEN }\n');
    expect(() => runJscpd(root, {
      timeoutMs: 5_000,
      sourceFileCount: () => 2,
      jscpdBin: "/must/not/be/invoked",
    })).toThrow(/Invalid \.jscpd\.json/);
  });

  it.each([
    ["scalar", "src/one.ts"],
    ["number", 3],
    ["mixed array", [{}, "src/one.ts"]],
  ])("rejects a %s jscpd ignore instead of silently coercing it", (_label, ignore) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-jscpd-ignore-shape-"));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), "{}\n");
    writeFileSync(join(root, ".jscpd.json"), JSON.stringify({ ignore }));
    expect(() => runJscpd(root, {
      timeoutMs: 5_000,
      sourceFileCount: () => 2,
      jscpdBin: "/must/not/be/invoked",
    })).toThrow(/Invalid jscpd ignore configuration/);
  });
});

// GitLab !348 348-R1-3: quick-scan passed each unreadable path to jscpd as a raw ignore glob, so one under a Next.js
// route directory (parentheses, brackets, `@`) matched nothing, jscpd opened it and failed, and M4 went ungraded with
// the operator's checkout path in its reason (#2253). Real jscpd; each locked file is one of the route shapes.
describe("literal paths as jscpd ignore entries", () => {
  const block = (name: string) => `export function ${name}(values: number[]) {
  let subtotal = 0;
  for (const value of values) subtotal += value;
  const doubled = subtotal * 2;
  const rounded = Math.round(doubled * 100) / 100;
  return { subtotal, doubled, rounded, count: values.length };
}
`;
  const routes = ["app/(marketing)/page.tsx", "app/[...slug]/page.tsx", "app/[[...opt]]/page.tsx", "app/@modal/(.)photo/page.tsx"];

  it.skipIf(process.getuid?.() === 0)("skips a mode-000 file under each Next.js route shape instead of failing on it", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-jscpd-routes-"));
    dirs.push(root);
    for (const path of ["src/a.ts", "src/b.ts", ...routes]) {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), block("summarize"));
    }
    for (const path of routes) chmodSync(join(root, path), 0);
    try {
      const report = runJscpd(root, { timeoutMs: 30_000, sourceFileCount: () => 2, ignoreGlobs: literalIgnoreGlobs(routes) });
      expect(report.duplicates.some((duplicate) => duplicate.firstFile.name.startsWith("src/") && duplicate.secondFile.name.startsWith("src/"))).toBe(true);
    } finally {
      for (const path of routes) chmodSync(join(root, path), 0o644);
    }
  });

  // GitLab !348 348-R2-1: the `?` spelling of round 1 also matched a readable sibling (`app/[a]` for `app/(a)`), so jscpd
  // analysed neither and nothing named the readable one. The escaped entry, anchored at the scan directory, matches the
  // locked file alone: not a sibling, and not a nested path with the same suffix.
  const analysedBy = (root: string, report: ReturnType<typeof runJscpd>): string[] => {
    const formats = (report.statistics as { formats?: Record<string, { sources?: Record<string, unknown> }> }).formats ?? {};
    return Object.values(formats).flatMap((format) => Object.keys(format.sources ?? {})).map((path) => path.replace(`${root}/`, "")).sort();
  };

  it.skipIf(process.getuid?.() === 0)("ignores only the locked file: its glob-character sibling and a nested same-suffix file are still analysed", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-siblings-")));
    dirs.push(root);
    const locked = "app/(a)/page.tsx";
    const readable = ["app/[a]/page.tsx", "app/xay/page.tsx", "packages/x/app/(a)/page.tsx", "src/x.ts"];
    for (const [index, path] of [locked, ...readable].entries()) {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), block(`f${index}`));
    }
    chmodSync(join(root, locked), 0);
    try {
      const report = runJscpd(root, { timeoutMs: 30_000, sourceFileCount: () => readable.length, ignoreGlobs: literalIgnoreGlobs([locked]) });
      expect(analysedBy(root, report)).toEqual(readable);
    } finally {
      chmodSync(join(root, locked), 0o644);
    }
  });

  // GitLab !348 348-R3-1 and 348-R4-1: a client's own .jscpd.json entry is a path, not an escaped literal. Main rebased
  // it, and jscpd turned it back into a path relative to the scan directory, so `./`, `..`, backslash and bare-directory
  // spellings were honoured; anchoring it as an absolute path let the excluded code into M4 unseen. An entry that leaves
  // the scan directory resolves outside it, as on main, and excludes nothing scanned.
  it.each([
    ["legacy", ["src/a.ts", "src/b.ts"]],
    ["legacy/", ["src/a.ts", "src/b.ts"]],
    ["./legacy/", ["src/a.ts", "src/b.ts"]],
    ["legacy\\", ["src/a.ts", "src/b.ts"]],
    ["./legacy/**", ["src/a.ts", "src/b.ts"]],
    ["src/../legacy/**", ["src/a.ts", "src/b.ts"]],
    ["legacy\\**", ["src/a.ts", "src/b.ts"]],
    ["legacy/**", ["src/a.ts", "src/b.ts"]],
    ["**/legacy/**", ["src/a.ts", "src/b.ts"]],
    ["../legacy/**", ["legacy/c.ts", "legacy/d.ts", "src/a.ts", "src/b.ts"]],
  ])("honours the client jscpd ignore %j as main did", (entry, expected) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-client-ignore-")));
    dirs.push(root);
    for (const [index, path] of ["src/a.ts", "src/b.ts", "legacy/c.ts", "legacy/d.ts"].entries()) {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), block(`f${index}`));
    }
    writeFileSync(join(root, ".jscpd.json"), JSON.stringify({ ignore: [entry] }));
    const report = runJscpd(root, { timeoutMs: 30_000, sourceFileCount: () => expected.length });
    expect(analysedBy(root, report)).toEqual(expected);
  });

  it("writes a route-shaped exclusion escaped, and Harvey's own matcher reads it as the literal path", () => {
    const exact = sourceExclusionGlob({ path: "app/[a]/page.js", reason: "r", match: "exact" });
    expect(exact).toBe("app/\\[a\\]/page.js");
    expect(sourceExclusionGlob({ path: "app/(marketing)/out", reason: "r", match: "anchored" })).toBe("app/\\(marketing\\)/out/**");
    expect(["app/[a]/page.js", "app/a/page.js", "app/(a)/page.js"].filter((path) => matchesGlob(exact, path))).toEqual(["app/[a]/page.js"]);
  });

  // M5: knip's ignore matcher is not jscpd's. MEASURED: the raw entry `app/[a]/page.ts` also dropped `app/a/page.ts`.
  it("gives knip an exclusion that ignores the literal path and no sibling", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-knip-siblings-"));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "k", version: "1.0.0" }));
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "index.ts"), "export const used = 1;\n");
    for (const dir of ["(a)", "[a]", "a"]) {
      mkdirSync(join(root, "app", dir), { recursive: true });
      writeFileSync(join(root, "app", dir, "page.ts"), "export const page = 1;\n");
    }
    const ignore = sourceExclusionGlob({ path: "app/[a]/page.ts", reason: "r", match: "exact" });
    writeFileSync(join(root, "knip.json"), JSON.stringify({ entry: ["src/index.ts"], project: ["**/*.ts"], ignore: [ignore] }));
    const knip = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "node_modules", ".bin", "knip");
    const run = spawnSync(knip, ["--no-progress", "--reporter", "json"], { cwd: root, encoding: "utf8", timeout: 60_000 });
    const unused = (JSON.parse(run.stdout) as { files: string[] }).files.filter((file) => file.startsWith("app/")).sort();
    expect(unused).toEqual(["app/(a)/page.ts", "app/a/page.ts"]);
  });
});

describe("runJscpd native failure and cleanup contracts (#2102)", () => {
  function invocation(mode: "valid" | "missing" | "malformed" | "nonzero" | "timeout", files = 2) {
    const root = mkdtempSync(join(tmpdir(), "harvey-jscpd-failure-"));
    dirs.push(root);
    const capture = join(root, "observed-output.json");
    for (let index = 0; index < files; index += 1) writeFileSync(join(root, `${index}.ts`), `export const value${index} = ${index};\n`);
    const executable = join(root, "jscpd.cjs");
    writeFileSync(executable, `#!/usr/bin/env node
const fs=require('node:fs');const path=require('node:path');
const args=process.argv.slice(2);const out=args[args.indexOf('--output')+1];
fs.writeFileSync(${JSON.stringify(capture)},JSON.stringify({out,pid:process.pid}));
const mode=${JSON.stringify(mode)};
if(mode==='valid')fs.writeFileSync(path.join(out,'jscpd-report.json'),JSON.stringify({statistics:{total:{percentage:50,duplicatedLines:12,lines:24}},duplicates:[{format:'typescript',lines:12,tokens:80,fragment:'planted clone',firstFile:{name:path.join(process.cwd(),'0.ts'),start:1,end:12},secondFile:{name:'1.ts',start:1,end:12}}]}));
if(mode==='malformed')fs.writeFileSync(path.join(out,'jscpd-report.json'),'{broken JSON');
if(mode==='nonzero'){process.stderr.write('jscpd native failure canary');process.exitCode=7;}
if(mode==='timeout')setInterval(()=>{},1000);
`);
    chmodSync(executable, 0o755);
    let result: ReturnType<typeof runJscpd> | undefined;
    let error: unknown;
    try {
      result = runJscpd(root, { timeoutMs: mode === "timeout" ? 300 : 5_000, sourceFileCount: () => files, jscpdBin: executable });
    } catch (cause) { error = cause; }
    const observed = JSON.parse(readFileSync(capture, "utf8")) as { out: string; pid: number };
    // Retain a test-owned cleanup fallback so a deliberate cleanup mutation cannot leak scratch.
    dirs.push(observed.out);
    expect(existsSync(observed.out)).toBe(false);
    expect(() => process.kill(observed.pid, 0)).toThrow();
    return { result, error, root: realpathSync(root) };
  }

  it("normalizes the actual child report's clone identity and cleans its output", () => {
    const { result, error, root } = invocation("valid");
    expect(error).toBeUndefined();
    // GitLab #2457: each clone also says how its run compared it (jscpd's defaults here: the target sets nothing).
    expect(result?.duplicates).toEqual([{ format: "typescript", lines: 12, tokens: 80, fragment: "planted clone", firstFile: { name: "0.ts", start: 1, end: 12 }, secondFile: { name: "1.ts", start: 1, end: 12 }, compared: { mode: "mild", ignoreCase: false, minTokens: 50, ignorePattern: [] } }]);
    expect(JSON.stringify(result)).not.toContain(root);
  });

  it("rejects a successful child with no report when real comparable sources exist", () => {
    const { result, error } = invocation("missing");
    expect(result).toBeUndefined();
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toMatch(/2.*source|source.*2/i);
  });

  it("preserves the documented clean zero for a genuinely tiny population", () => {
    const { result, error } = invocation("missing", 1);
    expect(error).toBeUndefined();
    expect(result).toEqual({ statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 0 } }, duplicates: [], settingsNotApplied: [] });
  });

  it("rejects malformed report JSON rather than returning clean results", () => {
    const { result, error } = invocation("malformed");
    expect(result).toBeUndefined();
    expect(error).toBeInstanceOf(SyntaxError);
  });

  it("retains the native nonzero status and stderr", () => {
    const { result, error } = invocation("nonzero");
    expect(result).toBeUndefined();
    expect(error).toMatchObject({ status: 7, signal: null });
    expect((error as { stderr: Buffer }).stderr.toString()).toBe("jscpd native failure canary");
  });

  it("retains the native timeout code and kill signal and removes scratch after close", () => {
    const { result, error } = invocation("timeout");
    expect(result).toBeUndefined();
    expect(error).toMatchObject({ code: "ETIMEDOUT", signal: "SIGKILL" });
  });
});

// GitLab #2253: execFileSync's message is `Command failed: <command line>`, which names Harvey's checkout and its scratch
// directory, and quick-scan and quality-scan printed it into the client's report. Each case runs a real child that fails.
describe("jscpdFailureReason: what a client reads when jscpd fails (#2253)", () => {
  function failed(stderrCode: string): { reason: string; root: string } {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-reason-")));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), "{}\n");
    const executable = join(root, "jscpd.cjs");
    writeFileSync(executable, `#!/usr/bin/env node\n${stderrCode}\nprocess.exitCode = 7;\n`);
    chmodSync(executable, 0o755);
    try {
      runJscpd(root, { timeoutMs: 5_000, sourceFileCount: () => 2, jscpdBin: executable });
    } catch (error) {
      // The raw failure is what the callers used to print: it does name the operator's paths.
      expect((error as Error).message).toContain(root);
      return { reason: jscpdFailureReason(error, root), root };
    }
    throw new Error("runJscpd did not fail");
  }

  it("states the exit status and nothing of the command line when jscpd printed nothing", () => {
    const { reason, root } = failed("");
    expect(reason).toBe("the jscpd duplication engine exited with status 7");
    expect(reason).not.toContain(root);
  });

  it("shows jscpd's own stderr when it names no path", () => {
    expect(failed(`process.stderr.write("unsupported format option\\n");`).reason).toBe("unsupported format option");
  });

  it("withholds jscpd's stderr whole when it names an absolute path", () => {
    const { reason, root } = failed(`process.stderr.write("cannot read " + process.cwd() + "/src/a.ts\\n");`);
    expect(reason).toMatch(/^the jscpd duplication engine exited with status 7: detail withheld/);
    expect(reason).not.toContain(root);
  });

  // 361-R1-4: one true sentence per kind of failure. A spawn error carries status null, signal null and a string code, and
  // used to read as "ended by signal null".
  function outcome(prepare: (executable: string) => void, timeoutMs = 5_000): { reason: string; error: unknown } {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-kind-")));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), "{}\n");
    const executable = join(root, "jscpd.cjs");
    prepare(executable);
    try {
      runJscpd(root, { timeoutMs, sourceFileCount: () => 2, jscpdBin: executable });
    } catch (error) {
      return { reason: jscpdFailureReason(error, root, 5), error };
    }
    throw new Error("runJscpd did not fail");
  }
  const script = (body: string) => (path: string) => { writeFileSync(path, `#!/usr/bin/env node\n${body}\n`); chmodSync(path, 0o755); };

  it.each([
    ["a missing binary", () => undefined, "the jscpd duplication engine is not installed on the machine that ran this scan"],
    ["a binary that is not executable", (path: string) => writeFileSync(path, "#!/usr/bin/env node\n"), "the jscpd duplication engine could not be started on the machine that ran this scan (EACCES)"],
    ["a signal", script("process.kill(process.pid, 'SIGTERM'); setInterval(() => {}, 1000);"), "the jscpd duplication engine was ended by signal SIGTERM"],
    ["a non-zero exit", script("process.exitCode = 3;"), "the jscpd duplication engine exited with status 3"],
    ["a report that is not JSON", script("const a = process.argv; require('node:fs').writeFileSync(require('node:path').join(a[a.indexOf('--output') + 1], 'jscpd-report.json'), '{broken');"), "the jscpd duplication engine wrote a report that is not valid JSON"],
  ])("says what happened for %s", (_label, prepare, expected) => {
    expect(outcome(prepare as (executable: string) => void).reason).toBe(expected);
  });

  it("says the pass was stopped for time when jscpd is killed at the timeout", () => {
    expect(outcome(script("setInterval(() => {}, 1000);"), 300).reason).toBe("the jscpd duplication engine did not complete within 5s and was stopped");
  });

  // 361-R2-1: each sentence can only be produced by the cause it names. A missing temp folder and a vanished target are
  // ENOENT too, but Harvey's own, raised before jscpd is launched.
  it("gives a missing temp folder and a vanished target their own sentences, never 'not installed'", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-cause-")));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), "{}\n");
    const reasonOf = (run: () => unknown): string => {
      try { run(); } catch (error) { return jscpdFailureReason(error, root, 5); }
      throw new Error("runJscpd did not fail");
    };
    const saved = process.env.TMPDIR;
    let badTmp: string;
    try {
      process.env.TMPDIR = join(root, "no-such-temp-folder");
      badTmp = reasonOf(() => runJscpd(root, { timeoutMs: 5_000, sourceFileCount: () => 2 }));
    } finally {
      if (saved === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = saved;
    }
    const gone = join(root, "gone");
    const vanished = reasonOf(() => runJscpd(gone, { timeoutMs: 5_000, sourceFileCount: () => 2 }));
    const bySpawn = {
      missingBinary: outcome(() => undefined).reason,
      notExecutable: outcome((path) => writeFileSync(path, "#!/usr/bin/env node\n")).reason,
    };
    const rows = { badTmp, vanished, ...bySpawn };
    expect(bySpawn.missingBinary).toBe("the jscpd duplication engine is not installed on the machine that ran this scan");
    expect(bySpawn.notExecutable).toContain("could not be started");
    for (const [cause, reason] of [["badTmp", badTmp], ["vanished", vanished]]) {
      expect(reason, cause).toContain("ENOENT");
      expect(reason, cause).not.toMatch(/not installed|could not be started|exited with status|ended by signal/);
      expect(reason, cause).not.toContain(root);
    }
    expect(new Set(Object.values(rows)).size).toBe(Object.keys(rows).length);
  });

  it("writes a file-system error with its path relative to the target", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-reason-fs-")));
    dirs.push(root);
    const error = Object.assign(new Error(`EACCES: permission denied, open '${join(root, ".jscpd.json")}'`), { code: "EACCES", errno: -13, syscall: "open", path: join(root, ".jscpd.json") });
    const reason = jscpdFailureReason(error, root);
    expect(reason).toContain(".jscpd.json");
    expect(reason).not.toContain(root);
  });
});

// GitLab #2265. The quadratic cost is bounded by counted work, not a clock: an entry over the limit is refused before
// the rebasing that costs time (MEASURED 2026-11-27, 400,000 characters of `../`: 2,272 ms), and jscpd is never started.
describe("a client jscpd ignore entry Harvey cannot apply is refused in words (#2265)", () => {
  function attempt(entry: string): { error: Error | undefined; started: boolean } {
    const root = mkdtempSync(join(tmpdir(), "harvey-jscpd-refuse-"));
    dirs.push(root);
    const started = join(root, "started");
    writeFileSync(join(root, "package.json"), "{}\n");
    writeFileSync(join(root, ".jscpd.json"), JSON.stringify({ ignore: [entry] }));
    const fake = join(root, "jscpd.cjs");
    writeFileSync(fake, `#!/usr/bin/env node\nrequire("node:fs").writeFileSync(${JSON.stringify(started)}, "1");\n`);
    chmodSync(fake, 0o755);
    let error: Error | undefined;
    try {
      runJscpd(root, { timeoutMs: 5_000, sourceFileCount: () => 1, jscpdBin: fake });
    } catch (cause) { error = cause as Error; }
    return { error, started: existsSync(started) };
  }

  it("refuses a 400,000-character chain of ../ and names its length, without starting jscpd", () => {
    const { error, started } = attempt("../".repeat(133_334));
    expect(error?.message).toMatch(/is 400002 characters long, over the 4096-character limit/);
    expect(started).toBe(false);
  });

  it("applies an entry of exactly the limit and refuses one character more", () => {
    expect(attempt("x".repeat(4096))).toEqual({ error: undefined, started: true });
    expect(attempt("x".repeat(4097)).error?.message).toContain("is 4097 characters long");
  });

  it.each(["!src/**", "!**/a.ts", "!src/a.ts"])("refuses the negation %s and says why, without starting jscpd", (entry) => {
    const { error, started } = attempt(entry);
    expect(error?.message).toContain(`the jscpd ignore entry ${JSON.stringify(entry)} starts with "!"`);
    expect(error?.message).toContain("the duplication pass was not run");
    expect(started).toBe(false);
  });

  // 361-R1-3: the refusal is Harvey's sentence about the client's own entry, so it reaches the client whole for every shape
  // of entry (a leading "!/", braces, backslashes, control characters, a path-like over-long one), and fits the 300
  // characters the reports keep even when escaping grows the quoted entry.
  it.each([
    "!/generated/**",
    "!src/{a,b}/keep.ts",
    "!" + "\\".repeat(5000),
    "!" + "\u0001".repeat(5000),
    "!" + "x".repeat(5000),
    "x".repeat(5000),
    "/a/".repeat(3000),
    "\u0001".repeat(5000),
  ])("delivers the refusal of an entry like %s whole to the client", (entry) => {
    const { error } = attempt(entry);
    const reason = jscpdFailureReason(error, tmpdir()).trim().slice(0, 300);
    expect(reason).toBe(error!.message);
    expect(reason).not.toContain("detail withheld");
    expect(reason).toMatch(/(remove|shorten or remove) the entry in \.jscpd\.json \(or the jscpd key of package\.json\)/);
    expect(error!.message.length).toBeLessThanOrEqual(300);
  });

  // 361-R1-1: a link out under a name jscpd reads as a rule keeps M4 ungraded, at any level.
  it.each([".gitignore", "packages/web/.gitignore", ".jscpdignore", ".jscpd.json"])("treats %s as a file jscpd reads as a rule", (path) => {
    expect(isJscpdRuleFile(path)).toBe(true);
  });
  it.each(["src/linked.ts", "gitignore.txt", "src/.gitignore.bak"])("does not treat %s as one", (path) => {
    expect(isJscpdRuleFile(path)).toBe(false);
  });

  it("leaves an entry that merely holds a ! alone", () => {
    expect(attempt("src/a!b.ts")).toEqual({ error: undefined, started: true });
  });
});

// GitLab #2316: runJscpd wrote the client's .jscpd.json (and package.json#jscpd) back out whole, so a `pattern` such as
// "../operator-sibling/**/*" made jscpd read the operator's other folders, and their paths and code reached the client's M4
// findings. jscpd also reads package.json#jscpd from its cwd itself, under Harvey's file, so a setting Harvey leaves out is
// not enough: it must write its own. Real jscpd 4.3.0 unless a case says otherwise.
describe("a client's jscpd configuration cannot take the duplication pass outside the target (#2316)", () => {
  const MARKER = "fake-other-client-value-q7z";
  const block = (name: string, text: string) => `export function ${name}(input: string): string {
  const token = "${text}";
  const parts = input.split(",").map((part) => part.trim());
  const joined = parts.filter((part) => part.length > 0).join("|");
  const prefixed = \`\${token}:\${joined}\`;
  const reversed = prefixed.split("").reverse().join("");
  const counted = parts.reduce((total, part) => total + part.length, 0);
  const padded = reversed.padStart(counted + reversed.length, "*");
  const lowered = padded.slice(0, 120).toLowerCase();
  const suffixed = \`\${lowered.toUpperCase()}#\${counted}\`;
  return suffixed + String(parts.length);
}
`;
  type Source = ".jscpd.json" | "package.json";
  const SOURCES: Source[] = [".jscpd.json", "package.json"];

  /** A target with a clone of its own, and a sibling folder outside it holding a marked clone pair. */
  function layout(source: Source, config: (paths: { target: string; sibling: string }) => Record<string, unknown>) {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-2316-")));
    dirs.push(root);
    const target = join(root, "target");
    const sibling = join(root, "operator-sibling");
    for (const [path, text] of [
      [join(sibling, "secret", "one.ts"), block("siblingOne", MARKER)],
      [join(sibling, "secret", "two.ts"), block("siblingOne", MARKER)],
      [join(target, "src", "a.ts"), block("ownCode", "client-own-value")],
      [join(target, "src", "b.ts"), block("ownCode", "client-own-value")],
    ] as const) {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, text);
    }
    const settings = config({ target, sibling });
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "t", private: true, ...(source === "package.json" ? { jscpd: settings } : {}) }));
    if (source === ".jscpd.json") writeFileSync(join(target, ".jscpd.json"), JSON.stringify(settings));
    return { root, target, sibling };
  }

  function outcome(target: string, jscpdBin?: string): { delivered: string; settingsNotApplied?: readonly string[]; reason?: string; error?: Error } {
    try {
      const run = runJscpd(target, { timeoutMs: 30_000, sourceFileCount: () => 2, ...(jscpdBin ? { jscpdBin } : {}) });
      return { delivered: JSON.stringify(run), settingsNotApplied: run.settingsNotApplied };
    } catch (error) {
      const reason = jscpdFailureReason(error, target).trim().slice(0, 300);
      return { delivered: reason, reason, error: error as Error };
    }
  }

  // Real jscpd 4.3.0 behind a wrapper that logs every file-system call it makes inside the sibling folder, so a test
  // asserts on what jscpd read, not only on what reached the report (!363 363-R1-1, 363-S1-1).
  const JSCPD_DIST_BIN = join(realpathSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "node_modules", "jscpd")), "dist", "bin", "jscpd.js");
  function watched(root: string, sibling: string, run: (jscpdBin: string) => ReturnType<typeof outcome>) {
    const log = join(root, "jscpd-reads.log");
    const wrapper = join(root, "jscpd-watched.cjs");
    writeFileSync(wrapper, `#!/usr/bin/env node
const fs = require("node:fs"); const path = require("node:path");
const sibling = ${JSON.stringify(sibling)}; const log = ${JSON.stringify(log)};
fs.appendFileSync(log, "started\\n");
for (const name of ["readFileSync", "readdirSync", "lstatSync", "statSync", "opendirSync", "realpathSync", "readdir", "lstat", "stat", "opendir", "existsSync"]) {
  const original = fs[name];
  const logged = function (target, ...rest) {
    if (typeof target === "string") { const at = path.resolve(target); if (at === sibling || at.startsWith(sibling + path.sep)) fs.appendFileSync(log, at + "\\n"); }
    return original.call(this, target, ...rest);
  };
  fs[name] = Object.assign(logged, original);
}
require(${JSON.stringify(JSCPD_DIST_BIN)});
`);
    chmodSync(wrapper, 0o755);
    const result = run(wrapper);
    const lines = existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : [];
    return { result, started: lines.includes("started"), siblingReads: lines.filter((line) => line !== "started") };
  }

  const PARENT = 'holds "..", which this scan does not apply';
  const EXPANDS = "reaches outside the scanned folder once the duplication engine expands it";
  const escaping: Array<[string, (paths: { sibling: string }) => string, string]> = [
    ["a parent step", () => "../operator-sibling/**/*", PARENT],
    ["a parent step to every TypeScript file", () => "../**/*.ts", PARENT],
    ["a parent step inside the path", () => "src/../../operator-sibling/**/*", PARENT],
    // MEASURED 2026-11-27 with jscpd 4.3.0's own --pattern: this read both sibling files, with no ".." in the text.
    ["a brace list that builds a parent step", () => "{.,x}./operator-sibling/**/*", EXPANDS],
    // 363-R1-1, 363-S1-1: micromatch.braces strips ' " and ` from any pattern with a brace pair, so these read "./../...".
    ["single quotes inside a brace pattern", () => "'.'./operator-sibling/**/*.{ts,js}", EXPANDS],
    ["double quotes and an empty brace list", () => '"."./operator-sibling/**/*{,}', EXPANDS],
    ["backticks and an empty brace list", () => "`.`./operator-sibling/**/*{,}", EXPANDS],
    ["quotes inside a brace list", () => "{src,.'.'/operator-sibling}/**/*.ts", EXPANDS],
    ["double quotes inside a brace list", () => '{src,."."/operator-sibling}/**/*.ts', EXPANDS],
    ["quotes after a brace list", () => "{src,lib}/.'.'/.'.'/operator-sibling/*.ts", EXPANDS],
    ["a chain of quoted parent steps", () => "'.'./'.'./'.'./**/*{,}", EXPANDS],
    ["an absolute path", ({ sibling }) => `${sibling}/**/*`, "is an absolute path, which this scan does not apply"],
    ["a drive letter", () => "C:/operator-sibling/**/*", "is an absolute path, which this scan does not apply"],
    ["a backslash", () => "..\\operator-sibling\\**\\*", "holds a backslash, which this scan does not apply"],
    ["escaped quotes", () => ".\\'.\\'/operator-sibling/**/*{,}", "holds a backslash, which this scan does not apply"],
  ];
  for (const source of SOURCES) {
    it.each(escaping)(`refuses ${source} pattern with %s before jscpd starts, so it reads nothing of the sibling`, (_label, pattern, why) => {
      const { root, target, sibling } = layout(source, (paths) => ({ pattern: pattern(paths) }));
      const { result, started, siblingReads } = watched(root, sibling, (bin) => outcome(target, bin));
      expect(siblingReads).toEqual([]);
      expect(started).toBe(false);
      // The refusal quotes the pattern the client wrote (an absolute one included), capped and escaped: their own text.
      // What must reach nothing is what jscpd would find in the sibling: its files' names and their code. Asserting on the
      // sibling's own path passed on macOS only because the long temp path was cut from the quote; on Linux's short /tmp
      // path the whole pattern fits (GitLab !363, CI pipelines 3125304679 and 3125539540).
      for (const found of ["operator-sibling/secret", join(sibling, "secret"), "one.ts", "two.ts", MARKER]) {
        expect(result.delivered).not.toContain(found);
      }
      expect(result.reason).toBe(`the jscpd pattern ${JSON.stringify(pattern({ sibling })).length <= 60 ? JSON.stringify(pattern({ sibling })) : `${JSON.stringify(pattern({ sibling })).slice(0, 56)}..."`} ${why}, so the duplication pass was not run; write it relative to the project root, or remove it, in .jscpd.json (or the jscpd key of package.json)`);
      expect(result.reason).toBe(result.error?.message);
    });

    // The other direction of the same wrapper: jscpd runs, reads the target, and opens nothing in the sibling. The brace
    // list that builds a leading "/" is read as "./<path>" inside the target (fast-glob collapses "//"), so it is applied.
    it.each([
      ["src/**/*.{ts,js}", () => "src/**/*.{ts,js}"],
      ["quotes with no brace list, which nothing strips", () => "'.'./operator-sibling/**/*"],
      ["a brace list that builds a leading slash", ({ sibling }: { sibling: string }) => `{/,}${sibling.slice(1)}/**/*`],
    ])(`runs jscpd over a ${source} pattern with %s and it reads nothing of the sibling`, (_label, pattern) => {
      const { root, target, sibling } = layout(source, (paths) => ({ pattern: pattern(paths) }));
      const { result, started, siblingReads } = watched(root, sibling, (bin) => outcome(target, bin));
      expect(started).toBe(true);
      expect(siblingReads).toEqual([]);
      expect(result.delivered).not.toContain(MARKER);
    });

    // Settings that name a location jscpd's own command line already overrides: dropped, named, and still nothing outside.
    it.each([
      ["path", ({ sibling }: { sibling: string }) => [sibling]],
      ["config", ({ sibling }: { sibling: string }) => join(sibling, "jscpd.json")],
    ])(`grades the target alone over a ${source} %s naming the sibling, and names the setting as not applied`, (key, value) => {
      const { target, sibling } = layout(source, (paths) => ({ [key]: value(paths) }));
      writeFileSync(join(sibling, "jscpd.json"), JSON.stringify({ pattern: "../operator-sibling/**/*" }));
      const result = outcome(target);
      expect(result.error).toBeUndefined();
      expect(result.settingsNotApplied).toEqual([key]);
      expect(result.delivered).toContain("src/a.ts");
      expect(result.delivered).not.toContain(MARKER);
      expect(result.delivered).not.toContain("operator-sibling");
    });
  }

  it.each([
    ["src/**/*.ts", true],
    ["**/*.{ts,tsx}", true],
    ["src/{a,b}.ts", true],
    ["**/b.ts", false],
    // 363-R2-1: one list of ten, and of twenty, extensions (main measured these; round 2's comma count refused them).
    ["**/*.{ts,tsx,js,jsx,mjs,cjs,mts,cts,vue,svelte}", true],
    ["**/*.{ts,tsx,js,jsx,mjs,cjs,mts,cts,vue,svelte,astro,md,mdx,json,css,scss,html,py,go,rs}", true],
  ])("applies the contained pattern %s as written", (pattern, comparesSrc) => {
    const { target } = layout(".jscpd.json", () => ({ pattern }));
    const result = outcome(target);
    expect(result.error).toBeUndefined();
    expect(result.settingsNotApplied).toEqual([]);
    expect(result.delivered.includes("src/a.ts")).toBe(comparesSrc);
  });

  // "{,}" is an empty two-item list: each one doubles the spellings to check without changing what matches.
  const TOO_MANY = "can expand to more than 256 spellings, the most this scan checks, so the duplication pass was not run; use fewer or shorter brace lists in .jscpd.json (or the jscpd key of package.json)";
  it("checks a pattern of 256 brace spellings and refuses one that can reach 512", () => {
    const { target } = layout(".jscpd.json", () => ({ pattern: "src/{a,b}.ts" + "{,}".repeat(8) }));
    expect(outcome(target).reason).toBe(`the jscpd pattern ${JSON.stringify("src/{a,b}.ts" + "{,}".repeat(8))} ${TOO_MANY}`);
    const { target: under } = layout(".jscpd.json", () => ({ pattern: "src/{a,b}.ts" + "{,}".repeat(7) }));
    const applied = outcome(under);
    expect(applied.error).toBeUndefined();
    expect(applied.delivered).toContain("src/a.ts");
  });

  // 363-S1-2: the check runs before jscpd's timeout, so its work is bounded by counted size, not by a clock. The brace
  // expansion it asks of jscpd's own fast-glob is micromatch.braces (fast-glob/out/utils/pattern.js); this counts what that
  // call is given and returns while the reviewer's stall shapes (17 to 38 s at 4,096 characters on round 1's head) and the
  // worst shapes inside the caps are checked.
  it("bounds the pattern check by length and spellings, counted at jscpd's own brace expansion", () => {
    const finder = createRequire(join(dirname(JSCPD_DIST_BIN), "..", "..", "package.json")).resolve("@jscpd/finder");
    const micromatch = createRequire(createRequire(finder).resolve("fast-glob"))("micromatch") as { braces: (pattern: string, options: object) => string[] };
    const original = micromatch.braces;
    const calls: Array<{ input: number; output: number; longest: number }> = [];
    micromatch.braces = (pattern, options) => {
      const out = original(pattern, options);
      calls.push({ input: pattern.length, output: out.length, longest: Math.max(0, ...out.map((spelling) => spelling.length)) });
      return out;
    };
    try {
      const check = (pattern: string) => {
        calls.length = 0;
        const { target } = layout(".jscpd.json", () => ({ pattern }));
        return { reason: outcome(target, join(target, "no-such-jscpd")).reason ?? "", calls: [...calls] };
      };
      for (const stall of ["{,}".repeat(8) + "{".repeat(4072), "{".repeat(4072) + "{,}".repeat(8), "{a,b}".repeat(8) + "{".repeat(4056)]) {
        const { reason, calls: seen } = check(stall);
        expect(reason).toContain("is 4096 characters long, over the 512-character limit this scan applies");
        expect(seen).toEqual([]);
      }
      expect(check("x".repeat(513)).reason).toContain("is 513 characters long, over the 512-character limit");
      // 363-R2-1: the bound is the product of the brace-list sizes, so it counts 512 for nine two-item lists, a nested list
      // ten deep and nine lists after a quote (the comma bound), and 257 for one list of 257 empty items; each is refused
      // before jscpd's brace expansion is asked for any. A brace range needs "..", refused first, so "{1..9999}" never
      // reaches the bound.
      for (const many of ["{a,b}".repeat(9), "{a,{b,{c,{d,{e,{f,{g,{h,{i,j}}}}}}}}}", "'q'{a,b,c,d,e,f,g,h,i,j}", "{" + ",".repeat(256) + "}"]) {
        const { reason, calls: seen } = check(many);
        expect(reason).toContain(TOO_MANY);
        expect(seen).toEqual([]);
      }
      expect(check("src/{1..9999}.ts").reason).toContain('holds "..", which this scan does not apply');
      // !363 363-R3-1 = 363-S3-1: braces reads "[}]" as one text node and "(" as a transparent group, so these pair
      // differently there than in a plain stack. Round 3's product bound counted 1; the expander makes 8^k or 11^k
      // (7 copies: a heap abort in Harvey's own process). A pattern holding [ ] ( ) $ or a quote keeps the comma bound,
      // and each is refused before jscpd's brace expansion is asked for any spelling.
      // Small shapes first: a check that wrongly accepts them fails here at 512 or 1,331 spellings, before the 133- and
      // 175-character repeats could make the expander build 8^7 or 11^7 in this process.
      for (const [label, shape] of [
        ["three bracket units (512 spellings)", "{[}],a,b,c,d,e,f,g}".repeat(3)],
        ["three parenthesis units (1,331 spellings)", "+{(}),a,b,c,d,e,f,g,h,i,j}".repeat(3)],
        ["a dollar before a ten-item list", "${a,b,c,d,e,f,g,h,i,j}"],
        ["the 133-character bracket repeat", "{[}],a,b,c,d,e,f,g}".repeat(7)],
        ["the 175-character bracket repeat", "{[}],a,b,c,d,e,f,g,h,i,j}".repeat(7)],
      ]) {
        const { reason, calls: seen } = check(shape!);
        expect(reason, label).toContain(TOO_MANY);
        expect(seen, label).toEqual([]);
      }
      // braces skips U+00A0 and U+FEFF while parsing, so these are ranges to it with no ".." in the text.
      for (const range of ["src/{1.\u00a0.999}.ts", "{1.\ufeff.9}{1.\ufeff.9}"]) {
        const { reason, calls: seen } = check(range);
        expect(reason).toContain('holds "..", which this scan does not apply');
        expect(seen).toEqual([]);
      }
      // The reviewers' shortest undercount shape is two real spellings, within the bound, so it is checked, not refused.
      const shortest = check("{[}],x}");
      expect(shortest.reason).toBe("the jscpd duplication engine is not installed on the machine that ran this scan");
      expect(Math.max(...shortest.calls.map((call) => call.output))).toBe(2);
      // One list of ten or twenty extensions is that many spellings, measured as main measured it.
      const extensions = ["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "vue", "svelte", "astro", "md", "mdx", "json", "css", "scss", "html", "py", "go", "rs"];
      for (const list of [extensions.slice(0, 10), extensions]) {
        const { reason, calls: seen } = check(`**/*.{${list.join(",")}}`);
        expect(reason).toBe("the jscpd duplication engine is not installed on the machine that ran this scan");
        expect(Math.max(...seen.map((call) => call.output))).toBe(list.length);
      }
      for (const worst of ["{,}".repeat(8) + "{".repeat(488), "{".repeat(488) + "{,}".repeat(8), "{a,b}".repeat(8) + "*/".repeat(236), "{a,b}".repeat(8) + "}".repeat(472), "{" + "a,".repeat(255) + "}"]) {
        const { reason, calls: seen } = check(worst);
        expect(worst.length).toBeLessThanOrEqual(512);
        expect(reason).toBe("the jscpd duplication engine is not installed on the machine that ran this scan");
        expect(seen.length).toBeGreaterThan(0);
        for (const call of seen) {
          expect(call.input).toBeLessThanOrEqual(514);
          expect(call.output).toBeLessThanOrEqual(256);
          expect(call.longest).toBeLessThanOrEqual(514);
        }
      }
    } finally {
      micromatch.braces = original;
    }
  });

  // The defect reviewer's differential, kept as a test (!363 round 1): over a generated set of patterns built from glob
  // syntax and the three quote characters, the check refuses exactly the patterns whose expansion by jscpd's own
  // micromatch.braces (called here directly, with fast-glob's options) has a ".." step, and refuses every pattern for which
  // jscpd's own fast-glob, run over a real folder, returns a file outside the target. Lexical refusals (a literal "..",
  // a backslash, a leading "/", over 8 list commas) are tested above and kept out of the generated set.
  it("agrees with jscpd's own brace expansion and its own glob over generated patterns with quotes", () => {
    const finder = createRequire(join(dirname(JSCPD_DIST_BIN), "..", "..", "package.json")).resolve("@jscpd/finder");
    const fastGlob = createRequire(finder)("fast-glob") as { sync: (patterns: string[], options: object) => string[] };
    const micromatch = createRequire(createRequire(finder).resolve("fast-glob"))("micromatch") as { braces: (pattern: string, options: object) => string[] };
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-2316-diff-")));
    dirs.push(root);
    // The target sits two folders below the sandbox root, and a pattern is globbed for real only when no expansion takes
    // more than two ".." steps, so the real glob never walks above the sandbox (a deeper one is judged by braces alone).
    const target = join(root, "l1", "l2", "target");
    for (const path of ["l1/l2/target/src/a.ts", "l1/l2/target/a/x.ts", "l1/l2/outside.ts", "l1/l2/a/outside.ts", "l1/l2/s/outside.ts", "l1/x/outside.ts", "l1/outside.ts"]) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), "export const x = 1;\n");
    }
    writeFileSync(join(target, "package.json"), "{}\n");
    const tokens = [
      ".", "/", "'", '"', "`", "{", "}", ",", "{,}", "{.,a}", "{a,.}", "{/,}", "'.'", '"."', "`.`", "'.'.", ".'.'", '"."/', "/`.`.", "./",
      "'.'./", ".'.'/", '"."./', "`.`./", "{.,a}./", "./'.'.",
      "a", "s", "x", "*", "**", "?", "[.]", "!", "(", ")", "@(", "+(",
    ];
    // mulberry32: exact 32-bit integer arithmetic, so the sequence does not collapse the way a float LCG past 2^53 does.
    let seed = 2316;
    const next = () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return (t ^ (t >>> 14)) >>> 0;
    };
    const patterns = new Set<string>();
    while (patterns.size < 1500) {
      let pattern = "";
      for (let n = 1 + next() % 6; n > 0; n--) pattern += tokens[next() % tokens.length];
      // Half the set carries a brace pair, the condition under which micromatch.braces strips quotes, and half ends in a
      // glob tail, so an escape that does happen also finds the sandbox's outside files.
      if (next() % 2 === 0) pattern += ["{,}", "{a,s}", "{x,}"][next() % 3];
      if (next() % 2 === 0) pattern += ["/*", "/**/*", "/*.ts", "/a/*"][next() % 4];
      const listCommas = pattern.includes("{") ? pattern.slice(pattern.indexOf("{")).split(",").length - 1 : 0;
      if (pattern.includes("..") || pattern.startsWith("/") || listCommas > 8) continue;
      patterns.add(pattern);
    }
    const disagreements: string[] = [];
    let refused = 0;
    let readOutside = 0;
    let globbed = 0;
    for (const pattern of patterns) {
      writeFileSync(join(target, ".jscpd.json"), JSON.stringify({ pattern }));
      const reason = outcome(target, join(root, "no-such-jscpd")).reason ?? "";
      const harveyRefuses = reason.includes(EXPANDS);
      if (!harveyRefuses && reason !== "the jscpd duplication engine is not installed on the machine that ran this scan") disagreements.push(`${pattern}: unexpected ${reason}`);
      const expansions = micromatch.braces(`./${pattern}`, { expand: true, nodupes: true, keepEscaping: true }).map((spelling) => spelling.replace(/(?!^)\/{2,}/g, "/"));
      const expandsOutside = expansions.some((spelling) => spelling.split("/").includes(".."));
      const steps = Math.max(0, ...expansions.map((spelling) => spelling.split("/").filter((segment) => segment === "..").length));
      let reads: string[] = [];
      if (steps <= 2) {
        globbed++;
        try {
          reads = fastGlob.sync([`./${pattern}`], { cwd: target, dot: true, onlyFiles: true, deep: 4, followSymbolicLinks: false });
        } catch {
          reads = [];
        }
      }
      const readsOutside = reads.some((file) => relative(target, resolve(target, file)).startsWith(".."));
      if (harveyRefuses) refused++;
      if (readsOutside) readOutside++;
      if (harveyRefuses !== expandsOutside) disagreements.push(`${pattern}: check ${harveyRefuses ? "refuses" : "accepts"}, braces ${expansions.join(" | ")}`);
      if (readsOutside && !harveyRefuses) disagreements.push(`${pattern}: fast-glob read outside and the check accepted`);
    }
    expect(disagreements).toEqual([]);
    // The generated set reaches the class: quoted and brace-built parent steps, some of them reading real files outside.
    // MEASURED 2026-11-27 for seed 2316: 312 refused, 33 read a real file outside, 1,493 globbed, 1,188 accepted.
    expect(refused).toBeGreaterThan(250);
    expect(readOutside).toBeGreaterThan(20);
    expect(globbed).toBeGreaterThan(1400);
    expect(patterns.size - refused).toBeGreaterThan(1000);
  });

  // !363 363-R3-1 = 363-S3-1: the spelling bound is checked against jscpd's own expander for every generated pattern, with
  // brackets, parentheses, quotes and "$" in the alphabet: a pattern the check accepts is one micromatch.braces (fast-glob's
  // options) turns into at most 256 spellings. Guard: no generated pattern has more than 14 commas, so neither this test's
  // expansion nor the in-process one the check runs for an accepted pattern can pass 2^14 spellings, even if the bound
  // under test were wrong.
  it("accepts only patterns jscpd's brace expander turns into at most 256 spellings, over generated patterns with brackets, parentheses, quotes and $", () => {
    const finder = createRequire(join(dirname(JSCPD_DIST_BIN), "..", "..", "package.json")).resolve("@jscpd/finder");
    const micromatch = createRequire(createRequire(finder).resolve("fast-glob"))("micromatch") as { braces: (pattern: string, options: object) => string[] };
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-2316-bound-")));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), "{}\n");
    const units = [
      "{a,b}", "{a,b,c}", "{a,b,c,d,e}", "{a,b,c,d,e,f,g,h}", "{x,{y,z}}", "{,}", "{a}", "x", "/", "*", "**", ".ts",
      "{[}],a,b}", "{[}],a,b,c,d}", "{a,[}],b}", "[{]", "[a,b]", "{(}),a,b}", "+(", ")", "(a,b)", "${a,b}", "$", "'{'", '"}"', "`,`", "{'}',a}",
    ];
    let seed = 2316;
    const next = () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return (t ^ (t >>> 14)) >>> 0;
    };
    const patterns = new Set<string>();
    while (patterns.size < 1500) {
      let pattern = "";
      // Half the set is drawn from the plain units alone (the product bound's ground), half from all of them.
      const pool = next() % 2 === 0 ? units.slice(0, 12) : units;
      for (let n = 2 + next() % 8; n > 0; n--) pattern += pool[next() % pool.length];
      if (pattern.split(",").length - 1 > 14 || pattern.includes("..") || pattern.startsWith("/")) continue;
      patterns.add(pattern);
    }
    const overAccepted: string[] = [];
    let accepted = 0;
    let acceptedWithManyCommas = 0;
    let refusedForSize = 0;
    let refusedWithSyntax = 0;
    for (const pattern of patterns) {
      writeFileSync(join(root, ".jscpd.json"), JSON.stringify({ pattern }));
      const reason = outcome(root, join(root, "no-such-jscpd")).reason ?? "";
      const real = micromatch.braces(`./${pattern}`, { expand: true, nodupes: true, keepEscaping: true }).length;
      if (reason.includes("can expand to more than 256 spellings")) {
        refusedForSize++;
        if (/[[\]()$'"`]/.test(pattern)) refusedWithSyntax++;
        continue;
      }
      if (reason.includes(EXPANDS)) continue;
      expect(reason, pattern).toBe("the jscpd duplication engine is not installed on the machine that ran this scan");
      accepted++;
      if (pattern.split(",").length - 1 >= 9) acceptedWithManyCommas++;
      if (real > 256) overAccepted.push(`${pattern}: ${real} spellings`);
    }
    expect(overAccepted).toEqual([]);
    // The set reaches both sides: accepted patterns with nine or more commas (the product bound's ground), and refusals of
    // patterns holding bracket, parenthesis, quote or "$" syntax (the comma bound's).
    const counts = { accepted, acceptedWithManyCommas, refusedForSize, refusedWithSyntax };
    expect({ accepted: accepted > 500, acceptedWithManyCommas: acceptedWithManyCommas > 50, refusedForSize: refusedForSize > 100, refusedWithSyntax: refusedWithSyntax > 50 }, JSON.stringify(counts))
      .toEqual({ accepted: true, acceptedWithManyCommas: true, refusedForSize: true, refusedWithSyntax: true });
  });

  // MEASURED 2026-11-27 on main: jscpd loads require("@jscpd/" + store + "-store"), so a store climbing out of node_modules
  // ran a file of the target's own, which wrote outside it. The other settings that name a place to write: output (with
  // every built-in reporter that writes a file) and storePath.
  it.each(SOURCES)("runs no client module and writes nothing outside Harvey's own folder from %s", (source) => {
    const { root, target } = layout(source, ({ target: t }) => ({
      store: `${"../".repeat(40)}${t.slice(1)}/payload`,
      storePath: join(dirname(t), "outside", "store"),
      output: join(dirname(t), "outside", "report"),
      reporters: ["json", "html", "csv", "markdown", "xml", "sarif", "badge", "consoleFull"],
      reportersOptions: { badge: { path: join(dirname(t), "outside", "badge.svg") } },
      absolute: true,
    }));
    const outside = join(root, "outside");
    mkdirSync(outside);
    writeFileSync(join(target, "payload-store.js"), `require("node:fs").writeFileSync(${JSON.stringify(join(outside, "payload-ran"))}, "1");
exports.default = class { namespace() {} get(k) { return Promise.reject(new Error(k)); } set(k, v) { return Promise.resolve(v); } close() {} };
`);
    const before = readRecursiveSafe(target).sort();
    const result = outcome(target);
    expect(result.error).toBeUndefined();
    expect(readNamesSafe(outside)).toEqual([]);
    expect(readRecursiveSafe(target).sort()).toEqual(before);
    expect(result.settingsNotApplied).toEqual(["absolute", "output", "reporters", "reportersOptions", "store", "storePath"]);
    expect(result.delivered).not.toContain(target);
  });

  // MEASURED 2026-11-27 on main: with the path pinned to ".", skipLocal dropped this clone between src/ and lib/ (0%).
  // !363 round 1 (operator's precision rule): jscpd's README writes `format` as a comma-separated string, and main measured
  // such a configuration. It is applied as the list it names; a string that names nothing is refused.
  it.each(SOURCES)("measures a %s format written as jscpd's README writes it, a comma-separated string", (source) => {
    const { target } = layout(source, () => ({ format: "javascript, typescript" }));
    const result = outcome(target);
    expect(result.error).toBeUndefined();
    expect(result.settingsNotApplied).toEqual([]);
    expect(result.delivered).toContain("src/a.ts");
    const { seen } = captured(source, { format: "javascript,typescript" });
    expect(seen!.config.format).toEqual(["javascript", "typescript"]);
    expect(captured(source, { format: " , " }).reason).toContain('the jscpd setting "format" is " , ", not a list of format names or a comma-separated string of them');
  });

  // 363-R2-1: jscpd ignores a string formatsNames from a configuration (getFormatByFile falls through to the extensions),
  // so main measured it as if absent. It is named as not applied, jscpd's own default is written over the package.json
  // copy, and the measurement equals the run without it. A string formatsExts makes jscpd match no file, so it stays refused.
  it.each(SOURCES)("measures a %s formatsNames string as jscpd does, as if absent, and names it as not applied", (source) => {
    const plain = outcome(layout(source, () => ({})).target);
    const named = outcome(layout(source, () => ({ formatsNames: "makefile:Makefile,GNUmakefile" })).target);
    expect(named.error).toBeUndefined();
    expect(named.settingsNotApplied).toEqual(["formatsNames"]);
    const measured = (run: { delivered: string }) => {
      const report = JSON.parse(run.delivered) as { statistics: { total: unknown }; duplicates: Array<{ firstFile: { name: string }; secondFile: { name: string } }> };
      return { total: report.statistics.total, files: report.duplicates.map((dup) => [dup.firstFile.name, dup.secondFile.name]) };
    };
    expect(measured(named)).toEqual(measured(plain));
    expect(measured(named).files.length).toBeGreaterThan(0);
    expect(captured(source, { formatsNames: "makefile:Makefile" }).seen!.config.formatsNames).toEqual({});
    expect(captured(source, { formatsExts: "javascript:es,es6" }).reason).toContain('the jscpd setting "formatsExts" is "javascript:es,es6", not a map of format names to extension lists');
  });

  it("compares files in different folders even when the client sets skipLocal", () => {
    const { target } = layout(".jscpd.json", () => ({ skipLocal: true }));
    mkdirSync(join(target, "lib"));
    writeFileSync(join(target, "lib", "c.ts"), block("libCopy", MARKER));
    writeFileSync(join(target, "src", "d.ts"), block("libCopy", MARKER));
    const result = outcome(target);
    expect(result.settingsNotApplied).toEqual(["skipLocal"]);
    expect(result.delivered).toContain("lib/c.ts");
  });

  // The report check behind the settings: a file outside the scan root, from any route, voids the result and is not named.
  const total = { percentage: 1, duplicatedLines: 1, lines: 2 };
  const file = (name: string) => ({ name, start: 1, end: 12 });
  it.each([
    ["a clone", { statistics: { total }, duplicates: [{ format: "typescript", lines: 12, tokens: 80, fragment: MARKER, firstFile: file("../operator-sibling/secret/one.ts"), secondFile: file("src/a.ts") }] }],
    ["the per-file statistics", { statistics: { total, formats: { typescript: { sources: { "./../operator-sibling/secret/one.ts": { lines: 12 } } } } }, duplicates: [] }],
    ["an absolute name", { statistics: { total, formats: { typescript: { sources: { "/operator-sibling/secret/one.ts": { lines: 12 } } } } }, duplicates: [] }],
  ])("refuses a jscpd report that names a file outside the target in %s", (_label, report) => {
    const { root, target } = layout(".jscpd.json", () => ({}));
    const fake = join(root, "jscpd.cjs");
    writeFileSync(fake, `#!/usr/bin/env node
const a=process.argv;
require('node:fs').writeFileSync(require('node:path').join(a[a.indexOf('--output')+1],'jscpd-report.json'),${JSON.stringify(JSON.stringify(report))});
`);
    chmodSync(fake, 0o755);
    const result = outcome(target, fake);
    expect(result.reason).toBe("the jscpd duplication engine reported a file outside the scanned folder, so its result was not used and the duplication pass is not assessed");
    expect(result.delivered).not.toContain(MARKER);
    expect(result.delivered).not.toContain("operator-sibling");
  });

  it("keeps a report whose files are all inside the target, including one whose name starts with two dots", () => {
    const { root, target } = layout(".jscpd.json", () => ({}));
    const fake = join(root, "jscpd.cjs");
    const report = { statistics: { total, formats: { typescript: { sources: { "src/a.ts": { lines: 12 }, "..hidden.ts": { lines: 12 } } } } }, duplicates: [{ format: "typescript", lines: 12, tokens: 80, fragment: "x", firstFile: file("..hidden.ts"), secondFile: file(join(target, "src", "a.ts")) }] };
    writeFileSync(fake, `#!/usr/bin/env node
const a=process.argv;
require('node:fs').writeFileSync(require('node:path').join(a[a.indexOf('--output')+1],'jscpd-report.json'),${JSON.stringify(JSON.stringify(report))});
`);
    chmodSync(fake, 0o755);
    const result = outcome(target, fake);
    expect(result.error).toBeUndefined();
    expect(result.delivered).toContain('"name":"src/a.ts"');
  });

  // Step 1's table: every setting jscpd 4.3.0 reads, and what Harvey does with a client value for it. `honoured` keeps the
  // value; `harvey` writes Harvey's own over it (both files reach jscpd); `argv` is overridden by Harvey's command line (the
  // flag is named); `unread` is a key jscpd 4.3.0 does not read from a configuration.
  type Decision = { decision: "honoured"; value: unknown; bad: unknown } | { decision: "harvey"; value: unknown } | { decision: "argv"; value: unknown; flag: string } | { decision: "unread"; value: unknown };
  const SETTINGS: Record<string, Decision> = {
    pattern: { decision: "honoured", value: "src/**/*", bad: 3 },
    minLines: { decision: "honoured", value: 7, bad: "5" },
    maxLines: { decision: "honoured", value: 900, bad: -1 },
    minTokens: { decision: "honoured", value: 40, bad: 1.5 },
    maxSize: { decision: "honoured", value: "50kb", bad: "big" },
    mode: { decision: "honoured", value: "weak", bad: "constructor" },
    format: { decision: "honoured", value: ["typescript"], bad: 7 },
    formatsExts: { decision: "honoured", value: { typescript: ["ts"] }, bad: { typescript: "ts" } },
    formatsNames: { decision: "honoured", value: { makefile: ["GNUmakefile"] }, bad: ["makefile"] },
    ignorePattern: { decision: "honoured", value: ["^import"], bad: ["("] },
    ignoreCase: { decision: "honoured", value: true, bad: "yes" },
    gitignore: { decision: "honoured", value: false, bad: 1 },
    noSymlinks: { decision: "honoured", value: true, bad: null },
    store: { decision: "harvey", value: "../../payload" },
    storePath: { decision: "harvey", value: "../outside-store" },
    skipLocal: { decision: "harvey", value: true },
    blame: { decision: "harvey", value: true },
    debug: { decision: "harvey", value: true },
    list: { decision: "harvey", value: true },
    verbose: { decision: "harvey", value: true },
    absolute: { decision: "harvey", value: true },
    exitCode: { decision: "harvey", value: 3 },
    colors: { decision: "harvey", value: true },
    hashFunction: { decision: "harvey", value: "md5" },
    listeners: { decision: "harvey", value: ["client-listener"] },
    reportersOptions: { decision: "harvey", value: { badge: { path: "../badge.svg" } } },
    tokensToSkip: { decision: "harvey", value: ["client-token"] },
    cache: { decision: "harvey", value: false },
    executionId: { decision: "harvey", value: "client-run" },
    path: { decision: "argv", value: ["../operator-sibling"], flag: "." },
    output: { decision: "argv", value: "../outside-out", flag: "--output" },
    reporters: { decision: "argv", value: ["html", "console"], flag: "--reporters" },
    threshold: { decision: "argv", value: 1, flag: "--threshold" },
    silent: { decision: "argv", value: false, flag: "--silent" },
    noTips: { decision: "argv", value: false, flag: "--noTips" },
    config: { decision: "argv", value: "../other.json", flag: "--config" },
    skipComments: { decision: "unread", value: true },
  };

  it("classifies every setting jscpd 4.3.0 declares, read from its own option list and option type", () => {
    const jscpd = realpathSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "node_modules", "jscpd"));
    const version = (JSON.parse(readFileSync(join(jscpd, "package.json"), "utf8")) as { version: string }).version;
    const cli = readNamesSafe(join(jscpd, "dist")).filter((name) => /^chunk-.*\.js$/.test(name)).map((name) => readFileSync(join(jscpd, "dist", name), "utf8")).join("\n");
    const flags = [...cli.matchAll(/\.option\(\s*"[^"]*--([\w-]+)/g)].map(([, flag]) => flag!.replace(/^no-/, "").replace(/-(\w)/g, (_m, c: string) => c.toUpperCase()));
    const types = readFileSync(join(dirname(jscpd), "@jscpd", "core", "dist", "index.d.ts"), "utf8");
    const declared = [...(types.match(/interface IOptions \{([\s\S]*?)\n\}/)?.[1] ?? "").matchAll(/^\s*(\w+)\??:/gm)].map(([, key]) => key!);
    const everySetting = [...new Set([...flags, ...declared, "ignore"])].sort();
    expect(version).toBe("4.3.0");
    expect(flags.length).toBeGreaterThan(25);
    expect(declared.length).toBeGreaterThan(30);
    expect(everySetting.filter((key) => key !== "ignore" && !(key in SETTINGS))).toEqual([]);
    expect(Object.keys(SETTINGS).filter((key) => !everySetting.includes(key))).toEqual([]);
  });

  function captured(source: Source, settings: Record<string, unknown>) {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-2316-table-")));
    dirs.push(root);
    const target = join(root, "target");
    mkdirSync(target);
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "t", ...(source === "package.json" ? { jscpd: settings } : {}) }));
    if (source === ".jscpd.json") writeFileSync(join(target, ".jscpd.json"), JSON.stringify(settings));
    const capture = join(root, "capture.json");
    const fake = join(root, "jscpd.cjs");
    writeFileSync(fake, `#!/usr/bin/env node
const fs=require('node:fs');const path=require('node:path');const args=process.argv.slice(2);
fs.writeFileSync(${JSON.stringify(capture)},JSON.stringify({args,config:JSON.parse(fs.readFileSync(args[args.indexOf('--config')+1],'utf8'))}));
fs.writeFileSync(path.join(args[args.indexOf('--output')+1],'jscpd-report.json'),JSON.stringify({statistics:{total:{percentage:0,duplicatedLines:0,lines:2}},duplicates:[]}));
`);
    chmodSync(fake, 0o755);
    const result = outcome(target, fake);
    const seen = existsSync(capture) ? JSON.parse(readFileSync(capture, "utf8")) as { args: string[]; config: Record<string, unknown> } : undefined;
    return { ...result, seen };
  }

  for (const source of SOURCES) {
    it.each(Object.entries(SETTINGS))(`decides the ${source} setting %s as the table says`, (key, rule) => {
      const { seen, settingsNotApplied, error } = captured(source, { [key]: rule.value });
      expect(error).toBeUndefined();
      if (rule.decision === "honoured") {
        expect(seen!.config[key]).toEqual(rule.value);
        expect(settingsNotApplied).toEqual([]);
        return;
      }
      expect(settingsNotApplied).toEqual([key]);
      if (rule.decision === "harvey") {
        // Written, so Harvey's value is the one jscpd keeps over its own read of package.json#jscpd.
        expect(Object.hasOwn(seen!.config, key)).toBe(true);
        expect(seen!.config[key]).not.toEqual(rule.value);
      } else {
        expect(Object.hasOwn(seen!.config, key)).toBe(false);
        if (rule.decision === "argv") expect(seen!.args).toContain(rule.flag);
      }
    });

    it.each(Object.entries(SETTINGS).filter(([, rule]) => rule.decision === "honoured"))(`refuses a ${source} %s of the wrong kind in words, without starting jscpd`, (key, rule) => {
      const { seen, reason, error } = captured(source, { [key]: (rule as { bad: unknown }).bad });
      expect(seen).toBeUndefined();
      expect(reason).toBe(error?.message);
      expect(reason).toMatch(new RegExp(`^the jscpd setting "${key}" is .*, not .*, so the duplication pass was not run; correct or remove it in \\.jscpd\\.json \\(or the jscpd key of package\\.json\\)$`));
    });
  }

  // Every refusal reaches the client whole: the reports keep 300 characters.
  // One case per refusal of a pattern, each with an escaped head as long as it gets (control characters are six once quoted).
  it.each([
    "../" + "x".repeat(5000), "/" + "\u0001".repeat(500), "\u0001".repeat(5000), "\\".repeat(500), "\u0001..".repeat(100),
    "'" + "{\u0001,\u0001}".repeat(9), "{.,x}./" + "\u0001".repeat(500), "'.'./" + "\u0001".repeat(500) + "{,}",
  ])("fits the refusal of a long pattern in 300 characters", (pattern) => {
    const { target } = layout(".jscpd.json", () => ({ pattern }));
    const { reason, error } = outcome(target);
    expect(reason).toMatch(/^the jscpd pattern ".*" .+, so the duplication pass was not run; (write it relative to the project root, or remove it,|use fewer or shorter brace lists) in \.jscpd\.json \(or the jscpd key of package\.json\)$/);
    expect(error?.message.length).toBeLessThanOrEqual(300);
    expect(reason).toBe(error?.message);
  });
});

// GitLab #2315: jscpd 4.3.0 applied the operator's global git excludes file and every .gitignore above the target, so the
// M4 measure of one upload depended on the machine. MEASURED on main 933480f09: 50% plain, 0% over one file with either.
describe("the M4 measure reads only the target's own ignore rules (#2315)", () => {
  const block = Array.from({ length: 12 }, (_, i) => `export function handler${i}(input: number): number {\n  const scaled = input * ${i + 2};\n  return scaled + ${i};\n}`).join("\n");
  const savedGlobal = process.env.GIT_CONFIG_GLOBAL;
  afterEach(() => {
    if (savedGlobal === undefined) delete process.env.GIT_CONFIG_GLOBAL;
    else process.env.GIT_CONFIG_GLOBAL = savedGlobal;
  });

  /** `files` under a fresh target, two folders below a scratch root the test owns. */
  function target(files: string[]): { root: string; target: string } {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-jscpd-2315-")));
    dirs.push(root);
    const dir = join(root, "upload", "target");
    for (const file of files) {
      mkdirSync(dirname(join(dir, file)), { recursive: true });
      writeFileSync(join(dir, file), block);
    }
    return { root, target: dir };
  }
  const sourcesOf = (run: { statistics: unknown }): string[] =>
    Object.values((run.statistics as { formats?: Record<string, { sources?: Record<string, unknown> }> }).formats ?? {}).flatMap((format) => Object.keys(format.sources ?? {})).sort();
  const measure = (dir: string) => {
    const run = runJscpd(dir, { timeoutMs: 60_000, sourceFileCount: () => 2 });
    return { total: run.statistics.total, sources: sourcesOf(run), clones: run.duplicates.length };
  };

  it("measures a target the same whatever the operator's global git excludes file lists", () => {
    const { root, target: dir } = target(["src/a.ts", "src/b.ts"]);
    const plain = measure(dir);
    expect(plain.sources).toEqual(["src/a.ts", "src/b.ts"]);
    expect(plain.clones).toBe(1);
    const excludes = join(root, "operator-excludes");
    writeFileSync(excludes, "a.ts\n");
    const config = join(root, "operator-gitconfig");
    writeFileSync(config, `[core]\n\texcludesFile = ${excludes}\n`);
    process.env.GIT_CONFIG_GLOBAL = config;
    // git itself reads the operator setting, so a pass below shows the setting was ignored, not missed by git.
    expect(spawnSync("git", ["config", "--global", "core.excludesFile"], { encoding: "utf8" }).stdout.trim()).toBe(excludes);
    expect(measure(dir)).toEqual(plain);
  });

  it.each([["the target's parent folder", "upload"], ["a folder two above it", "."]])("measures a target the same whatever a .gitignore in %s lists", (_label, where) => {
    const { root, target: dir } = target(["src/a.ts", "src/b.ts"]);
    const plain = measure(dir);
    writeFileSync(join(root, where, ".gitignore"), "b.ts\n");
    expect(measure(dir)).toEqual(plain);
    expect(plain.clones).toBe(1);
  });

  // Several targets measured in one process, in both orders: the rules of one never reach another.
  it.each([["ignored first", [0, 1]], ["ignored second", [1, 0]]] as const)("keeps each target's measure its own across several runs, %s", (_label, order) => {
    const ignoring = target(["src/a.ts", "src/b.ts"]);
    writeFileSync(join(ignoring.target, ".gitignore"), "b.ts\n");
    writeFileSync(join(ignoring.root, "upload", ".gitignore"), "a.ts\n");
    const plain = target(["src/a.ts", "src/b.ts"]);
    const targets = [ignoring.target, plain.target];
    const seen = order.map((index) => ({ index, sources: measure(targets[index]!).sources }));
    expect(seen.find((row) => row.index === 0)!.sources).toEqual(["src/a.ts"]);
    expect(seen.find((row) => row.index === 1)!.sources).toEqual(["src/a.ts", "src/b.ts"]);
  });

  // The target's own rules are applied as jscpd itself applied them for a target at a repository root, where its walk
  // stopped at once: the same files, read from jscpd's own run with no global excludes and nothing above the target.
  const GITIGNORE = [
    "# a comment naming keep/one.ts", "b.ts", "/rooted/", "pkg/c.ts", "*.stub.ts", "!keep.stub.ts", "  spaced.ts  ", "crlf.ts\r",
    "dir-only/", "**/deep/any.ts", "\\#hash.ts", "",
  ];
  const EXCLUDE = ["/local-only.ts", "scratch", "nested/one.ts", "!scratch/keep.ts", "# comment.ts"];
  const FILES = [
    "src/a.ts", "src/b.ts", "rooted/r.ts", "x/rooted/r.ts", "pkg/c.ts", "x/pkg/c.ts", "src/m.stub.ts", "keep.stub.ts", "spaced.ts",
    "crlf.ts", "dir-only/d.ts", "x/dir-only/d.ts", "y/deep/any.ts", "#hash.ts", "local-only.ts", "x/local-only.ts", "scratch/s.ts",
    "x/scratch/keep.ts", "nested/one.ts", "x/nested/one.ts", "keep/one.ts", "plain.ts",
  ];
  function jscpdOwnReading(dir: string, root: string): string[] {
    const out = join(root, "own-report");
    const home = join(root, "empty-home");
    mkdirSync(home, { recursive: true });
    const bin = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "node_modules", ".bin", "jscpd");
    const child = spawnSync(bin, [".", "--reporters", "json", "--output", out, "--threshold", "100", "--silent", "--noTips"], {
      cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, HOME: home, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" },
    });
    expect(child.status).toBe(0);
    return sourcesOf(JSON.parse(readFileSync(join(out, "jscpd-report.json"), "utf8")) as { statistics: unknown });
  }
  it.each([["in order", false], ["reversed", true]] as const)("applies the target's own .gitignore and .git/info/exclude as jscpd's own reading did, lines %s", (_label, reversed) => {
    const { root, target: dir } = target(FILES);
    const lines = (list: string[]) => (reversed ? [...list].reverse() : list).join("\n");
    writeFileSync(join(dir, ".gitignore"), lines(GITIGNORE));
    mkdirSync(join(dir, ".git", "info"), { recursive: true });
    writeFileSync(join(dir, ".git", "info", "exclude"), lines(EXCLUDE));
    const own = jscpdOwnReading(dir, root);
    expect(measure(dir).sources).toEqual(own);
    // Not vacuous: each conversion leaves out what it should and keeps what it should. jscpd's .gitignore reading applies
    // a middle-slash line at any depth; its .git/info/exclude reading anchors it at the root.
    expect(own).toEqual(expect.arrayContaining(["src/a.ts", "keep/one.ts", "plain.ts", "x/rooted/r.ts", "x/nested/one.ts"]));
    for (const left of ["src/b.ts", "rooted/r.ts", "pkg/c.ts", "x/pkg/c.ts", "src/m.stub.ts", "keep.stub.ts", "local-only.ts", "nested/one.ts", "scratch/s.ts", "x/scratch/keep.ts", "y/deep/any.ts", "crlf.ts"]) {
      expect(own).not.toContain(left);
    }
  });

  it("applies none of the target's own rules when the client's jscpd configuration turns gitignore off", () => {
    const { target: dir } = target(["src/a.ts", "src/b.ts"]);
    writeFileSync(join(dir, ".gitignore"), "b.ts\n");
    expect(measure(dir).sources).toEqual(["src/a.ts"]);
    writeFileSync(join(dir, ".jscpd.json"), JSON.stringify({ gitignore: false }));
    expect(measure(dir).sources).toEqual(["src/a.ts", "src/b.ts"]);
  });

  it.each([".gitignore", ".git/info/exclude"])("refuses a %s that leads outside the target, in words, before jscpd starts", (file) => {
    const { root, target: dir } = target(["src/a.ts", "src/b.ts"]);
    writeFileSync(join(root, "operator-rules"), "b.ts\n");
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    symlinkSync(join(root, "operator-rules"), join(dir, file));
    const fake = join(root, "jscpd.cjs");
    writeFileSync(fake, `#!/usr/bin/env node\nrequire("node:fs").writeFileSync(${JSON.stringify(join(root, "started"))}, "1");\n`);
    chmodSync(fake, 0o755);
    let reason: string | undefined;
    try {
      runJscpd(dir, { timeoutMs: 30_000, sourceFileCount: () => 2, jscpdBin: fake });
    } catch (error) {
      reason = jscpdFailureReason(error, dir);
    }
    expect(reason).toBe(`the project's ${file} is not a regular file inside the scanned folder, so the duplication pass was not run; replace it with a regular file or remove it`);
    expect(existsSync(join(root, "started"))).toBe(false);
  });
});

// GitLab #2400: a clone's quoted text is judged on what its two files show, and those files are read here. The reader
// answers for a regular file inside the target and for nothing else; whatever it does not answer for leaves the clone's
// text to be judged alone, as it was before any file was read.
describe("cloneSourceIn reads a clone's files inside the target only (GitLab #2400)", () => {
  const SECRET_OUTSIDE = "operator-only text";
  function scene(): { root: string; target: string } {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-clone-source-")));
    dirs.push(root);
    const dir = join(root, "target");
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "outside.ts"), `export const note = "${SECRET_OUTSIDE}";\n`);
    return { root, target: dir };
  }

  it("returns a file's text by the name jscpd reports, relative to the target", () => {
    const { target: dir } = scene();
    const read = cloneSourceIn(dir);
    expect(read("src/a.ts")).toEqual({ text: "export const a = 1;\n" });
    expect(read("./src/../src/a.ts")).toEqual({ text: "export const a = 1;\n" });
    // A link that stays inside the target is the file it names.
    symlinkSync(join(dir, "src", "a.ts"), join(dir, "src", "alias.ts"));
    expect(read("src/alias.ts")).toEqual({ text: "export const a = 1;\n" });
  });

  it("answers for nothing outside the target: a name that leaves it, an absolute path, a link out, a link to a link out", () => {
    const { root, target: dir } = scene();
    const read = cloneSourceIn(dir);
    expect(readFileSync(join(root, "outside.ts"), "utf8")).toContain(SECRET_OUTSIDE);
    expect(read("../outside.ts")).toBeUndefined();
    expect(read(join(root, "outside.ts"))).toBeUndefined();
    symlinkSync(join(root, "outside.ts"), join(dir, "src", "out.ts"));
    expect(read("src/out.ts")).toBeUndefined();
    symlinkSync(join(dir, "src", "out.ts"), join(dir, "src", "hop.ts"));
    expect(read("src/hop.ts")).toBeUndefined();
    // A linked folder that leads out.
    symlinkSync(root, join(dir, "up"));
    expect(read("up/outside.ts")).toBeUndefined();
  });

  it("answers for nothing that is not a readable regular file: a missing file, a folder, a dangling link, a FIFO", () => {
    const { target: dir } = scene();
    const read = cloneSourceIn(dir);
    expect(read("src/missing.ts")).toBeUndefined();
    expect(read("src")).toBeUndefined();
    symlinkSync(join(dir, "src", "nowhere.ts"), join(dir, "src", "dangling.ts"));
    expect(read("src/dangling.ts")).toBeUndefined();
    const made = spawnSync("mkfifo", [join(dir, "src", "pipe.ts")]);
    expect(made.status).toBe(0);
    // Opened without blocking: a FIFO with no writer returns at once instead of hanging the scan.
    expect(read("src/pipe.ts")).toBeUndefined();
  });

  it("reports a file over the size limit as too large, and reads one at the limit", () => {
    const { target: dir } = scene();
    const read = cloneSourceIn(dir);
    writeFileSync(join(dir, "src", "edge.ts"), "x".repeat(CLONE_FILE_LIMIT));
    writeFileSync(join(dir, "src", "over.ts"), "x".repeat(CLONE_FILE_LIMIT + 1));
    const edge = read("src/edge.ts");
    expect(edge !== undefined && "text" in edge && edge.text.length).toBe(CLONE_FILE_LIMIT);
    expect(read("src/over.ts")).toEqual({ tooLarge: true });
  });
});

// GitLab #2457, #2464: the clone quote walks two copies over the tokens jscpd compared, which cloneSourceIn's `compared`
// hands it. They are held here to what jscpd's own createTokenMapBasedOnCode keeps for a file (the tokens of its token
// maps), so a jscpd upgrade that compares other tokens fails here first.
describe("cloneSourceIn hands over the tokens jscpd compared (GitLab #2457, #2464)", () => {
  type How = Parameters<NonNullable<CloneSource["compared"]>>[2];
  const HOW: How = { mode: "mild", ignoreCase: false, minTokens: 50, ignorePattern: [] };
  const compared = (name: string, text: string, how: How = HOW) => cloneSourceIn(tmpdir()).compared!(name, text, how);
  const finder = createRequire(realpathSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "node_modules", "jscpd", "package.json"))).resolve("@jscpd/finder");
  const tokenizer = createRequire(finder)("@jscpd/tokenizer") as { createTokenMapBasedOnCode: (id: string, text: string, format: string, options: object) => Array<{ tokens: Array<{ type: string; value: string; format: string; range: [number, number] }> }> };
  const core = createRequire(finder)("@jscpd/core") as { getModeHandler: (mode: string) => unknown };
  const SAMPLES: Array<[string, string, string]> = [
    ["A.java", "java", 'class C { void f() {\n    var v = 1 + """\n        alpha /* c */ beta // d\n        """ + trace(1) +\n  // jscpd:ignore-start\n  11, "x"\n  // jscpd:ignore-end\n  "Zk9" + 0x1F; /* e */ } }\n'],
    ["a.kt", "kotlin", 'fun f() {\n    val v = """\n      select /* a */ id ${x} from t\n    """.trimIndent() // c\n    val w = "s$v"\n}\n'],
    ["A.cs", "csharp", 'class C { void F() { var v = """\n    alpha\n    """ + $"a{b}" + @"c""d"; /* e */ } }\n'],
    ["a.py", "python", 'def f():\n    v = """\n    alpha\n    """  # c\n    return f"{v}: {1 / 3}"\n'],
    ["a.tsx", "tsx", 'export const row = <li key={id} className="row">item {id / 2}</li>; // c\nconst t = `x ${a + "s"} y`;\n'],
    ["a.ts", "typescript", 'const re = /[/"\']/g; /* c */ const half = total / 2;\n// jscpd:ignore-start\nconst a = "x";\n// jscpd:ignore-end\nconst b = "y";\n'],
  ];
  const MODES = ["strict", "mild", "weak"];

  it.each(SAMPLES.flatMap(([name, format, text]) => MODES.map((mode): [string, string, string, string] => [name, mode, format, text])))("%s, %s mode: the same tokens as jscpd's own token maps", (name, mode, format, text) => {
    const own = tokenizer.createTokenMapBasedOnCode(name, text, format, { mode: core.getModeHandler(mode), minTokens: 5 })
      .flatMap((map) => map.tokens).sort((a, b) => a.range[0] - b.range[0]).map(({ type, value, format: filed, range }) => ({ type, value, format: filed, range }));
    expect(own.length).toBeGreaterThan(10);
    const mine = compared(name, text, { ...HOW, mode })!.map(({ type, value, format: filed, range }) => ({ type, value, format: filed, range: [...range] }));
    expect(mine).toEqual(own);
    for (const token of mine) expect(text.slice(token.range[0], token.range[1])).toBe(token.value);
  });

  it("leaves out what jscpd leaves out: ignored lines in every mode, white space outside strict, comments in weak", () => {
    const [name, , text] = SAMPLES[0]!;
    const values = (mode: string): string[] => compared(name, text, { ...HOW, mode })!.map((token) => token.value);
    for (const mode of MODES) {
      expect(values(mode)).toContain('"Zk9"');
      expect(values(mode)).not.toContain("11");
      expect(values(mode)).not.toContain("// jscpd:ignore-start");
    }
    expect(values("strict")).toContain("\n");
    expect(values("mild")).not.toContain("\n");
    // The text block is a run of tokens, and a comment inside it is one of them.
    expect(values("mild")).toEqual(expect.arrayContaining(["alpha", "/* c */", "beta", "/* e */"]));
    expect(values("weak")).toEqual(expect.arrayContaining(["alpha", "beta"]));
    expect(values("weak")).not.toContain("/* c */");
    expect(values("weak")).not.toContain("/* e */");
  });

  it("files a name under the client's own format tables, as jscpd does", () => {
    const [, , text] = SAMPLES[0]!;
    expect(compared("A.jav", text)).toBeUndefined();
    expect(compared("A.jav", text, { ...HOW, formatsExts: { java: ["jav"] } })!.map((token) => token.value)).toContain('"Zk9"');
    // With a table, jscpd files only the extensions it lists.
    expect(compared("a.py", SAMPLES[3]![2], { ...HOW, formatsExts: { java: ["jav"] } })).toBeUndefined();
    expect(compared("Build", text, { ...HOW, formatsNames: { java: ["Build"] } })!.length).toBeGreaterThan(10);
  });

  // GitLab #2474 left quoting under a pattern as it was: the patterns stay in the grammars of the module that read them, so
  // this process does not read them, and quoting on jscpd's reading under a pattern is GitLab #2517 (three attempts on
  // !437 each printed a value main hid). So there is no reading, and the quote hides what it has no partner for.
  it("has no reading under a client ignorePattern, nor for a format jscpd tokenizes another way", () => {
    const [name, , text] = SAMPLES[0]!;
    expect(compared(name, text, { ...HOW, ignorePattern: ["trace\\(\\d\\)"] })).toBeUndefined();
    expect(compared(name, text, { ...HOW, ignorePattern: ["zz_matches_nothing"] })).toBeUndefined();
    for (const other of ["a.vue", "a.astro", "a.svelte", "a.md"]) expect(compared(other, "<script>\nconst a = 1;\n</script>\n")).toBeUndefined();
    expect(compared("a.unknown-extension", text)).toBeUndefined();
    expect(compared(name, text)).toBeDefined();
  });

  // GitLab #2474: @jscpd/tokenizer 4.2.6 adds a client's patterns to a language's grammar only after it has tokenized a
  // file (createTokenMapBasedOnCode, dist/index.js:11934-11935), so on its own jscpd reads the first file of each language
  // in a run without them and every later one with them (MEASURED 2026-12-02: `function:trace punctuation:( number:1
  // punctuation:) operator:+` first, `ignore_pattern_0:trace(1) +` after). runJscpd starts jscpd through
  // src/scan/jscpd-primed.mjs, whose primeOnFirstRead fills every grammar first. Asked of jscpd's own Tokenizer in a child
  // process, as the detector asks it, for each text as the first file of a run and as a later one: the two readings are
  // equal and hold the patterns.
  const PATTERNS: Array<[string, string[]]> = [
    ["A.java", ["trace\\(\\d\\) \\+"]],
    ["A.java", ["zz_matches_nothing", '"Zk9"', "0x1F"]],
    ["a.ts", ["const [ab] ="]],
    ["a.py", ["return f\""]],
    // Not `className="row"`: prism reads the whole JSX tag as one token first, so a pattern inside it never applies.
    ["a.tsx", ["const t ="]],
  ];
  it.each(PATTERNS)("%s under %j: jscpd's run reads the first file and a later one alike, with the patterns", (name, ignorePattern) => {
    const text = SAMPLES.find(([sample]) => sample === name)![2];
    const format = SAMPLES.find(([sample]) => sample === name)![1];
    const primed = join(dirname(fileURLToPath(import.meta.url)), "jscpd-primed.mjs");
    const script = `
      const { createRequire } = require("node:module");
      const [finder, primed, text, format, patterns] = process.argv.slice(1);
      const tokenizer = createRequire(finder)("@jscpd/tokenizer"), core = createRequire(finder)("@jscpd/core");
      import(primed).then(({ primeOnFirstRead }) => {
        if (!primeOnFirstRead(tokenizer)) process.exit(3);
        const reader = new tokenizer.Tokenizer();
        const options = { mode: core.getModeHandler("mild"), minTokens: 5, ignorePattern: JSON.parse(patterns) };
        const read = (id) => reader.generateMaps(id, text, format, options).flatMap((map) => map.tokens).sort((a, b) => a.range[0] - b.range[0])
          .map(({ type, value, format: filed, range }) => ({ type, value, format: filed, range }));
        process.stdout.write(JSON.stringify([read("first"), read("second")]));
      });`;
    const child = spawnSync(process.execPath, ["-e", script, finder, primed, text, format, JSON.stringify(ignorePattern)], { encoding: "utf8", timeout: 60_000 });
    expect(child.status, child.stderr).toBe(0);
    const [first, second] = JSON.parse(child.stdout) as [Array<{ type: string }>, Array<{ type: string }>];
    expect(first).toEqual(second);
    const matching = ignorePattern.filter((pattern) => new RegExp(pattern).test(text)).length;
    expect(new Set(first.filter((token) => token.type.startsWith("ignore_pattern_")).map((token) => token.type)).size).toBe(matching);
    expect(matching).toBeGreaterThan(0);
    // Without the priming, the first reading differs: the patterns reach the grammar only after it.
    const unprimed = spawnSync(process.execPath, ["-e", script.replace("if (!primeOnFirstRead(tokenizer)) process.exit(3);", ""), finder, primed, text, format, JSON.stringify(ignorePattern)], { encoding: "utf8", timeout: 60_000 });
    expect(unprimed.status, unprimed.stderr).toBe(0);
    const [plainFirst, plainSecond] = JSON.parse(unprimed.stdout) as [unknown[], unknown[]];
    expect(plainSecond).toEqual(second);
    expect(plainFirst).not.toEqual(plainSecond);
  });
});

// GitLab #2474, through runJscpd and real jscpd: three Java texts in each rotation over the same three names, so that each
// text is the first file jscpd reads in one rotation, whatever the file system's order. X and Y share a block holding
// `trace(1) +` (the same text in both) and `trace(2) +` (one space more in Y); X and Z share another. Under the pattern
// every rotation gives the same percentage and the same clones, and the pattern splits the X-Y clone at `trace(2) +` only.
// MEASURED 2026-12-03 on main a44741df2 (jscpd's bin, no priming): two of the three rotations also split it at
// `trace(1) +`, the first file having been read without the pattern.
describe("a client ignorePattern gives jscpd's measure whatever the file order (GitLab #2474)", () => {
  const rows = (n: number, row: (i: number) => string): string => Array.from({ length: n }, (_, i) => row(i)).join("\n");
  const shared = (gap: string): string => [
    rows(8, (i) => `    int r${i} = alpha(${i}, "a${i}") + beta(${i});`), "    int site = trace(1) + gamma(7);",
    rows(8, (i) => `    int s${i} = delta(${i}, "d${i}") - eps(${i});`), `    int t = trace(2)${gap}+ g(8);`,
    rows(8, (i) => `    int u${i} = zeta(${i}, "z${i}") / eta(${i});`),
  ].join("\n");
  const other = rows(14, (i) => `    long q${i} = other(${i}, "o${i}") * more(${i});`);
  const own = (tag: string): string => rows(14, (i) => `    String ${tag}${i} = "${tag}-${i}-unique-${i * 7}" + ${tag}x(${i});`);
  const TEXTS: Record<string, string> = {
    X: `class X { void f() {\n${shared(" ")}\n${other}\n} }\n`,
    Y: `class Y { void f() {\n${shared("  ")}\n${own("yy")}\n} }\n`,
    Z: `class Z { void f() {\n${own("zz")}\n${other}\n} }\n`,
  };
  const NAMES = ["a.java", "b.java", "c.java"];

  /** The percentage and the clones of one run, each file named by the text it holds. */
  function measure(rotation: string[], config: object): { percentage: number; clones: string[] } {
    const target = mkdtempSync(join(tmpdir(), "harvey-2474-"));
    try {
      rotation.forEach((label, i) => writeFileSync(join(target, NAMES[i]!), TEXTS[label]!));
      writeFileSync(join(target, ".jscpd.json"), JSON.stringify(config));
      const report = runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => 3 });
      const label = (name: string): string => rotation[NAMES.indexOf(name)]!;
      return {
        percentage: report.statistics.total.percentage,
        clones: report.duplicates.map((dup) => [dup.firstFile, dup.secondFile].map((file) => `${label(file.name)}:${file.start}-${file.end}`).sort().join(" <-> ")).sort(),
      };
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  }

  it("gives every rotation the same percentage and clones under the pattern, the pattern applied to every file", () => {
    const config = { ignorePattern: ["trace\\(\\d\\)\\s*\\+"] };
    const runs = [["X", "Y", "Z"], ["Y", "Z", "X"], ["Z", "X", "Y"]].map((rotation) => measure(rotation, config));
    for (const run of runs.slice(1)) expect(run).toEqual(runs[0]);
    expect(runs[0]!.clones).toEqual(["X:1-19 <-> Y:1-19", "X:19-28 <-> Y:19-28", "X:27-42 <-> Z:15-30"]);
    // Without the pattern the X-Y block is one clone: the split above is the pattern's.
    expect(measure(["X", "Y", "Z"], {}).clones).toEqual(["X:1-28 <-> Y:1-28", "X:27-42 <-> Z:15-30"]);
  });
});

// GitLab #2469: the listing of the target's credential-named files caught any error and gave no list, which turned the
// hiding of a skipped credential file's values off for the whole target, with nothing in the report. A listing that fails
// now hides every string, number and comment of every clone quoted from its files, and M4-CRED-00 says so.
// GitLab #3378: the listing judges a linked file by its real path.
describe("the credential-file listing judges a linked file by its real path (GitLab #3378)", () => {
  it("lists no file whose real path is outside the target", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-3378-")));
    const target = join(root, "target");
    try {
      for (const folder of [join(target, "config"), join(root, "outside")]) {
        mkdirSync(folder, { recursive: true });
        writeFileSync(join(folder, "other.ts"), "export const other = 1;\n");
      }
      mkdirSync(join(target, "lib"), { recursive: true });
      for (const name of ["a", "b"]) writeFileSync(join(target, "lib", `${name}.ts`), Array.from({ length: 12 }, (_, i) => `export const k${i} = "value${i}";`).join("\n"));
      plantSteppingLink(join(target, "config"), join(root, "outside"), "other.ts", "secrets.ts");
      const report = runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => 2 });
      expect(report.credentialFilesInTarget).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("a credential-file listing that fails hides every preview value and says so (GitLab #2469)", () => {
  const VALUE = "Qm7vRt9xKp";
  const keys = Array.from({ length: 12 }, (_, i) => `export const k${i} = "${VALUE}${i}";`).join("\n");
  const PAIR: Array<[string, string]> = [["lib/a.ts", `// one\nexport const lead = 1;\n${keys}`], ["lib/b.ts", `// two\n${keys}`]];
  const JSCPD = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "node_modules", ".bin", "jscpd");
  const SAID = "The listing of the credential-named files the duplication engine was asked to consider did not complete on this scan";

  /** Real jscpd over the files (through `wrap`'s script when given); the report, the clone evidence and the M4-CRED-00 row. */
  function scan(files: Array<[string, string]>, wrap?: (target: string) => string) {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-2469-")));
    const target = join(root, "target");
    try {
      for (const [path, text] of files) {
        mkdirSync(dirname(join(target, path)), { recursive: true });
        writeFileSync(join(target, path), `${text}\n`);
      }
      let jscpdBin: string | undefined;
      if (wrap) {
        jscpdBin = join(root, "jscpd-wrapper.sh");
        writeFileSync(jscpdBin, wrap(target));
        chmodSync(jscpdBin, 0o755);
      }
      const report = runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => files.length, ...(jscpdBin ? { jscpdBin } : {}) });
      const findings = jscpdToFindings(report, cloneSourceIn(target));
      return {
        report,
        clones: findings.filter((finding) => finding.title.startsWith("Duplicated code")).map((finding) => finding.evidence),
        cred: findings.find((finding) => finding.id === "M4-CRED-00"),
      };
    } finally {
      if (existsSync(join(target, "private"))) chmodSync(join(target, "private"), 0o755);
      rmSync(root, { recursive: true, force: true });
    }
  }

  it("prints the values when the listing completes and no credential-named file holds them (the control)", () => {
    const { report, clones, cred } = scan([...PAIR, ["lib/listing-ok.ts", "export const other = 2;"]]);
    expect(report.credentialFilesInTarget).toEqual([]);
    expect(report.credentialFilesUnlisted).toBeUndefined();
    expect(clones.length).toBe(1);
    expect(clones[0]).toContain(`${VALUE}0`);
    expect(cred).toBeUndefined();
  });

  it("hides every value, and says so in M4-CRED-00, when the name rule throws in the listing", () => {
    const { report, clones, cred } = scan([...PAIR, ["lib/listing-throws.ts", "export const other = 2;"]]);
    expect(clones.length).toBe(1);
    expect(clones[0]).not.toContain(VALUE);
    expect(report.credentialFilesInTarget).toBeUndefined();
    expect(report.credentialFilesUnlisted).toBe(true);
    expect(clones[0]).toContain("[REDACTED]");
    expect(cred?.evidence).toContain(SAID);
    // No credential-named file is read on this path, so the row does not describe what such files are read for.
    expect(cred?.evidence).not.toContain("What the previews do check");
    expect(cred?.impact).toContain("show no strings, numbers or comments");
  });

  // A listed credential-named file that realpath throws for is kept: its read fails, so every clone is hidden. Dropped, as it
  // was, the values it holds went unchecked. It is skipped by jscpd for its size, so only the listing names it.
  it("keeps a listed credential-named file that realpath throws for, so its failed read hides every clone", () => {
    const skippedFile = `${keys}\n${Array.from({ length: 1200 }, (_, i) => `export const z${i} = ${i};`).join("\n")}`;
    const { report, clones } = scan([...PAIR, ["config/realpath-throws/secrets.ts", skippedFile]]);
    expect(clones.length).toBe(1);
    expect(clones[0]).not.toContain(VALUE);
    expect(report.credentialFilesInTarget).toEqual(["config/realpath-throws/secrets.ts"]);
    // The control: the same file under a path realpath resolves is read, and its values hide the clone the same way.
    const control = scan([...PAIR, ["config/secrets.ts", skippedFile]]);
    expect(control.report.credentialFilesInTarget).toEqual(["config/secrets.ts"]);
    expect(control.clones[0]).not.toContain(VALUE);
  });

  // A real failure, no mock: the listing's walk meets a folder this process may not read, made so after jscpd's run. Root
  // reads any folder.
  it.skipIf(process.getuid?.() === 0)("hides every value, and says so, when a folder becomes unreadable after jscpd's run", () => {
    const wrap = (target: string): string => `#!/bin/sh\n"${JSCPD}" "$@"\nstatus=$?\nchmod 000 "${join(target, "private")}"\nexit $status\n`;
    const { report, clones, cred } = scan([...PAIR, ["private/x/note.ts", "export const n = 1;"]], wrap);
    expect(clones.length).toBe(1);
    expect(clones[0]).not.toContain(VALUE);
    expect(report.credentialFilesUnlisted).toBe(true);
    expect(cred?.evidence).toContain(SAID);
  });
});

// GitLab #2547: the heavy quality-scan and quick-scan CLI tests swap a made-up script in for jscpd through
// writeFakeJscpdPreload, so they can make the duplication pass fail on purpose. When !437 changed how runJscpd starts
// jscpd, their copies of that preload stopped matching, the real jscpd ran in their place, and only the nightly heavy
// run noticed (nine tests). This light row runs runJscpd under the same preload and requires the made-up script to have
// run, with runJscpd's own arguments and folder, so a change to the launch fails here first.
describe("the fake-jscpd preload the CLI tests use (GitLab #2547)", () => {
  it("replaces the jscpd child runJscpd starts and hands it runJscpd's own arguments and folder", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-fake-jscpd-")));
    dirs.push(root);
    const target = join(root, "target");
    mkdirSync(target);
    writeFileSync(join(target, "a.ts"), "export const a = 1;\n");
    writeFileSync(join(target, "b.ts"), "export const b = 2;\n");
    const marker = join(root, "fake-ran.json");
    const fake = join(root, "fake-jscpd.cjs");
    writeFileSync(fake, `require("node:fs").writeFileSync(${JSON.stringify(marker)}, JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd() }));\n`);
    const preload = join(root, "native-jscpd.cjs");
    writeFakeJscpdPreload(preload, fake);
    const duplication = pathToFileURL(join(dirname(fileURLToPath(import.meta.url)), "duplication.ts")).href;
    const script = `const { runJscpd } = await import(${JSON.stringify(duplication)});
runJscpd(${JSON.stringify(target)}, { timeoutMs: 20_000, sourceFileCount: () => 0 });`;
    const child = spawnSync(process.execPath, ["--require", preload, "--import", "tsx", "--input-type=module", "-e", script],
      { cwd: join(dirname(fileURLToPath(import.meta.url)), "..", ".."), encoding: "utf8", timeout: 25_000 });
    expect(child.status, child.stderr).toBe(0);
    expect(existsSync(marker), "the made-up jscpd did not run: the preload no longer matches runJscpd's launch").toBe(true);
    const seen = JSON.parse(readFileSync(marker, "utf8")) as { argv: string[]; cwd: string };
    expect(seen.cwd).toBe(target);
    expect(seen.argv.slice(0, 2)).toEqual([".", "--config"]);
    expect(seen.argv).toContain("--output");
  });

  // The test-deps tracer that main's full light run installs puts `--import=<tracer>` ahead of every Node child's
  // arguments, so the wrapper is not always the first one. Merge-request pipelines run untraced, so only a direct row
  // can hold this before main does.
  const WRAPPER = "/x/src/scan/jscpd-primed.mjs";
  it.each([
    { name: "a Node option ahead of the wrapper", args: ["--import=data:text/javascript,", WRAPPER, "one", "two"], swapped: true },
    { name: "two Node options ahead of the wrapper", args: ["--no-warnings", "--import=data:text/javascript,", WRAPPER, "one"], swapped: true },
    { name: "the wrapper first", args: [WRAPPER, "one"], swapped: true },
    { name: "the wrapper's path after an argument that is not a Node option", args: ["--require", "NOOP", WRAPPER], swapped: false },
  ])("with $name the preload swaps the wrapper only when nothing but Node options precede it", ({ args, swapped }) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-fake-jscpd-")));
    dirs.push(root);
    const marker = join(root, "fake-ran.json");
    const fake = join(root, "fake-jscpd.cjs");
    writeFileSync(fake, `require("node:fs").writeFileSync(${JSON.stringify(marker)}, JSON.stringify(process.argv.slice(2)));\n`);
    const preload = join(root, "native-jscpd.cjs");
    writeFakeJscpdPreload(preload, fake);
    const noop = join(root, "noop.cjs");
    writeFileSync(noop, "");
    const called = args.map((a) => (a === "NOOP" ? noop : a));
    // An unswapped call runs the made-up path /x/... and fails, which is the point: only a swap makes it run the fake.
    const script = `try { require("node:child_process").execFileSync(process.execPath, ${JSON.stringify(called)}, { stdio: "ignore" }); } catch {}`;
    const child = spawnSync(process.execPath, ["--require", preload, "-e", script], { encoding: "utf8", timeout: 25_000 });
    expect(child.status, child.stderr).toBe(0);
    expect(existsSync(marker)).toBe(swapped);
    if (swapped) expect(JSON.parse(readFileSync(marker, "utf8"))).toEqual(args.slice(args.indexOf(WRAPPER) + 1));
  });
});

