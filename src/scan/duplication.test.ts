import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { matchesGlob } from "../quality-scan.js";
import { productSourceInventory, sourceExclusionGlob } from "../source-inventory.js";
import { isJscpdRuleFile, jscpdFailureReason, literalIgnoreGlobs, runJscpd } from "./duplication.js";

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
    expect(result?.duplicates).toEqual([{ format: "typescript", lines: 12, tokens: 80, fragment: "planted clone", firstFile: { name: "0.ts", start: 1, end: 12 }, secondFile: { name: "1.ts", start: 1, end: 12 } }]);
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
    expect(result).toEqual({ statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 0 } }, duplicates: [] });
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
