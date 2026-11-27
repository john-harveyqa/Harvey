import "./sync-stdio.js";
import { spawn } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";
import { EXTERNAL_CORPUS } from "../scan/external-corpus.js";
import {
  aggregateM8TargetResults,
  buildM8CorpusPlan,
  canonicalM8Marker,
  m8PhasesFromOutput,
  parseM8TargetResult,
  type M8TargetResult,
} from "../scan/m8-corpus-artifacts.js";
import { M8_CORPUS_CONFIGS } from "../scan/m8-corpus.js";
import { readRecursiveSafe } from "../fs-walk.js";
import { createBoundedLineRedactor, createLineRedactionScope, redactSecrets } from "../secret-redact.js";

try {
  const flags = ["--github-output", "--target", "--out", "--artifacts"];
  const redactedArgv = process.argv.slice(2).map((value) => redactSecrets(value));
  assertKnownFlags(flags, redactedArgv, { positionals: 1 });

  const mode = positionalArgs(flags, process.argv.slice(2))[0];
  const plan = buildM8CorpusPlan(EXTERNAL_CORPUS, M8_CORPUS_CONFIGS);

  function required(flag: string): string {
    const value = arg(flag);
    if (!value) {
      console.error(redactSecrets(`${mode ?? "corpus-m8"}: ${flag} is required`));
      process.exit(2);
    }
    return resolve(value);
  }

  function failureExcerpt(output: string): string {
    const safe = redactSecrets(output).trim();
    const lines = safe.split("\n");
    // Preparation reports combine manager identity and multiline child causes. Bound these
    // independently to retain the selected manager and first cause alongside the final error marker.
    const stages = [...new Set(lines.filter((line) => /tool-install|tool installation failed/i.test(line)).map((line) => line.slice(0, 600)))];
    const causes = [...new Set(lines.filter((line) => /\bERR_[A-Z0-9_]+|\berror\s*:/i.test(line)).map((line) => line.slice(0, 400)))];
    const retained = [...new Set([...stages.slice(0, 1), ...stages.slice(-1), ...causes.slice(0, 2), ...causes.slice(-2)])];
    const tail = safe.slice(-1000);
    return [...retained.filter((line) => !tail.includes(line)), tail].join("\n");
  }

  const MAX_FORWARDED_LINE_CHARS = 64 * 1024;
  const MAX_MARKER_LINE_CHARS = 512;
  const MAX_CAPTURED_TAIL_CHARS = 32 * 1024;

  interface DiagnosticCapture {
    tail: string;
    noteworthy: string[];
  }

  function captureDiagnostic(capture: DiagnosticCapture, redacted: string): void {
    capture.tail = `${capture.tail}${redacted}`.slice(-MAX_CAPTURED_TAIL_CHARS);
    if (!/tool-install|tool installation failed|\bERR_[A-Z0-9_]+|\berror\s*:/i.test(redacted)) return;
    const bounded = redacted.slice(0, 1000);
    if (!capture.noteworthy.includes(bounded)) capture.noteworthy = [...capture.noteworthy.slice(-7), bounded];
  }

  function capturedDiagnostic(capture: DiagnosticCapture): string {
    return `${capture.noteworthy.join("\n")}\n${capture.tail}`;
  }

  if (mode === "plan") {
    const githubOutput = required("--github-output");
    appendFileSync(githubOutput, `matrix=${JSON.stringify({ target: plan.configured })}\n`);
    appendFileSync(githubOutput, `configured-count=${plan.configured.length}\n`);
    appendFileSync(githubOutput, `unconfigured-count=${plan.unconfigured.length}\n`);
    console.error(`M8 PLAN: ${plan.configured.length} mutation target(s), ${plan.unconfigured.length} target(s) with counted non-mutation reasons`);
    process.exit(0);
  }

  if (mode === "target") {
    const target = arg("--target");
    const out = required("--out");
    if (!target || !plan.configured.includes(target)) {
      console.error(`target: --target must name one configured M8 target (${plan.configured.join(", ")})`);
      process.exit(2);
    }
    mkdirSync(dirname(out), { recursive: true });
    const scorecardPath = join(dirname(out), `scorecard-${target}.json`);
    const started = performance.now();
    const run = spawn(
      "pnpm",
      ["corpus-drift", "--target", target, "--install", "--m8", "--json", scorecardPath],
      { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] },
    );
    let timingOutput = "";
    const streamCapture: Record<"stdout" | "stderr", DiagnosticCapture> = {
      stdout: { tail: "", noteworthy: [] },
      stderr: { tail: "", noteworthy: [] },
    };
    const markerTail = { stdout: "", stderr: "" };
    const mutationMarker = "src/cli/mutation-scan.ts";
    let mutationCliStartedMs: number | undefined;
    // Review 353-S1-2: both streams go to one CI log, so their redactors share what they hid and whether they withheld.
    const redaction = createLineRedactionScope();
    // Review 353-R1-3: the timing markers are rebuilt from each raw line (canonicalM8Marker), not taken from the redacted
    // output, which stops once the forwarder withholds. A marker is short, so a line is kept to MAX_MARKER_LINE_CHARS.
    const rawLine = { stdout: "", stderr: "" };
    const takeMarker = (line: string): void => {
      const marker = canonicalM8Marker(line, target);
      if (marker !== undefined) timingOutput = `${timingOutput}${marker}\n`.slice(-8 * 1024);
    };
    for (const [name, stream] of [["stdout", run.stdout], ["stderr", run.stderr]] as const) {
      // Complete lines are held until they can be scrubbed as one unit, so a credential split across
      // arbitrary pipe chunks never reaches CI output. Lines over the fixed cap are replaced with a
      // progress marker and discarded through their newline; final partial lines are scrubbed at EOF.
      const forwarder = createBoundedLineRedactor({
        maxLineChars: MAX_FORWARDED_LINE_CHARS,
        scope: redaction,
        write: (redacted) => process.stderr.write(redacted),
        onRedacted: (redacted) => captureDiagnostic(streamCapture[name], redacted),
      });
      stream.setEncoding("utf8");
      stream.on("data", (chunk: string) => {
        const markerProbe = markerTail[name] + chunk;
        if (mutationCliStartedMs === undefined && markerProbe.includes(mutationMarker)) {
          mutationCliStartedMs = performance.now() - started;
        }
        markerTail[name] = markerProbe.slice(-(mutationMarker.length - 1));
        const lines = (rawLine[name] + chunk).split("\n");
        rawLine[name] = lines.pop()!.slice(0, MAX_MARKER_LINE_CHARS + 1);
        for (const line of lines) if (line.length <= MAX_MARKER_LINE_CHARS) takeMarker(line);
        forwarder.write(chunk);
      });
      stream.once("end", () => {
        if (rawLine[name].length <= MAX_MARKER_LINE_CHARS) takeMarker(rawLine[name]);
        forwarder.end();
      });
    }
    const { exitCode, signal, error: runError } = await new Promise<{ exitCode: number; signal: string | null; error?: string }>((done) => {
      let error: string | undefined;
      run.once("error", (err) => { error = err.message; });
      run.once("close", (code, closeSignal) => done({ exitCode: code ?? 1, signal: closeSignal, ...(error ? { error } : {}) }));
    });
    const durationMs = performance.now() - started;
    let scorecard: M8TargetResult["scorecard"] = null;
    let phases: M8TargetResult["phases"] = null;
    let parseError: string | undefined;
    try {
      scorecard = JSON.parse(readFileSync(scorecardPath, "utf8")) as NonNullable<M8TargetResult["scorecard"]>;
      if (mutationCliStartedMs === undefined) throw new Error("mutation CLI start marker was not emitted");
      phases = m8PhasesFromOutput(timingOutput, target, durationMs, mutationCliStartedMs);
    } catch (error) {
      parseError = `scorecard unavailable or corrupt: ${(error as Error).message}`;
    }
    const status = exitCode === 0 && !parseError ? "passed" : "failed";
    // The child can fail before scorecard creation. Its captured diagnostic is the only durable
    // cause available to the uploaded target result; bound and scrub it before serialization.
    const childEvidence = status === "failed"
      ? (["stdout", "stderr"] as const).map((name) => capturedDiagnostic(streamCapture[name]).trim()
        ? `child ${name} (redacted excerpt): ${failureExcerpt(capturedDiagnostic(streamCapture[name]))}`
        : undefined).filter(Boolean).join("; ")
      : undefined;
    // Review 353-R1-3: a withheld CI log is recorded, so a failure is not read as the child's silence.
    const logWithheld = redaction.withheld()?.trim();
    const withheldCause = logWithheld === undefined ? undefined : `the CI log forwarder withheld the rest of the child's output: ${logWithheld}`;
    const result: M8TargetResult = {
      schemaVersion: 1,
      target,
      status,
      exitCode,
      durationMs,
      phases,
      scorecard,
      ...(status === "failed" ? { error: redactSecrets([parseError, runError, signal ? `terminated by ${signal}` : undefined, `child exited ${exitCode}`, withheldCause, childEvidence].filter(Boolean).join("; ")) } : {}),
      ...(logWithheld === undefined ? {} : { logWithheld }),
    };
    writeFileSync(out, `${JSON.stringify(result, null, 2)}\n`);
    console.error(`M8 TARGET ${status.toUpperCase()}: ${target} in ${(durationMs / 1000).toFixed(1)}s — verdict deferred to aggregate`);
    process.exit(0);
  }

  if (mode === "aggregate") {
    const artifactsDir = required("--artifacts");
    const out = required("--out");
    const paths = readRecursiveSafe(artifactsDir)
      .filter((path) => basename(path) === "result.json")
      .map((path) => join(artifactsDir, path))
      .sort();
    let results: M8TargetResult[];
    try {
      results = paths.map((path) => {
        const result = parseM8TargetResult(readFileSync(path, "utf8"), basename(resolve(path, "..")));
        return {
          ...result,
          ...(result.error === undefined ? {} : { error: redactSecrets(result.error) }),
          ...(result.logWithheld === undefined ? {} : { logWithheld: redactSecrets(result.logWithheld) }),
        };
      });
    } catch (error) {
      const detail = redactSecrets(error instanceof Error ? error.message : String(error));
      console.error(`M8 AGGREGATE INPUT INVALID: ${detail}`);
      process.exit(1);
    }
    const report = aggregateM8TargetResults(plan, results);
    writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
    for (const target of report.targets) {
      const phases = target.phases
        ? Object.entries(target.phases).map(([phase, ms]) => `${phase} ${(ms / 1000).toFixed(1)}s`).join(", ")
        : "phase timings unavailable because the target failed before writing a scorecard";
      console.error(`  ${target.status === "passed" ? "✓" : "✗"} ${target.target}: ${phases}`);
      if (target.logWithheld !== undefined) console.error(`    ${target.target}: CI log withheld part-way: ${target.logWithheld}`);
    }
    for (const target of report.unconfiguredTargets) console.error(`  ↷ ${target.target}: COUNTED NOT MUTATION-SCORED — ${target.reason}`);
    console.error(`M8 CRITICAL PATH: ${report.criticalPath.target} ${(report.criticalPath.durationMs / 1000).toFixed(1)}s`);
    console.error(`M8 AGGREGATE RUNNER COST: ${(report.aggregateRunnerCostMs / 1000).toFixed(1)} runner-seconds`);
    console.error(`M8 AGGREGATE: ${report.passed}/${report.targets.length} configured target(s) passed; ${report.unconfiguredTargets.length} counted non-mutation reason(s)`);
    process.exit(report.ok ? 0 : 1);
  }

  console.error("usage: tools/harvey-tsx src/cli/corpus-m8.ts <plan|target|aggregate> [options]");
  process.exit(2);
} catch (error) {
  const detail = redactSecrets(error instanceof Error ? error.message : String(error));
  console.error(`M8 CORPUS FAILED: ${detail}`);
  process.exit(1);
}
