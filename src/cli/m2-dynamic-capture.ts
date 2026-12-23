// The recording the M2 / dynamic effectiveness score replays (GitLab #1118): assemble it from a live
// run's pass files, re-derive the committed replay, or check that the replay is current.
//
//   1. Record (needs Docker and the Supabase CLI; boots a copy of targets/vuln-seam-app and probes it). W is a new empty
//      directory outside every repository: run in place, the app install is refused and nothing is recorded
//      (M2_DYNAMIC_RECORD_COMMAND, src/effectiveness-m2-dynamic.ts, says why).
//        cp -R targets/vuln-seam-app "$W/vuln-seam-app" && mkdir "$W/capture" && \
//          HARVEY_M2_HTTP_CAPTURE="$W/capture" tools/harvey-tsx src/cli/dynamic-validate.ts "$W/vuln-seam-app" --execute --out "$W/out"
//      Each recorded pentest pass writes $W/capture/<pass>.json (src/pentest/http-capture.ts).
//   2. tools/harvey-tsx src/cli/m2-dynamic-capture.ts --mode assemble --from "$W/capture" [--recorded-on YYYY-MM-DD]
//      Writes the committed recording and its replay, and prints the score.
//   3. tools/harvey-tsx src/cli/m2-dynamic-capture.ts --mode replay
//      After a probe change: re-derives the replay from the committed recording.
//   4. tools/harvey-tsx src/cli/m2-dynamic-capture.ts --mode check
//      Changes nothing; fails when the committed replay is not what the probes make of the recording.
//
// Exit code: 0 the recording scores with no problem; 1 a pass file is missing, the replay differs
// (check), or the scored row carries a problem (a dark positive, a noisy twin, a stale recording);
// 2 bad arguments.

import "./sync-stdio.js";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { arg, assertKnownFlags } from "./args.js";
import { M2_DYNAMIC_CAPTURE, M2_DYNAMIC_RECORD_COMMAND, M2_DYNAMIC_REPLAY, M2_DYNAMIC_TARGET, m2ProducerRegistrations, m2TargetDigests, scoreM2Dynamic, type M2DynamicCapture } from "../effectiveness-m2-dynamic.js";
import { effectivenessProducerBindings } from "../effectiveness-registry.js";
import { CAPTURE_PASSES, HTTP_CAPTURE_SCHEMA, recordingProblems, type CapturedPass } from "../pentest/http-capture.js";
import { replayM2Capture, serializeM2Replay } from "../pentest/m2-dynamic-replay.js";
import { formatMetrics } from "../scan/detection-metrics.js";

assertKnownFlags(["--mode", "--from", "--recorded-on"]);
const command = arg("--mode");
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const capturePath = join(root, M2_DYNAMIC_CAPTURE);
const replayPath = join(root, M2_DYNAMIC_REPLAY);

function usage(): never {
  console.error("usage: m2-dynamic-capture --mode assemble --from <directory of pass files> [--recorded-on YYYY-MM-DD] | --mode replay | --mode check");
  process.exit(2);
}

async function report(captureText: Buffer, write: boolean): Promise<number> {
  const replay = await replayM2Capture(captureText, root);
  const serialized = serializeM2Replay(replay);
  let drift = false;
  if (write) writeFileSync(replayPath, serialized);
  else drift = !existsSync(replayPath) || readFileSync(replayPath, "utf8") !== serialized;
  const captureSha256 = createHash("sha256").update(captureText).digest("hex");
  const scored = scoreM2Dynamic({
    capture: JSON.parse(captureText.toString("utf8")) as M2DynamicCapture,
    captureSha256,
    replay,
    producers: m2ProducerRegistrations(effectivenessProducerBindings(root)),
    targetDigests: m2TargetDigests(),
    controlMap: JSON.parse(readFileSync(join(root, M2_DYNAMIC_TARGET, "harvey-controls.json"), "utf8")) as Record<string, string>,
    inputs: [{ path: M2_DYNAMIC_CAPTURE, sha256: captureSha256 }],
    cadence: "this command",
  });
  console.log(`${scored.id}\n  ${formatMetrics(scored.confusion)}`);
  for (const r of scored.rows) console.log(`  ${r.pass ? "ok  " : "FAIL"} ${r.kind.padEnd(8)} ${r.id} — ${r.detail}`);
  for (const p of scored.problems) console.log(`  PROBLEM: ${p}`);
  if (drift) console.log(`  PROBLEM: ${M2_DYNAMIC_REPLAY} is not what the probes make of the recording at this revision; run this command with --mode replay`);
  return scored.problems.length > 0 || drift ? 1 : 0;
}

async function main(): Promise<number> {
  if (command === "assemble") {
    const from = arg("--from");
    if (!from) usage();
    const recordedOn = arg("--recorded-on") ?? new Date().toISOString().slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(recordedOn)) usage();
    const passes: CapturedPass[] = [];
    for (const pass of CAPTURE_PASSES) {
      const file = join(resolve(from), `${pass}.json`);
      if (!existsSync(file)) {
        console.error(`no ${pass}.json in the directory given: the live run did not record that pass (${M2_DYNAMIC_RECORD_COMMAND})`);
        return 1;
      }
      const parsed = JSON.parse(readFileSync(file, "utf8")) as CapturedPass;
      if (parsed.schema !== HTTP_CAPTURE_SCHEMA || parsed.pass !== pass) {
        console.error(`${pass}.json is not a schema ${HTTP_CAPTURE_SCHEMA} recording of the ${pass} pass`);
        return 1;
      }
      // The same check the recorder makes: a pass file is also something a person can put in the directory, and
      // what is written below is committed to a public repository.
      const problems = recordingProblems(parsed, { responses: true });
      if (problems.length) {
        console.error(`${pass}.json is not assembled, and nothing was written: ${problems.join("; ")}`);
        return 1;
      }
      passes.push(parsed);
    }
    const capture: M2DynamicCapture = {
      schema: 1,
      target: M2_DYNAMIC_TARGET,
      recordedAt: recordedOn,
      recordedBy: `a live \`dynamic-validate --execute\` run over a copy of ${M2_DYNAMIC_TARGET} with HARVEY_M2_HTTP_CAPTURE set`,
      targetDigests: m2TargetDigests(),
      passes,
    };
    mkdirSync(dirname(capturePath), { recursive: true });
    const text = Buffer.from(`${JSON.stringify(capture, null, 2)}\n`);
    writeFileSync(capturePath, text);
    return report(text, true);
  }
  if (command === "replay" || command === "check") {
    if (!existsSync(capturePath)) {
      console.error(`${M2_DYNAMIC_CAPTURE} does not exist: record a run and assemble it first`);
      return 1;
    }
    return report(readFileSync(capturePath), command === "replay");
  }
  return usage();
}

main().then((code) => process.exit(code), (e: unknown) => {
  console.error(e instanceof Error ? e.message : String(e));
  process.exit(1);
});
