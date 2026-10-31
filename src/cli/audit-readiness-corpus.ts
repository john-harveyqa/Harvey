import "./sync-stdio.js";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  createAuditReadinessCorpusPreparationV1, measureAuditReadinessCorpusV1, parseAuditReadinessCorpusManifestV1,
  parseAuditReadinessCorpusResultV1, retainCorpusBytesV1, validateAuditReadinessCorpusAttemptV1,
} from "../audit-readiness-corpus.js";

const USAGE = `usage: tools/harvey-tsx src/cli/audit-readiness-corpus.ts <mode> [flags] --out NEW_FILE
  prepare
  freeze --input FILE --input-sha256 SHA256
  collect --manifest FILE --manifest-sha256 SHA256 --capture FILE --capture-sha256 SHA256
          [--source-after FILE] [--descriptor FILE] [--execution FILE] [--carrier FILE] [--evidence FILE]
  measure --manifest FILE --manifest-sha256 SHA256 --observations FILE --observations-sha256 SHA256
  validate --result FILE --manifest-sha256 SHA256 --observations-sha256 SHA256
Offline import only: no target acquisition, install, execution, or authorization. Outputs must not exist.`;
const MODES: Record<string, { required: string[]; optional?: string[] }> = {
  prepare: { required: [] },
  freeze: { required: ["input", "input-sha256"] },
  collect: { required: ["manifest", "manifest-sha256", "capture", "capture-sha256"], optional: ["source-after", "descriptor", "execution", "carrier", "evidence"] },
  measure: { required: ["manifest", "manifest-sha256", "observations", "observations-sha256"] },
  validate: { required: ["result", "manifest-sha256", "observations-sha256"] },
};
function digest(value: Buffer): string { return createHash("sha256").update(value).digest("hex"); }
function read(path: string): string {
  const value = readFileSync(path);
  const decoded = value.toString("utf8");
  if (!Buffer.from(decoded).equals(value)) throw new Error("Input is not exact UTF-8.");
  return decoded;
}
function pinned(path: string, expected: string): string {
  const value = read(path);
  if (!/^[a-f0-9]{64}$/.test(expected) || digest(Buffer.from(value)) !== expected) throw new Error("Input bytes differ from the independently retained digest.");
  return value;
}
function main(): void {
  const [mode, ...args] = process.argv.slice(2);
  const rule = mode === undefined ? undefined : MODES[mode];
  if (!rule) throw new Error(USAGE);
  const flags = new Map<string, string>();
  const allowed = [...rule.required, ...(rule.optional ?? []), "out"];
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index], value = args[index + 1];
    const key = flag?.slice(2);
    if (!flag?.startsWith("--") || !key || !allowed.includes(key) || flags.has(key) || !value || value.startsWith("--")) throw new Error(USAGE);
    flags.set(key, value);
  }
  if ([...rule.required, "out"].some((name) => !flags.has(name))) throw new Error(USAGE);
  const get = (name: string): string => {
    const value = flags.get(name);
    if (!value) throw new Error(`Missing --${name}.`);
    return value;
  };
  let result: unknown;
  if (mode === "prepare") result = createAuditReadinessCorpusPreparationV1();
  else if (mode === "freeze") {
    result = parseAuditReadinessCorpusManifestV1(read(get("input")), get("input-sha256"));
    if ((result as { state: string }).state !== "frozen") throw new Error("Unprepared constraints cannot be frozen.");
  } else if (mode === "collect") {
    const manifest = parseAuditReadinessCorpusManifestV1(read(get("manifest")), get("manifest-sha256"));
    const capture: unknown = JSON.parse(pinned(get("capture"), get("capture-sha256")));
    if (!capture || typeof capture !== "object" || Array.isArray(capture)) throw new Error("Capture must be a retained observer record.");
    const candidate = { ...capture } as Record<string, unknown>;
    const slots = [["sourceAfter", "source-after"], ["descriptor", "descriptor"], ["execution", "execution"], ["carrier", "carrier"]] as const;
    const expectedCapture = ["slug", "state", "tool", "interval", "producer", ...(candidate.state === "delivered" ? [] : ["reasonCode", "reason", "provenance", "falsifier"])];
    if (Object.keys(candidate).length !== expectedCapture.length || expectedCapture.some((key) => !Object.hasOwn(candidate, key))) throw new Error("Capture fields do not match the observer contract.");
    if (candidate.state === "delivered") {
      if (flags.has("evidence")) throw new Error("Delivered capture must use the complete paired artifacts and carrier.");
      for (const [key, flag] of slots) candidate[key] = retainCorpusBytesV1(readFileSync(get(flag)));
    } else {
      candidate.evidence = retainCorpusBytesV1(readFileSync(get("evidence")));
      candidate.retained = Object.fromEntries(slots.map(([key, flag]) => [key, flags.has(flag) ? retainCorpusBytesV1(readFileSync(get(flag))) : null]));
    }
    result = validateAuditReadinessCorpusAttemptV1(manifest, candidate);
  } else if (mode === "measure") result = measureAuditReadinessCorpusV1({
    manifestJson: read(get("manifest")), manifestSha256: get("manifest-sha256"),
    observationsJson: read(get("observations")), observationsSha256: get("observations-sha256"),
  });
  else result = parseAuditReadinessCorpusResultV1(read(get("result")), { manifestSha256: get("manifest-sha256"), observationsSha256: get("observations-sha256") });
  const output = Buffer.from(`${JSON.stringify(result, null, 2)}\n`);
  writeFileSync(get("out"), output, { flag: "wx" });
  if (!readFileSync(get("out")).equals(output)) throw new Error("Requested corpus output failed exact byte readback.");
  console.log(JSON.stringify({ mode, output: get("out"), sha256: digest(output), bytes: output.length }));
}
try { main(); }
catch (error) { console.error(error instanceof Error ? error.message : "Readiness corpus import failed."); process.exitCode = 1; }
