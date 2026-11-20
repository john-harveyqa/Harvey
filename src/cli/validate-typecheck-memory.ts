// GitLab #2053, #2061 — fails when any typecheck part's own memory figure passes the recorded ceiling,
// or when a part has no figure.
//
//   pnpm validate:typecheck-memory   # reads .harvey-verify/typecheck-diagnostics/<part>.txt, written by `pnpm typecheck:measured`
//
// The parts are discovered from the tsconfig.part-<name>.json files in --root (the repository root).
// Exit 0 when every part is within the ceiling, 1 over it or when a figure is absent, 2 when an input is unreadable.
import "./sync-stdio.js";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readNamesSafe } from "../fs-walk.js";
import { arg, assertKnownFlags } from "./args.js";
import { describeTypecheckMemory, discoverTypecheckParts, judgeTypecheckMemory, type TypecheckMemoryBaseline } from "../typecheck-memory.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

assertKnownFlags(["--diagnostics", "--baseline", "--parts-script", "--root"]);

const root = resolve(arg("--root") ?? REPO_ROOT);
const diagnosticsDir = resolve(arg("--diagnostics") ?? resolve(REPO_ROOT, ".harvey-verify", "typecheck-diagnostics"));
const baselinePath = resolve(arg("--baseline") ?? resolve(REPO_ROOT, "typecheck-memory.baseline.json"));
const partsScriptPath = resolve(arg("--parts-script") ?? resolve(REPO_ROOT, "tools", "typecheck-parts.sh"));

let baseline: TypecheckMemoryBaseline;
let partsScript: string;
let parts: string[];
try {
  baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as TypecheckMemoryBaseline;
  partsScript = readFileSync(partsScriptPath, "utf8");
  parts = discoverTypecheckParts(root);
} catch (error) {
  console.error(`typecheck-memory: cannot read ${baselinePath}, ${partsScriptPath} or the part configs in ${root}: ${(error as Error).message}`);
  process.exit(2);
}

const diagnostics: Record<string, string | null> = {};
try {
  const saved = existsSync(diagnosticsDir) ? readNamesSafe(diagnosticsDir).filter((name) => name.endsWith(".txt")) : [];
  for (const part of parts) diagnostics[part] = null;
  for (const name of saved) diagnostics[name.slice(0, -".txt".length)] = readFileSync(join(diagnosticsDir, name), "utf8");
} catch (error) {
  console.error(`typecheck-memory: cannot read ${diagnosticsDir}: ${(error as Error).message}`);
  process.exit(2);
}

const verdict = judgeTypecheckMemory({ parts, diagnostics, partsScript, baseline });
const summary = describeTypecheckMemory(verdict, baseline);
if (verdict.ok) {
  console.log(summary);
  process.exit(0);
}
console.error(summary);
for (const message of verdict.messages) console.error(`typecheck-memory: ${message}`);
process.exit(1);
