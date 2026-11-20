// GitLab #2053 — fails when the typecheck's own memory figure passes the recorded ceiling.
//
//   pnpm validate:typecheck-memory   # reads .harvey-verify/typecheck-diagnostics.txt, written by `pnpm typecheck:measured`
//
// Exit 0 within the ceiling, 1 over it or when the figure is absent, 2 when an input is unreadable.
import "./sync-stdio.js";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { arg, assertKnownFlags } from "./args.js";
import { judgeTypecheckMemory, parseMemoryUsedKilobytes, type TypecheckMemoryBaseline } from "../typecheck-memory.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

assertKnownFlags(["--diagnostics", "--baseline", "--package"]);

const diagnosticsPath = resolve(arg("--diagnostics") ?? resolve(REPO_ROOT, ".harvey-verify", "typecheck-diagnostics.txt"));
const baselinePath = resolve(arg("--baseline") ?? resolve(REPO_ROOT, "typecheck-memory.baseline.json"));
const packagePath = resolve(arg("--package") ?? resolve(REPO_ROOT, "package.json"));

let baseline: TypecheckMemoryBaseline;
let typecheckScript: string | undefined;
try {
  baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as TypecheckMemoryBaseline;
  typecheckScript = (JSON.parse(readFileSync(packagePath, "utf8")) as { scripts?: Record<string, string> }).scripts?.typecheck;
} catch (error) {
  console.error(`typecheck-memory: cannot read ${baselinePath} or ${packagePath}: ${(error as Error).message}`);
  process.exit(2);
}

let diagnostics: string | null = null;
try {
  if (existsSync(diagnosticsPath)) diagnostics = readFileSync(diagnosticsPath, "utf8");
} catch (error) {
  console.error(`typecheck-memory: cannot read ${diagnosticsPath}: ${(error as Error).message}`);
  process.exit(2);
}
const verdict = judgeTypecheckMemory({ diagnostics, typecheckScript, baseline });

if (verdict.ok) {
  console.log(`typecheck-memory: ${parseMemoryUsedKilobytes(diagnostics ?? "")}K used, ceiling ${baseline.ceilingKilobytes}K (GitLab #2053).`);
  process.exit(0);
}
for (const message of verdict.messages) console.error(`typecheck-memory: ${message}`);
process.exit(1);
