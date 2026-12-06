// M6 (simplification / reuse) runner — assembles a review packet for a target directory.
//
//   pnpm simplify-scan <target-dir> [--out packet.md] [--hotspots <m3-hotspot-file>]
//
// --hotspots takes the newline-ranked file list M3 emits (`hotspot-scan.ts --hotspots-out`, the
// same file M8's mutation-scan consumes): the packet then leads with the hottest files so the
// reviewer starts on the prime refactoring candidates (#442).
//
// Prints the packet (brief + source) to stdout. It does NOT invoke a model: M6's verdict is a paid
// human-reviewed judgment (docs/design/m6-simplification-eval.md §5), and `pnpm verify` must stay
// deterministic and offline. Feed the packet to a reviewer, then triage the writeup by hand.

import "./sync-stdio.js";
import { closeSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { isPermissionError, readEntriesSafe } from "../fs-walk.js";
import { fileURLToPath } from "node:url";
import { readUnlessUnreadable } from "../scan/unreadable-read.js";
import { buildPacket, renderPacket, scopePacketFiles } from "../simplify-scan.js";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const briefPath = join(repoRoot, "briefs", "quality-extras.txt");

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "coverage"]);

// GitLab #2571: a folder the process may not list is recorded (relative to the target, trailing `/`) and read as empty,
// so one of them does not end the run with an uncaught EACCES; the packet names each as not reviewed. The target itself
// still throws.
const unreadable = new Set<string>();
let targetRoot = "";
function listFolder(dir: string): ReturnType<typeof readEntriesSafe>["entries"] {
  try {
    return readEntriesSafe(dir).entries;
  } catch (error) {
    const named = relative(targetRoot, dir).split(sep).join("/");
    if (named === "" || named === ".." || named.startsWith("../") || !isPermissionError(error)) throw error;
    unreadable.add(`${named}/`);
    return [];
  }
}

// GitLab #2597: the same for a file the process may not read. It is probed when the walk reaches it, so the packet and
// its counts never hold it, and it is named without a trailing `/`. Any other read error still ends the run.
function readable(file: string): boolean {
  if (readUnlessUnreadable(() => { closeSync(openSync(file, "r")); return true; }) === true) return true;
  unreadable.add(relative(targetRoot, file).split(sep).join("/"));
  return false;
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const { name: entry, path: full, isDirectory } of listFolder(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    if (isDirectory) out.push(...sourceFiles(full));
    else if (/\.(ts|tsx|js|jsx|mjs)$/.test(entry) && !/\.(test|spec)\./.test(entry) && readable(full)) out.push(full);
  }
  return out;
}

// #396: package.json manifests under the target (root, plus any workspace packages) — the packet's
// only evidence for the rubric's "already in the dependency tree" class.
function manifestFiles(dir: string): string[] {
  const out: string[] = [];
  for (const { name: entry, path: full, isDirectory } of listFolder(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    if (isDirectory) out.push(...manifestFiles(full));
    else if (entry === "package.json" && readable(full)) out.push(full);
  }
  return out;
}

const args = process.argv.slice(2);
const VALUED_FLAGS = new Set(["--out", "--hotspots", "--unreadable-out"]);
const targetArg = args.find((a, index) => !a.startsWith("--") && !VALUED_FLAGS.has(args[index - 1] ?? ""));
const unreadableOutIdx = args.indexOf("--unreadable-out");
const unreadableOutPath = unreadableOutIdx >= 0 ? args[unreadableOutIdx + 1] : undefined;
const outIdx = args.indexOf("--out");
const outPath = outIdx >= 0 ? args[outIdx + 1] : undefined;
const hotspotsIdx = args.indexOf("--hotspots");
const hotspotsPath = hotspotsIdx >= 0 ? args[hotspotsIdx + 1] : undefined;

if (!targetArg) {
  console.error("usage: pnpm simplify-scan <target-dir> [--out packet.md] [--hotspots <m3-hotspot-file>]");
  process.exit(2);
}

const targetDir = resolve(targetArg);
targetRoot = targetDir;
const allFiles = sourceFiles(targetDir);
const manifests = manifestFiles(targetDir);
// 467-R1-2: the list the M6 probe reads, on a channel the client's files do not reach; written even when empty.
if (unreadableOutPath) writeFileSync(unreadableOutPath, `${JSON.stringify([...unreadable].sort())}\n`);
if (!allFiles.length) {
  console.error(`M6: no source files under ${targetDir} — nothing to review.${unreadable.size ? ` Not assessed: the audit was not permitted to list or read ${[...unreadable].sort().join(", ")}.` : ""}`);
  process.exit(1);
}

const hotspots = hotspotsPath
  ? readFileSync(hotspotsPath, "utf8").split("\n").map((l) => l.trim()).filter(Boolean)
  : [];

// #621: with --hotspots the packet body is scoped to the matched hotspot files, not the full tree.
const files = scopePacketFiles(allFiles, targetDir, hotspots);
if (hotspotsPath && !files.length) {
  console.error(
    `M6: --hotspots was given but none of its ${hotspots.length} entr${hotspots.length === 1 ? "y" : "ies"} matched a source file under ${targetDir} — refusing to fall back to the full ${allFiles.length}-file tree. Check the hotspot paths are relative to the target root.`,
  );
  process.exit(1);
}

if (!manifests.length) {
  console.error(`M6: no package.json found under ${targetDir} — the packet will say the dependency-tree class is unverifiable.`);
}

if (unreadable.size) console.error(`M6: NOT REVIEWED — the audit was not permitted to list or read ${unreadable.size} path(s) (a name ending in / is a folder): ${[...unreadable].sort().join(", ")} (GitLab #2571, #2597); the packet says so.`);
const packet = renderPacket(buildPacket(readFileSync(briefPath, "utf8"), targetDir, files, hotspots, manifests, allFiles.length, [...unreadable].sort()));
if (hotspotsPath) {
  console.error(`M6: scoped packet to ${files.length} file(s) matching ${hotspots.length} M3 hotspot(s) (of ${allFiles.length} source files under the target).`);
}

if (outPath) {
  writeFileSync(outPath, packet);
  console.error(`M6 review packet: ${files.length} file(s) → ${outPath}`);
} else {
  console.log(packet);
}
console.error("M6 is a judgment pass, not a detector — this packet needs TWO independent reviewers (#813): compare their verdict blocks with `tools/harvey-tsx src/cli/m6-agreement.ts`, send splits to a human adjudicator, and the writeup still needs human triage before a client sees it.");
// #351: assembling this packet is NOT an M6 execution. The orchestrator records M6 `partial` (not
// `ran`) on the strength of this run, so it never clears M6's never-run alarm — only a recorded
// reviewed verdict does (see src/audit-runners.ts m6, and the #416 durable-artifact path).
console.error("This packet is an input to M6's verdict, not the verdict — it does not count as M6 having run (#351).");
