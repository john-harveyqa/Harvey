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
import { closeSync, lstatSync, openSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isUnreadablePathError, listingSpeller, readEntriesSafe, readFileInside, realPathUnanswered, statSafe, type SafeDirEntry, WalkedFolders } from "../fs-walk.js";
import { fileURLToPath } from "node:url";
import { realFolder } from "../audit-pass-artifact.js";
import { runClientGit } from "../client-git.js";
import { isGeneratedSource, SOURCE_FILE } from "../detectors/load-sources.js";
import { gitProbeRefusal, gitRepoRootStatus } from "../scan/git-probe.js";
import { gitRefusalSummary } from "../scan/git-refusal.js";
import { WORKTREE_DIR } from "../scan/scan-scope.js";
import { readUnlessUnreadable } from "../scan/unreadable-read.js";
import { type ProductSourceInventory, productSourceInventoryForTarget } from "../source-inventory.js";
import { buildPacket, declarationDigest, packetDigest, packetPopulation, type PacketScope, renderPacket, scopePacketFiles } from "../simplify-scan.js";
import { printedPath, redactedPath } from "../scan/evidence-label.js";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const briefPath = join(repoRoot, "briefs", "quality-extras.txt");

const DEPENDENCY_DIRS = new Set(["node_modules", ".git"]);
// Build-output names. The manifest walk skips them; the source walk takes from them what the indicator layer reads
// (GitLab #3876): a folder's name alone does not make authored code build output.
const BUILD_DIRS = new Set(["dist", "build", ".next", "coverage"]);
const SKIP_DIRS = new Set([...DEPENDENCY_DIRS, ...BUILD_DIRS]);

// GitLab #2571: a folder the process may not list is recorded (relative to the target, trailing `/`) and read as empty,
// so one of them does not end the run with an uncaught EACCES; the packet names each as not reviewed. The target itself
// still throws.
const unreadable = new Set<string>();
// GitLab #2597 (479-R2-1): files that are not regular files, kept apart from permission refusals so each is worded as what it is.
const notRegular = new Set<string>();
// GitLab #2596: links whose real path leaves the target (a folder link with a trailing `/`). None is followed or read, so
// no content from outside the target reaches the packet, and each is named instead.
const outsideTarget = new Set<string>();
// GitLab #2923: source-extension and package.json links the audit could not resolve at all (they point at nothing, or at
// a place it may not search). Not known to be outside the target, so kept apart from `outsideTarget`; none is read.
const unresolved = new Set<string>();
// Folder links back to a folder the walk is already inside (`self -> .`), which made it list each file again at every
// level of `self/self/...` (32 copies of one file on macOS, MEASURED 2026-12-13). Their files are in the packet under
// their own path, so the packet only names them.
const loops = new Set<string>();
let targetRoot = "";
const targetRelative = (path: string): string => relative(targetRoot, path).split(sep).join("/");

// Whether the real path of `path` is inside the target: the rule readFileInside (src/fs-walk.ts) holds every packet read
// to, asked here before a folder link is descended or a file is opened. One the audit may not resolve is named as
// unreadable and not read.
function inside(path: string, named: string): boolean {
  try {
    const rel = relative(realpathSync.native(targetRoot), realpathSync.native(path));
    if (!(rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel))) return true;
  } catch (error) {
    if (!isUnreadablePathError(error)) throw error;
    if (!realPathUnanswered(error, path)) {
      unreadable.add(named);
      return false;
    }
  }
  outsideTarget.add(named);
  return false;
}

function descends(entry: SafeDirEntry, walked: WalkedFolders): boolean {
  if (entry.isLink && !inside(entry.path, `${targetRelative(entry.path)}/`)) return false;
  if (walked.enter(entry)) return true;
  loops.add(`${targetRelative(entry.path)}/`);
  return false;
}
// The extensions are the indicator layer's own (GitLab #3876).
const isPacketSource = (name: string): boolean => SOURCE_FILE.test(name) && !/\.(test|spec)\.[cm]?[jt]sx?$/.test(name);
const isSourceName = (name: string): boolean => name === "package.json" || isPacketSource(name);

const inBuildFolder = (rel: string): boolean => rel.split("/").some((segment) => BUILD_DIRS.has(segment));

// What the indicator layer's copy of the target leaves out (src/scan/scan-scope.ts): configured build output, and in a
// git work tree whatever git does not list. Asked only once a build-named folder is met.
let inventory: ProductSourceInventory | undefined;
// Any `.git` entry, a damaged file or a dangling link included; undefined where the system refuses the question.
const holdsGit = (folder: string): boolean | undefined => readUnlessUnreadable(() => lstatSync(join(folder, ".git"), { throwIfNoEntry: false }) !== undefined);
function noPacket(detail: string, cause: string): never {
  // The sentence that matters is last: the client's M6 row keeps the end of a long child output.
  console.error(`M6: ${detail}. NOT ASSESSED: ${cause}, so no review packet was built.`);
  process.exit(1);
}
const unlisted = (detail: string): never => noPacket(`${detail}. Make git able to list the files (a linked worktree's repository, or the target itself for its submodules, is named in HARVEY_REVIEWED_REPOSITORY), or audit a clean clone, and rerun`, "git would not list the tracked files under the target");

// git's list for the repository at `folder`, or undefined when the target is not a git repository. Any other failure ends
// the run, so that untracked build output is kept from the reviewers. git also answers "not a git repository" for a
// damaged or orphaned one, so that answer is taken only where no `.git` entry stands at or above the target.
function trackedEntries(folder: string): Set<string> | undefined {
  try {
    return new Set(runClientGit(folder, ["ls-files", "-z"], { maxBuffer: 1024 * 1024 * 64, repository: "work-tree-inventory" }).split("\0").filter(Boolean));
  } catch (error) {
    const refusal = (error as NodeJS.ErrnoException).code === "ENOENT" ? "git could not be started" : gitProbeRefusal(error);
    if (refusal !== undefined) return unlisted(gitRefusalSummary(refusal, folder));
    for (let at = folder; ; at = dirname(at)) {
      const held = holdsGit(at);
      if (held !== false) return unlisted(held ? "a `.git` entry stands at or above the target, and git does not accept it as a repository" : "a folder at or above the target cannot be searched for a `.git` entry");
      if (at === dirname(at)) return undefined;
    }
  }
}

// One listing for the target ("") and one for each submodule or nested repository that holds a build-named path.
type Listing = { tracked?: Set<string>; folders: Set<string> };
const listings = new Map<string, Listing>();
function listing(folder: string): Listing {
  const known = listings.get(folder);
  if (known) return known;
  const dir = join(targetRoot, folder);
  // Without a repository of its own, git would answer for the one above.
  if (folder !== "" && !(holdsGit(dir) && gitRepoRootStatus(dir).state === "root")) unlisted(`git lists no files of its own for ${printedPath(folder)}/, a submodule or nested repository`);
  const indexed = trackedEntries(dir);
  // Compared with names from folder listings, so spelled as those are (GitLab #3998).
  const tracked = indexed && new Set([...indexed].map(listingSpeller(dir)));
  const folders = new Set<string>();
  for (const path of tracked ?? []) {
    for (let end = path.lastIndexOf("/"); end > 0 && !folders.has(path.slice(0, end)); end = path.lastIndexOf("/", end - 1)) folders.add(path.slice(0, end));
  }
  listings.set(folder, { tracked, folders });
  return { tracked, folders };
}

// Whether git lists `path` in the repository that holds it, and whether that is one below the target. A submodule is one
// entry of the list above it, so what lies beneath is asked of its own list.
function gitLists(path: string, isDirectory: boolean): { listed: boolean; nested: boolean } {
  const parts = path.split("/");
  let from = 0;
  let repository = listing("");
  for (let end = 1; end < parts.length + (isDirectory ? 1 : 0); end++) {
    const folder = parts.slice(0, end).join("/");
    const entry = repository.tracked?.has(parts.slice(from, end).join("/")) === true;
    // A listed link: what it leads to is judged under its own path. Behind a closed folder the question is refused, and
    // the walk names that folder (GitLab #2571).
    if (entry && readUnlessUnreadable(() => lstatSync(join(targetRoot, folder)).isSymbolicLink()) !== false) return { listed: true, nested: from > 0 };
    if (!entry && !(repository.tracked === undefined && holdsGit(join(targetRoot, folder)))) continue;
    // The repository's own folder is walked, and each file in it is judged.
    if (end === parts.length) return { listed: true, nested: true };
    repository = listing(folder);
    from = end;
  }
  const rest = parts.slice(from).join("/");
  const { tracked, folders } = repository;
  return { listed: tracked === undefined || tracked.has(rest) || (isDirectory && (from > 0 || folders.has(rest))), nested: from > 0 };
}

// Where a link in `rel` leads, target-relative. A path that does not resolve, or resolves out of the target, is returned
// as it came: listFolder and inside() name those.
function resolvedWithin(rel: string): string {
  try {
    const to = relative(realpathSync.native(targetRoot), realpathSync.native(join(targetRoot, rel)));
    return to === ".." || to.startsWith(`..${sep}`) || isAbsolute(to) ? rel : to.split(sep).join("/");
  } catch (error) {
    if (!isUnreadablePathError(error) && !["ENOENT", "ENOTDIR", "ELOOP"].includes((error as NodeJS.ErrnoException).code ?? "")) throw error;
    return rel;
  }
}

// Build-folder files the indicator layer's copy takes, inside a submodule or nested repository that does not list them.
const untrackedBelow = new Set<string>();
function indicatorReads(rel: string, isDirectory: boolean): boolean {
  if (!inBuildFolder(rel)) return true;
  inventory ??= productSourceInventoryForTarget(targetRoot);
  // The copy takes a link only with what it leads to, so a link to an untracked file (a local environment file) stays out.
  const to = resolvedWithin(rel);
  const paths = [rel, ...(to === rel || to === "" ? [] : [to])];
  if (paths.some((path) => inventory!.excludedDirectoryFor(path))) return false;
  const missing = paths.map((path) => gitLists(path, isDirectory)).filter((answer) => !answer.listed);
  // The copy takes a submodule or nested repository whole, so what only its own list leaves out is in the copy. Where
  // the target itself has no git list, the copy leaves out worktree folders.
  if (missing.length && missing.every((answer) => answer.nested) && !(listing("").tracked === undefined && paths.some((path) => path.split("/").some((segment) => WORKTREE_DIR.test(segment))))) untrackedBelow.add(rel);
  return missing.length === 0;
}
function listFolder(dir: string): ReturnType<typeof readEntriesSafe>["entries"] {
  try {
    const { entries, dangling } = readEntriesSafe(dir);
    for (const name of dangling) if (!DEPENDENCY_DIRS.has(name) && isSourceName(name) && indicatorReads(targetRelative(join(dir, name)), false)) unresolved.add(targetRelative(join(dir, name)));
    return entries;
  } catch (error) {
    const named = targetRelative(dir);
    if (named === "" || named === ".." || named.startsWith("../") || !isUnreadablePathError(error)) throw error;
    unreadable.add(`${named}/`);
    return [];
  }
}

// GitLab #2597: the same for a file the process may not read. Only a file the packet will read is probed (after
// --hotspots scoping, so a file outside the scope is never opened), apart from a source file in a build-named folder,
// which is opened to tell authored code from generated output. A file that is not a regular file (a named
// pipe, a device, or a link to one) is never opened, because opening one fails or blocks; it is named apart from a
// permission refusal, since none was refused. A file that vanished between the listing and this probe is not a refusal
// either: it ends the run, as a read of it does on main. Any other read error also ends the run. A regular file whose real
// path leaves the target is never opened either (GitLab #2596): it is named as a link out of the target.
function readable(file: string): boolean {
  const named = targetRelative(file);
  let stat: ReturnType<typeof statSafe>;
  try {
    stat = statSafe(file);
  } catch (error) {
    if (!isUnreadablePathError(error)) throw error;
    unreadable.add(named);
    return false;
  }
  if (stat === undefined) throw new Error(`ENOENT: ${printedPath(named)} was listed but is gone or cannot be resolved, so it was not read`);
  if (!stat.isFile()) {
    notRegular.add(named);
    return false;
  }
  if (!inside(file, named)) return false;
  if (readUnlessUnreadable(() => { closeSync(openSync(file, "r")); return true; }) === true) return true;
  unreadable.add(named);
  return false;
}

function sourceFiles(dir: string, walked = new WalkedFolders(dir)): string[] {
  const out: string[] = [];
  for (const item of listFolder(dir)) {
    const { name: entry, path: full, isDirectory } = item;
    if (DEPENDENCY_DIRS.has(entry)) continue;
    if (isDirectory) {
      if (indicatorReads(targetRelative(full), true) && descends(item, walked)) out.push(...sourceFiles(full, walked));
    } else if (isPacketSource(entry) && indicatorReads(targetRelative(full), false)) out.push(full);
  }
  return out;
}

// #396: package.json manifests under the target (root, plus any workspace packages) — the packet's
// only evidence for the rubric's "already in the dependency tree" class.
function manifestFiles(dir: string, walked = new WalkedFolders(dir)): string[] {
  const out: string[] = [];
  for (const item of listFolder(dir)) {
    const { name: entry, path: full, isDirectory } = item;
    if (SKIP_DIRS.has(entry)) continue;
    if (isDirectory) {
      if (descends(item, walked)) out.push(...manifestFiles(full, walked));
    } else if (entry === "package.json") out.push(full);
  }
  return out;
}

const args = process.argv.slice(2);
const VALUED_FLAGS = new Set(["--out", "--hotspots", "--unreadable-out", "--contents-out"]);
const targetArg = args.find((a, index) => !a.startsWith("--") && !VALUED_FLAGS.has(args[index - 1] ?? ""));
const unreadableOutIdx = args.indexOf("--unreadable-out");
const outIdx = args.indexOf("--out");
const outPath = outIdx >= 0 ? args[outIdx + 1] : undefined;
// GitLab #2942: the verdict recorder needs this list, so a packet written to a file gets it beside it.
const unreadableOutPath = unreadableOutIdx >= 0 ? args[unreadableOutIdx + 1] : outPath ? `${outPath}.omissions.json` : undefined;
const contentsOutIdx = args.indexOf("--contents-out");
const contentsOutPath = contentsOutIdx >= 0 ? args[contentsOutIdx + 1] : undefined;
const hotspotsIdx = args.indexOf("--hotspots");
const hotspotsPath = hotspotsIdx >= 0 ? args[hotspotsIdx + 1] : undefined;

if (!targetArg) {
  console.error("usage: pnpm simplify-scan <target-dir> [--out packet.md] [--hotspots <m3-hotspot-file>]");
  process.exit(2);
}

// GitLab #3423: resolved once, so the files read and the folder the omissions file names are one folder.
const targetDir = realFolder(resolve(targetArg));
targetRoot = targetDir;
// A minified or generated file in a build-named folder is output, which the indicator layer leaves out of its source
// count, so it leaves this population before scoping. readable() names a file the process may not open.
const walkedFiles = sourceFiles(targetDir);
const allFiles = walkedFiles.filter((file) => !inBuildFolder(targetRelative(file)) || (readable(file) && !isGeneratedSource(file, readFileInside(targetDir, file))));
const manifestPaths = manifestFiles(targetDir);
// Untracked output goes to no reviewer, and a packet silently short of what the indicator layer counted would read as whole.
const held = [...untrackedBelow].filter((rel) => {
  const file = join(targetDir, rel);
  // A list-only folder refuses this question (GitLab #2571); null is a link that leads nowhere.
  const stat = readUnlessUnreadable(() => statSafe(file) ?? null);
  if (stat === undefined) unreadable.add(rel);
  return stat?.isFile() === true && readable(file) && !isGeneratedSource(file, readFileInside(targetDir, file));
}).sort();
if (held.length) noPacket(`a submodule or nested repository holds ${held.length} build-folder source file(s) git does not list (${held.slice(0, 5).map(printedPath).join(", ")}${held.length > 5 ? ", ..." : ""}). Audit a clean clone and rerun`, "the indicator layer reads untracked build-folder source that is not handed to reviewers");
// GitLab #4006: run-audit compares a recorded verdict's packet with the target as it is now, read by the walk that built
// the packet, so the paths are spelled alike. Taken before the generated-file filter, so a file that has since become
// generated output is still compared. No packet is built.
if (contentsOutPath) {
  const files = walkedFiles.map((file) => [targetRelative(file), readable(file) ? packetDigest(readFileInside(targetDir, file)) : null]);
  // GitLab #4262: a manifest is no source file, but one the packet would leave out is named too: `readable` records it.
  const declarations = manifestPaths.map((file) => [targetRelative(file), readable(file) ? declarationDigest(readFileInside(targetDir, file)) : null]);
  const notRead = [...unreadable, ...notRegular, ...outsideTarget, ...unresolved];
  const folders = notRead.filter((name) => name.endsWith("/")).sort();
  writeFileSync(contentsOutPath, `${JSON.stringify({ files: [...files, ...notRead.filter((name) => !name.endsWith("/")).map((name) => [name, null])], unlisted: folders, taken: allFiles.map(targetRelative), unresolved: [...unresolved].sort(), declarations })}\n`);
  process.exit(0);
}
// 467-R1-2: the list the M6 probe reads, on a channel the client's files do not reach; written even when empty.
// GitLab #2942: the digest ties the list to the packet it was built with. A run that writes no packet writes only an
// explicit --unreadable-out, leaving the list beside an earlier packet as it was.
const writeUnreadableList = (written?: string, scope?: PacketScope, packed?: { files: readonly { path: string; source: string }[]; manifests: readonly { path: string; source: string }[] }): void => {
  const path = written === undefined && unreadableOutIdx < 0 ? undefined : unreadableOutPath;
  const tied = written !== undefined && outPath && path ? { packet: relative(dirname(resolve(path)), resolve(outPath)), packetSha256: packetDigest(written) } : {};
  if (path) writeFileSync(path, `${JSON.stringify({ target: targetDir, ...tied, unreadable: [...unreadable].sort(), notRegular: [...notRegular].sort(), outsideTarget: [...outsideTarget].sort(), unresolved: [...unresolved].sort(), ...(scope ? { scope, population: packetPopulation(allFiles.map(targetRelative), packed?.files, packed?.manifests) } : {}) })}\n`);
};
const notAssessed = (refusal: string): string => `${unreadable.size ? ` Not assessed: the audit could not ${refusal} ${[...unreadable].sort().map(printedPath).join(", ")}.` : ""}${notRegular.size ? ` Not assessed: not regular files, not opened: ${[...notRegular].sort().map(printedPath).join(", ")}.` : ""}${outsideTarget.size ? ` Not assessed: links that resolve outside the target, not followed: ${[...outsideTarget].sort().map(printedPath).join(", ")}.` : ""}${unresolved.size ? ` Not assessed: links that could not be resolved, not read: ${[...unresolved].sort().map(printedPath).join(", ")}.` : ""}`;
if (!allFiles.length) {
  writeUnreadableList();
  console.error(`M6: no source files under ${redactedPath(targetDir)} — nothing to review.${notAssessed("list or read")}`);
  process.exit(1);
}

const hotspots = hotspotsPath
  ? readFileSync(hotspotsPath, "utf8").split("\n").map((l) => l.trim()).filter(Boolean)
  : [];

// #621: with --hotspots the packet body is scoped to the matched hotspot files, not the full tree.
const scoped = scopePacketFiles(allFiles, targetDir, hotspots);
if (hotspotsPath && !scoped.length) {
  writeUnreadableList();
  console.error(
    `M6: --hotspots was given but none of its ${hotspots.length} entr${hotspots.length === 1 ? "y" : "ies"} matched a source file under ${redactedPath(targetDir)} — refusing to fall back to the full ${allFiles.length}-file tree. Check the hotspot paths are relative to the target root.`,
  );
  process.exit(1);
}

// Only what the packet reads is probed. A file left out here is named, not counted among the source files, so the
// SCOPED REVIEW note does not report it as left out by scoping as well.
const files = scoped.filter(readable);
const manifests = manifestPaths.filter(readable);
const totalSourceFiles = allFiles.length - (scoped.length - files.length);
if (!files.length) {
  writeUnreadableList();
  console.error(`M6: no source files under ${redactedPath(targetDir)} could be read — nothing to review.${notAssessed("read")}`);
  process.exit(1);
}

if (!manifests.length) {
  console.error(`M6: no package.json found under ${redactedPath(targetDir)} — the packet will say the dependency-tree class is unverifiable.`);
}

if (unreadable.size) console.error(`M6: NOT REVIEWED — the audit could not list or read ${unreadable.size} path(s) (a name ending in / is a folder): ${[...unreadable].sort().map(printedPath).join(", ")} (GitLab #2571, #2597); the packet says so.`);
if (notRegular.size) console.error(`M6: NOT REVIEWED — ${notRegular.size} file(s) are not regular files (a named pipe or a device), not opened: ${[...notRegular].sort().map(printedPath).join(", ")} (GitLab #2597); the packet says so.`);
if (outsideTarget.size) console.error(`M6: NOT REVIEWED — ${outsideTarget.size} link(s) resolve outside the target (a name ending in / is a folder), not followed or read: ${[...outsideTarget].sort().map(printedPath).join(", ")} (GitLab #2596); the packet says so.`);
if (unresolved.size) console.error(`M6: NOT REVIEWED — ${unresolved.size} link(s) could not be resolved (they point at nothing, or somewhere the audit may not search), not read: ${[...unresolved].sort().map(printedPath).join(", ")} (GitLab #2923); the packet says so.`);
const built = buildPacket(readFileSync(briefPath, "utf8"), targetDir, files, hotspots, manifests, totalSourceFiles, [...unreadable].sort(), [...notRegular].sort(), [...outsideTarget].sort(), [...loops].sort(), [...unresolved].sort());
const packet = renderPacket(built);
if (hotspotsPath) {
  console.error(`M6: scoped packet to ${files.length} file(s) matching ${hotspots.length} M3 hotspot(s) (of ${allFiles.length} source files under the target).`);
}

const packetScope: PacketScope = { packaged: files.length, total: totalSourceFiles };
if (outPath) {
  writeFileSync(outPath, packet);
  writeUnreadableList(packet, packetScope, built);
  console.error(`M6 review packet: ${files.length} file(s) → ${outPath}`);
} else {
  writeUnreadableList(packet, packetScope, built);
  console.log(packet);
}
console.error("M6 is a judgment pass, not a detector — this packet needs TWO independent reviewers (#813): compare their verdict blocks with `tools/harvey-tsx src/cli/m6-agreement.ts`, send splits to a human adjudicator, and the writeup still needs human triage before a client sees it.");
// #351: assembling this packet is NOT an M6 execution. The orchestrator records M6 `partial` (not
// `ran`) on the strength of this run, so it never clears M6's never-run alarm — only a recorded
// reviewed verdict does (see src/audit-runners.ts m6, and the #416 durable-artifact path).
console.error("This packet is an input to M6's verdict, not the verdict — it does not count as M6 having run (#351).");
if (outPath) console.error(`When you record the verdict, pass --packet-omissions ${unreadableOutPath} (m6-agreement or record-pass); without it the report says what the packet left out is unknown.`);
