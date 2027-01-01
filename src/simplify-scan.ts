// M6 (simplification / reuse) runner — the VERDICT path. M6's verdict has no mechanical detector —
// it is a reviewer's judgment, not a Finding[] a tool can assert (docs/design/m6-simplification-eval.md
// §1/§5). So this does NOT score anything: it assembles the M6 brief + the target's source into one
// review packet, which a reviewer (LLM or human) then reads. That is the whole runner.
//
// (Since #267 M6 also has a mechanical FREE-tier layer — src/detectors/handrolled.ts, run via
// `pnpm detect-static` — but those are hedged, non-grading "looks hand-rolled" indicators, never
// verdicts. The judgment and the named replacement still only come from a reviewer over this packet.)
//
// Why it exists at all: before this, M6's documented entry point was "the /simplify skill", which is
// not installed — so M6's execution path was "a human remembers to invoke a tool that isn't there."
// It never ran, in any engagement, since it was defined (#266). A packet you can produce on demand
// is the minimum honest replacement: it can't make the reviewer think, but it can stop M6's absence
// from being invisible.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { recordedFor } from "./audit-pass-artifact.js";
import type { Finding } from "./findings.js";
import { readFileInside } from "./fs-walk.js";
import { printedPath } from "./scan/evidence-label.js";
import { redactSecrets } from "./secret-redact.js";

// The brief's M6 section only — the file also carries M5/M8 sections that would dilute the pass.
// Delimited by the "## " headings in briefs/quality-extras.txt.
export function extractM6Brief(briefText: string): string {
  const lines = briefText.split("\n");
  const start = lines.findIndex((l) => l.startsWith("## SIMPLIFICATION"));
  if (start < 0) throw new Error("quality-extras.txt has no '## SIMPLIFICATION' section — the M6 brief is the rubric; refusing to assemble a packet without it.");
  const rest = lines.slice(start + 1).findIndex((l) => l.startsWith("## "));
  const end = rest < 0 ? lines.length : start + 1 + rest;

  // The FALSE POSITIVES section is a separate heading but is part of the M6 rubric: it is what
  // separates a deliberate dep-drop or a framework-mandated shape from a genuine positive. A packet
  // without it asks the reviewer to pattern-match on shape, which is the failure the eval tests for.
  const fpStart = lines.findIndex((l) => l.startsWith("## FALSE POSITIVES"));
  if (fpStart < 0) throw new Error("quality-extras.txt has no '## FALSE POSITIVES' section — that section is the M6 negative class; refusing to assemble a packet that would invite shape-matching.");
  const fpRest = lines.slice(fpStart + 1).findIndex((l) => l.startsWith("## "));
  const fpEnd = fpRest < 0 ? lines.length : fpStart + 1 + fpRest;

  return [...lines.slice(start, end), "", ...lines.slice(fpStart, fpEnd)].join("\n").trim();
}

// #621: on a monorepo the source walk enumerates every workspace (21k+ files). When --hotspots is
// given the review is meant to be SCOPED to those files, but hotspots previously only reordered an
// all-files packet — so the packet ballooned to the whole tree (a 105MB / 21,386-file packet) while
// reporting "9 hotspots matched". Reordering keeps non-hotspot files by design (buildPacket, #442),
// so the scoping decision is made here, BEFORE buildPacket: with a hotspot list, keep only files
// whose target-relative path is in it; without one, keep everything (single-target behaviour).
export function scopePacketFiles(allFiles: string[], targetDir: string, hotspots: string[]): string[] {
  if (!hotspots.length) return allFiles;
  const wanted = new Set(hotspots);
  return allFiles.filter((f) => wanted.has(relative(targetDir, f)));
}

interface SimplifyPacket {
  brief: string;
  target: string;
  files: { path: string; source: string; hotspotRank?: number }[];
  hotspotRanked: boolean;
  manifests: { path: string; source: string }[];
  // #1083 — total source files under the target BEFORE --hotspots scoping (scopePacketFiles),
  // so renderPacket can disclose IN THE ARTIFACT when this packet is a subset. Previously this
  // was only logged to stderr (src/cli/simplify-scan.ts), which does not travel with --out.
  totalSourceFiles: number;
  // GitLab #2571: folders (trailing `/`) the audit was not permitted to list, so no file beneath them is in this packet;
  // GitLab #2597: files (no trailing `/`) it was not permitted to read, left out of it.
  unreadable: string[];
  // GitLab #2597 (479-R2-1): files that are not regular files (a named pipe, a device or a link to one). No permission
  // was refused for them: the audit does not open them, and the packet says so without advice to change permissions.
  notRegular: string[];
  // GitLab #2596: links (a folder link with a trailing `/`) whose real path leaves the target. They are not followed or
  // read, so nothing from outside the target is in the packet, and the packet names each one.
  outsideTarget: string[];
  // Folder links back to a folder the walk is already inside (`self -> .`). Their files are in the packet under their own path.
  loops: string[];
  // GitLab #2923: links the audit could not resolve at all, so it does not know where they lead; not read.
  unresolved: string[];
}

// The orchestrator reads the unreadable folders from a file the CLI writes at the path it was given
// (`--unreadable-out`), never from the packet text: the packet embeds the client's own files, which can hold any
// line. A list that is not a JSON array of strings is `undefined`, so the caller says the list is unknown instead of
// reading it as "no folder was unreadable" (GitLab #2571, 467-R1-2).
export function parseUnreadableList(value: unknown): string[] | undefined {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string") ? (value as string[]) : undefined;
}

// What one review packet left out, by why.
export interface PacketOmissions {
  unreadable: string[];
  notRegular: string[];
  outsideTarget: string[];
  unresolved: string[];
  // GitLab #3424: how many of the target's source files the packet held (fewer under --hotspots). Absent means that
  // was not recorded, not that the packet held them all.
  scope?: PacketScope;
  // GitLab #3998: the source files the packet's builder found, before any hotspot scoping, and the file rule it used.
  population?: PacketPopulation;
}

// The rule by which simplify-scan picks source files; raise it when a packet built under the old rule can lack a file the
// new one takes. Packets built before GitLab #3876 (rule 1) recorded none.
export const PACKET_FILE_RULE = 2;

// Each file is a digest of its target-relative path, so the recorded verdict carries no list of the client's file names.
export interface PacketPopulation {
  rule: number;
  files: string[];
  // GitLab #4006: the digest of the text of each file the packet held, under that file's path digest. Absent in a record
  // made before it was recorded, or one that does not hold it for each of those files (completeContents), so whether its
  // files have changed is not known.
  contents?: Record<string, string>;
  // GitLab #4086: what each package.json in the packet declared (declarationDigest), under its path digest. Absent in a
  // record made before it was recorded, so whether those declarations have changed is not known.
  declared?: Record<string, string>;
}

export interface PacketScope {
  packaged: number;
  total: number;
}

// A scope that is present but not two whole counts, the first no larger than the second, is not a scope.
function parseScope(value: unknown): PacketScope | undefined {
  const { packaged, total } = (value ?? {}) as { packaged?: unknown; total?: unknown };
  return typeof packaged === "number" && typeof total === "number" && Number.isInteger(packaged) && Number.isInteger(total) && packaged >= 0 && packaged <= total ? { packaged, total } : undefined;
}

export const packetDigest = (packet: string | Buffer): string => createHash("sha256").update(packet).digest("hex");

const DEPENDENCY_SECTIONS = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];

// Marks the digest of the text of a manifest that is not valid JSON: what it declares is not known.
const UNPARSED = "unparsed:";
const DECLARATION = new RegExp(`^(${UNPARSED})?[0-9a-f]{64}$`);

// GitLab #4086: the dependencies a package.json declares, whatever the order, layout or other fields. An empty file
// declares none.
export function declarationDigest(text: string): string {
  const body = text.replace(/^\uFEFF/, "");
  try {
    const manifest = (body.trim() ? JSON.parse(body) : {}) as Record<string, unknown> | null;
    return packetDigest(JSON.stringify(DEPENDENCY_SECTIONS.map((section) => Object.entries(Object(manifest?.[section]) as object).sort(([a], [b]) => (a < b ? -1 : 1)))));
  } catch {
    return `${UNPARSED}${packetDigest(text)}`;
  }
}

const NOTHING_DECLARED = declarationDigest("{}");

export const packetPopulation = (paths: readonly string[], held?: readonly { path: string; source: string }[], manifests?: readonly { path: string; source: string }[]): PacketPopulation => ({
  rule: PACKET_FILE_RULE,
  files: paths.map(packetDigest).sort(),
  ...(held ? { contents: Object.fromEntries(held.map((file) => [packetDigest(file.path), packetDigest(file.source)])) } : {}),
  ...(manifests ? { declared: Object.fromEntries(manifests.map((manifest) => [packetDigest(manifest.path), declarationDigest(manifest.source)])) } : {}),
});

const DIGEST = /^[0-9a-f]{64}$/;

// 523-S1-1: a held file with no entry is compared with nothing, so content digests count only when there is one for each of
// the `packaged` files, each under a file the packet's builder found.
function completeContents(value: unknown, files: readonly string[], packaged: number): Record<string, string> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  const entries = Object.entries(value);
  if (entries.length !== packaged) return undefined;
  const found = new Set(files);
  return entries.every(([path, text]) => DIGEST.test(path) && found.has(path) && typeof text === "string" && DIGEST.test(text)) ? (value as Record<string, string>) : undefined;
}

function digestMap(value: unknown): Record<string, string> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  return Object.entries(value).every(([path, digest]) => DIGEST.test(path) && typeof digest === "string" && DECLARATION.test(digest)) ? (value as Record<string, string>) : undefined;
}

function parsePopulation(value: unknown, scope: PacketScope | undefined): PacketPopulation | undefined {
  const { rule, files, contents, declared } = (value ?? {}) as { rule?: unknown; files?: unknown; contents?: unknown; declared?: unknown };
  const parsed = parseUnreadableList(files);
  if (typeof rule !== "number" || !parsed) return undefined;
  const texts = scope && completeContents(contents, parsed, scope.packaged);
  const dependencies = digestMap(declared);
  return { rule, files: parsed, ...(texts ? { contents: texts } : {}), ...(dependencies ? { declared: dependencies } : {}) };
}

// GitLab #4006: what `simplify-scan --contents-out` found in the target now. A null digest is a file that is there and was
// not read; `unlisted` names the folders, and folder links, it did not list or follow.
export interface PacketContents {
  files: [string, string | null][];
  unlisted: string[];
  // GitLab #4093: the source files a packet built now would take, whether or not git lists them. `files` also holds
  // the names it would leave out.
  taken: string[];
  // GitLab #4262: the names in `files` that are links that could not be resolved, so the row words them as such.
  unresolved: string[];
  // GitLab #4086: each package.json there now with its declarationDigest; null is one that was not read.
  declarations: [string, string | null][];
}

export function parsePacketContents(value: unknown): PacketContents | undefined {
  const { files, unlisted, taken, unresolved, declarations } = (value ?? {}) as { files?: unknown; unlisted?: unknown; taken?: unknown; unresolved?: unknown; declarations?: unknown };
  const folders = parseUnreadableList(unlisted);
  const source = parseUnreadableList(taken);
  const links = parseUnreadableList(unresolved);
  const pairs = (list: unknown): list is [string, string | null][] => Array.isArray(list) && list.every((entry) => Array.isArray(entry) && typeof entry[0] === "string" && (entry[1] === null || typeof entry[1] === "string"));
  return pairs(files) && pairs(declarations) && folders && source && links ? { files, unlisted: folders, taken: source, unresolved: links, declarations } : undefined;
}

// GitLab #4006: of the files a recorded packet held, those whose text differs now, and those not read now.
// One lookup per file in the target. A file that is no longer there has no different content and is in neither.
export function heldContentChanges(now: PacketContents, held: Readonly<Record<string, string>>): { changed: string[]; unread: string[] } {
  const changed: string[] = [];
  const unread: string[] = [];
  for (const [path, digest] of now.files) {
    const key = packetDigest(path);
    if (!Object.hasOwn(held, key)) continue;
    if (digest === null) unread.push(path);
    else if (digest !== held[key]) changed.push(path);
  }
  return { changed, unread };
}

// GitLab #4086: the manifests of one recorded packet against those there now. `changed`, `added` and `gone` rest on two
// readable declarations; the `unparsed` lists are the same three where a text was not valid JSON. `added` were neither held
// nor named as left out, and `unread` were held. The `gone` lists are path digests: the record keeps no names.
interface ManifestChanges {
  changed: string[];
  added: string[];
  gone: string[];
  unparsedChanged: string[];
  unparsedAdded: string[];
  unparsedGone: string[];
  unread: string[];
}

export function heldManifestChanges(now: PacketContents, left: PacketOmissions & { population: PacketPopulation }): ManifestChanges {
  const held = left.population.declared ?? {};
  const out: ManifestChanges = { changed: [], added: [], gone: [], unparsedChanged: [], unparsedAdded: [], unparsedGone: [], unread: [] };
  const added: string[] = [];
  const unparsedAdded: string[] = [];
  const seen = new Set<string>();
  for (const [path, digest] of now.declarations) {
    const key = packetDigest(path);
    seen.add(key);
    // One that was not held and is not read now is named with the other names a packet built now would leave out.
    if (!Object.hasOwn(held, key)) {
      if (digest?.startsWith(UNPARSED)) unparsedAdded.push(path);
      else if (digest !== null && digest !== NOTHING_DECLARED) added.push(path);
    } else if (digest === null) out.unread.push(path);
    else if (digest !== held[key]) (digest.startsWith(UNPARSED) || held[key]!.startsWith(UNPARSED) ? out.unparsedChanged : out.changed).push(path);
  }
  // A manifest the walk could not take at all (a link out of the target, a named pipe) is only among the names not read.
  for (const [path, digest] of now.files) {
    const key = packetDigest(path);
    if (digest !== null || seen.has(key) || !Object.hasOwn(held, key)) continue;
    seen.add(key);
    out.unread.push(path);
  }
  // One the record already names as left out is not reported again.
  const heldKeys = new Set(Object.keys(held));
  out.added = neitherHeldNorNamed(added, heldKeys, left);
  out.unparsedAdded = neitherHeldNorNamed(unparsedAdded, heldKeys, left);
  for (const [key, digest] of Object.entries(held)) {
    if (seen.has(key) || digest === NOTHING_DECLARED) continue;
    (digest.startsWith(UNPARSED) ? out.unparsedGone : out.gone).push(key);
  }
  return out;
}

// GitLab #3998: the examined paths the packet neither held nor named. A name ending in / covers what is beneath it. One
// lookup per path and one per folder above it, whatever the lengths of the lists.
export function unheldByPacket(examined: readonly string[], left: PacketOmissions & { population: PacketPopulation }): string[] {
  return neitherHeldNorNamed(examined, new Set(left.population.files), left);
}

// `held` is path digests.
function neitherHeldNorNamed(paths: readonly string[], held: ReadonlySet<string>, left: PacketOmissions): string[] {
  const named = new Set([...left.unreadable, ...left.notRegular, ...left.outsideTarget, ...left.unresolved]);
  return paths.filter((path) => {
    if (held.has(packetDigest(path)) || named.has(path)) return false;
    for (let end = path.indexOf("/"); end >= 0; end = path.indexOf("/", end + 1)) if (named.has(path.slice(0, end + 1))) return false;
    return true;
  });
}

// GitLab #2942: the lists a verdict recorder stores with the verdict. The file must name the target it was written for and
// match the packet beside it, so another engagement's file, or one a different run of simplify-scan wrote, is refused.
export function readPacketOmissions(path: string, target: string): PacketOmissions {
  const text = readFileSync(path, "utf8");
  let value: unknown;
  // GitLab#3564: the parser's own message quotes the file.
  try {
    value = JSON.parse(text) as unknown;
  } catch {
    throw new Error("the omissions file is not valid JSON");
  }
  const lists = parseUnreadableSidecar(value);
  const scanned = (value as { target?: unknown } | null)?.target;
  if (!lists || typeof scanned !== "string") throw new Error("not a simplify-scan omissions file (it needs a target and the lists of what the packet left out)");
  if (!recordedFor(scanned, resolve(target))) throw new Error(`the omissions file was written for ${scanned}, not ${resolve(target)}; if this is that folder, rebuild the packet with simplify-scan --out`);
  const { packet, packetSha256 } = value as { packet?: unknown; packetSha256?: unknown };
  if (typeof packet !== "string" || typeof packetSha256 !== "string") throw new Error("the omissions file names no packet, so it cannot be checked against what the reviewers read; rebuild the packet with simplify-scan --out");
  if (packetDigest(readFileSync(resolve(dirname(path), packet))) !== packetSha256) throw new Error(`the packet ${packet} beside the omissions file is not the one it was written with`);
  return lists;
}

// What the CLI writes to `--unreadable-out`: `{ "unreadable": [...], "notRegular": [...] }`. The first form of the file was
// a bare JSON array of the unreadable paths; it is still read, as "unreadable" with no non-regular files, so a sidecar from
// an older run is not misread. Anything else is `undefined` and the caller says the list is unknown (GitLab #2597, 479-R2-1).
// `outsideTarget` (GitLab #2596) and `unresolved` (GitLab #2923) are absent from a sidecar written before it existed, and reads as empty; one that is present
// but not an array of strings makes the whole sidecar unknown.
export function parseUnreadableSidecar(value: unknown): PacketOmissions | undefined {
  const old = parseUnreadableList(value);
  if (old) return { unreadable: old, notRegular: [], outsideTarget: [], unresolved: [] };
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  const { unreadable, notRegular, outsideTarget, unresolved, scope, population } = value as { unreadable?: unknown; notRegular?: unknown; outsideTarget?: unknown; unresolved?: unknown; scope?: unknown; population?: unknown };
  const parsedUnreadable = parseUnreadableList(unreadable);
  const parsedNotRegular = parseUnreadableList(notRegular);
  const parsedOutside = outsideTarget === undefined ? [] : parseUnreadableList(outsideTarget);
  const parsedUnresolved = unresolved === undefined ? [] : parseUnreadableList(unresolved);
  const parsedScope = parseScope(scope);
  const parsedPopulation = parsePopulation(population, parsedScope);
  return parsedUnreadable && parsedNotRegular && parsedOutside && parsedUnresolved && (scope === undefined || parsedScope) && (population === undefined || parsedPopulation)
    ? { unreadable: parsedUnreadable, notRegular: parsedNotRegular, outsideTarget: parsedOutside, unresolved: parsedUnresolved, ...(parsedScope ? { scope: parsedScope } : {}), ...(parsedPopulation ? { population: parsedPopulation } : {}) }
    : undefined;
}

// A file name is the audited repository's to choose, so a row masks the values the engagement holds, then prints it as every
// path row does (printedPath). The round trip through bytes replaces half of a surrogate pair, which the encoder throws on.
export function shownPath(path: string, held: readonly string[]): string {
  return printedPath(redactSecrets(Buffer.from(path).toString(), held));
}
function shownPaths(paths: readonly string[], held: readonly string[]): string {
  return [...paths].sort().slice(0, 10).map((path) => shownPath(path, held)).join("; ") + (paths.length > 10 ? `; and ${paths.length - 10} more` : "");
}

// The M6 row for files that are not regular files. A sibling of the unreadable-path row `M6-UNREAD-00` (which says a
// permission was refused): this one says what the file is and that it was not opened, and gives no permission advice.
export function notRegularFileFinding(paths: readonly string[], held: readonly string[]): Finding[] {
  if (paths.length === 0) return [];
  const shown = shownPaths(paths, held);
  return [{
    id: "M6-UNREAD-01",
    // A named pipe, device or link to one holds no reviewable source and the audit never opens it by design: left out of the packet, listed (GitLab #3046).
    coverageClass: "optional-scope",
    title: paths.length === 1 ? "1 file that is not a regular file not assessed" : `${paths.length} files that are not regular files not assessed`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — file that is not a regular file not assessed",
    location: "(repo-wide)",
    status: "Open",
    evidence: `simplify-scan reads the target in place. These names are not regular files (a named pipe, a device, or a link to one), so it did not open them and they are not in the review packet: ${shown}.`,
    impact: "No content of these files was put before the M6 reviewers, so an absence of M6 flags in them is not assessed, not clean. No permission was refused for them: simplify-scan packaged every regular file it could read.",
    fix: "Replace each with a regular file, or review its content by hand for the same classes M6 checks.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

// The M6 row for links whose real path leaves the target (GitLab #2920). simplify-scan reads the target in place, not a
// scratch copy, so this does not reuse checkUnassessedAliases, whose wording says a scratch copy. A name ending in / is a folder.
export function outsideTargetLinkFinding(paths: readonly string[], held: readonly string[]): Finding[] {
  if (paths.length === 0) return [];
  const many = paths.length !== 1;
  const shown = shownPaths(paths, held);
  return [{
    id: "M6-ALIAS-00",
    // A link whose real path leaves the target points outside the audited tree, which the audit never follows: scope left out, listed (GitLab #3046).
    coverageClass: "optional-scope",
    title: many ? `${paths.length} symbolic links that leave the scanned tree not assessed` : "1 symbolic link that leaves the scanned tree not assessed",
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — symbolic link outside the scanned tree not assessed",
    location: "(repo-wide)",
    status: "Open",
    evidence: `simplify-scan reads the target in place and never follows a symbolic link whose real path leaves it. ${many ? "These links were" : "This link was"} present but not followed, so what ${many ? "they point" : "it points"} to is not in the review packet: ${shown}. A name ending in / is a folder link.`,
    impact: "No content behind these links was put before the M6 reviewers, so an absence of M6 flags there is not assessed, not clean.",
    fix: "Bring the linked content inside the repository (or scan it as a target of its own) and rerun the audit.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

// The M6 row for links the audit could not resolve (GitLab #2923): a link to nothing, or to a place it may not search.
// Unlike M6-ALIAS-00 it does not say the link leaves the tree, because that is not known.
export function unresolvedLinkFinding(paths: readonly string[], held: readonly string[]): Finding[] {
  if (paths.length === 0) return [];
  const many = paths.length !== 1;
  const shown = shownPaths(paths, held);
  return [{
    id: "M6-ALIAS-01",
    title: many ? `${paths.length} symbolic links that could not be resolved not assessed` : "1 symbolic link that could not be resolved not assessed",
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — symbolic link that could not be resolved not assessed",
    location: "(repo-wide)",
    status: "Open",
    evidence: `simplify-scan reads the target in place. ${many ? "These source or package.json links" : "This source or package.json link"} could not be resolved (${many ? "they point" : "it points"} at nothing, or somewhere the audit may not search), so ${many ? "they were" : "it was"} not read and ${many ? "are" : "is"} not in the review packet: ${shown}. Where ${many ? "they lead" : "it leads"} is not known.`,
    impact: "No content behind these links was put before the M6 reviewers, so an absence of M6 flags there is not assessed, not clean.",
    fix: "Repair each link so it points at a file inside the repository (or remove it if the file is gone), grant search access to any folder it passes through, and rerun the audit.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

// hotspots: M3 hotspot ranking (repo-relative paths, hottest first — the same newline list M8's
// `pnpm mutation-scan --hotspots` consumes). When supplied, files that are hotspots lead the packet
// in rank order (#442) so the reviewer starts on the highest-churn×complexity code — the prime
// refactoring candidates M6 exists to name — instead of walking the tree in readdir order.
//
// manifestPaths: package.json file(s) under the target (root, plus workspace manifests) — #396.
// The rubric's "already in the dependency tree" class needs the reviewer to know what's installed;
// without this, every dep-tree claim in a packet is a guess (the miss that #396 measured: a hedge
// against `@supabase/ssr`, a library that was NOT in the target's tree, went unflagged as a guess).
export function buildPacket(
  briefText: string,
  targetDir: string,
  filePaths: string[],
  hotspots: string[] = [],
  manifestPaths: string[] = [],
  totalSourceFiles: number = filePaths.length,
  unreadable: string[] = [],
  notRegular: string[] = [],
  outsideTarget: string[] = [],
  loops: string[] = [],
  unresolved: string[] = [],
): SimplifyPacket {
  const rankOf = new Map(hotspots.map((h, i) => [h, i + 1]));
  // GitLab #2596: each read is held to the target where the file is opened, so a file swapped for a link out of the
  // target after the CLI checked it ends the run instead of reaching the packet.
  const files = filePaths.map((p) => {
    const path = relative(targetDir, p);
    return { path, source: readFileInside(targetDir, p), hotspotRank: rankOf.get(path) };
  });
  if (rankOf.size) {
    // Stable sort (V8): hotspots ascending by rank, then non-hotspots in their original order.
    files.sort((a, b) => (a.hotspotRank ?? Infinity) - (b.hotspotRank ?? Infinity));
  }
  const manifests = manifestPaths.map((p) => ({ path: relative(targetDir, p), source: readFileInside(targetDir, p) }));
  return { brief: extractM6Brief(briefText), target: targetDir, files, hotspotRanked: rankOf.size > 0, manifests, totalSourceFiles, unreadable, notRegular, outsideTarget, loops, unresolved };
}

export function renderPacket(packet: SimplifyPacket): string {
  const files = packet.files
    .map((f) => `### ${f.hotspotRank ? `[hotspot #${f.hotspotRank}] ` : ""}${f.path}\n\n\`\`\`ts\n${f.source}\n\`\`\``)
    .join("\n\n");
  const hotspotNote = packet.hotspotRanked
    ? "\nFiles are ordered by M3 hotspot rank (churn × complexity × coupling); the `[hotspot #N]`\nfiles are the highest-value refactoring candidates — review them first.\n"
    : "";
  // #396: fail loud rather than silently omit — a packet reviewer must be told when there is no
  // manifest to check, not left to assume dependency-tree claims are unverifiable for some other
  // reason (or worse, not notice at all).
  const manifestSection = packet.manifests.length
    ? packet.manifests.map((m) => `### ${m.path}\n\n\`\`\`json\n${m.source}\n\`\`\``).join("\n\n")
    : "No package.json was found under the scanned target. Treat every \"already in the dependency " +
      "tree\" claim as unverifiable and do not assert one.";
  // #1083 — this must be IN the artifact: the CLI's stderr scope line does not travel with --out,
  // so a reviewer/downstream consumer reading only packet.md never saw that most of the tree was
  // excluded, and the resulting verdict flowed into M6's record with no in-artifact caveat.
  const scopeNote = packet.totalSourceFiles > packet.files.length
    ? `\n**SCOPED REVIEW**: this packet covers ${packet.files.length} of ${packet.totalSourceFiles} source file(s) under the target (scoped to M3 hotspots, #621). The other ${packet.totalSourceFiles - packet.files.length} file(s) are NOT included here and are UNREVIEWED by this pass.\n`
    : "";
  // GitLab #2571: a folder the audit could not list is a population this pass never saw; the packet says so in the
  // artifact, as the scoped-review note does, rather than reading as a review of the whole tree.
  const folders = packet.unreadable.filter((path) => path.endsWith("/"));
  const unreadableFiles = packet.unreadable.filter((path) => !path.endsWith("/"));
  const plural = (count: number, word: string): string => `${count} ${word}${count === 1 ? "" : "s"}`;
  const unreadableNote = packet.unreadable.length
    ? `\n**NOT REVIEWED**: the audit could not ${[folders.length ? `list ${plural(folders.length, "folder")}` : undefined, unreadableFiles.length ? `read ${plural(unreadableFiles.length, "file")}` : undefined].filter(Boolean).join(" or ")} under the target (${packet.unreadable.map(printedPath).join(", ")}), so ${[folders.length ? `the source files beneath ${folders.length === 1 ? "the folder" : "those folders"}` : undefined, unreadableFiles.length ? `${unreadableFiles.length === 1 ? "the file" : "the files"} named` : undefined].filter(Boolean).join(" and ")} ${folders.length || unreadableFiles.length > 1 ? "are" : "is"} left out of this packet and not reviewed by this pass: not assessed, not clean. Grant read access (for example ${[folders.length ? "`chmod u+rx` on a folder" : undefined, unreadableFiles.length ? "`chmod u+r` on a file" : undefined].filter(Boolean).join(", ")}) and rerun to include ${packet.unreadable.length === 1 ? "it" : "them"}.\n`
    : "";
  const notRegularNote = packet.notRegular.length
    ? `\n**NOT REVIEWED**: ${plural(packet.notRegular.length, "file")} under the target (${packet.notRegular.map(printedPath).join(", ")}) ${packet.notRegular.length === 1 ? "is" : "are"} not regular (a named pipe, a device, or a link to one), so the audit did not open ${packet.notRegular.length === 1 ? "it" : "them"} and ${packet.notRegular.length === 1 ? "it is" : "they are"} left out of this packet and not reviewed by this pass: not assessed, not clean. No permission was refused; replace ${packet.notRegular.length === 1 ? "it" : "each"} with a regular file and rerun to include ${packet.notRegular.length === 1 ? "it" : "them"}.\n`
    : "";
  const one = packet.outsideTarget.length === 1;
  const outsideNote = packet.outsideTarget.length
    ? `\n**NOT REVIEWED**: ${plural(packet.outsideTarget.length, "link")} under the target (${packet.outsideTarget.map(printedPath).join(", ")}) ${one ? "resolves" : "resolve"} outside the scanned target (a name ending in / links to a folder), so the audit did not follow ${one ? "it" : "them"} and what ${one ? "it points" : "they point"} to is left out of this packet and not reviewed by this pass: not assessed, not clean. No permission was refused; bring the linked content inside the repository, or audit it as a target of its own, and rerun.\n`
    : "";
  const unresolvedNote = packet.unresolved.length
    ? `\n**NOT REVIEWED**: ${plural(packet.unresolved.length, "link")} under the target (${packet.unresolved.map(printedPath).join(", ")}) could not be resolved (${packet.unresolved.length === 1 ? "it points" : "they point"} at nothing, or somewhere the audit may not search), so the audit did not read ${packet.unresolved.length === 1 ? "it" : "them"} and ${packet.unresolved.length === 1 ? "it is" : "they are"} left out of this packet and not reviewed by this pass: not assessed, not clean. Where ${packet.unresolved.length === 1 ? "it leads" : "they lead"} is not known; repair ${packet.unresolved.length === 1 ? "it" : "each"} and rerun.\n`
    : "";
  const loopNote = packet.loops.length
    ? `\n${plural(packet.loops.length, "folder link")} under the target (${packet.loops.map(printedPath).join(", ")}) ${packet.loops.length === 1 ? "leads" : "lead"} back to a folder the audit was already inside, so ${packet.loops.length === 1 ? "it was" : "they were"} not followed again; the files there are in this packet under their own path.\n`
    : "";
  return `# M6 — simplification / reuse review pass

Target: ${packet.target}
${scopeNote}${unreadableNote}${notRegularNote}${outsideNote}${unresolvedNote}${loopNote}

You are ONE OF TWO independent reviewers (docs/design/m6-simplification-eval.md §3.5, #813) —
M6's paid verdict is never asserted from a single pass. Do not consult, or attempt to infer,
the other reviewer's output; your two writeups are compared mechanically afterwards
(\`tools/harvey-tsx src/cli/m6-agreement.ts <a.json> <b.json>\`), unanimous flags go to human
triage, and any split goes to a human adjudicator with both arguments — a split never goes
straight into a report. Apply the rubric below to the source that follows.

Three standing rules, from docs/design/m6-simplification-eval.md:

1. Reason about WHY the code is shaped the way it is, not just what shape it has. A hand-rolled
   primitive with a comment recording a deliberate tradeoff, and an abstraction a framework
   contract mandates, are NOT findings — see FALSE POSITIVES. Shape alone does not decide it.
2. M6's verdict is an opinion, not a fact. Say what you'd replace each item with and why; if you
   are not confident, say so rather than asserting. This output goes through human review before
   any client sees it.
3. The "already in the dependency tree" class is only appliable against the Dependency manifest
   section below — it is what's actually installed, not what a framework commonly implies. Don't
   assert dependency-tree membership from memory or convention.

## Verdict format — two-reviewer protocol (#813)

End your writeup with this machine-readable verdict block so independent passes can be
compared. Every file in this packet must appear exactly once: an unlisted file reads as
unreviewed and is reported loudly as uncompared — it does not default to "spare".

\`\`\`json
{
  "reviewer": "<model/session id unique to you>",
  "date": "<YYYY-MM-DD>",
  "target": "${packet.target}",
  "verdicts": [
    { "file": "<path exactly as its ### heading below>", "verdict": "flag | spare",
      "replacement": "<required when verdict is flag>",
      "confidence": "high | medium | low", "reason": "<one sentence>" }
  ]
}
\`\`\`

## The rubric

${packet.brief}

## Dependency manifest

${manifestSection}

## The source under review (${packet.files.length} file${packet.files.length === 1 ? "" : "s"})
${hotspotNote}
${files}
`;
}
