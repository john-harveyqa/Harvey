// GitLab #1373 — the path-identity half of the coverage-disclosure family (M1-LANG-00, M1-SFC-00,
// INFRA-SCOPE-00). MechanicalScanContext admits only paths the target-relative identity contract
// accepts (src/scan/target-path-identity.ts). A file whose name the contract refuses (a control
// character, a drive-letter prefix) is never read by a detector of the mechanical scan, so it is named
// here as not assessed by that scan rather than vanishing. The row speaks for the mechanical scan only
// (GitLab #1471): static-detect lists the target's files itself and reports in a file this row names. Before #1373 one such file made examined-unit validation
// refuse the whole mechanical scan, discarding every finding from the files that were assessable.
//
// REASON: the target-path identity contract refuses identities with control characters or a drive-letter prefix, so admission declines those files and this row names them
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-21: quick-scan on a target holding `src/a\b.ts` exited 1 with "examined-unit identity 2 is not a canonical target-relative path"; the backslash shape is now admitted, and the refused shapes are the ones targetPathIdentityProblem names
// FALSIFIER: test -f src/scan/target-path-identity.ts || exit 127; grep -q 'contains a control character' src/scan/target-path-identity.ts && exit 1 || exit 0
// TOUCHES: src/scan/target-path-identity.ts, src/scan/mechanical-context.ts

import type { Finding } from "../findings.js";
import { distinctPrinted, printedPath } from "./evidence-label.js";
import { isUnreadablePathError, SETTINGS_FILE_BYTE_LIMIT, statSafe } from "../fs-walk.js";
import { pathLeavesTarget } from "./folder-link-outside-target.js";
import { join } from "node:path";
import type { ContextAlias, LeftOutEntries } from "./mechanical-context.js";
import { targetPathIdentityProblem } from "./target-path-identity.js";
import type { PriorNameRefusals } from "./evidence-label.js";

const SHOWN = 10;

/** The rows that name the entries `countLeftOut` counts, for a producer's text. */
export const LEFT_OUT_ROWS = "M1-PATH-00, M1-UNREAD-00, M1-ALIAS-00 or M1-WIDE-00";

// GitLab #2117: how many entries the scan left out that a reader selecting by file name and skipped folder would have
// read, or that could lead to such a file: a folder that was not listed, and a link, which may lead to a folder whatever
// its name. A reader that found nothing has not shown absence while this is above zero.
export function countLeftOut(context: LeftOutEntries, reader: { selects: (name: string) => boolean; skips: (segment: string) => boolean }): number {
  const links = context.unfollowedLinks;
  // Each link counts once, at a name that passes no folder the reader skips: its row can be at one that does (GitLab #3908).
  const aliases = links
    ? [...context.unassessedAliases.filter((alias) => alias.kind === "special-file" || links.at(alias.path)?.path !== alias.path), ...links.below(".", (name) => !reader.skips(name))]
    : context.unassessedAliases;
  const paths = new Set([
    ...context.unadmittedPaths,
    ...context.unreadablePaths,
    ...context.wideDirectories.map((directory) => directory.path),
    ...aliases.map((alias) => ("kind" in alias && alias.kind === "special-file" ? alias.path : `${alias.path}/`)),
  ]);
  return [...paths].filter((path) => {
    const folders = path.split("/");
    const name = folders.pop()!;
    return !folders.some(reader.skips) && (name === "" || reader.selects(name));
  }).length;
}

/** What a row that counts files adds when `countLeftOut` is above zero: its share is of what was read. */
export function leftOutCountNote(unread: number): string {
  if (unread === 0) return "";
  return ` These counts are of the files this run read: ${unread === 1 ? "1 path that holds or could lead to such source was not read and is" : `${unread} paths that hold or could lead to such source were not read and are`} in none of them (listed in ${LEFT_OUT_ROWS}), and M1 reads partial for that whatever the share here is.`;
}

export const NAME_LISTING_ID = "M1-NAMES-00";

// GitLab#4095: the report masks a credential-shaped or held file or folder name from a listing of the audited tree. When that
// listing was not complete, the client report says so: a name it did not reach can print where only a sentence gives it.
export function nameListingDisclosure({ stopped, unreadable }: { stopped: boolean; unreadable: readonly string[] }): Finding | undefined {
  if (!stopped && unreadable.length === 0) return undefined;
  const folders = distinctPrinted(unreadable.slice(0, SHOWN), printedPath).join("; ");
  const more = unreadable.length > SHOWN ? `; and ${unreadable.length - SHOWN} more` : "";
  const reasons = [
    ...(stopped ? ["the tree holds more entries than the listing reads, so it stopped early"] : []),
    ...(unreadable.length > 0 ? [`the operating system refused a listing of ${unreadable.length} folder(s) (${folders}${more})`] : []),
  ].join(", and ");
  return {
    id: NAME_LISTING_ID,
    title: "Name masking incomplete: not every file and folder name of the audited tree was read",
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — credential-shaped name masking incomplete",
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Reason: ${reasons}. Provenance: the name listing this run made of the audited tree. Falsifier: run again on a tree this process can list completely, within the listing's entry limit; this row is then absent.`,
    impact: "A credential-shaped or held file or folder name among those not read can appear readable in this report where only a finding's sentence gives it.",
    fix: "Give the audit process permission to list every folder, or exclude generated folders so the tree is within the limit, then run again. Until then, read the report's sentences for such names before sharing it.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

const PRIOR_NAMES_ID = "M1-NAMES-01";

// GitLab#4095: a prior audit's name list is a file the client holds. The report says when an entry of it was refused, with
// the rule that refused it, or was followed although this run does not judge the name secret. The row names no entry.
export function priorNamesDisclosure({ refused, onPriorWord }: { refused: PriorNameRefusals; onPriorWord: number }): Finding | undefined {
  const unused = (count: number, why: string): string[] => (count > 0 ? [`${count} entries of the prior audit document's name list were not used, because ${why}`] : []);
  const readable = "so such a name may print readable in this report";
  const reasons = [
    ...unused(refused.malformed, "they are not a masked form of one file or folder name"),
    ...unused(refused.unjudged, `the name is under 4 characters or reads as ordinary words or numbers and this run does not hold a value that makes it secret, ${readable}`),
    ...unused(refused.ownText, `the name also stands in text Harvey itself writes in a report and this run does not judge it secret, ${readable}`),
    ...(onPriorWord > 0 ? [`${onPriorWord} name(s) are masked on the prior audit document's word, which this run does not judge secret itself`] : []),
  ].join("; ");
  if (!reasons) return undefined;
  return {
    id: PRIOR_NAMES_ID,
    title: "Name masking from the prior audit: not every entry rests on this run's own judgement",
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — prior name list not wholly used",
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Reason: ${reasons}. Provenance: the name list of the prior findings document given to this run. Falsifier: run again in a process holding the engagement credentials the prior run held, with the prior document unedited; this row is then absent.`,
    impact: "A name the prior audit masked may print readable here, or a name may be hidden that this run would have printed.",
    fix: "Check that the prior findings document is the one Harvey delivered, and run again in a process holding the engagement credentials the prior run held.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

export function checkUnadmittedTargetPaths(paths: readonly string[]): Finding[] {
  if (paths.length === 0) return [];
  const listed = [...paths].sort().slice(0, SHOWN)
    .map((path) => `${printedPath(path)} (${targetPathIdentityProblem(path) ?? "refused"})`)
    .join("; ");
  const more = paths.length > SHOWN ? `; and ${paths.length - SHOWN} more` : "";
  return [{
    id: "M1-PATH-00",
    title: `${paths.length} file${paths.length === 1 ? "" : "s"} with a path outside the target-relative identity contract not assessed`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — file path outside the target-relative identity contract not assessed",
    // Files declined at admission, counted: a population not assessed (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Harvey's mechanical scan admits a file only when its target-relative path is a canonical POSIX identity: "/" separates segments and every other byte, a backslash included, is a literal filename character. These files were present but declined at admission, shown percent-encoded with the reason: ${listed}${more}.`,
    impact: "These files were not admitted to the mechanical scan's path inventory: no detector of that scan read them and none of its examined-unit counts includes them, so the absence of a mechanical-scan finding in them is not assessed, not clean. Checks that list the target's files themselves may still have read them and may report findings in them: the static code-health checks, and the external binaries that walk the scan directory (Gitleaks, Semgrep). Every other file in the target was scanned by the mechanical scan and its findings are delivered.",
    fix: "Rename the files to printable names without a leading drive letter (for example `git mv`), then rerun the audit; or review them by hand for the same classes the mechanical scan checks.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

// GitLab #1829 — the alias half. The scan scope copies the target into a scratch directory and does not hold
// a link that resolves outside the target, loops, or names something missing, excluded or not copied
// (GitLab #3892), so the copy omits it and no reader of the copy could see through it: a `linked -> ../shared/package.json`
// left no row at all. The scope reports each one it refused (src/scan/scan-scope.ts), and this names them.
// `id` keeps the row unique per producer: M3 names its own links in M3-ALIAS-00 (GitLab #2259).
export function checkUnassessedAliases(aliases: readonly ContextAlias[], id = "M1-ALIAS-00"): Finding[] {
  if (aliases.length === 0) return [];
  const listed = [...aliases].sort((a, b) => a.path.localeCompare(b.path)).slice(0, SHOWN)
    // The inventory's reason quotes the name raw; a control character in it would reach the client text, so it is spelled encoded too.
    .map((alias) => `${printedPath(alias.path)} (${alias.reason.replaceAll(alias.path, printedPath(alias.path))})`)
    .join("; ");
  const more = aliases.length > SHOWN ? `; and ${aliases.length - SHOWN} more` : "";
  // GitLab #2129: a FIFO or device is not a link, so a row that holds one names it instead of calling it a symbolic link.
  const special = aliases.some((alias) => alias.kind === "special-file");
  const title = special
    ? `${aliases.length} ${aliases.length === 1 ? "entry" : "entries"} the scan did not follow or open not assessed`
    : aliases.length === 1 ? "1 symbolic link the scan did not follow not assessed" : `${aliases.length} symbolic links the scan did not follow not assessed`;
  return [{
    id,
    title,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — symbolic link outside the scanned tree not assessed",
    // Links and special files not followed or opened, counted: a population not assessed (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Harvey scans a scratch copy of the target. It never follows a symbolic link out of it, and it leaves out a link that loops or that names something missing, excluded or not copied${special ? "; it never opens a file that is not a regular file (a FIFO, a socket, a device)" : ""}. ${special ? "These entries were present but not followed or opened" : "These links were present but not followed"}, so nothing was read through them: ${listed}${more}. A link to a package.json, a lockfile or a source file outside the tree is a dependency root or source the audit did not examine.`,
    impact: "No M1-M11 detector, dependency advisory lookup or supply-chain check read anything through these links, so an absence of findings there is not assessed, not clean.",
    fix: "Bring the linked content inside the repository (or scan it as a target of its own), or point the link at a file or folder the scan reads, and rerun the audit; a link that loops needs the loop removed.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

// GitLab #1800 — the unreadable half. One file the process may not read (mode 000) used to abort the scope copy with
// EACCES and take the mechanical scan down with it. When the mechanical scan asks (resolveScanScope's
// skipUnreadable), the copy skips such a file and reports it, and this names it so the gap reaches the client. A
// directory the process may not list or search is named with a trailing slash (GitLab #2152).

// GitLab #2152: what the scan could not learn from an unreadable configuration input. The source inventory reads
// these (src/source-inventory.ts, collectConfigs); for one it may not read it runs with its defaults for that input.
const CONFIGURATION_INPUTS: readonly [RegExp, string][] = [
  [/^(?:tsconfig|jsconfig)(?:\.[\w.-]+)?\.json$/, "its compiler options, output directories, project references and path aliases were not read, so the source inventory excluded no compiler output it declares and resolved no import alias it defines"],
  [/^package\.json$/, "its workspaces, scripts and declared dependencies were not read, so the source inventory and the dependency checks ran without them"],
  [/^(?:pnpm-workspace\.yaml|\.npmrc)$/, "its workspace and package-manager settings were not read, so the source inventory used the defaults"],
  [/^(?:composer\.json|go\.mod)$/, "its module declaration was not read, so the source inventory used the defaults for that language root"],
  [/^(?:vite|vitest|next|nuxt|svelte|astro|stryker)\.config\.[\w.]+$|^stryker\.config\.json$/, "its build and output settings were not read, so the source inventory excluded no output directory it declares"],
];

/** Whether the file's content can declare settings (output directories, workspaces, module roots) the audit would otherwise apply. */
export function isConfigurationInput(path: string): boolean {
  const name = path.split("/").at(-1) ?? path;
  return CONFIGURATION_INPUTS.some(([pattern]) => pattern.test(name));
}

function unreadableConsequence(path: string): string | undefined {
  if (path.endsWith("/")) return "a directory the audit could not list or search: no file beneath it was read";
  const name = path.split("/").at(-1) ?? path;
  return CONFIGURATION_INPUTS.find(([pattern]) => pattern.test(name))?.[1];
}

// `id` keeps the row unique per producer, as detectUnwalkableSourceFindings does: the mechanical scan writes
// M1-UNREAD-00 and detect-static, which builds its own scope copy, writes M1-UNREAD-STATIC-00 (GitLab #2152).
// `words` lets a producer that reads the target in place (quality-scan, GitLab #2499) say so instead of describing a copy.
// `counted` holds the entries of `paths` that are not paths but Harvey's own words counting names it does not list, each
// with its reason (GitLab #4165): they are printed as written and are not counted as paths.
export function checkUnreadablePaths(entries: readonly string[], id = "M1-UNREAD-00", words?: { evidenceLead: string; impact: string; fix?: string }, counted: readonly { path: string; reason: string }[] = []): Finding[] {
  if (entries.length === 0) return [];
  const notPaths = counted.filter((entry) => entries.includes(entry.path));
  const paths = entries.filter((path) => !notPaths.some((entry) => entry.path === path));
  const alsoCounted = notPaths.map((entry) => ` Also not read: ${entry.path}: ${entry.reason}.`).join("");
  const andCounted = notPaths.length > 0 ? ", and more names counted that are not listed" : "";
  const sorted = [...paths].sort().slice(0, SHOWN);
  // GitLab #4084: two names that mask alike are still two entries.
  const shown = distinctPrinted(sorted, printedPath);
  const listed = sorted.map((path, i) => {
    const consequence = unreadableConsequence(path);
    return consequence ? `${shown[i]} (${consequence})` : shown[i];
  }).join("; ");
  const more = paths.length > SHOWN ? `; and ${paths.length - SHOWN} more` : "";
  const directories = paths.some((path) => path.endsWith("/"));
  return [{
    id,
    title: paths.length === 0 ? "Names too long to open, none of them listed, not assessed" : `${directories
      ? `${paths.length} ${paths.length === 1 ? "path" : "files or directories"}`
      : `${paths.length} file${paths.length === 1 ? "" : "s"}`} the audit could not read${andCounted} not assessed`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — file or directory the audit could not read not assessed",
    // Paths the operating system refused to read, counted: a population not assessed (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: paths.length === 0
      ? `Harvey scans a scratch copy of the target. Names in this target are longer than the system allows, and none of them is listed here.${alsoCounted}`
      : `${words?.evidenceLead ?? "Harvey scans a scratch copy of the target. The operating system did not let it read these paths (access was refused, or a path is longer than the system allows), so they were left out of the copy:"} ${listed}${more}.${alsoCounted}`,
    impact: words?.impact ?? "No M1-M11 module read these paths, so an absence of findings in them is not assessed, not clean. The mechanical (M1) scan copied and scanned the other files it could reach; a directory it could not list or search is named with a trailing slash, and no file beneath it was read; each other module states its own coverage in its own rows.",
    fix: words?.fix ?? "Grant the audit read access to these paths (for example `chmod u+r`), or shorten a path that is longer than the system allows, then rerun the audit; or review them by hand for the same classes the mechanical scan checks.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

// GitLab #3428: what M1-UNREAD-SIZE-00 says in place of the permission words, for a settings file over the bound that
// every reader in src/fs-walk.ts refuses it at.
export const OVERSIZE_SETTINGS_WORDS = {
  evidenceLead: `The checks that read package-manager settings stop at ${SETTINGS_FILE_BYTE_LIMIT / (1024 * 1024)} MiB a file. These files are larger, so those checks did not read them:`,
  impact: "What these files set was not assessed, so an absence of findings that depend on those settings is not a clean result.",
  fix: "Reduce each file to the settings it needs, then rerun the audit; or review its settings by hand.",
};

// GitLab #1440 (operator ruling 2026-12-10) — the over-wide half. The scratch copy reads each directory no further than
// the per-directory enumeration bound (DIRECTORY_ENTRY_LIMIT, src/fs-walk.ts) and leaves a wider one out instead of
// refusing the scan, so the copy names it with its reason and this row carries it to the client. detect-static names its
// own in M1-WIDE-STATIC-00 and M8 in M8-WIDE-00. A directory is named with a trailing `/`, the target root as `./`.
export function checkWideDirectories(directories: readonly { path: string; reason: string }[], id = "M1-WIDE-00", words?: { impact: string }): Finding[] {
  if (directories.length === 0) return [];
  const listed = [...directories].sort((a, b) => a.path.localeCompare(b.path)).slice(0, SHOWN)
    .map((directory) => `${printedPath(directory.path)} (${directory.reason})`)
    .join("; ");
  const more = directories.length > SHOWN ? `; and ${directories.length - SHOWN} more` : "";
  return [{
    id,
    title: `${directories.length} director${directories.length === 1 ? "y" : "ies"} wider than the per-directory enumeration bound not assessed`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — directory wider than the per-directory enumeration bound not assessed",
    // Directories left out of the copy for their width, counted: a population not assessed (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Harvey scans a scratch copy of the target and reads each directory no further than a fixed bound on its entries, so one very wide directory cannot exhaust memory. These directories were wider, so they were left out of the copy: ${listed}${more}.`,
    impact: words?.impact ?? "No M1 detector, dependency advisory lookup or supply-chain check read anything beneath these directories, so an absence of findings there is not assessed, not clean. Every other directory was copied and scanned. The static code-health checks (M5-M9) and mutation testing (M8) build their own copies and name a directory they left out in their own rows (M1-WIDE-STATIC-00, M8-WIDE-00).",
    fix: "Split the directory into subdirectories, or remove generated content from it, then rerun the audit; or review it by hand for the same classes the mechanical scan checks.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

// GitLab #4142: the folders and files the scans look for by a fixed name, and what each must be to be read. A committed
// file named `supabase/migrations` ended quick-scan with ENOTDIR; where a reader skips such an entry instead, this row
// keeps the skip from reading as a clean result.
const FIXED_LOCATIONS: Readonly<Record<string, "folder" | "file">> = {
  supabase: "folder",
  "supabase/migrations": "folder",
  "supabase/functions": "folder",
  "supabase/config.toml": "file",
  prisma: "folder",
  "prisma/schema.prisma": "file",
  public: "folder",
  ".github": "folder",
  ".github/workflows": "folder",
  ".github/actions": "folder",
};

/**
 * The fixed locations that hold the wrong kind of entry, from the scan's inventory: a file where a folder is read, or files
 * beneath a path read as a file. The inventory lists folders too, so `isFile` decides which entry is one.
 */
export function wrongKindInPaths(paths: readonly string[], isFile: (path: string) => boolean): string[] {
  return Object.entries(FIXED_LOCATIONS)
    .filter(([location, kind]) => paths.some((path) => (kind === "folder" ? path === location : path.startsWith(`${location}/`)) && isFile(path)))
    .map(([location]) => location);
}

/**
 * The same from the target in place, which also sees an empty folder, a socket and an untracked entry. A link that leads
 * out of the target or nowhere, and a path the audit may not read, are M1-ALIAS-00's and M1-UNREAD-00's to name.
 */
export function wrongKindOnDisk(root: string): string[] {
  return Object.entries(FIXED_LOCATIONS).filter(([location, kind]) => {
    const path = join(root, location);
    try {
      const found = statSafe(path);
      if (!found || pathLeavesTarget(root, path)) return false;
      return kind === "folder" ? !found.isDirectory() : found.isDirectory();
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      return false;
    }
  }).map(([location]) => location);
}

export function checkWrongKindEntries(locations: readonly string[]): Finding[] {
  if (locations.length === 0) return [];
  const listed = locations.map((location) => `${location} (the audit reads a ${FIXED_LOCATIONS[location]} there, and found something else)`).join("; ");
  return [{
    id: "M1-KIND-00",
    title: `${locations.length} fixed location${locations.length === 1 ? "" : "s"} holding the wrong kind of entry not assessed: ${locations.join(", ")}`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — fixed location holding the wrong kind of entry not assessed",
    // Locations a check reads by name and could not: a population not assessed (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Harvey reads these locations by name: ${listed}. Provenance: the kind of entry the scan found at each path of this target. Falsifier: put the named kind of entry there, or remove what is there, and rerun the audit; this row then no longer names it.`,
    impact: "The checks that read these locations had nothing there they could read as a schema, configuration, workflow or public-folder input, so the absence of a finding from them is not assessed, not clean. The rest of the target was scanned.",
    fix: "Move or rename what is at each named path, put the folder or file the project intends there, and rerun the audit.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}
