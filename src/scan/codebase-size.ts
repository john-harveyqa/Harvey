// #1044 — the codebase-size measurement the pricing page sells.
//
// site/app/pricing/page.tsx tells a prospect their size is "measured automatically during the free
// scan" and that the free scan "doubles as an instant, transparent quote". Nothing measured it: the
// operator sized repos by hand, so the quote was neither instant nor auditable, and two clients with
// identically-sized repos could land in different price bands with no reproducible basis.
//
// The definition, written down here because "transparent" is the claim being backed:
//   • COUNTED: non-blank lines of JS/TS application source (.ts/.tsx/.js/.jsx/.mjs/.cjs/.mts/.cts)
//     — the language family Harvey's modules actually analyse. Tests count: they are code the client
//     wrote and M8 assesses. Comments count: they are written and maintained.
//   • NOT COUNTED: everything JSCPD_IGNORE_GLOBS excludes from the M4 duplication scan — node_modules,
//     dist/.next, generated/, *.gen.ts, database.types.ts, types_db.ts, vendor, patches, demo. That
//     list is IMPORTED, not re-declared, so the pricing FAQ's "our dead-code and duplication modules
//     already detect it" is literally true rather than an adjacency argument.
//   • ALSO NOT COUNTED: build output and VCS metadata (build/, coverage/, out/, .turbo/, .git/).
//     Absent from the M4 list because they are not duplication-relevant, but a client must never be
//     billed for a coverage report or a compiled bundle.
//
// Bands mirror site/app/pricing/page.tsx verbatim. They are LINE-COUNT ONLY: the site's "monorepo /
// regulated" route into Enterprise is an operator judgement this tool does not make, and the report
// says so rather than letting a small-LOC regulated app read as a settled Small quote.

import { relative, sep } from "node:path";
import { isUnreadablePathError, readEntriesSafe, readFileInside, RefusedTargetFileError, WalkedFolders, pathIsTooLong } from "../fs-walk.js";
import { JSCPD_IGNORE_GLOBS, matchesGlob } from "../quality-scan.js";
import { folderLinkLeavesTarget } from "./folder-link-outside-target.js";
import { inventoryAsDeclared, productSourceInventory, type ProductSourceInventory } from "../source-inventory.js";

export type SizeBand = "small" | "medium" | "large" | "enterprise";

export interface CodebaseSize {
  loc: number;
  files: number;
  excludedFiles: number; // generated/vendored/build source files deliberately left out of the quote
  band: SizeBand;
  bandLabel: string; // the pricing table's own wording for this band
  definition: string; // how the number was produced — shipped WITH the number, never separately
  notQuoted?: { loc: number; files: number }; // read by the scan, left out of the quote (GitLab #3941)
}

const SOURCE_FILE = /\.(m|c)?[jt]sx?$/;
const BANDS: { under: number; band: SizeBand; label: string }[] = [
  { under: 10_000, band: "small", label: "Small · under 10k lines" },
  { under: 50_000, band: "medium", label: "Medium · 10k–50k lines" },
  { under: 150_000, band: "large", label: "Large · 50k–150k lines" },
  { under: Number.POSITIVE_INFINITY, band: "enterprise", label: "Enterprise · 150k+ / monorepo / regulated" },
];

const DEFINITION =
  "Non-blank lines of JS/TS application source (.ts/.tsx/.js/.jsx/.mjs/.cjs), tests included. " +
  "Generated, dependency and build output is excluded using the same configuration-derived product " +
  "inventory and generated-file rules as the M4 duplication module. Bands are line-count only — a monorepo or " +
  "a regulated app is custom-quoted regardless of size, which is an operator judgement, not this " +
  "measurement.";

/** What the scan read: the quoted lines and any it read without quoting them. */
export function readPopulation(size: CodebaseSize): { loc: number; files: number } {
  return { loc: size.loc + (size.notQuoted?.loc ?? 0), files: size.files + (size.notQuoted?.files ?? 0) };
}

/**
 * The quoted size. While a configuration is unread the scan keeps what a configuration declares as output, which may be
 * a compiled bundle, so the quote takes each declaration at its word and says how many files that left uncounted.
 *
 * `disclosedUnreadable`: paths the caller's scan already named as unreadable (a directory with a trailing `/`); they
 * are left out instead of ending the measurement with EACCES (GitLab #2218). Any other path the audit may not read
 * still throws.
 */
export function measureCodebaseSize(root: string, inventory: ProductSourceInventory = productSourceInventory(root), disclosedUnreadable: Pick<ReadonlySet<string>, "has"> = new Set()): CodebaseSize {
  const scanned = countSource(root, inventory, disclosedUnreadable);
  const declared = inventoryAsDeclared(inventory);
  if (!declared) return scanned;
  const quoted = countSource(root, declared, disclosedUnreadable);
  const files = scanned.files - quoted.files;
  if (files === 0) return quoted;
  return {
    ...quoted,
    notQuoted: { loc: scanned.loc - quoted.loc, files },
    definition: `${quoted.definition} Also not counted: ${files.toLocaleString("en-US")} file(s) that a configuration marks as output or as a staged copy. The scan keeps them as candidate source because a TypeScript configuration may not have been read in full.`,
  };
}

function countSource(root: string, inventory: ProductSourceInventory, disclosedUnreadable: Pick<ReadonlySet<string>, "has">): CodebaseSize {
  let loc = 0;
  let files = 0;
  let excludedFiles = 0;
  let unopened = 0;
  const disclosed = (path: string, error: unknown): boolean => isUnreadablePathError(error) && disclosedUnreadable.has(path);

  // `excluded` propagates down: once a directory matched a generated/vendored glob, everything under
  // it is counted as excluded rather than re-tested (and rather than silently vanishing — the count
  // is what makes "generated and vendored code doesn't count" a visible fact, not a promise).
  // The #944 dangling-symlink guard, verbatim from mutation-scan's walkRelPaths — a bare
  // `statSync(full).isDirectory()` FOLLOWS the link and throws ENOENT on a dangling one. Committed
  // dangling links are routine (liam's `frontend/apps/app/.env`, dub's EE `LICENSE.md`, cal-diy's
  // `packages/prisma/.env` — all three crashed the 2026-07-28 breadth sweep here). This walker runs
  // near the END of quick-scan, so the throw discarded a completed M1 pass: 118–235 s of semgrep,
  // secrets and dependency work, and every finding it produced, on 3 of 15 wild repos.
  const walked = new WalkedFolders(root);
  const walk = (dir: string, excluded: boolean): void => {
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = readEntriesSafe(dir);
    } catch (error) {
      if (disclosed(`${relative(root, dir).split(sep).join("/")}/`, error)) return;
      // GitLab #4104: this walk alone enters the package stores, so no row names what is too long to open by their own
      // names. Nothing under an excluded directory is read; only its count falls short, and the definition says so.
      if (excluded && isUnreadablePathError(error) && pathIsTooLong(dir)) {
        unopened++;
        return;
      }
      throw error;
    }
    for (const item of listing.entries) {
      const { name: entry, path: full, isDirectory: isDir } = item;
      const rel = relative(root, full).split(sep).join("/");
      const inventoryExclusions = inventory.exclusionsFor(rel);
      // VCS metadata and installed node_modules can be skipped without opening them: they are
      // universal dependencies, not a measured contextual population. Package stores and other
      // configuration-derived directories must still be walked so `excludedFiles` is the physical
      // population disclosed to the client rather than a count of matched directory names.
      if (isDir && inventoryExclusions.some((exclusion) => exclusion.path === ".git" || exclusion.path === "node_modules")) continue;
      const skip = excluded
        || inventoryExclusions.length > 0
        || (!isDir && JSCPD_IGNORE_GLOBS.some((glob) => matchesGlob(glob, rel)));
      if (isDir) {
        if (!folderLinkLeavesTarget(root, item) && walked.enter(item)) walk(full, skip);
      } else if (SOURCE_FILE.test(entry)) {
        if (skip) excludedFiles += 1;
        else {
          let text: string;
          try {
            // GitLab #2218: a link out of the target is not the client's code to price, and a FIFO would block.
            text = readFileInside(root, full);
          } catch (error) {
            if (error instanceof RefusedTargetFileError || disclosed(rel, error)) continue;
            throw error;
          }
          files += 1;
          loc += text.split("\n").filter((line) => line.trim() !== "").length;
        }
      }
    }
  };

  walk(root, false);
  const { band, label } = BANDS.find((b) => loc < b.under)!;
  const definition = unopened === 0 ? DEFINITION
    : `${DEFINITION} The excluded file count leaves out what is under ${unopened.toLocaleString("en-US")} folder name(s) inside excluded directories that are longer than the system opens.`;
  return { loc, files, excludedFiles, band, bandLabel: label, definition };
}
