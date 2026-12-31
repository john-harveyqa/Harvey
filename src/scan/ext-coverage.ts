// #1065 — the file-EXTENSION half of the coverage-disclosure family (M1-LANG-00 for languages M1
// cannot read, M1-SFC-00 for single-file components, INFRA-SCOPE-00 for infrastructure). It exists
// because the class it guards already bit us once: until 2026-07-25 the shared loader's SOURCE_FILE
// regex omitted `.js`/`.cjs`, so every loadSources-based pass (M5/M6/M7/M8/M9 and the M1 AST
// detectors) read almost nothing on a JavaScript codebase — and NOTHING in the output said so,
// because the only guard counted `package.json` as a scanned source file.
//
// The point of this row is that it is INDEPENDENT of the loader's own filter. SOURCE_LIKE below is
// a deliberately separate literal: it is the yardstick ("files a JS/TS product plausibly keeps its
// logic in"), and the LOADED paths handed in are ground truth. If the two ever disagree again —
// a new extension, an over-broad exclusion, a bug in the walk — the ratio moves and this row fires,
// without anyone having to remember to update it. Sharing the loader's regex would make the check
// tautological, which is exactly how the original gap stayed invisible.
//
// Falsifier: `pnpm detect-static <target>` on a tree of .js files must print a product-source count
// matching the .js file count, and must NOT emit M1-EXT-00.

import { readFileSync } from "node:fs";
import { extname, join, relative, sep } from "node:path";
import { readEntriesSafe, WalkedFolders } from "../fs-walk.js";
import { EXCLUDED_DIR, isGeneratedSource } from "../detectors/load-sources.js";
import type { Finding } from "../findings.js";
import { printedPath, redactedPath } from "./evidence-label.js";

// Independent of load-sources.ts's SOURCE_FILE by design (see header). Every JS/TS-family
// extension a product's own logic can live in.
const SOURCE_LIKE = /\.[cm]?[jt]sx?$/;

// Fire when at least this share of the target's source-like files went unread. Below it the
// shortfall is a stray minified vendor script, not a coverage hole worth a report row.
const UNREAD_SHARE_THRESHOLD = 0.1;

// The client's configurations decide how many different exclusion reasons there are.
const REASONS_SHOWN = 10;

// GitLab #3990: why this run's loader was handed a file it then left unread for a reason other than its name.
interface UnloadedCauses {
  excludedBy?: (path: string) => string | undefined;
  tooDeep?: ReadonlySet<string>;
}

interface Unread {
  byExtension: Map<string, number>;
  generated: number;
  excluded: Map<string, { files: number; example: string }>;
  tooDeep: number;
  danglingLinks: number;
  example: string | undefined;
}

function scan(dir: string, loaded: Set<string>, causes: UnloadedCauses): { loadedCount: number; unread: Unread } {
  const unread: Unread = { byExtension: new Map(), generated: 0, excluded: new Map(), tooDeep: 0, danglingLinks: 0, example: undefined };
  let loadedCount = 0;
  const walked = new WalkedFolders(dir);
  const walk = (current: string): void => {
    const { entries, dangling } = readEntriesSafe(current);
    // #1451's residual, counted rather than chosen silently. Every walk in Harvey now SKIPS a
    // committed symlink whose target does not resolve — it has to, since following one throws and
    // discards the whole pass. A skipped link named `foo.ts` is nonetheless a source file nobody
    // read, and this row's whole job is loaded-vs-present. The population observed in the wild is
    // `.env` and `LICENSE.md` (5 links across the 15 #899 targets, none source-like), so this
    // ordinarily contributes 0 — which is the point: if it ever stops being 0, the row says so
    // instead of the file vanishing between "present" and "loaded".
    for (const name of dangling) {
      if (!SOURCE_LIKE.test(name)) continue;
      unread.danglingLinks += 1;
      unread.example ??= relative(dir, join(current, name)).split(sep).join("/");
    }
    for (const item of entries) {
      const { name: entry, path: full, isDirectory } = item;
      if (isDirectory) {
        if (!EXCLUDED_DIR.test(entry) && walked.enter(item)) walk(full);
        continue;
      }
      if (!SOURCE_LIKE.test(entry)) continue;
      const rel = relative(dir, full).split(sep).join("/");
      if (loaded.has(rel)) {
        loadedCount += 1;
        continue;
      }
      unread.example ??= rel;
      // The inventory left it out before its name or text mattered, so its extension is not the cause.
      const reason = causes.excludedBy?.(rel);
      if (reason !== undefined) {
        const group = unread.excluded.get(reason);
        if (group) group.files += 1;
        else unread.excluded.set(reason, { files: 1, example: rel });
        continue;
      }
      // Why it went unread, asked of the FILE rather than inferred from the loader's filter — the
      // filter is the thing under test, so reading the answer off it would make this tautological.
      if (isGeneratedSource(entry, readFileSync(full, "utf8"))) unread.generated += 1;
      else if (causes.tooDeep?.has(rel)) unread.tooDeep += 1;
      else unread.byExtension.set(extname(entry), (unread.byExtension.get(extname(entry)) ?? 0) + 1);
    }
  };
  walk(dir);
  return { loadedCount, unread };
}

// A reason ends with a path the client chose.
const printedReason = (reason: string): string => redactedPath(reason).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (char) => encodeURIComponent(char));

function excludedSummary(excluded: Unread["excluded"]): string {
  const ranked = [...excluded].sort((a, b) => b[1].files - a[1].files || a[0].localeCompare(b[0]));
  const shown = ranked.slice(0, REASONS_SHOWN).map(([reason, { files, example }]) => `${printedReason(reason)} (${files} file${files === 1 ? "" : "s"}, e.g. ${printedPath(example)})`);
  const rest = ranked.slice(REASONS_SHOWN);
  if (rest.length) shown.push(`and ${rest.length} more reason(s) covering ${rest.reduce((sum, [, group]) => sum + group.files, 0)} file(s)`);
  return shown.join("; ");
}

export function checkUnreadSourceExtensions(dir: string, loadedPaths: string[], causes: UnloadedCauses = {}): Finding[] {
  const { loadedCount, unread } = scan(dir, new Set(loadedPaths), causes);
  const excludedCount = [...unread.excluded.values()].reduce((sum, group) => sum + group.files, 0);
  const unreadCount = unread.generated + excludedCount + unread.tooDeep + unread.danglingLinks + [...unread.byExtension.values()].reduce((a, b) => a + b, 0);
  const total = loadedCount + unreadCount;
  // An excluded file present in the scanned tree is stated at any share: the threshold is for stray vendor scripts.
  if (total === 0 || (excludedCount === 0 && unreadCount / total < UNREAD_SHARE_THRESHOLD)) return [];

  const ranked = [...unread.byExtension.entries()].sort((a, b) => b[1] - a[1]);
  const extSummary = ranked.map(([ext, n]) => `${ext} (${n} file${n === 1 ? "" : "s"})`).join("; ");
  const parts = [
    ...(ranked.length ? [`extensions the source loader does not read: ${extSummary}`] : []),
    ...(excludedCount ? [`${excludedCount} file(s) left out by the source inventory, not because of their extension: ${excludedSummary(unread.excluded)}`] : []),
    ...(unread.tooDeep ? [`${unread.tooDeep} file(s) nested too deeply to parse (named in the deep-nesting coverage row)`] : []),
    ...(unread.generated ? [`${unread.generated} minified/generated file(s) excluded by decision (machine-generated output is not fixable in place)`] : []),
    ...(unread.danglingLinks ? [`${unread.danglingLinks} committed symlink(s) with a source extension whose target does not resolve in this checkout — skipped by every walk, because following one throws (#1451)`] : []),
  ];

  return [
    {
      id: "M1-EXT-00",
      title: `Source files not read by the static passes: ${unreadCount} of ${total}`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — source files not read by the static/AST passes",
      // Source the loader does not read (an unread extension, a configured boundary, a tree too deep), or links it could not follow, is a population not read; files excluded by decision as generated or minified are an exclusion the report states (GitLab#3044).
      coverageClass: ranked.length > 0 || excludedCount > 0 || unread.tooDeep > 0 || unread.danglingLinks > 0 ? "core-not-run" : "optional-scope",
      location: "(repo-wide)",
      status: "Open",
      evidence: `The static/AST passes loaded ${loadedCount} of ${total} source-like files under the target (${Math.round((loadedCount / total) * 100)}%). Not read — ${parts.join("; ")}${unread.example ? `; e.g. ${redactedPath(unread.example)}` : ""}.`,
      impact:
        "M5 (dead code), M6 (hand-rolled indicators), M7 (code-tier performance), M8 (test intent), M9 (App Router boundaries) and the TypeScript-side M1 tenant-scope/BOLA detectors report status having read only part of the codebase. Recorded so that the absence of findings for the unread files reads as 'not assessed', not 'assessed and clean'.",
      fix: "Review the unread files by hand for the classes Harvey's static passes check (dead code, duplication, perf anti-patterns, auth/tenant scoping). If an extension listed here is genuinely product source, add it to SOURCE_FILE in src/detectors/load-sources.ts and re-run."
        + (excludedCount ? " Where the source inventory left a file out, check the configuration the reason names: if it declares a folder of authored source as output or as a dependency store, correct it and re-run." : ""),
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}
