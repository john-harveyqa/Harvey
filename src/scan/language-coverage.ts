// #871 — languages M1's own analysis cannot read. MEASURED 2026-07-23: all 92 `harvey-*` semgrep
// rules in src/scan/rules/semgrep/ declare `languages: [javascript, typescript]`, and every
// tenant-scope AST detector parses TypeScript. So a Python worker, Go service or Ruby admin tool in
// the same repo, talking to the same tables, bypasses RLS with exactly the same effect as a broken
// policy — and M1 neither analyses it nor says it did not.
//
// This is the fail-loud half only, deliberately: the recommendation on #871 is NOT to chase
// multi-language SAST (that is ASPM's game). Detect the languages, count the files, disclose.
//
// Honest scope of the disclosure: Harvey's semgrep invocation also loads the third-party packs
// p/owasp-top-ten, p/secrets and p/security-audit (src/scan/semgrep.ts), which DO cover several of
// these languages for generic issues. What no rule covers is TENANT ISOLATION in them — that is
// what this row says, rather than the broader (and false) "not scanned at all".

import { extname, relative, sep } from "node:path";
import { readEntriesSafe, WalkedFolders } from "../fs-walk.js";
import { SOURCE_FILE as ANALYSED_FILE } from "../detectors/load-sources.js";
import type { Finding } from "../findings.js";
import { proportionateGap } from "./common.js";
import { redactedPath } from "./evidence-label.js";
import type { AdmittedFiles, LeftOutEntries } from "./mechanical-context.js";
import { countLeftOut, leftOutCountNote } from "./path-identity-coverage.js";

// Server-side languages a second service in a multi-tenant repo is plausibly written in. Extension
// → display name; anything else (including .js/.ts, which M1 does analyse) is ignored.
export const UNANALYSED_LANGUAGES: Record<string, string> = {
  ".py": "Python",
  ".go": "Go",
  ".rb": "Ruby",
  ".java": "Java",
  ".kt": "Kotlin",
  ".php": "PHP",
  ".cs": "C#",
  ".rs": "Rust",
  ".ex": "Elixir",
  ".exs": "Elixir",
  ".scala": "Scala",
};

const NAMED_PATH_LIMIT = 10;
export const EXCLUDED_DIR = /^(node_modules|\.git|\.next|dist|build|coverage|out|vendor|venv|\.venv|__pycache__|target)$/;

interface LanguageHits {
  files: number;
  example: string;
  // The first paths seen, kept to the count bound (10) so a method note can name every file it counts.
  paths: string[];
}

// What the count reads: a directory it lists itself (a direct caller with no scan context), or a
// mechanical scan context's admitted files (GitLab #2117). The context lists the tree in the same
// order this walk does, so the example path and the named paths are the same ones.
function countUnanalysedLanguages(target: string | AdmittedFiles): { byLanguage: Map<string, LanguageHits>; analysedCount: number } {
  const byLanguage = new Map<string, LanguageHits>();
  let analysedCount = 0;
  const count = (entry: string, relPath: string): void => {
    const language = UNANALYSED_LANGUAGES[extname(entry)];
    if (!language) {
      if (ANALYSED_FILE.test(entry)) analysedCount += 1;
      return;
    }
    const hit = byLanguage.get(language);
    if (hit) {
      hit.files += 1;
      if (hit.paths.length < NAMED_PATH_LIMIT) hit.paths.push(relPath);
    } else byLanguage.set(language, { files: 1, example: relPath, paths: [relPath] });
  };
  if (typeof target !== "string") {
    for (const path of target.paths) {
      const segments = path.split("/");
      const entry = segments.pop()!;
      if (!UNANALYSED_LANGUAGES[extname(entry)] && !ANALYSED_FILE.test(entry)) continue;
      if (segments.some((segment) => EXCLUDED_DIR.test(segment)) || target.admittedFileSize(path) === undefined) continue;
      count(entry, path);
    }
    return { byLanguage, analysedCount };
  }
  const dir = target;
  const walked = new WalkedFolders(dir);
  const walk = (current: string): void => {
    for (const item of readEntriesSafe(current).entries) {
      const { name: entry, path: full, isDirectory } = item;
      if (isDirectory) {
        if (!EXCLUDED_DIR.test(entry) && walked.enter(item)) walk(full);
        continue;
      }
      count(entry, relative(dir, full).split(sep).join("/"));
    }
  };
  walk(dir);
  return { byLanguage, analysedCount };
}

export function checkUnanalysedLanguages(target: string | (AdmittedFiles & LeftOutEntries)): Finding[] {
  const { byLanguage, analysedCount } = countUnanalysedLanguages(target);
  if (byLanguage.size === 0) return [];

  const ranked = [...byLanguage.entries()].sort((a, b) => b[1].files - a[1].files);
  const summary = ranked.map(([lang, hit]) => `${lang} (${hit.files} file${hit.files === 1 ? "" : "s"}, e.g. ${redactedPath(hit.example)})`).join("; ");
  // GitLab#3076 (operator ruling 2026-12-18): proportionate, as for Semgrep. The population is the source files this walk
  // recognises: the JavaScript/TypeScript files M1 reads (the loader's own pattern) plus the files in the languages above.
  const unanalysed = ranked.reduce((sum, [, hit]) => sum + hit.files, 0);
  const gap = proportionateGap(unanalysed, analysedCount + unanalysed, "source files M1 recognises (the JavaScript/TypeScript files it reads and the files in the languages above)", (shown) => `${unanalysed} of the ${analysedCount + unanalysed} source files M1 recognises (the JavaScript/TypeScript files it reads and the files in the languages above) are in a language it has no tenant-isolation rules for (${shown}%)`);
  const method = gap.coverageClass === "method-limit";
  const unread = typeof target === "string" ? 0 : countLeftOut(target, { selects: (name) => UNANALYSED_LANGUAGES[extname(name)] !== undefined || ANALYSED_FILE.test(name), skips: (segment) => EXCLUDED_DIR.test(segment) });
  const named = method ? ` The files: ${ranked.map(([lang, hit]) => `${lang} (${hit.paths.map(redactedPath).join(", ")})`).join("; ")}.` : "";
  return [
    {
      id: "M1-LANG-00",
      // GitLab#3165: a method note says what the step examined and what its rules do not establish; only a core gap says the files were not assessed.
      title: method
        ? `Tenant-isolation rules read JavaScript/TypeScript only: ${unanalysed} ${ranked.map(([lang]) => lang).join("/")} file${unanalysed === 1 ? " is" : "s are"} outside them`
        : `Tenant isolation not assessed in ${ranked.map(([lang]) => lang).join("/")} source`,
      severity: "Info",
      confidence: "N/A",
      category: "Multi-tenant isolation",
      taxonomy: "Coverage — non-JS/TS source not analysed for tenant isolation",
      location: "(repo-wide)",
      status: "Open",
      coverageClass: gap.coverageClass,
      evidence: `Source files in languages M1 cannot analyse were found in the target: ${summary}. ${gap.sentence}${leftOutCountNote(unread)}${named} Harvey's tenant-isolation rules are JavaScript/TypeScript-only (every custom semgrep rule declares \`languages: [javascript, typescript]\`, and the tenant-scope AST detectors parse TypeScript). The third-party packs Harvey also runs (p/owasp-top-ten, p/secrets, p/security-audit) cover some of these languages for generic issues, but none of them is tenant-isolation aware.`,
      impact: method
        ? `M1 ran its tenant-isolation checks over the JavaScript/TypeScript source; its rules do not read these languages, so they do not establish whether code in these files filters its queries by tenant. A service in one of these languages that queries the same tables bypasses RLS with exactly the same effect as a broken policy, so the absence of M1 findings for these files is not a statement that they are scoped. ${unread === 0 ? "The share is within the bounds, so M1 stays assessed" : "The share of what was read is within the bounds, so this row does not lower M1"} and this row names where to look.`
        : "A service in one of these languages that queries the same tables bypasses RLS with exactly the same effect as a broken policy — and it was NOT assessed for tenant scoping. Recorded so the absence of M1 findings for this code reads as 'not assessed', not 'assessed and clean'. The share is above a bound, so M1 reads partial.",
      fix: "Review data access in these files by hand: every query must filter on the tenant/owner column, and any service-role/superuser database credential used from them must not be reachable by user input.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}
