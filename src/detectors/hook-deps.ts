// M7 (code layer, #170) — missing React hook dependencies, via the battle-tested
// react-hooks/exhaustive-deps rule run programmatically (ESLint Linter API, no config files,
// no shelling out). The #170 catalog files it under render perf, so findings land in §3b
// alongside the other M7C classes.
//
// Deliberately NOT a re-implementation: the upstream rule's dependency analysis is years of
// hardened edge cases. We only adapt its messages into Finding[] (rolled up per file, like
// the other high-count classes).
//
// #230: a 6-repo triage found ~0 real stale-closure/refetch bugs among 31 raw hits — every one
// was the rule firing on an effect already keyed to a primitive id (its actual dependency
// behavior was fine; the rule just wants the literal name in the array too). Reported as an
// Info-severity style note, not a Perf finding — visible in the report but not counted as work.

import { Linter } from "eslint";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";
import type { Finding } from "../findings.js";
import type { SourceInput } from "./common.js";
import { proportionateGap } from "../scan/common.js";
import { SOURCE_FILE } from "./load-sources.js";

const HOOK_CALL = /\buse(Effect|LayoutEffect|InsertionEffect|Memo|Callback|ImperativeHandle)\s*\(/;

const linter = new Linter();

interface LintResult {
  hits: { line: number; message: string }[];
  fatalDiagnostic?: string;
}

function lintFile(file: SourceInput): LintResult {
  const messages = linter.verify(
    file.text,
    {
      files: ["**/*.ts", "**/*.tsx", "**/*.jsx", "**/*.mjs", "**/*.cjs", "**/*.mts", "**/*.cts"], // flat config only matches .js by default
      languageOptions: {
        parser: tseslint.parser as Linter.Parser,
        parserOptions: { ecmaFeatures: { jsx: true }, sourceType: "module" },
      },
      plugins: { "react-hooks": reactHooks as never },
      rules: { "react-hooks/exhaustive-deps": "warn" },
    },
    file.path,
  );
  // ESLint reports parse failures as fatal diagnostics instead of throwing. Keep those separate
  // from rule hits: a null ruleId means the hook-dependency pass never assessed this file.
  const fatal = messages.find((m) => m.fatal);
  return {
    hits: messages
      .filter((m) => m.ruleId === "react-hooks/exhaustive-deps")
      .map((m) => ({ line: m.line, message: m.message })),
    fatalDiagnostic: fatal?.message,
  };
}

export function detectHookDepFindings(files: SourceInput[]): Finding[] {
  const findings: Finding[] = [];
  const unparseable: { path: string; reason: string }[] = [];
  let n = 0;
  let attempted = 0; // the files the lint was run against: those with a dependency-taking hook call
  for (const file of files) {
    if (!SOURCE_FILE.test(file.path)) continue; // #1065: the loader's own filter, imported so the two can never drift apart
    if (!HOOK_CALL.test(file.text)) continue; // cheap pre-filter: no dep-taking hooks, no lint run
    attempted += 1;
    let result: LintResult;
    try {
      result = lintFile(file);
    } catch (error) {
      // #1083: this pass's own ESLint+typescript-eslint parser configuration failed on the file's
      // syntax. NOT a read failure — the shared loader (load-sources.ts) has no try/catch of its
      // own, so an unreadable file throws there and fails the whole pass loud before any file ever
      // reaches this detector. (The comment this replaces asserted "the other detectors already
      // skip it too" — unverified, and contradicted by `grep 'limitations.push|notes.push' src` :
      // no detector anywhere records a skip.) Counted below instead of silently dropped.
      unparseable.push({ path: file.path, reason: error instanceof Error ? error.message : "ESLint threw a non-Error value" });
      continue;
    }
    if (result.fatalDiagnostic) {
      unparseable.push({ path: file.path, reason: result.fatalDiagnostic });
      continue;
    }
    const { hits } = result;
    const first = hits[0];
    if (!first) continue;
    findings.push({
      id: `M7H-${String(++n).padStart(2, "0")}`,
      status: "Open",
      category: "Performance",
      title: `Hook dependency-list style note (${hits.length}× in ${file.path})`,
      severity: "Info",
      confidence: "Likely",
      taxonomy: "M7 — Missing hook dependencies",
      location: `${file.path}:${first.line}`,
      evidence: `react-hooks/exhaustive-deps: ${first.message}${hits.length > 1 ? ` (first of ${hits.length} in this file)` : ""} — a lint-style signal, not confirmed as a stale-closure or refetch bug.`,
      impact: "Usually benign (the rule wants the literal name added even when the effect's actual behavior is already correct); confirm before treating as a real stale-closure/refetch bug.",
      fix: "Apply the rule's suggested dependency list; if a dep changes every render, stabilize it (useMemo/useCallback) instead of omitting it.",
      value: 1,
      ease: 4,
      safety: 4,
    });
  }
  if (unparseable.length > 0) {
    // Units the lint could not read out of the files it was run against: proportionate at or below 5% and 10 files, so a method
    // note; above either, a core step that did not run and M7 reads partial (operator rulings 2026-12-17 and 2026-12-20, GitLab#3069).
    const gap = proportionateGap(unparseable.length, attempted, "files with a dependency-taking hook call");
    const files = `${unparseable.length} file${unparseable.length === 1 ? "" : "s"}`;
    findings.push({
      id: "M7H-00",
      coverageClass: gap.coverageClass,
      status: "Open",
      category: "Coverage",
      title: gap.coverageClass === "method-limit" ? `Hook-dependency lint read all but ${files} of ${attempted}` : `Hook-dependency lint could not parse ${files}`,
      severity: "Info",
      confidence: "N/A",
      taxonomy: "M7 — Hook-dependency lint parse failure",
      location: unparseable.slice(0, 5).map(({ path }) => path).join(", ") + (unparseable.length > 5 ? `, +${unparseable.length - 5} more` : ""),
      evidence: `react-hooks/exhaustive-deps ${gap.coverageClass === "method-limit" ? "ran on every other file; it cannot read" : "could not be run against"}: ${unparseable.map(({ path, reason }) => `${path} (${reason})`).join(", ")} — this pass's ESLint+typescript-eslint configuration could not parse ${unparseable.length === 1 ? "the file" : "these files"}. ${gap.sentence}`,
      impact: gap.coverageClass === "method-limit"
        ? "A missing or stale hook-dependency issue in these specific files is outside what this pass's parser reads; every other file with a dependency-taking hook was linted."
        : "Any missing/stale hook-dependency issue in these specific files is NOT assessed by this pass.",
      fix: "Review these files by hand for missing-dependency / stale-closure bugs in useEffect/useMemo/useCallback/useLayoutEffect/useInsertionEffect/useImperativeHandle.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    });
  }
  return findings;
}
