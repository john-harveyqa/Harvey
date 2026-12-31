// Free-report presentation of dependency advisories (GitLab #1543, operator ruling 2026-10-23).
//
// Since #1509 an OSV match on a lockfile-resolved or exactly pinned version is high tier, so a client
// with an old lockfile reaches the free report with hundreds of dependency rows (555 on the
// calibration target, before this change). The ruling: show each advisory's REAL severity (they were
// printed "[Info]"), roll the rows up per package, keep dev dependencies but label them, and keep
// every advisory row available in the full export.
//
// This is presentation only. buildQuickScanReport still computes the grade from the graded set alone
// (Dependency CVE stays in NON_GRADING_CATEGORIES); nothing here feeds back into it. The rollup is a
// partition of the rows it was given: `advisories` carries every one of them, complete, in the
// --json report and the unlocked report, and the text renderer states that the rolled-up rows are
// there (the #267 handrolled rollup's rule: the report never truncates, only the printing does).

import type { DependencyReachability, Finding, Severity } from "./findings.js";
import { SEVERITIES } from "./findings.js";
import type { DiagnosisFinding } from "./quick-scan.js";
import { byReachabilityThenSeverity } from "./scan/dep-reachability.js";
import { printedLocation } from "./scan/evidence-label.js";
import { instanceSource, instanceVersion } from "./scan/dep-review-queue.js";
import { BERRY_DISCLOSURE } from "./scan/lockfile-artifact-source.js";
import { DEV_ONLY_DECLARED, EXACT_PIN_UNCHECKED, EXACT_PIN_UNCHECKED_LEFT_OUT, upgradeTarget, type UpgradeTarget } from "./scan/osv-remediation.js";

/** A limit on what a row's high tier rests on, restated once per package so a reader of the free report,
 *  which prints no per-row evidence, can tell these rows from content-matched ones. The sentence is the
 *  producer's own, not a new policy. */
export interface ProvenanceCaveat {
  kind: "yarn-berry-checksum-not-compared" | "exact-pin-no-provenance-check";
  /** The plain-language name of the limit, for the free report's one-line heading. */
  label: string;
  rows: number;
  sentence: string;
}

export interface DependencyAdvisoryRollup {
  package: string;
  version: string;
  /** The lockfile (or manifest) the advisories were matched in. */
  source: string;
  advisoryCount: number;
  worstSeverity: Severity;
  severityCounts: Partial<Record<Severity, number>>;
  /** The release to upgrade to, from the advisories' own fix sentences; absent when a row names no concrete fix. */
  upgrade?: UpgradeTarget;
  /** From the lockfile proof the review queue recorded (DEP-REVIEW-00), or the manifest declaration for a lockfile-less pin: only "dev-only" is labelled. */
  devStatus: "dev-only" | "production-graph" | "unproven";
  /** What a "dev-only" status rests on: the lockfile's graph proof, or the manifest's own devDependencies declaration (GitLab #1558). */
  devBasis?: "lockfile" | "manifest";
  /** GitLab #3374: the "manifest" basis, for a manifest whose lockfile leaves the declaration out. */
  devLockfileLeavesOut?: true;
  provenanceCaveats: ProvenanceCaveat[];
  reachability?: DependencyReachability;
  /** The most severe advisory's one-line summary. */
  mostSevere: string;
  /** Every advisory row, in the report's diagnosis shape. */
  advisories: DiagnosisFinding[];
}

const CAVEATS: readonly { kind: ProvenanceCaveat["kind"]; label: string; sentence: string }[] = [
  { kind: "yarn-berry-checksum-not-compared", label: "checksum not compared with the npm registry's", sentence: BERRY_DISCLOSURE },
  { kind: "exact-pin-no-provenance-check", label: "pinned version, no provenance check possible", sentence: EXACT_PIN_UNCHECKED },
  { kind: "exact-pin-no-provenance-check", label: "pinned version, no provenance check possible", sentence: EXACT_PIN_UNCHECKED_LEFT_OUT },
];

/** The rows the rollup replaces in the free report's list: one advisory against one named package. A
 *  coverage-disclosure row names no package and stays a row of its own. */
export function isDependencyAdvisoryRow(f: Finding): boolean {
  return f.category === "Dependency CVE" && f.taxonomy === "Known-vulnerable dependency" && f.dependency !== undefined;
}

const severityRank = (s: Severity): number => SEVERITIES.indexOf(s);

function advisorySummary(title: string, dependency: string | undefined): string {
  const afterPackage = title.startsWith(`${dependency}@`) && title.includes(": ") ? title.slice(title.indexOf(": ") + 2) : title;
  return afterPackage.replace(/ \(advisory fix boundaries: [^)]*\)$/, "");
}

export function rollUpDependencyAdvisories(rows: readonly Finding[], all: readonly Finding[], toDiagnosis: (f: Finding) => DiagnosisFinding): DependencyAdvisoryRollup[] {
  const devOnly = new Map<string, boolean | "unknown">();
  for (const f of all) {
    for (const group of f.dependencyReviewQueue?.groups ?? []) for (const i of group.instances) devOnly.set(i.findingId, i.devOnly);
  }
  const groups = new Map<string, Finding[]>();
  for (const f of rows) {
    const key = JSON.stringify([f.dependency, instanceVersion(f), instanceSource(f)]);
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  const rollups = [...groups.values()].map((members) => {
    const ranked = [...members].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.id.localeCompare(b.id));
    const worst = ranked[0]!;
    const severityCounts: Partial<Record<Severity, number>> = {};
    for (const f of members) severityCounts[f.severity] = (severityCounts[f.severity] ?? 0) + 1;
    const statuses = members.map((f) => devOnly.get(f.id) ?? "unknown");
    const upgrade = upgradeTarget(members);
    const lockfileDev = statuses.every((s) => s === true);
    // A lockfile-less pin has no graph proof, so the row's own sentence says what the manifest declares;
    // dependencies/optionalDependencies win over devDependencies at the producer, never here.
    const manifestDev = members.every((f) => f.evidence.includes(DEV_ONLY_DECLARED));
    const rollup: DependencyAdvisoryRollup = {
      package: worst.dependency!,
      version: instanceVersion(worst),
      source: printedLocation(instanceSource(worst)),
      advisoryCount: members.length,
      worstSeverity: worst.severity,
      severityCounts,
      ...(upgrade ? { upgrade } : {}),
      devStatus: lockfileDev || manifestDev ? "dev-only" : statuses.some((s) => s === "unknown") ? "unproven" : "production-graph",
      ...(lockfileDev ? { devBasis: "lockfile" as const } : manifestDev ? { devBasis: "manifest" as const } : {}),
      // Every exact pin of a left-out declaration carries this sentence, and only exact pins reach the free report.
      ...(!lockfileDev && manifestDev && members.some((f) => f.evidence.includes(EXACT_PIN_UNCHECKED_LEFT_OUT)) ? { devLockfileLeavesOut: true as const } : {}),
      provenanceCaveats: CAVEATS.flatMap(({ kind, label, sentence }) => {
        const carrying = members.filter((f) => f.evidence.includes(sentence)).length;
        // GitLab #3260: the checksum belongs to the lockfile entry, which every row of this package, version and source
        // shares; a curated row does not repeat the sentence.
        const count = kind === "yarn-berry-checksum-not-compared" && carrying > 0 ? members.length : carrying;
        return count > 0 ? [{ kind, label, rows: count, sentence }] : [];
      }),
      // The printed forms, from the caller's row projection.
      ...(worst.reachability ? { reachability: toDiagnosis(worst).reachability! } : {}),
      mostSevere: advisorySummary(toDiagnosis(worst).title, worst.dependency),
      advisories: ranked.map(toDiagnosis),
    };
    return { rollup, worst };
  });
  const order = byReachabilityThenSeverity((f) => severityRank(f.severity));
  return rollups
    .sort((a, b) => order(a.worst, b.worst) || b.rollup.advisoryCount - a.rollup.advisoryCount
      || a.rollup.package.localeCompare(b.rollup.package) || a.rollup.version.localeCompare(b.rollup.version) || a.rollup.source.localeCompare(b.rollup.source))
    .map(({ rollup }) => rollup);
}
