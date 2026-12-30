// Supply chain: typosquat/slopsquat name check + unpinned-dependency / missing-lockfile checks
// + a live npm-registry existence cross-check (issue #66) for nonexistent/hallucinated deps.
//
// checkSlopsquat is the first live external network call in this repo's scan modules other than
// src/scan/supabase.ts and src/pentest/client.ts — it sends dependency NAMES only (never source)
// to https://registry.npmjs.org, matching the privacy pitch's "no code egress" (a name-only
// registry lookup is a smaller ask than code egress, but still noted as a scope decision).

import { declarationNotUsed, printedSearchGap, treeSearchSentences } from "../workspaces.js";
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { normalizeDependencyUrlInput, quotedDeclaration, redactDependencyRange, type DependencyMetadataEvidence, type DependencyMetadataOutcomeStatus, type DependencyRangeEvidence, type Finding } from "../findings.js";
import { aliasForReport, aliasRangeForReport, declaredSpecForReport, dependencyRangeEdge, isPublishedRelease, licenseCandidateIdentity, manifestVersionForReport, type DependencyRangeEdge, type LicenseCandidate, type LicenseScope } from "../sbom.js";
import { printedTreeName } from "../client-path-text.js";
import { heldCredentials, hideDottedPasswdAfter, redactSecrets } from "../secret-redact.js";
import { mechanicalFinding, proportionateGap } from "./common.js";
import { inventoryOsvInputs, rootIdSuffix, type LockfileSyncUnit, type OsvAssessment, type OsvInputInventory } from "./dependencies.js";
import { recordEgress } from "./egress.js";

// High-traffic npm packages a typosquat/slopsquat target would mimic. Not exhaustive.
const POPULAR_PACKAGES = [
  "react", "react-dom", "next", "express", "lodash", "axios", "chalk", "commander",
  "typescript", "eslint", "webpack", "babel", "vite", "vitest", "jest", "postgres",
  "supabase", "@supabase/supabase-js", "zod", "prisma", "stripe", "tailwindcss",
  "dotenv", "uuid", "moment", "dayjs", "request", "async", "underscore", "jquery",
  "socket.io", "mongoose", "sequelize", "graphql", "apollo-server", "passport",
  "bcrypt", "jsonwebtoken", "nodemailer", "multer", "cors", "helmet", "morgan",
];

function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i]![0] = i;
  for (let j = 0; j <= b.length; j++) dp[0]![j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i]![j] = a[i - 1] === b[j - 1] ? dp[i - 1]![j - 1]! : 1 + Math.min(dp[i - 1]![j]!, dp[i]![j - 1]!, dp[i - 1]![j - 1]!);
    }
  }
  return dp[a.length]![b.length]!;
}

// #1231 — the resolved-tree half of a widened check's input: which of the submitted names a
// manifest actually declares, and which lockfile the rest were reached through. Omitted entirely by
// a caller that only has a manifest, in which case every name is treated as declared.
interface TreeScope {
  declared: ReadonlySet<string>;
  source: string;
}

function reachedThroughTree(name: string, tree: TreeScope | undefined): string | undefined {
  return tree && !tree.declared.has(name) ? tree.source : undefined;
}

// Flags a dependency name that's edit-distance 1 from a popular package but not an exact
// match — the classic typosquat/slopsquat shape ("expres", "raect", "zodd"). Offline corpus
// match, not a live-registry lookup → always "review" precision.
//
// #1231 WIDENED TO THE RESOLVED TREE. The stated worry was review-tier noise over a few hundred
// transitive packages. MEASURED 2026-07-27 over three real resolved trees — targets/calibration
// (363 unique names), this repo's own pnpm-lock.yaml (495) and the AoP app's (336) — the widening
// produced ZERO additional rows beyond the planted `expres`. An edit-distance-1 collision with a
// 44-package popular corpus is simply rare. The declared/transitive distinction is carried into the
// finding anyway, because a typosquat a client can fix by editing their own manifest and one buried
// in someone else's dependency are different remediations.
export function checkTyposquat(depNames: readonly string[], tree?: TreeScope, manifestPath = "package.json"): Finding[] {
  const findings: Finding[] = [];
  const popularSet = new Set(POPULAR_PACKAGES);
  for (const name of depNames) {
    if (popularSet.has(name)) continue;
    const closest = POPULAR_PACKAGES.find((p) => levenshtein(name, p) === 1);
    if (closest) {
      const via = reachedThroughTree(name, tree);
      findings.push(
        mechanicalFinding({
          id: `SUP-TYPO-${name}${rootIdSuffix(manifestPath)}`,
          title: `Dependency "${name}" is one edit from popular package "${closest}"`,
          severity: "High",
          category: "Supply chain",
          taxonomy: "Possible typosquat/slopsquat",
          location: via ? `${via} (${name})` : manifestPath,
          evidence:
            `"${name}" has Levenshtein distance 1 from "${closest}" (offline corpus match, not a live-registry lookup).` +
            (via ? ` It is reached only through the resolved dependency tree in ${via}, not declared in any manifest.` : ""),
          impact: "If this is a typosquat, install pulls attacker-controlled code with full build/runtime access.",
          fix: via
            ? `Confirm "${name}" is the package the depending dependency intends; it is not yours to edit, so trace which package pulls it in (npm ls ${name}) before acting.`
            : `Confirm "${name}" is the package you intend; if not, replace with "${closest}".`,
          precisionTier: "review",
        }),
      );
    }
  }
  return findings;
}

const NPM_REGISTRY = "https://registry.npmjs.org";

// #1067: both registry-backed checks used to `console.warn(...); continue;` per package — a
// message on the OPERATOR'S TERMINAL, not in the deliverable. Offline, behind a proxy, or
// rate-limited, every package goes indeterminate and both checks return `[]`, which in the report
// is indistinguishable from "checked, nothing wrong". These two rows are the established
// DEP-OSV-00 / SEM-00 / M5-00 contract applied to the tier that was missing it, and the same rows
// ship when a lookup is deliberately skipped — a skipped tier is still an unassessed tier.
const NAME_SAMPLE = 20;
const SKIPPED_PROVENANCE = "registry lookup skipped";

// #1213: slopsquat existence checks retain a hard live-request cap. License metadata instead uses
// bounded concurrent batches plus a persistent per-coordinate cache, so populations larger than
// 300 complete and interrupted work resumes without silently dropping the transitive tail.
const REGISTRY_LOOKUP_CAP = 300;

const REGISTRY_FIX = `Re-run the scan from a machine with direct access to ${NPM_REGISTRY} (no proxy interception, no rate limit in effect) so this tier reports a verdict instead of a coverage gap.`;

function sampleNames(names: readonly string[]): string {
  return names.length <= NAME_SAMPLE ? names.join(", ") : `${names.slice(0, NAME_SAMPLE).join(", ")} … and ${names.length - NAME_SAMPLE} more`;
}

// `coverageClass` is chosen by each caller from what it measured (GitLab#3043).
function coverageFinding(args: { id: string; title: string; taxonomy: string; coverageClass: NonNullable<Finding["coverageClass"]>; evidence: string; impact: string; fix: string; location?: string }): Finding {
  return {
    location: "package.json",
    ...args,
    coverageClass: args.coverageClass,
    severity: "Info",
    confidence: "N/A",
    category: "Supply chain",
    status: "Open",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

export function slopsquatCoverageFinding(names: readonly string[], reason: string): Finding {
  return coverageFinding({
    id: "SUP-SLOPSQUAT-00",
    title: `Hallucinated-dependency (slopsquat) existence check did not run for ${names.length} dependenc${names.length === 1 ? "y" : "ies"}`,
    taxonomy: "Coverage — npm-registry existence check not assessed",
    // Emitted only for names the registry check reached no verdict on.
    coverageClass: "core-not-run",
    evidence: `${reason} Not assessed: ${sampleNames(names)}.`,
    impact:
      "The registry 404 is the only deterministic proof that a dependency name was never published. Without it, a hallucinated package name in this manifest would draw no finding — a disclosed coverage gap, NOT a finding that every dependency exists.",
    fix: REGISTRY_FIX,
  });
}

// #1213: this row used to be scoped to the DIRECT dependencies whose registry lookup failed, which
// made the defect it was supposed to disclose invisible — the transitive tree was not merely
// unassessed, it was never a candidate, and the row said nothing about it. It now always states the
// scope it worked over (how many resolved packages, how many declared vs transitive-only, and which
// lockfile they came from) and fires even with zero indeterminate names whenever that scope is
// itself incomplete — a manifest-only fallback means the whole transitive tier went unexamined, and
// an unstated limitation reads as a clean license bill.
export function licenseCoverageFinding(names: readonly string[], reason: string, scope?: LicenseScope, outcomes?: { denied: number; misses: number; unresolved: number; population: number; requests: number; privateUnlicensed?: number }): Finding {
  const scopeSentence = scope
    ? `License scope: ${scope.candidates.length} package${scope.candidates.length === 1 ? "" : "s"} (${scope.direct} declared in a manifest, ${scope.transitive} reached only through the resolved tree) from ${scope.source}.` +
      ` The declared half was read from ${describeManifestSources(scope.declaredFrom)}.` +
      (scope.completeness === "complete" ? "" : ` The dependency inventory itself is ${scope.completeness}: ${scope.note}`)
    : undefined;
  const treeIncomplete = scope !== undefined && scope.completeness !== "complete";
  // GitLab#3216: a target with no lockfile at all was given no resolved tree to read, so the transitive half is an input the run was
  // never given. A lockfile that is there but could not be read or resolved is a step that did not run.
  const noLockfile = treeIncomplete && scope.lockfileAbsent === true;
  const proportion = outcomes !== undefined && outcomes.denied === 0
    ? proportionateGap(outcomes.misses, outcomes.population, "third-party packages", (shown) => `${outcomes.misses} of the ${outcomes.population} third-party packages the license check covered have no usable license record (${shown}%${outcomes.unresolved > 0 ? `; ${outcomes.unresolved} not resolved to a published version, so no request was made for ${outcomes.unresolved === 1 ? "it" : "them"}` : ""}; ${outcomes.requests} registry request${outcomes.requests === 1 ? "" : "s"} made)`)
    : undefined;
  const coverage = outcomes === undefined || (treeIncomplete && !noLockfile) || outcomes.denied > 0
    ? { coverageClass: "core-not-run" as const, sentence: outcomes === undefined ? "" : treeIncomplete ? "The dependency tree is not complete, so the license check did not cover it." : `${outcomes.denied} lookup${outcomes.denied === 1 ? " was" : "s were"} skipped by this run's registry policy or refused by the registry, so the license check did not run for ${outcomes.denied === 1 ? "it" : "them"}.` }
    : noLockfile && proportion!.coverageClass === "method-limit"
      ? { coverageClass: "optional-scope" as const, sentence: "No lockfile was supplied, so the transitive tree is not assessed in this run: the license check covered the declared packages only, and a lockfile would add every package reached through them." }
      : proportion!;
  const aliasUnresolved = scope?.candidates.some((candidate) => candidate.unresolvedAlias !== undefined);
  const aliasFix = "Verify the alias installation, target name, selected version, and declared range in a supported npm lockfile, then re-run the license check.";
  // GitLab#3165: within the bounds the check ran over the whole tree and the row states a limit of its method, so it says so.
  const method = coverage.coverageClass === "method-limit";
  const notSupplied = coverage.coverageClass === "optional-scope";
  // GitLab#3165 (181-R1-1): the title's two numbers are the evidence's own: the third-party packages covered and the misses among
  // them. The client's private workspace packages that declare no license are outside that population, so they get their own count.
  const privateUnlicensed = outcomes?.privateUnlicensed ?? 0;
  const privateClause = privateUnlicensed > 0 ? `; ${privateUnlicensed} private workspace package${privateUnlicensed === 1 ? " declares" : "s declare"} no license` : "";
  return coverageFinding({
    id: "SUP-LICENSE-00",
    title: method
      ? `Dependency license-compliance check ran over ${outcomes!.population} third-party package${outcomes!.population === 1 ? "" : "s"}; ${outcomes!.misses} without a usable license record${privateClause}`
      : notSupplied
        ? "Dependency license-compliance check not assessed in this run for the transitive tree: no lockfile was supplied"
      : names.length === 0
        ? "Dependency license-compliance check could not see the whole dependency tree"
        : `Dependency license-compliance check did not run for ${names.length} package${names.length === 1 ? "" : "s"}`,
    taxonomy: "Coverage — dependency license not assessed",
    // A denied or skipped lookup, or a dependency tree that is not complete, is a step that did not run. Third-party packages the registry had no usable record for are proportionate to the packages covered, and the client's own private workspace packages are not counted (GitLab#3043, #3054). With no cause given the row is a step not run.
    coverageClass: coverage.coverageClass,
    evidence: [
      scopeSentence,
      reason,
      names.length > 0 ? `${method ? "No license verdict" : "Not assessed"}: ${sampleNames(names)}.` : undefined,
      coverage.sentence || undefined,
      privateUnlicensed > 0 ? `${privateUnlicensed} of the packages without a verdict ${privateUnlicensed === 1 ? "is a private workspace package" : "are private workspace packages"} of the client's own that ${privateUnlicensed === 1 ? "declares" : "declare"} no license; ${privateUnlicensed === 1 ? "it is" : "they are"} not among the ${outcomes?.population ?? 0} third-party packages the license check covers.` : undefined,
    ].filter(Boolean).join(" "),
    impact:
      "License classification reads the license the lockfile or the registry records; without it no copyleft or unlicensed dependency can be identified. The absence of license findings for these packages is a disclosed coverage gap, NOT a clean license bill.",
    fix: [
      treeIncomplete ? "Commit a lockfile Harvey can parse (package-lock.json, pnpm-lock.yaml or yarn.lock) so the transitive tree is in scope." : undefined,
      aliasUnresolved ? aliasFix : undefined,
      aliasUnresolved ? `For other registry lookup gaps, ${REGISTRY_FIX.charAt(0).toLowerCase()}${REGISTRY_FIX.slice(1)}` : REGISTRY_FIX,
    ].filter(Boolean).join(" "),
  });
}

// #1232: a monorepo whose globs Harvey could not resolve degrades silently to the root manifest —
// same coverage either way (the root lockfile already resolves every member's packages), but the
// declared/transitive LABEL flips, which is what orders the registry-lookup budget and what the
// finding text tells the client. So the manifest count, and any glob that resolved to nothing, are
// stated rather than inferred from a number that looks plausible for a single-package repo.
function describeManifestSources(from: LicenseScope["declaredFrom"]): string {
  const held = heldCredentials();
  const print = (name: string): string => printedTreeName(name, held);
  const stopped = from.searchGaps?.stopped === undefined ? undefined : printedSearchGap(from.searchGaps.stopped, print);
  const search = !from.treeSearch ? [] : [
    ...treeSearchSentences(from.searchGaps, print),
    ...(stopped ? [`The search for undeclared nested packages did not finish (it stopped at \`${stopped.folder}\`: ${stopped.why}), so there may be more that were not enumerated`] : []),
  ];
  return (
    `${from.manifests} manifest${from.manifests === 1 ? "" : "s"}` +
    (from.declarationUnread ? `; ${declarationNotUsed(from.treeSearch)}` : ` (${from.source})`) +
    (from.unresolvedGlobs.length > 0 ? `; ${from.unresolvedGlobs.length} declared workspace glob(s) matched no package.json and were skipped: ${from.unresolvedGlobs.join(", ")}` : "") +
    (from.unreadable.length > 0 ? `; ${from.unreadable.length} manifest(s) could not be parsed and contributed nothing: ${from.unreadable.join(", ")}` : "") +
    search.map((sentence) => `. ${sentence}`).join("")
  );
}

// #1774: declare range coverage from the parser's actual format/version receipts. Resolved
// component coverage and declared-range coverage are different populations; neither proves the other.
//
// #1350/#1351 corrected a similar false limit for dependency install scripts. Keep each scope
// claim tied to the format actually read, rather than inheriting the earlier blanket reasoning.
//
// #1351 closed the gap the false reason had excused: SUP-INSTALL-SCRIPT-DEP (checkDependencyInstallScripts,
// below) now reads `hasInstallScript` off every RESOLVED package, transitive ones included — but only
// when the lockfile is package-lock.json. pnpm-lock.yaml and yarn.lock carry no equivalent per-package
// flag in the form Harvey parses (MEASURED 2026-07-30: this repo's own pnpm-lock.yaml has zero
// `hasInstallScript`/`requiresBuild` occurrences despite esbuild — a package with a real postinstall —
// resolving twice), so that half stays a disclosed, tested gap rather than a silent zero.
export function supplyChainScopeFinding(s: {
  license: LicenseScope;
  treeNames: number;
  declaredNames: number;
  manifestDeclarations?: number;
  /** #1344 — workspace members depended on by their siblings. Never registry packages. */
  workspaceInternalNames: readonly string[];
  osvRan?: boolean;
  osvAssessment?: OsvAssessment;
  dependencyMetadataEvidence?: DependencyMetadataEvidence;
  /** GitLab #3374: a declaration the lockfile leaves out was not looked up by declared range either. */
  leftOutNotLookedUp?: boolean;
}): Finding {
  const treeWide = ["SUP-TYPO-* (typosquat)", "SUP-IOC-* (known-malicious names)", "SUP-LICENSE-* (license compliance)"];
  const manifestOnly = [
    `SUP-SLOPSQUAT-* over ${s.declaredNames} declared name${s.declaredNames === 1 ? "" : "s"}, because a package the lockfile resolved carries an integrity hash against a published tarball and has by construction been published — a registry HEAD over the transitive tree would spend thousands of live requests confirming what the lockfile already proves`,
  ];
  const rangeScopes = s.license.rangeScopes;
  const rangeDescription = rangeScopes.length === 0
    ? "No supported lockfile range source was found; only manifest declarations were assessed."
    : rangeScopes.map((scope) => `${scope.source} (${scope.format} version ${scope.sourceVersion}, ${scope.status}): ` +
      `${scope.edges.length} admitted third-party range edges, ${scope.examined} input unit(s) examined, ${scope.unread} present/unread unit(s), ${scope.unsupported} unsupported source schema(s). ` +
      `Excluded copies/constraints: root ${scope.excluded.root}, workspace ${scope.excluded.workspace}, link ${scope.excluded.link}, peer ${scope.excluded.peer}. ${scope.detail}`).join(" ");
  if (s.license.source === "package-lock.json") {
    treeWide.push("SUP-INSTALL-SCRIPT-DEP (a RESOLVED package's own install-time lifecycle script, transitive ones included), because package-lock.json v2/v3 records `hasInstallScript` per resolved entry (GitLab #797)");
  } else if (s.dependencyMetadataEvidence) {
    const assessments = { present: 0, absent: 0, unsupported: 0 };
    for (const outcome of s.dependencyMetadataEvidence.outcomes) assessments[outcome.installScriptAssessment]++;
    manifestOnly.push(`SUP-INSTALL-SCRIPT-DEP: ${s.license.source} itself does not record a per-package install-script flag, while registry/local metadata separately assessed ${s.dependencyMetadataEvidence.processed} of ${s.dependencyMetadataEvidence.population} packages (present ${assessments.present}, absent ${assessments.absent}, unsupported ${assessments.unsupported}); exact package/version and provenance rows are in SUP-METADATA-00`);
  } else {
    manifestOnly.push(`SUP-INSTALL-SCRIPT-DEP, not computable against ${s.license.source}: neither pnpm-lock.yaml nor yarn.lock records a per-package install-script flag in the form Harvey parses (MEASURED 2026-07-30 against this repo's own pnpm-lock.yaml — falsifier: \`grep -c hasInstallScript <the lockfile>\` returning >0 on a real pnpm/yarn project)`);
  }
  if (s.osvAssessment?.invocations.some((input) => input.status !== "not-assessed") ?? s.osvRan) {
    manifestOnly.push("DEP-CVE-* (the curated offline CVE table), because OSV assessed the selected inputs named in its independent receipt; unsupported and alternate inputs remain disclosed");
  } else {
    treeWide.push("DEP-CVE-* (the curated offline CVE table), widened for this pass because no successfully assessed OSV input was recorded");
  }
  return coverageFinding({
    id: "SUP-SCOPE-00",
    title: `Supply-chain scope: ${treeWide.length} resolved-tree check families; declaration ranges assessed separately`,
    taxonomy: "Coverage — supply-chain check scope",
    // An inventory that is not complete, or range sources left unread or unsupported, mean part of the population was not assessed; otherwise the row states what the method reads.
    // GitLab#3216: no lockfile at all is an input the run was never given (optional scope); a lockfile that is there and was not read in full is a step that did not run.
    coverageClass: s.leftOutNotLookedUp || s.license.rangeScopes.some((scope) => scope.unread > 0 || scope.unsupported > 0) ? "core-not-run"
      : s.license.completeness === "complete" ? "method-limit"
      : s.license.lockfileAbsent ? "optional-scope" : "core-not-run",
    // Not "package.json": this row is a statement about every manifest AND the lockfile, and a
    // package.json location makes it substring-match the corpus entries keyed to that file — it
    // tripped P-UNPINNED-DEP's `match: ["unpinned"]` on its own "SUP-UNPINNED" mention.
    location: "(repo-wide)",
    // GitLab#3165: an OSV assessment that is not complete is DEP-OSV-00's own row (src/scan/mechanical-dependency-registry.ts
    // emits it whenever the status is not "assessed"), so its per-input reasons are quoted here as that row's, not as this row's step.
    evidence:
      (s.osvAssessment
        ? `OSV ${s.osvAssessment.status}${s.osvAssessment.status === "assessed" ? "" : " (DEP-OSV-00 reports this assessment as its own row)"}: ${s.osvAssessment.reason} ${s.osvAssessment.provenance} Falsifier: ${s.osvAssessment.falsifier} `
        : "OSV examination was not established by an input receipt. ") +
      `Declared set: ${s.declaredNames} package name${s.declaredNames === 1 ? "" : "s"} from ${describeManifestSources(s.license.declaredFrom)}. ` +
      `Resolved tree: ${s.treeNames} package name${s.treeNames === 1 ? "" : "s"} from ${s.license.source}. ` +
      `Read the whole resolved tree: ${treeWide.join("; ")}. ` +
      `Limited to the declared manifests: ${manifestOnly.join("; ")}.` +
      (s.license.lockfileAbsent && s.license.completeness !== "complete" ? " No lockfile was supplied, so the resolved-tree check families read the declared manifests only and are not assessed in this run; a committed lockfile would add every package reached through the declared ones." : "") +
      ` SUP-UNPINNED and SUP-NON-REGISTRY examine ${s.manifestDeclarations === undefined ? "root/workspace manifest" : s.manifestDeclarations + " manifest"} declarations plus admitted npm v2/v3 transitive edges and validated pnpm importer declarations. ${rangeDescription} ` +
      "Falsifier for an unread-format limit: a parser/registry replay of the named file that emits validated owner-path declaration edges and reports zero unread/unsupported units. Peer ranges are intentionally excluded compatibility constraints; the peer-only control in src/scan/mechanical.test.ts guards that boundary." +
      (s.workspaceInternalNames.length > 0
        ? ` Excluded from the registry-backed name checks (SUP-SLOPSQUAT-*, SUP-TYPO-*, SUP-IOC-*): ${s.workspaceInternalNames.length} workspace-internal package name(s) — ${s.workspaceInternalNames.join(", ")} — which resolve from inside this repo and are not published, so a registry lookup cannot say anything about them. Their CONTENTS are still scanned as first-party source; only the registry existence/name questions are skipped.`
        : ""),
    impact:
      "A manifest-scoped check cannot see a package reached only through the resolved dependency tree. The absence of its findings across that tree is a disclosed scope boundary, NOT a verdict that the tree is clean.",
    fix:
      "Keep root/workspace manifests authoritative and enforce a committed lockfile with frozen installs. npm v2/v3 transitive declaration ranges and validated pnpm importer declarations are assessed; unread, unsupported or malformed range sources above need a validated format-specific parser/consumer before their absence of findings can count as coverage. For third-party declarations, update or override the owning dependency rather than editing generated lock metadata. Declare every workspace member so its manifest is included.",
  });
}

export const NETWORK_SKIPPED_REASON =
  "The live npm-registry existence check was deliberately skipped for this pass (skipNetworkChecks), so no registry lookup was made at all.";

// #1213: the license check's OWN half of the skip above. It is no longer all-or-nothing, because a
// package-lock.json target answers most of the tree offline (MEASURED 2026-07-27 on
// targets/calibration: 390 of 396 components carry a `license`) — only the registry FALLBACK is
// nondeterministic. So the classification runs and the packages the lockfile cannot answer are
// disclosed, instead of the whole tier going silent.
const REGISTRY_SKIPPED_REASON =
  "the live npm-registry fallback was deliberately skipped for this pass (skipNetworkChecks), so packages whose license the lockfile does not record could not be classified";

// GitLab #2700: a registry lookup carries a package name and an exact release version, nothing else. A version that is
// a declared range, a dist-tag or a git, tarball or file source names no single published release, and its text can
// name a private host or carry a credential, so it is not sent.
const NOT_A_RELEASE_REASON =
  "the inventory records this copy at a version that is not a published release (a declared range, a dist-tag, or a git, tarball or file source), so no registry lookup was made and its license and install scripts were not assessed";

// Live npm-registry existence cross-check (P-SLOPSQUAT): an AI coding assistant can hallucinate
// a plausible-looking package name that was never published. A 404 from the registry is
// deterministic ground truth for "this name doesn't exist" — not a heuristic corpus match — so
// it's "high" precision, unlike the offline edit-distance check above. A network error can't
// distinguish "doesn't exist" from "registry unreachable", so it's left unflagged (indeterminate)
// rather than risk a false positive on a real dependency; typo/edit-distance-to-a-real-package
// detection (the "review" half of P-SLOPSQUAT's tier split) stays in checkTyposquat above, not
// duplicated here.
//
// #1231 NOT WIDENED TO THE RESOLVED TREE, on the premise rather than the cost. A package that the
// lockfile resolved carries an integrity hash against a published tarball — it has, by
// construction, been published, so a registry HEAD over the transitive tree spends thousands of
// live requests confirming what the lockfile already proves. The names where the premise still
// holds are the DECLARED ones (a hallucinated name can sit in a manifest that was never installed),
// and those now come from every workspace member, not the root alone. That set is still unbounded
// in principle, so it takes the same cap-and-disclose treatment #1213 gave licensing: the cap is
// named in SUP-SLOPSQUAT-00 and the caller orders the root manifest's names first.
export async function checkSlopsquat(depNames: readonly string[], fetchImpl: typeof fetch = fetch): Promise<Finding[]> {
  const findings: Finding[] = [];
  const indeterminate: string[] = [];
  const reasons = new Set<string>();
  let lookups = 0;
  for (const name of depNames) {
    if (lookups >= REGISTRY_LOOKUP_CAP) {
      indeterminate.push(name);
      reasons.add(`the per-run registry-lookup cap of ${REGISTRY_LOOKUP_CAP} packages was reached (the root manifest's dependencies are looked up first)`);
      continue;
    }
    lookups++;
    let res: Response;
    try {
      recordEgress("npm-registry", name);
      res = await fetchImpl(`${NPM_REGISTRY}/${encodeURIComponent(name)}`, { method: "HEAD" });
    } catch (err) {
      indeterminate.push(name);
      reasons.add(`registry unreachable (${err instanceof Error ? err.message : String(err)})`);
      continue;
    }
    if (res.status === 404) {
      findings.push(
        mechanicalFinding({
          id: `SUP-SLOPSQUAT-${name}`,
          title: `Dependency "${name}" does not exist on the npm registry`,
          severity: "High",
          category: "Supply chain",
          taxonomy: "Slopsquatted/hallucinated dependency",
          location: `package.json (${name})`,
          evidence: `HEAD ${NPM_REGISTRY}/${name} returned 404 — no package named "${name}" has ever been published.`,
          impact: "A hallucinated dependency name is a hijack-in-waiting: whoever publishes it first captures every future install. This is confirmed nonexistent, not a heuristic guess.",
          fix: `Confirm "${name}" is the package you intend. If it's hallucinated, find the real package or vendor the code directly.`,
          precisionTier: "high",
        }),
      );
      continue;
    }
    if (!res.ok) {
      indeterminate.push(name);
      reasons.add(`registry returned HTTP ${res.status}`);
    }
  }
  if (indeterminate.length > 0) {
    findings.push(slopsquatCoverageFinding(indeterminate, `The npm-registry existence check could not reach a verdict: ${[...reasons].join("; ")}.`));
  }
  return findings;
}

export type DependencyMap = Record<string, string>;

// Manifest declarations remain authoritative for first-party packages. npm v2/v3 also carries
// third-party declarations, each with its own owner path and section (#1774).
export interface DeclaredDependency {
  manifest: string;
  name: string;
  range: string;
  edge?: DependencyRangeEdge;
}

function declaredLabel({ manifest, name, range, edge }: DeclaredDependency): string {
  const label = `${name}@${redactDependencyRange(range)}`;
  if (edge && !edge.direct) return `${label} (${edge.source}#${edge.ownerPath}, ${edge.section})`;
  return manifest === "package.json" ? label : `${label} (${manifest})`;
}

// A finding aggregated over several manifests cannot claim one file as its location, and it must
// not silently claim the root's either — a monorepo reader would look in the wrong file.
function manifestLocation(deps: readonly DeclaredDependency[]): string {
  const manifests = [...new Set(deps.map((d) => d.manifest))];
  if (deps.some((dependency) => dependency.edge && !dependency.edge.direct)) return `${manifests.sort().join("; ")} (third-party declaration ranges)`;
  return manifests.length === 1 ? manifests[0]! : `${manifests.length} workspace manifests`;
}

// A third-party declaration must not be attributed to the client's manifest. Keep the original
// direct finding identities and a separate, stable tree rollup even when both populations match.
function declarationPopulations(deps: readonly DeclaredDependency[]): { direct: boolean; declarations: DeclaredDependency[] }[] {
  return [true, false].map((direct) => ({ direct, declarations: deps.filter((dependency) => (dependency.edge?.direct !== false) === direct) }));
}

// Shown only when the redactor wrote "redacted" into a printed part; a commit or path cut short with an ellipsis is not that. A harmless branch name can print that way,
// so the sentence says why the part is withheld. The operator approved these words on 2026-12-25.
const REDACTED_RANGE_NOTICE = "A part shown as \"redacted\" is withheld because the audit could not rule out that it is a credential, so a harmless name can be hidden too.";

// The client's own "redacted" (a repository or package name) is swapped for another word of the same length first, so any left in the output is the redactor's.
function writesRedactedMarker(part: string | undefined): boolean {
  return part !== undefined && redactDependencyRange(part.replaceAll("redacted", "withheld")).includes("redacted");
}

function rangeEvidence(deps: readonly DeclaredDependency[], matched: readonly DeclaredDependency[], label: string): { evidence: string; artifact: DependencyRangeEvidence } {
  const groups = new Map<string, DeclaredDependency[]>();
  for (const dependency of matched) {
    const key = JSON.stringify([dependency.name, dependency.range]);
    const entries = groups.get(key) ?? [];
    entries.push(dependency);
    groups.set(key, entries);
  }
  const sorted = [...groups].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([, entries]) => entries);
  const displayed = sorted.slice(0, 20);
  // GitLab #2807: one function writes the quote here and again where a stored document is loaded (src/findings.ts).
  const abbreviate = quotedDeclaration;
  const prose = displayed.map((entries) => {
    if (entries.length === 1) return abbreviate(declaredLabel(entries[0]!));
    const owners = [...new Set(entries.map((entry) => entry.edge && !entry.edge.direct ? `${entry.edge.source}#${entry.edge.ownerPath}` : entry.manifest))].sort();
    return `${abbreviate(`${entries[0]!.name}@${redactDependencyRange(entries[0]!.range)}`)} (${entries.length} declarations across ${owners.length} owners: ${owners.slice(0, 3).map(abbreviate).join(", ")}${owners.length > 3 ? `; ${owners.length - 3} more owners in dependencyRangeEvidence` : ""})`;
  });
  let withheld = false;
  const edges: DependencyRangeEvidence["edges"] = matched.map((dependency) => {
    const edge = dependency.edge ?? dependencyRangeEdge({ source: dependency.manifest, format: "package-json", sourceVersion: "unversioned",
      ownerPath: dependency.manifest, ownerName: dependency.manifest, name: dependency.name, range: dependency.range, section: "dependencies", direct: true });
    const range = redactDependencyRange(edge.range);
    const ownerName = redactDependencyRange(edge.ownerName);
    const ownerVersion = edge.ownerVersion === undefined ? undefined : redactDependencyRange(edge.ownerVersion);
    withheld ||= [edge.range, edge.ownerName, edge.ownerVersion].some(writesRedactedMarker);
    return { identity: createHash("sha256").update(edge.identity).digest("hex"),
      source: edge.source, format: edge.format, sourceVersion: edge.sourceVersion,
      ownerPath: edge.ownerPath, ownerName, ...(ownerVersion === undefined ? {} : { ownerVersion }),
      name: edge.name, range, section: edge.section, direct: edge.direct,
      redacted: range !== edge.range || ownerName !== edge.ownerName || ownerVersion !== edge.ownerVersion };
  }).sort((a, b) => a.identity < b.identity ? -1 : a.identity > b.identity ? 1 : 0);
  const withheldNotice = withheld ? ` ${REDACTED_RANGE_NOTICE}` : "";
  const omitted = matched.length - displayed.reduce((n, entries) => n + entries.length, 0);
  return {
    evidence: `${label}: ${prose.join(", ")}. ` +
      `${matched.length} matching declarations in ${sorted.length} distinct name/range specifications; showing ${displayed.length} specifications${omitted > 0 ? ` (${omitted} declarations omitted from prose)` : ""}. ` +
      "The complete sorted matching-edge artifact, including owner paths and sections, is retained in this finding's dependencyRangeEvidence in findings JSON; URL credentials and query values are redacted." + withheldNotice,
    artifact: { schemaVersion: 1, examined: deps.length, matched: matched.length, distinctSpecifications: sorted.length, displayedSpecifications: displayed.length, edges },
  };
}

// Unpinned = the declared range can resolve to more than one published version. Syntactic
// check on the range string → deterministic, "high" precision (whether an unpinned range is
// *acceptable* is a severity/triage judgment, not this check's confidence).
//
// Decision #1774: both range checks consume manifest declarations and validated npm v2/v3
// dependency/devDependency/optionalDependency edges. Other format limits come from parser receipts.
// Peer ranges remain excluded compatibility constraints; their observed population is disclosed.
// Falsifier for the widening: `pnpm exec vitest run src/scan/mechanical.test.ts -t "npm lockfile range edges"`
// fails when the shipping registry is reverted to manifest-only input.
export function checkUnpinnedDependencies(deps: readonly DeclaredDependency[], idSuffix = ""): Finding[] {
  return declarationPopulations(deps).flatMap(({ direct, declarations }) => {
    const unpinned = declarations.filter(({ range }) => {
      const r = range.trim();
      return r === "" || /^[\^~*]/.test(r) || /latest$/i.test(r) || /x$/i.test(r);
    });
    if (unpinned.length === 0) return [];
    const report = rangeEvidence(declarations, unpinned, direct ? "Unpinned" : "Third-party unpinned");
    return [{ ...mechanicalFinding({
      id: `${direct ? "SUP-UNPINNED" : "SUP-UNPINNED-TREE"}${idSuffix}`,
      title: `${unpinned.length} ${direct ? "direct" : "third-party"} dependency declarations use an unpinned version range`,
      severity: "Low",
      category: "Supply chain",
      taxonomy: "Unpinned dependency",
      location: manifestLocation(unpinned),
      evidence: report.evidence,
      impact: "A compromised upstream publish (or the next semver-compatible release) can land in installs without review, unless a lockfile is committed and enforced in CI.",
      fix: direct
        ? "Pin exact direct versions, or enforce a committed lockfile with frozen installs."
        : "Enforce a committed lockfile with frozen installs. Update or override the owning dependency when a third-party range needs tighter control; do not hand-edit generated lockfile ranges.",
      precisionTier: "high",
    }), dependencyRangeEvidence: report.artifact }];
  });
}

// A dependency range that resolves from somewhere other than the npm registry — a git/ssh/http
// URL, a github: shorthand, or a file: path. Deterministic syntactic fact (the protocol prefix),
// but whether it's a *problem* is a judgment (a private git dep can be intentional), and such a
// source is unpinned-by-default with no registry integrity/provenance → "review" tier. The
// vibe-code risk: an AI pastes `npm install some-git-url`, bypassing registry auditing entirely.
const NON_REGISTRY_RANGE = /^(git\+|git:|git@|ssh:|https?:|file:|github:|gitlab:|bitbucket:|[/\\]{2})/i;

// The same declared-range population and widening falsifier as checkUnpinnedDependencies apply;
// a resolved version is never substituted for the parent's raw protocol/range declaration.
export function checkNonRegistryDependencies(deps: readonly DeclaredDependency[], idSuffix = ""): Finding[] {
  return declarationPopulations(deps).flatMap(({ direct, declarations }) => {
    const nonRegistry = declarations.filter(({ range }) => NON_REGISTRY_RANGE.test(normalizeDependencyUrlInput(range)));
    if (nonRegistry.length === 0) return [];
    const report = rangeEvidence(declarations, nonRegistry, direct ? "Non-registry" : "Third-party non-registry");
    return [{ ...mechanicalFinding({
      id: `${direct ? "SUP-NON-REGISTRY" : "SUP-NON-REGISTRY-TREE"}${idSuffix}`,
      title: `${nonRegistry.length} ${direct ? "direct" : "third-party"} dependency declarations use a non-registry source (git/url/file)`,
      severity: "Medium",
      category: "Supply chain",
      taxonomy: "Non-registry dependency source",
      location: manifestLocation(nonRegistry),
      evidence: report.evidence,
      impact: "A git/url/file dependency bypasses the npm registry's auditing and integrity checks and is unpinned by default — a compromised or rewritten upstream lands in installs without review.",
      fix: direct
        ? "Prefer a registry-published, version-pinned dependency; if a git source is required, pin it to a commit SHA and vendor-review it."
        : "Review the owning dependency's source choice and update or override that dependency if needed; do not hand-edit generated lockfile ranges. Require immutable commit references for intentional git sources.",
      precisionTier: "review",
    }), dependencyRangeEvidence: report.artifact }];
  });
}

// Install-time lifecycle scripts (preinstall/install/postinstall) run arbitrary code on every
// `npm install`, so a compromised or malicious dependency (or the project itself) uses them as
// the execution foothold — the Shai-Hulud npm worm class. Presence is a deterministic fact but
// not proof of malice (many legit packages build native addons here) → always "review" tier.
const INSTALL_SCRIPT_HOOKS = ["preinstall", "install", "postinstall"];

// GitLab #2703: a lifecycle script is the client's own shell text (untrusted, any length) and may carry a registry
// token, an Authorization header, URL userinfo or a query token. The row prints the script with only credential values
// masked, from two layers whose union is masked. FLOOR: every span the shared redactSecrets hides in a statement (the
// text between shell operators and newlines, so no rule reaches across an operator) is masked in the original text;
// a `$VAR` reference and an address's query, which the rules below read value by value, are the only spans it leaves.
// RULES: the script is read once, left to right, as shell words; a quoted string is read again as a script (to
// SCRIPT_DEPTH_MAX), a credential-named word masks the next one, flags with attached values are split, and an
// address has its userinfo, every query and fragment value and any token-shaped path segment masked. Where a value is
// ambiguous only that value is hidden. Work is linear and bounded: the input is cut at a word boundary before
// SCRIPT_READ_MAX (the word at the cut is replaced whole), a word over SCRIPT_WORD_MAX is replaced whole, and printed
// text is cut at SCRIPT_PRINT_MAX with a disclosed marker.
const SCRIPT_MASK = "[REDACTED]";
const SCRIPT_READ_MAX = 16384;
const SCRIPT_PRINT_MAX = 4000;
const SCRIPT_WORD_MAX = 4096;
const SCRIPT_KEY_MAX = 128;
const SCRIPT_DEPTH_MAX = 3;
const SCRIPT_PIECE_MAX = 64;
const CREDENTIAL_KEY = /(?:pass(?:word|wd|phrase)?|secret|token|api[-_]?key|auth|credential|(?:^|[_.-])(?:key|pat)(?:$|[_.-]))/i;
const NON_CREDENTIAL_KEY_TAIL = /(?:file|path|dir|enabled|disabled|mode|type|provider|url|name|timeout|reset)$/i;
const CREDENTIAL_WORD_END = /(?:_auth|authtoken|_password|password|passwd|passphrase|secret|token|api[-_]?key|[_-]key)$/i;
const BENIGN_VALUE = /^(?:true|false|yes|no|on|off|null|none|\d+)$/i;
const BENIGN_HEADER = /^(?:accept|accept-charset|accept-encoding|accept-language|cache-control|connection|content-length|content-type|host|origin|pragma|range|referer|user-agent|x-github-api-version|x-request-id|x-requested-with)$/i;
const AUTH_SCHEME = /^(?:bearer|basic|token|digest|negotiate)$/i;
const PATH_KEYWORD = /^(?:tokens?|secrets?|apikeys?|api-keys?)$/i;
const SAFE_QUERY_KEY = /^(?:v|version|ref|format|arch|platform|os|lang)$/i;
const KEBAB_CASE = /^[a-z0-9]+(?:-[a-z0-9]+)+$/;
const PURE_REFERENCE = /^(?:[^\s$]{0,64}[:=])?\$(?:\{[A-Za-z_]\w*\}|[A-Za-z_]\w*)$/;
const URL_SPAN = /[A-Za-z][A-Za-z0-9+.-]{0,30}:\/\/[^\s"'`<>(){}\\^|,;]*/g;
type ScriptMode = "header" | "user" | "value" | "colon" | undefined;
interface ScriptSegment { kind: "space" | "op" | "word"; text: string; start: number }

const isScriptSpace = (c: string): boolean => c === " " || c === "\t" || c === "\n" || c === "\r" || c === "\f" || c === "\v";
const isScriptOperator = (c: string): boolean => c === "|" || c === ";" || c === "<" || c === ">" || c === "(" || c === ")";
const isScriptQuote = (c: string): boolean => c === "'" || c === '"';
// GitLab #3702: a value is a marker only when a marker is all of it, up to the quote marks that close the text it stands in.
// Where the shared redactor marked the first part of a value (the part before a joined quote, an escaped quote or an escaped
// blank), the rest is still the value and is hidden with it.
const MARKER_ONLY = /^(?:\[REDACTED(?:: \d+-character word)?\])+["']*$/;
const isReference = (v: string): boolean => (v.startsWith("$") && !/^\$["']/.test(v)) || MARKER_ONLY.test(v);
const plainKey = (key: string): string => key.replace(/["'\\]/g, "");
const isCredentialKey = (key: string): boolean => {
  const plain = plainKey(key);
  return plain.length <= SCRIPT_KEY_MAX && CREDENTIAL_KEY.test(plain) && !NON_CREDENTIAL_KEY_TAIL.test(plain);
};
const isBenignValue = (v: string): boolean => v === "" || isReference(v) || BENIGN_VALUE.test(v);
const isTokenLike = (v: string): boolean => v.length >= 16 && /^[A-Za-z0-9_+=~-]+$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v) && !KEBAB_CASE.test(v);
const hideValue = (value: string): string => (isBenignValue(value) ? value : SCRIPT_MASK);

function shellSegments(text: string): ScriptSegment[] {
  const out: ScriptSegment[] = [];
  const n = text.length;
  const continuation = (i: number): boolean => text[i] === "\\" && (text[i + 1] === "\n" || text[i + 1] === "\r");
  let i = 0;
  while (i < n) {
    const c = text[i]!;
    let j = i;
    if (isScriptSpace(c) || continuation(i)) {
      while (j < n && (isScriptSpace(text[j]!) || continuation(j))) j += continuation(j) ? 2 : 1;
      out.push({ kind: "space", text: text.slice(i, j), start: i });
    } else if (isScriptOperator(c) || c === "&") {
      while (j < n && (isScriptOperator(text[j]!) || text[j] === "&")) j++;
      out.push({ kind: "op", text: text.slice(i, j), start: i });
    } else {
      let url = false;
      while (j < n) {
        const ch = text[j]!;
        if (isScriptSpace(ch) || isScriptOperator(ch) || continuation(j)) break;
        if (ch === "&" && !(url && text[j + 1] !== "&")) break;
        if (isScriptQuote(ch)) {
          let k = j + 1;
          while (k < n && text[k] !== ch) k += ch === '"' && text[k] === "\\" ? 2 : 1;
          j = Math.min(k + 1, n);
          continue;
        }
        if (ch === ":" && text[j + 1] === "/" && text[j + 2] === "/") url = true;
        j += ch === "\\" ? 2 : 1;
      }
      j = Math.min(j, n);
      out.push({ kind: "word", text: text.slice(i, j), start: i });
    }
    i = j > i ? j : i + 1;
  }
  return out;
}

// The spans of `t` the shared redactor hides. It rewrites a text only by putting a marker in place of a stretch of it
// (an http query's `#` is written `?`, the same length), so the pieces between markers locate the stretches; when a
// piece is not found exactly once, the one span from the first marker to the last is returned.
function hiddenSpans(t: string): [number, number][] {
  const redacted = redactSecrets(t);
  if (redacted === t) return [];
  const same = (s: string): string => s.replaceAll("#", "?");
  const pieces = redacted.split(SCRIPT_MASK).map(same);
  const plain = same(t);
  const first = pieces[0]!;
  const last = pieces[pieces.length - 1]!;
  if (pieces.length < 2 || !plain.startsWith(first) || !plain.endsWith(last) || first.length + last.length > t.length) return [[0, t.length]];
  const coarse: [number, number][] = [[first.length, t.length - last.length]];
  if (pieces.length > SCRIPT_PIECE_MAX) return coarse;
  const spans: [number, number][] = [];
  let from = first.length;
  for (let i = 1; i < pieces.length; i++) {
    const piece = pieces[i]!;
    if (i === pieces.length - 1) {
      spans.push([from, t.length - piece.length]);
      break;
    }
    if (piece === "") continue;
    const at = plain.indexOf(piece, from);
    if (at < 0 || at !== plain.lastIndexOf(piece)) return coarse;
    spans.push([from, at]);
    from = at + piece.length;
  }
  return spans;
}


// Statement windows: the runs of words between operators and unescaped newlines.
function statementWindows(segments: readonly ScriptSegment[]): [number, number][] {
  const windows: [number, number][] = [];
  let from = -1;
  let to = 0;
  const flush = (): void => {
    if (from >= 0) windows.push([from, to]);
    from = -1;
  };
  for (const segment of segments) {
    if (segment.kind === "op" || (segment.kind === "space" && /\n|\r/.test(segment.text.replace(/\\\r?\n|\\\r/g, "")))) flush();
    else if (segment.kind === "word") {
      if (from < 0) from = segment.start;
      to = segment.start + segment.text.length;
    }
  }
  flush();
  return windows;
}

function floorSpans(text: string, segments: readonly ScriptSegment[]): [number, number][] {
  const spans: [number, number][] = [];
  for (const [from, to] of statementWindows(segments)) for (const [a, b] of hiddenSpans(text.slice(from, to))) spans.push([from + a, from + b]);
  return spans;
}

// GitLab #3796: the shell deletes a backslash and line break inside a word (`-pab\` and `cd` on the next line is `-pabcd`),
// so the spans the redactor hides in the text without them are added, placed in the text as it was written.
const JOIN_ONLY = /^(?:\\\r?\n|\\\r)+$/;
const ENDS_HIDDEN = /\[REDACTED(?:: \d+-character word)?\]["']*$/;
function joinedSpans(text: string, segments: readonly ScriptSegment[], spans: readonly [number, number][]): readonly [number, number][] {
  const joins = segments.filter((s, i) => s.kind === "space" && JOIN_ONLY.test(s.text) && segments[i - 1]?.kind === "word" && segments[i + 1]?.kind === "word");
  if (joins.length === 0) return spans;
  let joined = "";
  const starts: [number, number][] = []; // where each kept piece starts, joined and as written
  let at = 0;
  for (const join of [...joins, undefined]) {
    starts.push([joined.length, at]);
    joined += text.slice(at, join?.start ?? text.length);
    at = (join?.start ?? 0) + (join?.text.length ?? 0);
  }
  const added: [number, number][] = [];
  let piece = 0;
  for (const [from, to] of statementWindows(shellSegments(joined))) for (const [a, b] of hiddenSpans(joined.slice(from, to))) {
    while (piece + 1 < starts.length && starts[piece + 1]![0] <= from + a) piece++;
    for (let i = piece; i < starts.length && starts[i]![0] < from + b; i++) {
      const lo = Math.max(from + a, starts[i]![0]);
      const hi = Math.min(from + b, starts[i + 1]?.[0] ?? joined.length);
      if (hi > lo) added.push([starts[i]![1] + lo - starts[i]![0], starts[i]![1] + hi - starts[i]![0]]);
    }
  }
  return mergeSpans([...spans, ...added].map(([a, b]): [number, number] => [a, b]));
}

function mergeSpans(spans: [number, number][]): [number, number][] {
  const out: [number, number][] = [];
  for (const [a, b] of spans.sort((x, y) => x[0] - y[0])) {
    const last = out[out.length - 1];
    if (last !== undefined && a <= last[1]) last[1] = Math.max(last[1], b);
    else out.push([a, b]);
  }
  return out;
}

// GitLab #3796: where the value the redactor hid from `a` to `b` in the shell word `word` ends. The redactor stops at a quote
// mark or an escaped character; the shell does not, so the value runs on to the end of the word. Inside a quoted text
// (`CMD="mysql -pab db"`), one opened before the value, it ends at that text's own blank or operator. A value with quote marks of its own (`"`, `'` or `\"`)
// ends no earlier than the one that closes them, and there when what follows is the punctuation of a JSON text or a program
// (`{"pwd":"ab","user":…}`). `close`: the marks that close a text opened before the value, which are kept.
interface ScriptQuote { mark: string; at: number }
function valueEnd(word: string, a: number, b: number): { end: number; close: string } {
  let outer: ScriptQuote | undefined;
  let nested: ScriptQuote | undefined;
  let close = "";
  const isJson = /^["']?\s*[{[]/.test(word);
  // After the value's own closing mark: only punctuation is left, or, where the opening mark followed no `=`, a separator and
  // then another quoted or bracketed text or a key.
  const separates = (quote: ScriptQuote | undefined, at: number): boolean => {
    const rest = word.slice(at, at + SCRIPT_PIECE_MAX);
    if (/^[,;:.)}\]]+$/.test(rest)) return true;
    return (isJson || (quote !== undefined && /[:({[,\s]/.test(word[quote.at - 1] ?? "="))) && /^\s*[,:)}\]]+\s*(?:$|["'\\{[)}\]]|[\w$]+\s*:)/.test(rest);
  };
  let i = 0;
  while (i < word.length) {
    const ch = word[i]!;
    const escaped = ch === "\\";
    const past = i >= b || (escaped && i >= a && i + 1 >= b);
    if (outer === undefined) {
      if (past && escaped && isJson && word[i + 1] === '"' && separates(undefined, i + 2)) return { end: i, close };
      if (isScriptQuote(ch)) outer = { mark: ch, at: i };
      i += escaped ? 2 : 1;
      continue;
    }
    const own = outer.at + 1 === a && /[=:]/.test(word[outer.at - 1] ?? ""); // the value fills the text: `pwd="ab cd"`
    const joined = ch === "\n" && word.slice(i - 2, i) === "\\\r";
    if (past && outer.at < a && nested === undefined && !own && !joined && (isScriptSpace(ch) || isScriptOperator(ch) || ch === "&")) return { end: i, close };
    const mark = isScriptQuote(ch) ? ch : escaped && outer.mark === '"' && word[i + 1] === '"' ? '\\"' : "";
    if (mark === "") {
      i += escaped && (outer.mark === '"' || isScriptSpace(word[i + 1] ?? "")) ? 2 : 1;
      continue;
    }
    const closes = mark === outer.mark ? outer : mark === nested?.mark ? nested : undefined;
    if (closes === undefined) {
      if (nested === undefined && (past || i + mark.length === a || /[\s=:({[,"']/.test(word[i - 1]!))) nested = { mark, at: i };
    } else {
      const kept = closes.at < a;
      if (past && kept && separates(closes, i + mark.length)) return { end: i, close };
      if (past && kept) close += mark;
      if (closes === outer) outer = undefined;
      nested = undefined;
    }
    i += mark.length;
  }
  return { end: word.length, close };
}

function closingQuote(raw: string, open: number): number {
  let k = open + 1;
  while (k < raw.length && raw[k] !== raw[open]) k += raw[open] === '"' && raw[k] === "\\" ? 2 : 1;
  return k;
}

// `word` with the spans that fall in it hidden, each as far as the redactor hid it.
function cutSpans(word: string, start: number, spans: readonly [number, number][], from: number): string {
  let out = "";
  let pos = 0;
  const end = start + word.length;
  for (let i = from; i < spans.length && spans[i]![0] < end; i++) {
    const [a, b] = spans[i]!;
    const lo = Math.max(a, start) - start;
    if (b <= start || b <= a || lo < pos) continue;
    out += word.slice(pos, lo) + SCRIPT_MASK;
    pos = Math.min(b, end) - start;
  }
  return out + word.slice(pos);
}

// The first reading of a word: the stretches the redactor hides and no more. An address is judged up to its query, by itself.
function markWord(word: string, start: number, spans: readonly [number, number][], from: number): string {
  if (isScriptQuote(word[0]!)) return word;
  if (!word.includes("://")) return cutSpans(word, start, spans, from);
  const core = word.search(/[?#]/);
  const head = core < 0 ? word : word.slice(0, core);
  return cutSpans(head, 0, hiddenSpans(head), 0) + (core < 0 ? "" : word.slice(core));
}

// The pieces of a word a reading prints between its marks. A quote mark after a mark is a piece of its own: a reading keeps
// the marks that close an earlier text without the text between them. `gap`: how much is hidden before the piece, at least.
function printedPieces(printed: string): { text: string; gap: 0 | 1 }[] {
  return printed.split(SCRIPT_MASK).flatMap((piece, i) => {
    if (i === 0) return [{ text: piece, gap: 0 as const }];
    const marks = /^(?:\\?["'])*/.exec(piece)![0].match(/\\?["']/g) ?? [];
    return [...marks, piece.slice(marks.join("").length)].map((text, k) => ({ text, gap: k === 0 ? 1 as const : 0 as const }));
  });
}

// Where those pieces stand in the word: the first at its start, the last at its end if it ends the word, the others in order.
// Undefined when they do not all fit.
function placedPieces(word: string, printed: string): [number, number][] | undefined {
  const pieces = printedPieces(printed);
  const placed: [number, number][] = [];
  let from = 0;
  for (const [i, { text, gap }] of pieces.entries()) {
    const end = word.length - text.length;
    const atEnd = i === pieces.length - 1 && end >= from + gap && word.endsWith(text);
    const at = i === 0 ? 0 : atEnd ? end : word.indexOf(text, from + gap);
    if (at < 0 || !word.startsWith(text, at)) return undefined;
    placed.push([at, at + text.length]);
    from = at + text.length;
  }
  return placed;
}

// Whether every piece `printed` shows stands, in order, in the pieces `other` shows.
function showsNoMore(printed: string, other: string): boolean {
  let at = 0;
  for (const { text } of printedPieces(printed)) {
    const found = other.indexOf(text, at);
    if (found < 0) return false;
    at = found + text.length;
  }
  return true;
}

// GitLab #3796: `word` with what either of its two readings hides hidden, so the second reading never prints what the first
// one hides: a stretch prints where it lies in a piece that both show, and nowhere else. When the pieces of a reading do not
// fit in the word, the whole word is hidden.
function hiddenByEither(word: string, first: string, second: string): string {
  if (first === second || showsNoMore(second, first)) return second;
  const [a, b] = [placedPieces(word, first), placedPieces(word, second)];
  if (a === undefined || b === undefined) return SCRIPT_MASK;
  let out = "";
  let pos = 0;
  for (let i = 0, j = 0; i < a.length && j < b.length;) {
    const lo = Math.max(a[i]![0], b[j]![0]);
    const hi = Math.min(a[i]![1], b[j]![1]);
    if (hi > lo) {
      out += (lo > pos ? SCRIPT_MASK : "") + word.slice(lo, hi);
      pos = hi;
    }
    if (a[i]![1] < b[j]![1]) i++;
    else j++;
  }
  return out + (pos < word.length ? SCRIPT_MASK : "");
}

// GitLab #3834: the readings above end a value inside a quoted text at a stop mark (`;`, `|`, `<`, a bracket, a line break)
// where the shared redactor reads on, and an address's password at `/`, `?` or `#`. The spans below are hidden on top of the
// row those readings and the dotted-key reader make (withValuesHidden), so they only ever add to what is hidden.
interface QuotedText { from: number; to: number } // the text between the marks

function quotedTexts(segments: readonly ScriptSegment[]): QuotedText[] {
  const out: QuotedText[] = [];
  for (const { kind, text, start } of segments) {
    if (kind !== "word") continue;
    for (let i = 0; i < text.length; i++) {
      if (text[i] === "\\") i++;
      else if (isScriptQuote(text[i]!)) {
        const close = Math.min(closingQuote(text, i), text.length);
        out.push({ from: start + i + 1, to: start + close });
        i = close;
      }
    }
  }
  return out;
}

// The quoted texts inside each quoted text, read as the shell that runs that text reads them: a mark that is escaped there, or
// that stands in a text of the other mark, neither opens nor closes one. One that never closes is left out.
function nestedTexts(text: string, quoted: readonly QuotedText[]): QuotedText[] {
  const out: QuotedText[] = [];
  for (const { from, to } of quoted) {
    const outer = text[from - 1]!;
    let open: { mark: string; at: number } | undefined;
    for (let i = from; i < to; i++) {
      const first = i;
      while (i < to && text[i] === "\\") i++;
      const mark = text[i]!;
      if (i >= to || !isScriptQuote(mark)) continue;
      const slashes = i - first;
      const left = outer === "'" ? slashes : mark === '"' ? (slashes - 1) / 2 : Math.ceil(slashes / 2); // once the outer text is read
      if (open?.mark === "'" ? mark !== "'" : left % 2 !== 0 || (open !== undefined && open.mark !== mark)) continue;
      if (open !== undefined) out.push({ from: open.at, to: outer === '"' && mark === '"' ? i - 1 : i });
      open = open === undefined ? { mark, at: i + 1 } : undefined;
    }
  }
  return out;
}

// The spans the shared redactor hides in `t`, each piece it prints placed where it stands both when the pieces are sought
// from the left and when they are sought from the right. A piece that stands elsewhere from each side is counted as hidden,
// and so is all of `t` when it holds more pieces than are placed. Those spans are `loose`: they may cover text the redactor
// prints.
function certainSpans(t: string): { at: [number, number]; loose: boolean }[] {
  const redacted = redactSecrets(t);
  if (redacted === t) return [];
  const same = (s: string): string => s.replaceAll("#", "?");
  const plain = same(t);
  const pieces = redacted.split(SCRIPT_MASK).map(same);
  const last = pieces.length - 1;
  const lastAt = t.length - pieces[last]!.length;
  if (last === 0 || last > SCRIPT_READ_MAX / SCRIPT_PIECE_MAX || !plain.startsWith(pieces[0]!) || !plain.endsWith(pieces[last]!) || lastAt < pieces[0]!.length) return [{ at: [0, t.length], loose: true }];
  const left: number[] = [0];
  for (let i = 1, at = pieces[0]!.length; i < last; i++) {
    left[i] = plain.indexOf(pieces[i]!, at);
    if (left[i]! < 0) return [{ at: [pieces[0]!.length, lastAt], loose: true }];
    at = left[i]! + pieces[i]!.length;
  }
  const spans: { at: [number, number]; loose: boolean }[] = [];
  let to = lastAt;
  let loose = false;
  for (let i = last - 1, at = lastAt; i > 0; i--) {
    const right = plain.lastIndexOf(pieces[i]!, at - pieces[i]!.length);
    at = right;
    if (pieces[i] === "" || right !== left[i]) {
      loose ||= pieces[i]!.trim() !== "";
      continue;
    }
    spans.push({ at: [right + pieces[i]!.length, to], loose });
    to = right;
    loose = false;
  }
  return [...spans, { at: [pieces[0]!.length, to], loose }];
}

// What of a hidden span `a`-`b` the rules above do not read as an address's query, value by value: past what URL_SPAN reads and
// past a `${NAME}`, which it stops at. A quote mark that closes a text opened before the address ends the query.
const QUERY_REST = /(?:(?<=\$)\{[A-Za-z_]\w*\}(?:&[\w.-]{1,64}=\$(?=\{))?|&(?:v|version|ref|format|arch|platform|os|lang)=[\w.]{1,15}(?![\w.]))*/y;
const HTTP_ADDRESS = /https?:\/\/(?:(?!&&)[^\s"'`<>(){}\\^|,;])*/gi;
function unreadQuery(text: string, quoted: QuotedText, a: number, b: number): [number, number] | undefined {
  HTTP_ADDRESS.lastIndex = Math.max(quoted.from, text.lastIndexOf("://", a) - 5);
  const address = HTTP_ADDRESS.exec(text);
  if (address === null || address.index > a) return [a, b];
  const read = address.index + address[0].length;
  if (read < a || !/[?#]/.test(text.slice(address.index, a))) return [a, b];
  QUERY_REST.lastIndex = read;
  const from = read + QUERY_REST.exec(text)![0].length;
  const mark = text[from] === "\\" ? text[from + 1]! : text[from]!;
  const opened = isScriptQuote(mark) && text.slice(quoted.from, address.index).split(mark).length % 2 === 0;
  if (!opened) return from < b ? [from, b] : undefined;
  const blank = text.slice(from, b).search(/\s/); // past a blank the span holds more than the query
  return blank < 0 ? undefined : [from + blank, b];
}

// What the shared redactor hides of each quoted text, as far as it hides it there (`shared`), and what it hides of a value in
// quotes of its own read across its line breaks, where the redactor stops (`joined`, with the loose spans). Shell operators and quote marks at
// the end of a span that ends a shell word are the command's, not the value's.
function quotedFloor(text: string, segments: readonly ScriptSegment[], quoted: readonly QuotedText[]): { shared: [number, number][]; joined: [number, number][] } {
  const shared: [number, number][] = [];
  const joined: [number, number][] = [];
  const add = (into: [number, number][], window: string, base: number, wants: (a: number, b: number) => boolean): void => {
    for (const { at: [lo, hi], loose } of certainSpans(window)) {
      const out = loose ? joined : into;
      const b = base + hi;
      for (const inside of quoted) {
        const a = Math.max(base + lo, inside.from);
        if (a >= Math.min(b, inside.to) || !wants(a, b)) continue;
        const end = Math.min(b, inside.to);
        const endsWord = a > inside.from && (end === inside.to || isScriptSpace(text[end]!));
        const trailing = endsWord ? /[;|&()<>"'\\]*$/.exec(text.slice(Math.max(a, end - SCRIPT_PIECE_MAX), end))![0].length : 0;
        if (PURE_REFERENCE.test(text.slice(a, end - trailing))) continue;
        const span = a > base + lo ? [a, end - trailing] as [number, number] : unreadQuery(text, inside, a, end - trailing);
        if (span !== undefined && span[1] > span[0]) out.push(span);
      }
    }
  };
  for (const [from, to] of statementWindows(segments)) {
    const window = text.slice(from, to);
    add(shared, window, from, () => true);
    if (/[\n\r]/.test(window)) add(joined, window.replace(/\\?[\r\n]+/g, (s) => " ".repeat(s.length)), from, (a, b) => isScriptQuote(text[a - 1] ?? "") && /[\n\r]/.test(text.slice(a, b)));
  }
  return { shared, joined };
}

// Whether a login reaches into another command: the row is read to see what runs, so a command is never hidden as a part of a
// password. A password holds one blank (or one line break and its indentation) or an operator, not both, and no operator beside
// something the shell expands (`;curl${IFS}…`). In a quoted argument it holds no doubled operator; outside quotes, and in a text
// that a shell runs (`sh -c "…"`), one operator at most.
const COMMAND_ARGUMENT = /(?:^|\s)(?:-[a-z]*c[a-z]*|--?command|\/c|eval)(?:[ \t]+(?:--?|[-+]o[ \t]+\w+|--?[a-z][\w-]*))*(?:[ \t]+|=)\\?$/i;
function crossesStatement(login: string, inQuotes: boolean): boolean {
  const blanks = login.match(/(?:\\?\s)+/g)?.length ?? 0;
  const operators = login.match(/[;|&<>()]+/g) ?? [];
  if (operators.length === 0) return blanks > 1;
  return blanks > 0 || /[$`{]/.test(login) || operators.some((run) => run.length > 1) || (!inQuotes && operators.length > 1);
}

// The user part and password of an address whose password holds a `/`, `?`, `#`, blank, quote mark or operator, which end it
// for the readings above and some of them for the redactor. What follows a host's `:` up to one of those is a port, so an
// address with anything but digits or a placeholder there, and an `@` with a host behind it further on, holds a password; with
// digits (`h:8080/x`) only where the text up to the `@` reads as neither a path of several parts nor a query. An address that is
// all of a quoted text, or its value (`"URL=postgres://…"`), holds blanks and line breaks; elsewhere the host must have a dot.
const DOTTED_HOST = /^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![\w.])/;
const ANY_HOST = /^[A-Za-z0-9[$]/;
const PLACEHOLDER_PORT = /^(?:\$|%\w+%$|\{\{|\{\w+\}$|<[\w.-]*>?$|(?:\w*_)?port$|[xn]{2,}$)/i;
function addressLogins(text: string, quoted: readonly QuotedText[], nested: readonly QuotedText[]): [number, number][] {
  const out: [number, number][] = [];
  let at = -1;
  let done = 0;
  let q = 0;
  let n = 0;
  for (const scheme of text.matchAll(/(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,30}:\/\//g)) {
    const from = scheme.index + scheme[0].length;
    if (from < done) continue;
    if (at < from) at = text.indexOf("@", from);
    if (at < 0) break;
    while (q < quoted.length && quoted[q]!.to <= from) q++;
    while (n < nested.length && nested[n]!.to <= from) n++;
    const inside = [nested[n], quoted[q]].find((t) => t !== undefined && t.from <= from);
    const whole = inside !== undefined && /^\s*(?:[\w.-]{1,128}=)?$/.test(text.slice(inside.from, scheme.index));
    const argument = whole && !COMMAND_ARGUMENT.test(text.slice(Math.max(0, inside.from - SCRIPT_PIECE_MAX), inside.from - 1));
    let rest = text.slice(from, Math.min(from + SCRIPT_WORD_MAX, inside?.to ?? text.length));
    // The password alone in quotes: `bob:"pa/ss"@h`.
    const user = /^[^\s/?#:@"']{0,256}:\\?["']/.exec(rest)?.[0];
    const own = user === undefined ? undefined : [nested[n], nested[n + 1], quoted[q], quoted[q + 1]].find((t) => t?.from === from + user.length);
    if (own !== undefined && /^\\?["']@/.test(text.slice(own.to, own.to + 3)) && own.to > own.from && !PURE_REFERENCE.test(text.slice(own.from, own.to))) {
      done = text.indexOf("@", own.to);
      out.push([from, done]);
      continue;
    }
    if (!whole) {
      const stop = rest.search(/["'`\n\r]/);
      if (stop >= 0) rest = rest.slice(0, stop);
    }
    const authority = /^[^\s/?#]*/.exec(rest)![0];
    const host = whole ? ANY_HOST : DOTTED_HOST;
    let end = -1;
    const first = authority.lastIndexOf("@");
    const colon = authority.indexOf(":");
    if (colon < 0 || authority.startsWith("[")) continue;
    if (first >= 0) {
      // An operator in the password ends the word, and the address as the rules above read it.
      const password = authority.slice(colon + 1, first);
      if (colon < first && !PURE_REFERENCE.test(password) && !/^(?:\d{1,5}|\$\{?\w+\}?)[;|&<>()]/.test(password)) end = first;
      // `bob:p@ss/word@h.invalid`: the host after the first `@` has no dot and a dotted one follows in the same word.
      const word = /^[^\s?=]*/.exec(rest)![0];
      const later = word.lastIndexOf("@");
      if (later > first && colon < first && !/[.:]/.test(authority.slice(first + 1)) && DOTTED_HOST.test(rest.slice(later + 1, later + 257)) && !crossesStatement(rest.slice(0, later), argument)) end = later;
    } else {
      const port = authority.slice(colon + 1);
      if (PLACEHOLDER_PORT.test(port)) continue;
      const digits = /^\d{1,5}$/.test(port);
      for (let i = rest.indexOf("@"); i >= 0; i = rest.indexOf("@", i + 1)) {
        const between = rest.slice(authority.length, i);
        if (between.includes("://") || (end >= 0 && /[\s?=]/.test(rest.slice(end, i)))) break;
        const after = rest.slice(i + 1, i + 257);
        if (digits ? !/[/?#=&]/.test(between.slice(1)) && (whole || !/\s/.test(between)) && DOTTED_HOST.test(after) : (/\s/.test(between) ? host : ANY_HOST).test(after)) end = i;
      }
    }
    if (end < 0 || crossesStatement(rest.slice(0, end), argument)) continue;
    out.push([from, from + end]);
    done = from + end;
  }
  return out;
}

// A value with a `/` after `-p` and a blank, which the redactor leaves as a path (`mkdir -p "a/b"`): a password where the
// command is a client whose `-p` is one, or where a part of it mixes small and capital letters with digits and the command is
// not one whose `-p` takes a path or a program.
const SPACED_SHORT_FLAG = /(?<![\w-])-p[ \t]+\\?["']/g;
const PASSWORD_CLIENT = /\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mariadb|mariadb-dump|sshpass|mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport|cqlsh)\b|\blogin\b/;
const PATH_FLAG_COMMAND = /\b(?:mkdir|cp|tsc|vue-tsc|node|bun|deno|jest|tar|rsync|install|test)\b/;
const MIXED_PART = /(?:^|\/)(?=[^/]*[a-z])(?=[^/]*[A-Z])(?=[^/]*\d)[^/]{8,}(?:\/|$)/;
function shortFlagValues(text: string, ends: ReadonlyMap<number, number>): [number, number][] {
  const out: [number, number][] = [];
  let command = 0;
  let scanned = 0;
  for (const flag of text.matchAll(SPACED_SHORT_FLAG)) {
    for (; scanned < flag.index; scanned++) if (/[\n;|&]/.test(text[scanned]!)) command = scanned + 1;
    const from = flag.index + flag[0].length;
    const to = ends.get(from);
    if (to === undefined || to - from > SCRIPT_WORD_MAX) continue;
    const value = text.slice(from, to);
    if (!value.includes("/") || PURE_REFERENCE.test(value)) continue;
    const words = text.slice(Math.max(command, flag.index - SCRIPT_WORD_MAX), flag.index);
    if (PASSWORD_CLIENT.test(words) || (!PATH_FLAG_COMMAND.test(words) && /^[^\s.~$@(){}[\]]+$/.test(value) && MIXED_PART.test(value))) out.push([from, to]);
  }
  return out;
}

// A shell word that is one quoted argument, key and value together (`"--password=ab cd"`, `mysql "-pab;cd"`): the value is
// the rest of it.
function quotedArguments(text: string, segments: readonly ScriptSegment[]): [number, number][] {
  const out: [number, number][] = [];
  let command = 0;
  for (const { kind, text: word, start } of segments) {
    if (kind === "op") command = start;
    if (kind !== "word" || !isScriptQuote(word[0]!) || closingQuote(word, 0) !== word.length - 1) continue;
    const [, flag, value] = /^.(--?[\w.-]{1,128}=|-p(?![\s-]))([^]+).$/.exec(word) ?? [];
    if (flag === undefined || isBenignValue(value!)) continue;
    const named = flag === "-p" ? PASSWORD_CLIENT.test(text.slice(Math.max(command, start - SCRIPT_WORD_MAX), start)) : isCredentialKey(flag.slice(0, -1)) || /pwd=$/i.test(flag);
    if (named) out.push([start + 1 + flag.length, start + word.length - 1]);
  }
  return out;
}

// The password of a `-u name:password` in escaped quotes inside a quoted command, which the readings end at an operator.
const ESCAPED_LOGIN = /(?<![\w-])(?:-u|--user|--proxy-user)(?:=|[ \t]{1,8})?(?:\\"[^\s"\\:]{0,128}:|[^\s"'\\:]{1,128}:\\")((?:(?!\\")[^]){1,512})\\"/g;
function escapedLogins(text: string, ends: ReadonlyMap<number, number>): [number, number][] {
  const out: [number, number][] = [];
  for (const m of text.matchAll(ESCAPED_LOGIN)) {
    const to = m.index + m[0].length - 2;
    if (!PURE_REFERENCE.test(m[1]!) && ends.get(m.index + m[0].indexOf('\\"') + 2) === to) out.push([to - m[1]!.length, to]);
  }
  return out;
}

// A value inside a quoted text that holds an escaped quoted part with a blank or an operator, and runs on behind it to the end
// of the text (`"tool password=ab\"c d\"ef"`).
function valuesToEnd(segments: readonly ScriptSegment[], spans: readonly [number, number][]): [number, number][] {
  const out: [number, number][] = [];
  let first = 0;
  for (const { kind, text: word, start } of segments) {
    if (kind !== "word" || word.length > SCRIPT_WORD_MAX || !isScriptQuote(word[0]!) || word.includes("://") || closingQuote(word, 0) !== word.length - 1) continue;
    while (first < spans.length && spans[first]![1] <= start) first++;
    for (let i = first; i < spans.length && spans[i]![0] < start + word.length - 1; i++) {
      const lo = spans[i]![0] - start;
      if (lo > 1 && /\\"[^"]*[\s;|&()<>]/.test(word.slice(lo)) && valueEnd(word, lo, Math.min(spans[i]![1] - start, word.length)).end === word.length) out.push([start + lo, start + word.length - 1]);
    }
  }
  return out;
}

// The index past the `)` that closes the `(` in front of `from`, or nothing when none does within a word's length.
function substitutionEnd(text: string, from: number): number | undefined {
  for (let i = from, depth = 1; i < Math.min(text.length, from + SCRIPT_WORD_MAX); i++) {
    const c = text[i]!;
    if (c === "\\") i++;
    else if (isScriptQuote(c)) i = closingQuote(text, i);
    else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return i + 1;
  }
}

// The row is read to see what runs, so no span above hides a command substitution: `$(`, `<(` or `>(` to its `)`, or a
// backtick to the one that pairs with it. A substitution that starts inside a span is left out of it and the rest of the span
// is hidden. One that holds the whole span changes nothing, except that a span ends at a mark in it (`)`, backtick or quote)
// that closes something opened before the span. In single quotes that no shell is handed (`-c`, `eval`) the shell substitutes
// nothing, so there the shared redactor's spans are whole. No span but the redactor's own hides an operator or line break
// that a shell acts on, in its command argument or in a substitution, and in a substitution not the redactor's either.
// Returns the pieces of a span outside substitutions, and the tests for such an operator.
function keptCommands(text: string, quoted: readonly QuotedText[], nested: readonly QuotedText[]): { outside: (span: [number, number], shared: boolean) => [number, number][]; argument: (span: [number, number]) => boolean; substituted: (span: [number, number]) => boolean } {
  const opening = /[$<>](?:\\\r?\n)*\(/y;
  const opensAt = (i: number): boolean => {
    opening.lastIndex = i;
    return opening.test(text);
  };
  const shellText = (from: number): boolean => COMMAND_ARGUMENT.test(text.slice(Math.max(0, from - SCRIPT_PIECE_MAX), from - 1));
  // Single-quoted texts, up to the first substitution or here-document: past one, which mark pairs with which is not known.
  const literal = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "\\") i++;
    else if (c === "`" || opensAt(i) || text.startsWith("<<", i)) break;
    else if (c === "#" && (i === 0 || /[\s;|&(]/.test(text[i - 1]!))) while (i + 1 < text.length && text[i + 1] !== "\n") i++;
    else if (isScriptQuote(c)) {
      const close = closingQuote(text, i);
      if (c === "\"" && /`|[$<>](?:\\\r?\n)*\(/.test(text.slice(i + 1, close))) break;
      if (c === "'" && close < text.length && !shellText(i + 1)) literal.fill(1, i + 1, close);
      i = close;
    }
  }
  const inner = new Uint8Array(text.length);
  for (const { from, to } of nested) inner.fill(1, from, to);
  const acted = new Uint8Array(text.length);
  const act = (i: number): void => {
    if (/[;|&<>()\n\r]/.test(text[i]!) && !(/[\n\r]/.test(text[i]!) && /\\\r?$/.test(text.slice(Math.max(0, i - 2), i)))) acted[i] = 1;
  };
  // Where each `)`, backtick or quote mark that ends something in a substitution was opened, read as its shell reads it: by
  // those, quote marks pair inside a substitution that itself stands in quotes, and a backtick ends its substitution whatever
  // quote is open. An operator or line break outside quotes there is acted on. Every one is acted on where this reading is in
  // doubt (an escaped mark, a comment), where the substitution is itself what a shell is handed, and, from a quote left open to
  // the end of the script, where the marks pair otherwise than they look.
  const closed = new Map<number, number>();
  const open: { mark: string; at: number; start: number; operators: number[] }[] = [];
  const substituted = new Int32Array(text.length + 1);
  const whole = new Int32Array(text.length + 1);
  let tick = -1;
  let doubted = -1;
  let broken = text.length;
  const span = (marks: Int32Array, from: number, to: number): void => {
    marks[from]! += 1;
    marks[to]! -= 1;
  };
  const close = (end: number): void => {
    const { mark, at, start, operators } = open.pop()!;
    closed.set(end, at);
    for (const operator of operators) act(operator);
    if (mark === "`") tick = -1;
    if (mark !== ")" && mark !== "`") return;
    span(substituted, at, end);
    if (doubted > at || shellText(start + 1) || (text[start - 1] === "\"" && shellText(start))) span(whole, at, end);
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    const top = open.at(-1)?.mark;
    if (c === "\\" && (top !== undefined || text[i + 1] === "`")) {
      if (/["'`]/.test(text[i + 1] ?? "")) doubted = i;
      i++;
    } else if (c === "`") {
      if (tick >= 0) {
        for (const left of open.splice(tick + 1)) if (left.mark !== "(") broken = Math.min(broken, open[tick]!.at);
        close(i);
      } else if (literal[i] !== 1) {
        tick = open.length;
        open.push({ mark: c, at: i, start: i, operators: [] });
      }
    } else if (opensAt(i)) {
      const start = i;
      i = opening.lastIndex - 1;
      open.push({ mark: ")", at: i, start, operators: [] });
    } else if (top === undefined) continue;
    else if (c === (top === "(" ? ")" : top)) close(i);
    else if (top === "\"") continue;
    else if (c === "'") {
      let end = closingQuote(text, i);
      const cut = tick >= 0 ? text.indexOf("`", i + 1) : -1;
      if (end >= text.length || (cut >= 0 && cut < end)) {
        broken = Math.min(broken, i);
        if (cut >= 0) end = cut - 1;
      }
      closed.set(end, i);
      i = end;
    } else if (c === "#" && /[\s;|&(`]/.test(text[i - 1]!)) doubted = i;
    else if (c === "\"" || c === "(") open.push({ mark: c, at: i, start: i, operators: [] });
    else open.at(-1)!.operators.push(i);
  }
  const within = (marks: Int32Array): Uint8Array => {
    const out = new Uint8Array(text.length);
    for (let i = 0, depth = 0; i < text.length; i++) {
      depth += marks[i]!;
      if (depth > 0) out[i] = 1;
    }
    return out;
  };
  const inSubstitution = within(substituted);
  const handed = within(whole);
  for (let i = 0; i < text.length; i++) if (handed[i] === 1 || i >= broken) act(i);
  const outside = ([a, b]: [number, number], shared: boolean): [number, number][] => {
    const out: [number, number][] = [];
    let kept = a;
    for (let i = a; i < b; i++) {
      const tick = text[i] === "`";
      const opens = !tick && opensAt(i);
      const leaves = (closed.get(i) ?? b) < a;
      if ((!tick && !opens && !leaves) || (shared && literal[i] === 1)) continue;
      let end = b;
      if (!leaves) end = (opens ? substitutionEnd(text, opening.lastIndex) : text.indexOf("`", i + 1) + 1) || b;
      if (i > kept) out.push([kept, i]);
      kept = end;
      i = end - 1;
    }
    if (b > kept) out.push([kept, b]);
    // Beside a substitution, a user name with its `:`, or quote marks alone, are no secret.
    return kept === a ? out : out.filter(([from, to]) => !/^(?:[\w.-]{0,128}:)?["'\\]*$/.test(text.slice(from, to)));
  };
  // What a pipeline hands to a shell is its program too (`echo "…" | sh`).
  const piped = (to: number): boolean => /^[^;&|\n]{0,64}\|[ \t]*(?:\/(?:usr\/)?bin\/)?(?:ba|z|da)?sh(?![\w./-])/.test(text.slice(to + 1, to + 1 + 2 * SCRIPT_PIECE_MAX));
  const commandTexts = (texts: readonly QuotedText[], skip?: Uint8Array): void => {
    for (const { from, to } of texts) {
      if (!shellText(from) && !piped(to)) continue;
      for (let i = from; i < to; i++) {
        if (skip?.[i] !== 1 || inSubstitution[i] === 1) act(i);
      }
    }
  };
  commandTexts(quoted, inner);
  commandTexts(nested);
  const holds = (marks: (i: number) => number): ((span: [number, number]) => boolean) => {
    const count = new Int32Array(text.length + 1);
    for (let i = 0; i < text.length; i++) count[i + 1] = count[i]! + marks(i);
    return ([a, b]) => count[b]! > count[a]!;
  };
  return { outside, argument: holds((i) => acted[i]!), substituted: holds((i) => acted[i]! & inSubstitution[i]!) };
}

// Where `printed`, which is `source` with stretches replaced by markers, shows the characters that `spans` cover in `source`.
// A marker may stand for no character. Each piece is placed from the left and from the right, and a character counts when either
// placement puts it in a span. When the pieces do not fit, a span is cut wherever `printed` holds its text.
function shownSpans(source: string, printed: string, spans: readonly [number, number][]): [number, number][] {
  const pieces = printedPieces(printed).map((piece) => piece.text);
  const outAt: number[] = [];
  for (let i = 0, from = 0; i < pieces.length; i++) {
    outAt[i] = printed.indexOf(pieces[i]!, from);
    from = outAt[i]! + pieces[i]!.length;
  }
  const last = pieces.length - 1;
  const left: number[] = [];
  const right: number[] = [];
  let fits = source.startsWith(pieces[0]!);
  for (let i = 0, from = 0; fits && i <= last; i++) {
    const end = source.length - pieces[i]!.length;
    left[i] = i === 0 ? 0 : i === last && end >= from && source.endsWith(pieces[i]!) ? end : source.indexOf(pieces[i]!, from);
    fits = left[i]! >= 0;
    from = left[i]! + pieces[i]!.length;
  }
  for (let i = last, to = source.length; fits && i >= 0; i--) {
    const end = to - pieces[i]!.length;
    right[i] = i === 0 ? 0 : i === last && source.endsWith(pieces[i]!) ? end : end < 0 ? -1 : source.lastIndexOf(pieces[i]!, end);
    fits = right[i]! >= 0;
    to = right[i]!;
  }
  const out: [number, number][] = [];
  if (!fits) {
    for (const [a, b] of spans) {
      const held = source.slice(a, b);
      for (let at = printed.indexOf(held); held !== "" && at >= 0; at = printed.indexOf(held, at + held.length)) out.push([at, at + held.length]);
    }
    return out;
  }
  for (const placed of [left, right]) {
    for (let i = 0; i <= last; i++) {
      const lo = placed[i]!;
      const hi = lo + pieces[i]!.length;
      let k = 0;
      for (let n = spans.length; k < n;) {
        const mid = (k + n) >> 1;
        if (spans[mid]![1] <= lo) k = mid + 1;
        else n = mid;
      }
      for (; k < spans.length && spans[k]![0] < hi; k++) out.push([outAt[i]! + Math.max(spans[k]![0], lo) - lo, outAt[i]! + Math.min(spans[k]![1], hi) - lo]);
    }
  }
  return out;
}

// Operator ruling on GitLab #3834: where it is not certain how the shell reads a script, its row is the one printed before this
// change. A script is read only when it holds nothing but constructs whose quoting is certain, in every shell that may run it
// and once more when a quoted text of it is itself run as a script. Everything else is refused here, never guessed at.
// The quote marks inside a quoted text must pair within it, because a shell that is handed several texts reads them joined.
// Returned by character: 0 outside quote marks, else one more than the number of `$(` open around it.
const UNREAD_CONSTRUCT = /<<|[<>]\(|\$(?:\(\(|\[)|\b(?:case|esac|alias)\b/;
const UNREAD_SPELLING = /\$["']|[$<>]\\[\r\n]|(?:^|[\s;|&()<>"'`\\$])#/; // a `$"…"` or `$'…'`, an opening split over lines, a comment
const spelledWhole = (text: string): string => text.replace(/\\[\r\n]+|["'\\]/g, ""); // `e''val` and a word split over lines, as the shell joins them
const READ_ESCAPE = /\\(?:["\r\n]|\\(?!["'\\$])|\$(?=\w))/y; // in double quotes
const READ_EXPANSION = /\$(?:\{\w{1,128}\}|(?![{$]))/y; // `$$(` opens nothing
function quotedDepths(text: string): Uint16Array | undefined {
  if (UNREAD_SPELLING.test(text) || UNREAD_CONSTRUCT.test(text) || UNREAD_CONSTRUCT.test(spelledWhole(text))) return undefined;
  const reads = (construct: RegExp, i: number): boolean => {
    construct.lastIndex = i;
    return construct.test(text);
  };
  const quoted = new Uint16Array(text.length);
  const open: { mark: "\"" | "(" | "$("; inner: string }[] = [];
  let captures = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    const top = open.at(-1);
    if (c === "$" && !reads(READ_EXPANSION, i)) return undefined;
    if (c === "$" && text[i + 1] === "(") {
      open.push({ mark: "$(", inner: "" });
      captures++;
      i++;
    } else if (top?.mark === "\"") {
      if (c === "`") return undefined;
      const escaped = c === "\\";
      if (escaped && (open.length > 1 || !reads(READ_ESCAPE, i++))) return undefined;
      const mark = escaped ? text[i]! : c;
      if (mark === "'" || (escaped && mark === "\"")) top.inner = top.inner === "" ? mark : top.inner === mark ? "" : top.inner;
      else if (c === "\"") {
        if (top.inner !== "") return undefined;
        open.pop();
      }
      if (open.at(-1) === top) quoted[i] = 1 + captures;
    } else if (c === "\\") {
      if (text[++i] !== "\n") return undefined;
    } else if (c === "\"") open.push({ mark: "\"", inner: "" });
    else if (c === "'" || c === "`") {
      const end = text.indexOf(c, i + 1);
      const body = text.slice(i + 1, end);
      if (end < 0 || (c === "`" ? /[\\"'$()]/.test(body) : /`|\$\(|\\(?![\r\n])/.test(body) || body.split("\"").length % 2 === 0)) return undefined;
      if (c === "'") quoted.fill(1 + captures, i + 1, end);
      i = end;
    } else if (c === "(") open.push({ mark: "(", inner: "" });
    else if (c === ")") {
      if (top === undefined) return undefined;
      if (open.pop()!.mark === "$(") captures--;
    }
  }
  return open.length === 0 ? quoted : undefined;
}

// Whether a value that a rule above hides, and the shared redactor does not, could cover a command: an operator or line break
// outside quotes, or in a text that a program named in the script may run as a script. When one such program is named, a text
// in quotes of its own inside the text it runs is still a value. With two, or beside an expansion, which could hold a quote mark
// or name such a program, no text is; the `$(` a value stands in is no such expansion where no program is named. A blank counts
// where the word behind it can be a command: past an assignment, or beside such a program or an expansion.
const SCRIPT_RUNNER = /(?<![\w.-])(?:(?:ba|z|da|k|mk|a|c|tc|fi|pw|power)?sh(?:\.exe)?|cmd(?:\.exe)?|busybox|eval|source|trap|exec|xargs|parallel|ssh|su|sudo|doas|runuser|script|flock|env|watch|nodemon|onchange|chokidar|concurrently|start-server-and-test|cross-env(?:-shell)?|npx|run-[ps]|npm-run-all)(?![\w.-])/g;
const SCRIPT_CALL = /\bexec\w*\s*\(|\b(?:spawn|system|popen)/; // `node -e "….execSync('…')"`: the text in quotes of its own is the script
const ASSIGNMENT_BEFORE = /(?:^|[\s;|&("'])[A-Za-z_][\w.[\]]{0,127}\+?=\S*$|^\S{256}$/; // read in the 256 characters in front; a longer word counts
function coversCommand(text: string, quoted: Uint16Array, nested: readonly QuotedText[]): (span: [number, number]) => boolean {
  const runners = Math.max(...[text, spelledWhole(text)].map((spelling) => SCRIPT_CALL.test(spelling) ? 2 : spelling.match(SCRIPT_RUNNER)?.length ?? 0));
  const value = new Uint8Array(text.length);
  const expansions = text.match(/[$`]/g)?.length ?? 0;
  if (runners === 0) for (let i = 0; i < text.length; i++) value[i] = quoted[i] === 1 + expansions ? 1 : 0;
  else if (runners === 1 && expansions === 0) for (const { from, to } of nested) value.fill(1, from, to);
  const upTo = (stop: RegExp): Int32Array => {
    const count = new Int32Array(text.length + 1);
    for (let i = 0; i < text.length; i++) count[i + 1] = count[i]! + (value[i] !== 1 && stop.test(text[i]!) ? 1 : 0);
    return count;
  };
  const operators = upTo(/[;|&<>()\n\r]/);
  const blanks = upTo(/\s/);
  return ([a, b]) => operators[b]! > operators[a]! || (blanks[b]! > blanks[a]! && (runners > 0 || expansions > 0 || ASSIGNMENT_BEFORE.test(text.slice(Math.max(0, a - 256), a))));
}

// The row with the spans above hidden as well. `row` is what the readings print once the dotted-key reader has read it: that
// reader stops at a marker, so it runs before anything is added. Nothing is added back and no word is masked whole: the row is
// cut where it shows a character a span covers, found through what each segment printed.
function withValuesHidden({ text, segments, spans, printed }: ScriptReading, row: string): string {
  const depths = quotedDepths(text);
  if (depths === undefined) return row;
  const quoted = quotedTexts(segments);
  const nested = nestedTexts(text, quoted);
  const ends = new Map([...quoted, ...nested].map(({ from, to }) => [from, to]));
  const { outside, argument, substituted } = keptCommands(text, quoted, nested);
  const { shared, joined } = quotedFloor(text, segments, quoted);
  const command = coversCommand(text, depths, nested);
  const own = [...joined, ...addressLogins(text, quoted, nested), ...shortFlagValues(text, ends), ...escapedLogins(text, ends), ...quotedArguments(text, segments), ...valuesToEnd(segments, spans)];
  const more = mergeSpans([...mergeSpans(shared.filter((span) => !substituted(span))).flatMap((span) => outside(span, true)), ...mergeSpans(own.filter((span) => !argument(span) && !command(span))).flatMap((span) => outside(span, false))]);
  if (more.length === 0) return row;
  const inPlain: [number, number][] = [];
  let at = 0;
  let k = 0;
  for (const [i, { kind, text: word, start }] of segments.entries()) {
    const end = start + word.length;
    while (k < more.length && more[k]![1] <= start) k++;
    const within: [number, number][] = [];
    for (let j = k; j < more.length && more[j]![0] < end; j++) within.push([Math.max(more[j]![0], start) - start, Math.min(more[j]![1], end) - start]);
    if (within.length > 0 && !(kind === "word" && word.length > SCRIPT_WORD_MAX)) {
      for (const [a, b] of shownSpans(word, printed[i]!, within)) inPlain.push([at + a, at + b]);
    }
    at += printed[i]!.length;
  }
  // A stretch of blanks is not worth a marker, and keeping it shows the words' shape.
  const cuts = mergeSpans(shownSpans(printed.join(""), row, mergeSpans(inPlain)).filter(([a, b]) => row.slice(a, b).trim() !== ""));
  return cuts.length === 0 ? row : cutSpans(row, 0, cuts, 0).replaceAll(/(?:\[REDACTED\]){2,}/g, SCRIPT_MASK);
}

// `word` with the spans that fall in it hidden, each to the end of its value. In a word that holds an address, the address is
// masked by its own rule (maskUrl) and only what it is hidden by without the words around it, or what runs on behind it, is
// hidden here. A word that starts with a quoted text is read again as a script, which hides what it can judge by itself: here
// only a span that fills that text (its key is the word before) or stands after it, and what runs on behind the text.
function applySpans(word: string, start: number, spans: readonly [number, number][], from: number): string {
  const end = start + word.length;
  const lead = isScriptQuote(word[0]!) ? closingQuote(word, 0) : -1;
  const urls = word.includes("://") ? [...word.matchAll(URL_SPAN)].map((m): [number, number] => [m.index, m.index + m[0].length]) : [];
  const cuts: [number, number, string][] = [];
  const cut = (lo: number, hi: number, alone: boolean): void => {
    const url = urls.find(([u, v]) => u <= lo && lo < v);
    const value = url !== undefined && hi < url[1] ? { end: hi, close: "" } : valueEnd(word, lo, hi);
    const tail = word.slice(hi, value.end);
    const closing = /^\\*["']$/.test(tail) && word[lo - 1] === tail.at(-1); // of a quoted text read here with its `\"` as written
    const runsOn = tail !== value.close && !closing && !/^(?:\\+[nrt])+$/.test(tail); // a closing mark, or `\n` written at the end of a text
    if (lo === 1 && lead > 0 && (PURE_REFERENCE.test(word.slice(1, lead)) || redactSecrets(word) !== word)) return;
    if (lo > 1 && lo <= lead) {
      // Read again as a script, `-pab\"c d\"` and `-p\"c d\"` would end at the blank, and at an operator.
      const quoted = word.slice(lo - 2, lo) === '\\"' ? word.slice(lo - 2, value.end) : tail;
      const toEnd = value.end === lead + 1 && word.slice(lead - 2, lead) === '\\"'; // the value's own mark ends the text
      if (url === undefined && (value.end <= lead || toEnd) && /^\\?"[^"]*[\s;|&()<>]|\\"[^"]*[\s;|&()<>]/.test(quoted)) {
        cuts.push([lo, toEnd ? lead : value.end, SCRIPT_MASK + (toEnd ? value.close.slice(0, -1) : value.close)]);
        return;
      }
      if (value.end > lead + 1) cuts.push(url === undefined ? [lead + 1, value.end, ""] : [lo, value.end, SCRIPT_MASK + value.close]);
    } else if (url !== undefined && !alone) {
      if (runsOn || !/^["']*$/.test(word.slice(url[1], hi))) cuts.push([Math.min(hi, url[1]), Math.max(hi, value.end), SCRIPT_MASK + value.close]);
    } else cuts.push([lo, runsOn ? value.end : hi, SCRIPT_MASK + (runsOn ? value.close : "")]);
  };
  for (let i = from; i < spans.length && spans[i]![0] < end; i++) {
    const [a, b] = spans[i]!;
    if (b > start && b > a) cut(Math.max(a, start) - start, Math.min(b, end) - start, false);
  }
  if (urls.length > 0 && lead < 0) for (const [a, b] of hiddenSpans(word.slice(0, (word + "?").search(/[?#]/)))) cut(a, b, true);
  let out = "";
  let pos = 0;
  for (const [a, b, text] of cuts.sort((x, y) => x[0] - y[0])) {
    if (a >= pos) out += word.slice(pos, a) + text;
    pos = Math.max(pos, b);
  }
  return out + word.slice(pos);
}

function maskPairs(text: string): string {
  return text.split("&").map((pair) => {
    const eq = pair.indexOf("=");
    if (eq < 0) return /^[A-Za-z][A-Za-z-]{0,31}$/.test(pair) ? pair : SCRIPT_MASK;
    const key = pair.slice(0, eq);
    const value = pair.slice(eq + 1);
    if (isBenignValue(value)) return pair;
    return SAFE_QUERY_KEY.test(key) && !isTokenLike(value) && redactSecrets(value) === value ? pair : `${key}=${SCRIPT_MASK}`;
  }).join("&");
}

function maskUrl(url: string): string {
  const scheme = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.exec(url)![0];
  const body = url.slice(scheme.length);
  const authorityEnd = body.search(/[/?#]/);
  const authority = authorityEnd < 0 ? body : body.slice(0, authorityEnd);
  const at = authority.lastIndexOf("@");
  const host = at < 0 ? authority : `${SCRIPT_MASK}@${authority.slice(at + 1)}`;
  const after = authorityEnd < 0 ? "" : body.slice(authorityEnd);
  const mark = after.search(/[?#]/);
  const path = mark < 0 ? after : after.slice(0, mark);
  const suffix = mark < 0 ? "" : after.slice(mark);
  const segments = path.split("/");
  const maskedPath = segments.map((seg, i) => (seg !== "" && (isTokenLike(seg) || PATH_KEYWORD.test(segments[i - 1] ?? "") || redactSecrets(seg) !== seg) ? SCRIPT_MASK : seg)).join("/");
  let maskedSuffix = "";
  if (suffix !== "") {
    const hash = suffix.indexOf("#");
    const query = hash < 0 ? suffix : suffix.slice(0, hash);
    const fragment = hash < 0 ? "" : suffix.slice(hash);
    maskedSuffix = (query === "" ? "" : `?${maskPairs(query.slice(1))}`) + (fragment === "" ? "" : `#${maskPairs(fragment.slice(1))}`);
  }
  return `${scheme}${host}${maskedPath}${maskedSuffix}`;
}

function maskHeader(header: string): string {
  const colon = header.indexOf(":");
  if (colon < 0 || BENIGN_HEADER.test(header.slice(0, colon).trim())) return header;
  const rest = header.slice(colon + 1);
  const value = rest.trimStart();
  if (value === "") return header;
  const lead = header.slice(0, colon + 1) + rest.slice(0, rest.length - value.length);
  const space = value.search(/\s/);
  if (space > 0 && AUTH_SCHEME.test(value.slice(0, space))) {
    const secret = value.slice(space).trimStart();
    return `${lead}${value.slice(0, space)}${value.slice(space, value.length - secret.length)}${hideValue(secret)}`;
  }
  return `${lead}${hideValue(value)}`;
}

function maskUserPass(value: string): string {
  const colon = value.indexOf(":");
  return colon >= 0 && !isReference(value.slice(colon + 1)) ? `${value.slice(0, colon + 1)}${SCRIPT_MASK}` : value;
}

function unquoteWord(raw: string): { open: string; inner: string; close: string } {
  if (raw.length >= 2 && isScriptQuote(raw[0]!) && raw[raw.length - 1] === raw[0]) return { open: raw[0]!, inner: raw.slice(1, -1), close: raw[0]! };
  return { open: "", inner: raw, close: "" };
}

// A word with quoted stretches inside it: each quoted stretch is read again as a script, the rest as plain text.
function maskPieces(raw: string, depth: number, tails: boolean): string {
  let out = "";
  let plain = "";
  let i = 0;
  const flush = (): void => {
    out += plain.replace(URL_SPAN, maskUrl);
    plain = "";
  };
  while (i < raw.length) {
    const ch = raw[i]!;
    if (!isScriptQuote(ch)) {
      plain += ch;
      i++;
      if (ch === "\\" && i < raw.length) plain += raw[i++]!;
      continue;
    }
    const k = closingQuote(raw, i);
    flush();
    const closed = k < raw.length;
    const inner = raw.slice(i + 1, Math.min(k, raw.length));
    out += `${ch}${depth >= SCRIPT_DEPTH_MAX ? SCRIPT_MASK : maskScript(inner, depth + 1, tails)}${closed ? ch : ""}`;
    i = k + 1;
  }
  flush();
  return out;
}

// The name a word ends in, read back over name characters only (at most SCRIPT_KEY_MAX of them).
function trailingKey(text: string): string {
  let at = text.length;
  while (at > 0 && text.length - at < SCRIPT_KEY_MAX && /[A-Za-z0-9_./-]/.test(text[at - 1]!)) at--;
  return text.slice(at);
}

function maskWord(raw: string, mode: ScriptMode, depth: number, tails: boolean): [string, ScriptMode] {
  if (raw === "\\") return [raw, mode];
  if (raw.length > SCRIPT_WORD_MAX) return [`[REDACTED: ${raw.length}-character word]`, undefined];
  const { open, inner, close } = unquoteWord(raw);
  const wrap = (text: string): string => `${open}${text}${close}`;
  if (mode === "header") return [wrap(maskHeader(inner)), undefined];
  if (mode === "user") return [wrap(maskUserPass(inner)), undefined];
  if (mode === "colon" && AUTH_SCHEME.test(inner)) return [raw, "value"];
  // A spaced separator (`secret = value`) is not the value: the value is the word after it.
  if ((mode === "value" || mode === "colon") && (inner === "=" || inner === ":")) return [raw, mode];
  if ((mode === "value" || mode === "colon") && !inner.startsWith("-")) return [wrap(hideValue(inner)), undefined];
  if (inner === "-H" || inner === "--header") return [raw, "header"];
  if (inner === "-u" || inner === "--user" || inner === "--proxy-user") return [raw, "user"];
  if (/^(?:bearer|basic)$/i.test(inner)) return [raw, "value"];
  const attached = /^(-H|--header=|--user=|--proxy-user=|-u(?=[^-]))([\s\S]+)$/.exec(inner);
  if (attached !== null) {
    const value = unquoteWord(attached[2]!);
    const masked = attached[1] === "-H" || attached[1] === "--header=" ? maskHeader(value.inner) : maskUserPass(value.inner);
    return [wrap(`${attached[1]}${value.open}${masked}${value.close}`), undefined];
  }
  if (open !== "") return [depth >= SCRIPT_DEPTH_MAX ? wrap(SCRIPT_MASK) : wrap(maskScript(inner, depth + 1, tails)), undefined];
  const named = plainKey(inner);
  if (named.endsWith(":") && isCredentialKey(trailingKey(named.slice(0, -1)))) return [raw, "colon"];
  const eq = inner.indexOf("=");
  if (eq > 0 && eq <= SCRIPT_KEY_MAX && isCredentialKey(inner.slice(0, eq))) {
    const key = inner.slice(0, eq);
    const value = unquoteWord(inner.slice(eq + 1));
    if (value.inner === "") return [raw, "value"];
    return [isBenignValue(value.inner) ? raw : `${key}=${value.open}${SCRIPT_MASK}${value.close}`, undefined];
  }
  if (eq < 0) {
    const key = plainKey(inner);
    if (key.startsWith("-") ? isCredentialKey(key) : key.length <= SCRIPT_KEY_MAX && CREDENTIAL_WORD_END.test(key)) return [raw, "value"];
    const colon = key.indexOf(":");
    if (colon > 0 && colon <= SCRIPT_KEY_MAX && !key.includes("//") && isCredentialKey(key.slice(0, colon))) return [`${inner.slice(0, inner.indexOf(":") + 1)}${hideValue(inner.slice(inner.indexOf(":") + 1))}`, undefined];
  }
  return [/["']/.test(inner) ? maskPieces(inner, depth, tails) : inner.replace(URL_SPAN, maskUrl), undefined];
}

// The spans the shared redactor hides over a whole text, placed only where every piece between its markers is found
// exactly once. `tail` is the stretch after the last span placed, when a piece could not be placed; `hidden` is the
// number of characters the redactor hid, which needs no placing.
function placedSpans(t: string): { located: [number, number][]; tail?: [number, number]; hidden: number } {
  const redacted = redactSecrets(t);
  if (redacted === t) return { located: [], hidden: 0 };
  const same = (s: string): string => s.replaceAll("#", "?");
  const pieces = redacted.split(SCRIPT_MASK).map(same);
  const hidden = t.length - pieces.reduce((sum, piece) => sum + piece.length, 0);
  const plain = same(t);
  const first = pieces[0]!;
  const last = pieces[pieces.length - 1]!;
  if (pieces.length < 2) return { located: [], hidden: 0 };
  if (!plain.startsWith(first) || !plain.endsWith(last) || first.length + last.length > t.length) return { located: [], tail: [0, t.length], hidden };
  const located: [number, number][] = [];
  let from = first.length;
  for (let i = 1; i < pieces.length; i++) {
    const piece = pieces[i]!;
    if (i === pieces.length - 1) {
      located.push([from, t.length - piece.length]);
      break;
    }
    if (piece === "") continue;
    const at = i > SCRIPT_PIECE_MAX ? -1 : plain.indexOf(piece, from);
    if (at < 0 || at !== plain.lastIndexOf(piece)) return { located, tail: [from, t.length - last.length], hidden };
    located.push([from, at]);
    from = at + piece.length;
  }
  return { located, hidden };
}

// Whether a hidden span is a block that needs the whole script: it holds a line break with text on both sides of it (a
// private key), or it is a line break and a lone word that ends its line (`password:` and then the value on the next
// line). A span that is only a line break and the first word of the next line (a credential word ending one line, a
// command starting the next) is left to the statement windows, so the command name prints.
function isBlock(text: string, a: number, b: number): boolean {
  const span = text.slice(a, b).replace(/\\\r?\n|\\\r/g, "");
  if (!/[\n\r]/.test(span)) return false;
  if (/\S[ \t]*\r?\n\s*\S/.test(span)) return true;
  return /^\s*\S+$/.test(span) && /^[^\S\n\r]*(?:\r?\n|$)/.test(text.slice(b, b + SCRIPT_KEY_MAX));
}

// A span the shared redactor hides over the whole script that runs across a line break (a private key written over
// several lines) is one stretch whatever the statements in it are: it is replaced by one placeholder, and what
// precedes and follows it stays for the rules below. A span inside one line is left to the statement windows. Where
// the whole script hides more than its statements do and a span is not placed, the whole lines that could hold it
// are withheld behind a visible count, so no line is dropped silently.
function maskBlocks(text: string): string {
  const { located, tail, hidden } = placedSpans(text);
  const edits: [number, number, string][] = located
    .filter(([a, b]) => isBlock(text, a, b))
    .map(([a, b]): [number, number, string] => {
      const held = text.slice(a, b);
      // A quote mark the span held an odd number of times is put back, so the text after it is read as it was written.
      const odd = (quote: string): string => (held.split(quote).length % 2 === 0 ? quote : "");
      return [a, b, SCRIPT_MASK + odd("'") + odd('"')];
    });
  if (tail !== undefined) {
    let statements = 0;
    for (const [from, to] of statementWindows(shellSegments(text))) statements += placedSpans(text.slice(from, to)).hidden;
    if (hidden > statements) {
      const a = text.lastIndexOf("\n", tail[0] - 1) + 1;
      const next = text.indexOf("\n", Math.max(tail[1], a));
      const b = next < 0 ? text.length : next;
      const lines = text.slice(a, b).split("\n").length;
      for (let i = edits.length - 1; i >= 0; i--) if (edits[i]![1] > a) edits.splice(i, 1);
      edits.push([a, b, `[${lines} lines withheld]`]);
    }
  }
  if (edits.length === 0) return text;
  let out = "";
  let at = 0;
  for (const [a, b, replacement] of edits) {
    if (a < at) continue;
    out += text.slice(at, a) + replacement;
    at = b;
  }
  return out + text.slice(at);
}

// GitLab #2779: the bodies of the heredocs in a text, each marked whether it holds a file's text rather than commands (a
// heredoc a shell reads, or one written to a `.sh` file, holds commands), and where each terminator word starts, read
// line by line: `<<WORD`, `<<-WORD` (tab-indented terminator), a quoted or escaped word; `<<<` is a here-string. A body
// with no terminator runs to the end.
function heredocs(text: string): { bodies: [number, number, boolean][]; ends: Set<number> } {
  const bodies: [number, number, boolean][] = [];
  const ends = new Set<number>();
  const open: { word: string; tabs: boolean; data: boolean }[] = [];
  let body = 0;
  for (let at = 0; at <= text.length;) {
    const nl = text.indexOf("\n", at);
    const end = nl < 0 ? text.length : nl;
    const line = text.slice(at, end).replace(/\r$/, "");
    if (open.length > 0) {
      const lead = open[0]!.tabs ? line.length - line.replace(/^\t+/, "").length : 0;
      if (line.slice(lead) === open[0]!.word) {
        bodies.push([body, at, open[0]!.data]);
        ends.add(at + lead);
        open.shift();
        body = end + 1;
      }
    } else {
      const data = !/(?:^|[\s;|&(])(?:ba|da|k|z)?sh(?:\s|$)|\.(?:sh|bash|zsh)(?:[\s"']|$)/.test(line);
      for (const m of line.matchAll(/(?<!<)<<(?!<)(-?)[ \t]*(["']?)\\?([A-Za-z_][\w.-]*)\2/g)) open.push({ word: m[3]!, tabs: m[1] === "-", data });
      body = end + 1;
    }
    if (nl < 0) break;
    at = nl + 1;
  }
  if (open.length > 0 && body < text.length) bodies.push([body, text.length, open[0]!.data]);
  return { bodies, ends };
}

// GitLab #2779: a line that holds a key waiting for its value on the next line. In a heredoc body any line that ends in a
// credential key and `:` or `=` (`password:`, `//host/:_authToken=`, `"api_key": `), or in such a key and a YAML block
// marker (`password: |`). Outside a body only a line that is the key alone, with `:` or a spaced `=` (`password:`,
// `api_key =`): a lone `NAME=` is a whole shell statement (it empties the variable), so the next line is a command. A
// trailing comment is not part of the line.
function awaitsValue(line: string, body: boolean): boolean {
  const comment = line.search(/[ \t]#/);
  let head = (comment < 0 ? line : line.slice(0, comment)).trimEnd();
  const block = body ? /[ \t][|>][-+0-9]{0,2}$/.exec(head) : null;
  if (block !== null) head = head.slice(0, block.index).trimEnd();
  const sep = head.at(-1);
  if (sep !== ":" && sep !== "=") return false;
  const name = head.slice(0, -1).trimEnd();
  const key = trailingKey(plainKey(name.slice(-(SCRIPT_KEY_MAX + 2))));
  if (key === "" || !isCredentialKey(key)) return false;
  return body || (plainKey(name.trim()) === key && (sep === ":" || name.length < head.length - 1));
}

// GitLab #2780: a credential-looking word that is a path or a flag (`.npm-token`, `~/.secret`, `config/secret`,
// `--password`) ends a command, so the line after it starts another. Only in a script with no `<<` anywhere, read at its
// top level: in a heredoc's text (an arguments file written one value per line) the line after a flag is its value, and
// which lines a heredoc holds is not read exactly (GitLab #2796, #2797), so a script that has one keeps main's reading.
const isPathOrFlag = (word: string): boolean => {
  const plain = plainKey(word);
  return !/[:=]$/.test(plain) && (/^[-.~]|^\/(?!\/)/.test(plain) || (plain.includes("/") && !plain.includes(":")));
};

interface ScriptWord { printed: string; next: ScriptMode }

// GitLab #3796: a script is read twice. The first reading hides what the shared redactor and the rules below hide; the second
// (`tails`) also hides the rest of a value the redactor marked a part of, and prints nothing the first one hides.
interface ScriptReading { text: string; segments: ScriptSegment[]; spans: [number, number][]; printed: string[] } // `printed`: by segment
function readScript(source: string, depth: number, tails: boolean): ScriptReading {
  const text = maskBlocks(source);
  const segments = shellSegments(text);
  const spans = floorSpans(text, segments);
  const commandLines = depth === 0 && !source.includes("<<");
  const first = readWords(text, segments, spans, commandLines, depth);
  const words = tails ? readWords(text, segments, joinedSpans(text, segments, spans), commandLines, depth, first) : first;
  return { text, segments, spans, printed: segments.map((segment, i) => words[i]?.printed ?? segment.text) };
}
const maskScript = (source: string, depth: number, tails: boolean): string => readScript(source, depth, tails).printed.join("");

// The words of a script as printed, by segment. `earlier`: the first reading's, when this is the second.
function readWords(text: string, segments: readonly ScriptSegment[], spans: readonly [number, number][], commandLines: boolean, depth: number, earlier?: readonly (ScriptWord | undefined)[]): (ScriptWord | undefined)[] {
  const { bodies, ends } = heredocs(text);
  const words: (ScriptWord | undefined)[] = [];
  let first = 0;
  let mode: ScriptMode;
  let modeWord = "";
  let hidden = false; // whether the word before ends in a hidden value
  let lineMode: ScriptMode;
  let lineWord = "";
  let lineStart = 0;
  let line: { text: string; at: number } | undefined;
  let body = 0;
  const lineBreak = (s: ScriptSegment | undefined): boolean => s === undefined || (s.kind === "space" && /[\n\r]/.test(s.text.replace(/\\\r?\n|\\\r/g, "")));
  for (const [index, segment] of segments.entries()) {
    if (segment.kind !== "word") {
      // A line break (not an escaped one) ends the statement: a credential word at the end of a line masks the first word
      // of the next line only when that word is the value (below), never the first word of a command.
      if (segment.kind === "op") lineMode = undefined;
      if (segment.kind === "op" || lineBreak(segment)) {
        if (segment.kind !== "op") {
          if (mode !== undefined) [lineMode, lineWord] = [mode, modeWord];
          line ??= { text: text.slice(lineStart, segment.start), at: lineStart };
          lineStart = segment.start + Math.max(segment.text.lastIndexOf("\n"), segment.text.lastIndexOf("\r")) + 1;
        }
        mode = undefined;
      }
      continue;
    }
    // The first word of a line is the value of the line before it when that line awaits a value, whatever follows the
    // word; or when a credential word ends that line and the word is alone on its line or followed only by a comment,
    // unless the credential word is a path or a flag in a script with no heredoc. A heredoc terminator (the word its
    // opener line already prints), a nested key (`token:`) and the count of a withheld range (maskBlocks) are never a
    // value.
    if (line !== undefined) {
      const after = segments[index + 1];
      const lone = lineBreak(after) || (after!.kind === "space" && segments[index + 2]?.kind === "word" && segments[index + 2]!.text.startsWith("#"));
      while (body < bodies.length && bodies[body]![1] <= line.at) body++;
      const data = body < bodies.length && bodies[body]![0] <= line.at && bodies[body]![2];
      const byLine = lineMode !== undefined && lone && !(lineMode === "value" && commandLines && isPathOrFlag(lineWord));
      const awaited = !/^#|:$/.test(segment.text) && awaitsValue(line.text, data);
      const withheld = /^\[\d+$/.test(segment.text) && text.startsWith(" lines withheld]", segment.start + segment.text.length);
      if ((byLine || awaited) && !ends.has(segment.start) && !withheld) mode = lineMode ?? "value";
      lineMode = undefined;
      line = undefined;
    }
    let word = segment.text;
    if (word.length <= SCRIPT_WORD_MAX && !PURE_REFERENCE.test(word)) {
      while (first < spans.length && spans[first]![1] <= segment.start) first++;
      word = (earlier === undefined ? markWord : applySpans)(word, segment.start, spans, first);
    }
    // GitLab #3796: a word joined to a hidden value by a backslash and line break is the rest of that value. The word after is
    // read by either reading's key: hiding a tail can hide the key that stands in it (`-p"ab",--token cd`).
    const rest = earlier !== undefined && hidden && JOIN_ONLY.test(segments[index - 1]?.text ?? "");
    let [printed, next]: [string, ScriptMode] = rest ? [SCRIPT_MASK, undefined] : maskWord(word, mode, depth, earlier !== undefined);
    if (earlier !== undefined) {
      printed = hiddenByEither(segment.text, earlier[index]!.printed, printed);
      next ??= earlier[index]!.next;
    }
    hidden = ENDS_HIDDEN.test(printed);
    words[index] = { printed, next };
    mode = next;
    modeWord = segment.text;
  }
  return words;
}

function cutAtWord(command: string): string {
  let kept = "";
  for (const segment of shellSegments(command.slice(0, SCRIPT_READ_MAX + SCRIPT_WORD_MAX + 2))) {
    if (segment.start + segment.text.length <= SCRIPT_READ_MAX) {
      kept += segment.text;
      continue;
    }
    if (segment.kind === "word") kept += SCRIPT_MASK;
    break;
  }
  return kept;
}

function installScriptForReport(command: string): string {
  const cut = command.length > SCRIPT_READ_MAX;
  let reading: ScriptReading | undefined;
  const row = hideDottedPasswdAfter(() => (reading = readScript(cut ? cutAtWord(command) : command, 0, true)).printed.join(""));
  let masked = withValuesHidden(reading!, row);
  if (!cut && masked.length <= SCRIPT_PRINT_MAX) return masked;
  if (masked.length > SCRIPT_PRINT_MAX) {
    const space = Math.max(masked.lastIndexOf(" ", SCRIPT_PRINT_MAX), masked.lastIndexOf("\n", SCRIPT_PRINT_MAX));
    masked = masked.slice(0, space > 0 ? space : SCRIPT_PRINT_MAX);
  }
  return `${masked} … [script truncated: first ${masked.length} of ${command.length} characters shown]`;
}

// #1231: a lifecycle script only ever exists in a manifest, so there is no tree to widen to — but a
// workspace member's postinstall runs on the same `pnpm install` as the root's, and the root-only
// read never saw it. Aggregated into the one row because the id is fixed.
export function checkInstallScripts(manifests: readonly { label: string; scripts?: Record<string, string> }[], idSuffix = ""): Finding[] {
  const present = manifests.flatMap((m) => INSTALL_SCRIPT_HOOKS.filter((h) => typeof m.scripts?.[h] === "string").map((h) => ({ manifest: m.label, hook: h, cmd: m.scripts![h]! })));
  if (present.length === 0) return [];
  const hooks = [...new Set(present.map((p) => p.hook))];
  const declaring = [...new Set(present.map((p) => p.manifest))];
  return [
    mechanicalFinding({
      id: `SUP-INSTALL-SCRIPT${idSuffix}`,
      title: `package.json defines install lifecycle script(s): ${hooks.join(", ")}`,
      severity: "Medium",
      category: "Supply chain",
      taxonomy: "Install lifecycle script",
      location: declaring.length === 1 ? `${declaring[0]} (scripts)` : `${declaring.length} workspace manifests (scripts)`,
      evidence: present.map((p) => (p.manifest === "package.json" ? `${p.hook}: ${installScriptForReport(p.cmd)}` : `${p.manifest} → ${p.hook}: ${installScriptForReport(p.cmd)}`)).join("; "),
      impact: "Install-time scripts run on every `npm install` before any code review — the standard execution foothold for supply-chain worms (Shai-Hulud). Confirm each is expected.",
      fix: "Confirm the script is intentional; install with --ignore-scripts in CI where the build doesn't need it.",
      precisionTier: "review",
    }),
  ];
}

// #1351: checkInstallScripts (above) reads only the WORKSPACE's own manifest `scripts` blocks — it
// answers "does this project define an install hook", never "does a package this project depends on
// define one". That second question is the Shai-Hulud propagation path (a compromised or malicious
// package's own postinstall running on `npm install`), and it was previously disclosed as
// unanswerable ("a lifecycle script only ever exists in a manifest") — false: npm's package-lock.json
// v2/v3 records `hasInstallScript: true` per RESOLVED package, transitive ones included. This reads
// that field off the whole tree. Always "review": a resolved package running a build/native-addon
// script during install is common and mostly benign (esbuild, fsevents, sharp, …), so presence alone
// is not evidence of compromise — matching checkInstallScripts' own posture and how mainstream SCA
// tools report this class.
export function checkDependencyInstallScripts(candidates: readonly LicenseCandidate[], lockfile = "package-lock.json"): Finding[] {
  const flagged = candidates.filter((c) => c.hasInstallScript === true);
  if (flagged.length === 0) return [];
  const names = flagged.map((c) => (c.version ? `${c.name}@${c.version}` : c.name)).sort();
  return [
    mechanicalFinding({
      id: `SUP-INSTALL-SCRIPT-DEP${lockfile === "package-lock.json" ? "" : `#${lockfile}`}`,
      title: `${flagged.length} resolved dependenc${flagged.length === 1 ? "y" : "ies"} declare an install-time lifecycle script`,
      severity: "Medium",
      category: "Supply chain",
      taxonomy: "Install lifecycle script (dependency)",
      location: `${lockfile} (resolved tree)`,
      evidence: names.join(", "),
      impact: "Install-time scripts run on every `npm install` before any code review — the standard execution foothold for supply-chain worms (Shai-Hulud). This reads the RESOLVED tree, so a transitive dependency's own postinstall is included, not just this project's. Confirm each is expected.",
      fix: "Audit each listed package's install script; install with --ignore-scripts in CI and allowlist only the packages whose build genuinely needs one.",
      precisionTier: "review",
    }),
  ];
}

// `label` is the project-root path reported in the finding's location; it defaults to the real
// `projectDir` (existsSync always runs against `projectDir`). A caller scanning a secondary
// manifest from a scratch copy passes a stable relative label (e.g. "fixtures/legacy-app") so
// the finding's location doesn't leak the throwaway scratch path.
// Curated indicator-of-compromise feed: npm package NAMES that were published purely as
// malware (credential/crypto stealers), not legitimate packages that had a single compromised
// release. Keyed on name because these packages ARE the payload — any version is malicious — so
// an exact name match is ground truth ("high"), unlike the edit-distance heuristic above. Sources
// (public, historical): npm's 2017 "crossenv" typosquat takedown and the 2018 event-stream /
// flatmap-stream incident. These are DATA ONLY — never fetched, installed, or vendored. Legit
// packages that merely share a risky trait (e.g. a postinstall build script) are deliberately
// absent, so a name like `esbuild` clears — the FP a "package has install scripts = malicious"
// heuristic would throw.
const KNOWN_MALICIOUS_PACKAGES = new Set([
  "flatmap-stream", // event-stream incident (2018): crypto-wallet stealer, published solely as the payload.
  "crossenv", // npm 2017 takedown: typosquat of cross-env, exfiltrated env vars on install.
  "babelcli", // same 2017 campaign (typosquat of babel-cli).
  "mssql-node", // same 2017 campaign.
  "nodesqlite", // same 2017 campaign.
  "node-fabric", // same 2017 campaign.
]);

// #1231 WIDENED TO THE RESOLVED TREE — the highest-value widening of the six, and the cheapest: an
// exact name match against a curated feed, offline, with no false-positive surface to grow. The
// event-stream incident is the canonical shape and it is a TRANSITIVE one: nobody declared
// flatmap-stream, event-stream pulled it in. Restricting the feed match to the root manifest looks
// for the payload in the one place the delivery mechanism does not put it.
export function checkKnownIoc(depNames: readonly string[], manifestPath = "package.json", tree?: TreeScope): Finding[] {
  const findings: Finding[] = [];
  for (const name of depNames) {
    if (!KNOWN_MALICIOUS_PACKAGES.has(name)) continue;
    const via = reachedThroughTree(name, tree);
    findings.push(
      mechanicalFinding({
        id: `SUP-IOC-${name}${rootIdSuffix(manifestPath)}`,
        title: `Dependency "${name}" is a known-malicious package (IOC feed match)`,
        severity: "Critical",
        category: "Supply chain",
        taxonomy: "Known-malicious dependency",
        location: `${via ?? manifestPath} (${name})`,
        evidence:
          `"${name}" matches a curated indicator-of-compromise feed of packages published as malware (credential/crypto stealers). Any version is malicious.` +
          (via ? ` It is reached only through the resolved dependency tree in ${via}, not declared in any manifest — the event-stream delivery shape.` : ""),
        impact: "This package's install/runtime code exfiltrates secrets or wallet keys. Its presence in the manifest is a confirmed compromise, not a heuristic guess.",
        fix: via
          ? `Trace which dependency pulls "${name}" in (npm ls ${name}), remove or pin around it, and rotate any secrets reachable from the build/runtime.`
          : `Remove "${name}" immediately, rotate any secrets reachable from the build/runtime, and audit for the real package this was meant to be.`,
        precisionTier: "high",
      }),
    );
  }
  return findings;
}

// #456 — license compliance. SPDX identifiers a proprietary/commercial distribution can adopt
// without a reciprocal source-disclosure obligation. Not exhaustive, but every id here is an
// uncontroversial, widely-used permissive license.
const PERMISSIVE_SPDX = new Set([
  "MIT", "MIT-0", "ISC", "0BSD", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear",
  "Apache-2.0", "Unlicense", "CC0-1.0", "WTFPL", "Zlib", "BlueOak-1.0.0", "Python-2.0",
  "PostgreSQL", "OpenSSL", "Artistic-2.0",
]);

// Strong/network copyleft: reciprocal source-disclosure obligations that conflict with a closed,
// proprietary distribution — the class the issue asks us to flag. LGPL is weaker (a dynamic-
// linking carve-out) but a bundled Next.js/npm dependency doesn't get that carve-out in practice,
// so it's included per the issue's "GPL/AGPL/LGPL and similar strong-copyleft" wording.
const COPYLEFT_SPDX = new Set([
  "GPL-1.0", "GPL-1.0-only", "GPL-1.0-or-later",
  "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-2.0+",
  "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "GPL-3.0+",
  "AGPL-1.0", "AGPL-1.0-only", "AGPL-1.0-or-later",
  "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
  "LGPL-2.0", "LGPL-2.0-only", "LGPL-2.0-or-later",
  "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later",
  "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
  "SSPL-1.0", "OSL-3.0", "EUPL-1.1", "EUPL-1.2", "CPAL-1.0",
]);

type LicenseClass = "permissive" | "copyleft" | "unknown";

// A bare SPDX id, or a simple SPDX expression ("(MIT OR Apache-2.0)", "GPL-2.0 OR MIT"). An OR
// expression is a CHOICE, so it's permissive if any alternative is; anything else (a single id,
// or an AND-combined multi-license that must satisfy every term) is copyleft if any term is.
// "UNLICENSED" is npm's own convention for "no grant to use this" — treated as unknown, never a
// permissive default.
export function classifyLicense(raw: string | undefined): LicenseClass {
  const trimmed = raw?.trim();
  if (!trimmed || /^UNLICENSED$/i.test(trimmed)) return "unknown";
  const isOr = /\bOR\b/i.test(trimmed);
  const terms = trimmed
    .replace(/[()]/g, "")
    .split(/\s+(?:OR|AND)\s+/i)
    .map((t) => t.trim())
    .filter(Boolean);
  const classes = terms.map((t): LicenseClass => (PERMISSIVE_SPDX.has(t) ? "permissive" : COPYLEFT_SPDX.has(t) ? "copyleft" : "unknown"));
  if (classes.every((c) => c === "unknown")) return "unknown";
  if (isOr) return classes.includes("permissive") ? "permissive" : "copyleft";
  return classes.includes("copyleft") ? "copyleft" : classes.includes("permissive") ? "permissive" : "unknown";
}

// npm registry packument shape (subset used here) — `license`/`licenses` at the TOP LEVEL are a
// denormalized snapshot of the LATEST publish, not necessarily the version actually installed;
// `versions[<v>]` carries each release's own metadata. (#1099)
interface NpmPackageMeta {
  name?: string;
  version?: string;
  license?: string | { type?: string };
  licenses?: { type?: string }[];
  scripts?: Record<string, unknown>;
}
interface NpmPackument extends NpmPackageMeta {
  versions?: Record<string, NpmPackageMeta>;
}

function extractLicenseFrom(meta: NpmPackageMeta): string | undefined {
  if (typeof meta.license === "string") return meta.license;
  if (meta.license && typeof meta.license.type === "string") return meta.license.type;
  if (Array.isArray(meta.licenses)) {
    const ids = meta.licenses.map((l) => l.type).filter((t): t is string => typeof t === "string");
    if (ids.length > 0) return ids.join(" OR "); // pre-npm5 array = a choice of alternatives
  }
  return undefined;
}

function registryMetadataAdmissionError(value: unknown, expectedName: string, expectedVersion?: string): string | undefined {
  if (!isRegistryMetadata(value)) return "metadata root must be an object";
  if (value.name !== undefined && (typeof value.name !== "string" || value.name !== expectedName)) {
    return `name must be ${JSON.stringify(expectedName)} when present; received ${JSON.stringify(value.name)}`;
  }
  if (value.version !== undefined && (typeof value.version !== "string" || (expectedVersion !== undefined && value.version !== expectedVersion))) {
    return expectedVersion === undefined
      ? `version must be a string when present; received ${JSON.stringify(value.version)}`
      : `version must be ${JSON.stringify(expectedVersion)} when present; received ${JSON.stringify(value.version)}`;
  }
  if (value.license !== undefined && !(typeof value.license === "string" || (isRegistryMetadata(value.license) && typeof value.license.type === "string"))) {
    return "license must be a string or an object with a string type";
  }
  if (value.licenses !== undefined) {
    if (!Array.isArray(value.licenses)) return "licenses must be an array when present";
    const invalid = value.licenses.findIndex((entry) => !isRegistryMetadata(entry) || typeof entry.type !== "string");
    if (invalid >= 0) return `licenses[${invalid}] must be an object with a string type`;
  }
  if (value.scripts !== undefined) {
    if (!isRegistryMetadata(value.scripts)) return "scripts must be an object when present";
    const invalid = Object.entries(value.scripts).find(([, command]) => typeof command !== "string");
    if (invalid) return `scripts.${invalid[0]} must be a string`;
  }
  return undefined;
}

function normalizeMetadataCandidates(candidates: readonly LicenseCandidate[]): LicenseCandidate[] {
  const normalized: LicenseCandidate[] = [];
  const localIndexes = new Map<string, number>();
  for (const candidate of candidates) {
    if (!candidate.localMetadata) {
      normalized.push(candidate);
      continue;
    }
    const identity = `${candidate.name}\u0000${candidate.localMetadata.manifest}`;
    const existingIndex = localIndexes.get(identity);
    if (existingIndex === undefined) {
      localIndexes.set(identity, normalized.length);
      normalized.push(candidate);
      continue;
    }
    const existing = normalized[existingIndex]!;
    if (candidate.direct && !existing.direct) normalized[existingIndex] = { ...existing, direct: true };
  }
  return normalized;
}

// License lookup over the RESOLVED DEPENDENCY TREE (src/sbom.ts's `licenseScope`, the same parse
// the SBOM uses). package-lock.json records `license` on essentially every entry (MEASURED
// 2026-07-27 on targets/calibration: 390 of 396), so for that format the classification is entirely
// offline and the registry is queried only for the remainder; pnpm-lock.yaml and yarn.lock record
// none, so for those every candidate needs the bounded, resumable registry fallback.
//
// The network path keeps its old trust boundary, same as checkSlopsquat above: a name-only request
// (no code egress). It asks for the INSTALLED version's own manifest (`/<name>/<version>`) when the
// tree resolved one — the version's license, not the latest publish's (#1099), and a few KB instead
// of a whole packument — falling back to an exact `versions[<v>]` packument entry when that route
// answers non-OK. A network failure, missing exact entry, or non-OK status leaves that package's license indeterminate —
// which is not the same as "no license", and since #1067 is not the same as silence either: the
// indeterminate names are counted into SUP-LICENSE-00. `licenseTier` on each returned finding is
// "high" for a copyleft match (the SPDX id itself is deterministic, self-declared registry data)
// and "review" for an unknown/missing/UNLICENSED license (the `license` field can be simply absent
// from otherwise-fine metadata, so it needs a human look before treating it as a real gap).
// Non-grading regardless of tier (src/quick-scan.ts) — a license conflict is a legal judgment, not
// a security verdict.
export async function checkLicenseCompliance(
  scope: LicenseScope,
  opts: { fetchImpl?: typeof fetch; skipRegistry?: boolean; cacheDir?: string; batchSize?: number; emitAssessment?: boolean } = {},
): Promise<Finding[]> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const findings: Finding[] = [];
  const indeterminate: string[] = [];
  const outcomes: DependencyMetadataEvidence["outcomes"] = [];
  const reasons = new Map<DependencyMetadataOutcomeStatus, string>();
  let registryRequests = 0;
  let cacheHits = 0;
  const cacheDir = opts.cacheDir;
  const ordered = normalizeMetadataCandidates(scope.candidates).sort((a, b) => Number(b.direct) - Number(a.direct));
  // GitLab #2700, 512-R1-1: a manifest-only candidate's version is a declared specifier, printed as the SBOM prints it
  // (manifestVersionForReport); two declarations that print alike carry their section, so the printed coordinates
  // count exactly as the raw ones would.
  const baseCoordinate = (candidate: LicenseCandidate): string => candidate.version ? `${candidate.name}@${manifestVersionForReport(candidate.version, candidate.section, candidate.printsAlike)}` : candidate.name;
  const coordinateCounts = new Map<string, number>();
  for (const candidate of ordered) coordinateCounts.set(baseCoordinate(candidate), (coordinateCounts.get(baseCoordinate(candidate)) ?? 0) + 1);
  const coordinateOf = (candidate: LicenseCandidate): string => {
    const base = baseCoordinate(candidate);
    if (candidate.unresolvedAlias) return licenseCandidateIdentity(candidate);
    return candidate.localMetadata && (coordinateCounts.get(base) ?? 0) > 1 ? `${base}@local:${candidate.localMetadata.manifest}` : base;
  };
  type Resolved = { candidate: LicenseCandidate; licenseId?: string; source: string; outcome: DependencyMetadataEvidence["outcomes"][number]; installScript?: boolean };
  const resolveCandidate = async (candidate: LicenseCandidate): Promise<Resolved> => {
    const { name, version } = candidate;
    const coordinate = coordinateOf(candidate);
    if (candidate.unresolvedAlias) {
      const { declared, targetName, range, ownerPath } = candidate.unresolvedAlias;
      const detail = `Declares ${aliasForReport(declared)}${targetName ? `; target ${targetName}, range ${aliasRangeForReport(range ?? "")}` : ""}${ownerPath ? `; owner ${ownerPath}` : ""}; declaration-to-installation resolution unproved.`;
      return { candidate, source: "the selected dependency inventory", outcome: { coordinate, status: "unresolved-identity", provenance: candidate.unresolvedAlias.ownerPath ?? scope.source, installScriptAssessment: "unsupported", detail } };
    }
    if (candidate.localMetadata) {
      const local = candidate.localMetadata;
      const status = local.license === undefined ? (local.private ? "private-unpublished" : "missing-local-license") : "local-manifest";
      return { candidate, licenseId: local.license, source: `local manifest ${local.manifest}`, installScript: local.hasInstallScript,
        outcome: { coordinate, status, provenance: `${local.manifest}#${local.license === undefined ? "license" : "license/scripts"}`,
          ...(local.license ? { license: local.license } : {}), hasInstallScript: local.hasInstallScript, installScriptAssessment: local.hasInstallScript ? "present" : "absent",
          ...(local.license === undefined ? { detail: local.private ? "Private workspace package has no local license declaration; registry lookup was intentionally not attempted." : "Workspace package has no local license declaration." } : {}) } };
    }
    if (candidate.license !== undefined) return { candidate, licenseId: candidate.license, source: "the lockfile", installScript: candidate.hasInstallScript,
      outcome: { coordinate, status: "lockfile", provenance: scope.source, license: candidate.license, ...(candidate.hasInstallScript !== undefined ? { hasInstallScript: candidate.hasInstallScript } : {}), installScriptAssessment: candidate.hasInstallScript === undefined ? "unsupported" : candidate.hasInstallScript ? "present" : "absent" } };
    if (opts.skipRegistry) return { candidate, source: "the scan's registry policy", outcome: { coordinate, status: "network-denied", provenance: SKIPPED_PROVENANCE, installScriptAssessment: "unsupported", detail: REGISTRY_SKIPPED_REASON } };
    if (version !== undefined && !isPublishedRelease(version)) return { candidate, source: "the selected dependency inventory", outcome: { coordinate, status: "unresolved-identity", provenance: scope.source, installScriptAssessment: "unsupported", detail: NOT_A_RELEASE_REASON } };
    const meta = await fetchLicenseMeta(fetchImpl, cacheDir, name, version);
    registryRequests += meta.requests;
    if (meta.status === "cache") cacheHits++;
    if ("error" in meta) return { candidate, source: "the npm registry", outcome: { coordinate, status: meta.status, provenance: meta.provenance, installScriptAssessment: "unsupported", detail: meta.error } };
    const licenseId = extractLicenseFrom(meta.body);
    const installScript = hasInstallLifecycleScript(meta.body);
    return { candidate, licenseId, source: meta.status === "cache" ? "the dependency-metadata cache" : "the npm registry", installScript,
      outcome: { coordinate, status: meta.status, provenance: meta.provenance, ...(licenseId ? { license: licenseId } : {}), ...(installScript !== undefined ? { hasInstallScript: installScript } : {}), installScriptAssessment: installScript === undefined ? "unsupported" : installScript ? "present" : "absent" } };
  };
  const resolved: Resolved[] = [];
  const batchSize = Math.max(1, Math.min(64, opts.batchSize ?? 24));
  for (let offset = 0; offset < ordered.length; offset += batchSize) resolved.push(...await Promise.all(ordered.slice(offset, offset + batchSize).map(resolveCandidate)));
  for (const item of resolved) {
    const { candidate, licenseId, source, outcome } = item;
    const coordinate = coordinateOf(candidate);
    outcomes.push(outcome);
    if (["unresolved-identity", "private-unpublished", "registry-not-found", "registry-access-denied", "network-denied", "malformed-metadata"].includes(outcome.status)) {
      indeterminate.push(outcome.detail ? `${coordinate} (${outcome.detail})` : coordinate);
      reasons.set(outcome.status, outcome.detail ?? outcome.status);
      continue;
    }
    if (item.installScript === true && candidate.hasInstallScript !== true) findings.push(mechanicalFinding({
      id: `SUP-INSTALL-SCRIPT-METADATA-${coordinate}`,
      title: `Dependency "${coordinate}" declares an install-time lifecycle script`, severity: "Medium", category: "Supply chain",
      taxonomy: "Install lifecycle script (dependency)", location: outcome.provenance,
      evidence: `${source} records a preinstall, install, or postinstall script for "${coordinate}".`,
      impact: "Install-time scripts execute during dependency installation with build credentials and filesystem access.",
      fix: `Audit "${coordinate}"'s published install scripts; use --ignore-scripts in CI and allowlist only packages whose build requires one.`, precisionTier: "review",
    }));
    const cls = classifyLicense(licenseId);
    if (cls === "permissive") continue;
    const reach = candidate.direct ? "declared in a manifest" : "reached only through the resolved dependency tree";
    if (cls === "unknown") {
      findings.push(
        mechanicalFinding({
          id: `SUP-LICENSE-UNKNOWN-${coordinate}`,
          title: `Dependency "${coordinate}" has no clear license — review`,
          severity: "Low",
          category: "License compliance",
          taxonomy: "Unknown/missing dependency license",
          location: `package.json (${coordinate})`,
          evidence: licenseId
            ? `${source} reports license "${licenseId}" for "${coordinate}" (${reach}), which does not resolve to a recognized SPDX identifier.`
            : `${source} has no license field for "${coordinate}" (${reach}).`,
          impact: "A dependency with no confirmed license (missing, ambiguous, or npm's UNLICENSED marker) carries no confirmed grant to use, modify, or redistribute it — a legal exposure in a distributed/commercial product, distinct from a security bug.",
          fix: `Confirm "${candidate.name}"'s actual license (its repository/README, or the maintainer directly) and record the finding; replace it if no usable license exists.`,
          precisionTier: "review",
        }),
      );
      continue;
    }
    findings.push(
      mechanicalFinding({
        id: `SUP-LICENSE-COPYLEFT-${coordinate}`,
        title: `Dependency "${coordinate}" is licensed ${licenseId} — possible copyleft conflict`,
        severity: "Medium",
        category: "License compliance",
        taxonomy: "Copyleft license conflict",
        location: `package.json (${coordinate})`,
        evidence: `${source} reports "${coordinate}" under "${licenseId}" (SPDX), a strong-copyleft license. This package is ${reach}.`,
        impact: "Strong-copyleft licenses (GPL/AGPL/LGPL and similar) impose reciprocal source-disclosure obligations that typically conflict with a closed/proprietary distribution — this needs a legal review before shipping, not just a code fix.",
        fix: `Confirm the actual distribution/linking model with counsel, or replace "${candidate.name}" with a permissively-licensed alternative.`,
        precisionTier: "high",
      }),
    );
  }
  outcomes.sort((a, b) => a.coordinate.localeCompare(b.coordinate) || a.status.localeCompare(b.status));
  const evidence: DependencyMetadataEvidence = { schemaVersion: 1, population: ordered.length, processed: outcomes.length, cacheHits, registryRequests,
    complete: outcomes.length === ordered.length && outcomes.every((outcome) => !["unresolved-identity", "registry-not-found", "registry-access-denied", "network-denied", "malformed-metadata"].includes(outcome.status)), outcomes };
  if (opts.emitAssessment) findings.unshift(metadataAssessmentFinding(evidence));
  if (indeterminate.length > 0 || scope.completeness !== "complete") {
    const reason = indeterminate.length > 0 ? `The dependency license lookup could not reach a verdict: ${[...reasons.entries()].map(([status, detail]) => `${status}: ${detail}`).join("; ")}.` : "";
    const count = (...statuses: string[]) => outcomes.filter((outcome) => statuses.includes(outcome.status)).length;
    const coverage = licenseCoverageFinding(indeterminate, reason, scope, {
      // A lookup the run did not make (skipped by the registry policy) or the registry refused (401, 403) is a step not run. One package's
      // thrown fetch, 429, 5xx or truncated record is recorded as network-denied too; it is a miss for that package, like a 404.
      denied: outcomes.filter((outcome) => (outcome.status === "network-denied" && outcome.provenance === SKIPPED_PROVENANCE) || outcome.status === "registry-access-denied").length,
      misses: outcomes.filter((outcome) => ["registry-not-found", "malformed-metadata", "unresolved-identity"].includes(outcome.status) || (outcome.status === "network-denied" && outcome.provenance !== SKIPPED_PROVENANCE)).length,
      // The denominator is the packages the check covers, not the registry requests: most npm lockfile entries record a license and
      // never reach the registry, and what the client learns is how many packages end without a usable license.
      unresolved: count("unresolved-identity"),
      population: outcomes.length - count("private-unpublished"),
      requests: registryRequests,
      privateUnlicensed: count("private-unpublished"),
    });
    coverage.dependencyMetadataEvidence = evidence;
    coverage.fix = causeSpecificMetadataFixes(outcomes, coverage.fix);
    findings.push(coverage);
  }
  return findings;
}

function hasInstallLifecycleScript(meta: NpmPackageMeta | undefined): boolean | undefined {
  if (!meta || meta.scripts === undefined) return undefined;
  return ["preinstall", "install", "postinstall"].some((name) => typeof meta.scripts?.[name] === "string");
}

// The receipt of every per-package outcome (processed always equals the population); a package with no verdict is named on SUP-LICENSE-00, which declares it (GitLab#3043).
function metadataAssessmentFinding(evidence: DependencyMetadataEvidence): Finding {
  const counts = new Map<DependencyMetadataOutcomeStatus, number>();
  for (const outcome of evidence.outcomes) counts.set(outcome.status, (counts.get(outcome.status) ?? 0) + 1);
  const summary = [...counts.entries()].map(([status, count]) => `${status} ${count}`).join(", ");
  return { ...coverageFinding({ id: "SUP-METADATA-00", title: `Dependency metadata: ${evidence.processed} of ${evidence.population} packages recorded`,
    taxonomy: "Coverage — dependency metadata assessment", coverageClass: "method-limit", evidence: `Recorded ${evidence.processed} of ${evidence.population} per-package metadata outcomes. Sources: ${summary || "empty population"}. Cache hits: ${evidence.cacheHits}; registry requests: ${evidence.registryRequests}. Exact package/version, status, install-script assessment, and provenance are rendered below.`,
    impact: "License and install-script conclusions are traceable to local manifests, lockfiles, registry responses, or an explicit cause-specific gap.",
    fix: causeSpecificMetadataFixes(evidence.outcomes, "No metadata remediation is required when all package outcomes are locally or remotely assessed.") }), dependencyMetadataEvidence: evidence };
}

function causeSpecificMetadataFixes(outcomes: DependencyMetadataEvidence["outcomes"], fallback: string): string {
  const statuses = new Set(outcomes.map((outcome) => outcome.status));
  const fixes = [
    statuses.has("missing-local-license") ? "Add a license field or local license file to the workspace package manifest." : undefined,
    statuses.has("private-unpublished") ? "Provide the private workspace package's license in its local manifest; Harvey will not substitute public-registry metadata for it." : undefined,
    statuses.has("registry-access-denied") ? "The fixed public npm registry endpoint denied access. Confirm the coordinate is public or provide local manifest metadata; private/custom registry authentication is not supported by this scanner." : undefined,
    statuses.has("registry-not-found") ? "Verify the package/version coordinate and registry mapping; if it is unpublished, provide its manifest metadata locally." : undefined,
    statuses.has("network-denied") ? REGISTRY_FIX : undefined,
    statuses.has("malformed-metadata") ? "Verify that the selected registry or cache entry matches the requested package/version and contains valid license and scripts fields; no conclusions were drawn from the malformed metadata." : undefined,
    statuses.has("unresolved-identity") ? "Use a supported lockfile that proves each alias target and selected version." : undefined,
  ].filter((value): value is string => value !== undefined);
  return fixes.length > 0 ? fixes.join(" ") : fallback;
}

// `/<name>/<version>` returns that release's own manifest — the license of the version actually
// installed, in a few KB rather than a whole packument. Not every registry mirror serves it, so a
// non-OK answer falls back to the packument only when it contains the requested version entry.
async function fetchLicenseMeta(fetchImpl: typeof fetch, cacheDir: string | undefined, name: string, version?: string): Promise<
  | { body: NpmPackageMeta; status: "cache" | "registry"; provenance: string; requests: number }
  | { error: string; status: "registry-not-found" | "registry-access-denied" | "network-denied" | "malformed-metadata"; provenance: string; requests: number }
> {
  const coordinate = version ? `${name}@${version}` : name;
  const base = `${NPM_REGISTRY}/${encodeURIComponent(name)}`;
  const urls = version ? [`${base}/${encodeURIComponent(version)}`, base] : [base];
  const cachePath = cacheDir ? join(cacheDir, `${createHash("sha256").update(coordinate).digest("hex")}.json`) : undefined;
  if (cachePath) try {
    const cached = JSON.parse(await readFile(cachePath, "utf8")) as { schemaVersion?: unknown; coordinate?: unknown; observedAt?: unknown; sourceUrl?: unknown; body?: unknown };
    const observedAt = typeof cached.observedAt === "string" ? Date.parse(cached.observedAt) : Number.NaN;
    const fresh = Number.isFinite(observedAt) && observedAt <= Date.now() + 5 * 60_000 && Date.now() - observedAt <= 24 * 60 * 60_000;
    if (cached.schemaVersion === 2 && cached.coordinate === coordinate && typeof cached.sourceUrl === "string" && urls.includes(cached.sourceUrl) && fresh && registryMetadataAdmissionError(cached.body, name, version) === undefined) {
      return { body: cached.body as NpmPackageMeta, status: "cache", provenance: `${cachePath} (fetched from ${cached.sourceUrl} at ${cached.observedAt})`, requests: 0 };
    }
  } catch { /* missing or corrupt cache entries are refetched */ }
  let lastStatus = 0;
  let requests = 0;
  for (const url of urls) {
    let res: Response;
    try {
      requests++;
      recordEgress("npm-registry", coordinate);
      res = await fetchImpl(url);
    } catch (err) {
      return { error: `registry unreachable (${err instanceof Error ? err.message : String(err)})`, status: "network-denied", provenance: url, requests };
    }
    if (res.ok) {
      let body: unknown;
      try {
        body = await res.json();
      } catch (error) {
        return { error: `registry returned malformed JSON (${error instanceof Error ? error.message : String(error)})`, status: "network-denied", provenance: url, requests };
      }
      if (!isRegistryMetadata(body)) return { error: "registry returned malformed package metadata", status: "network-denied", provenance: url, requests };
      const selected = version !== undefined && url === base ? body.versions?.[version] : body;
      if (!isRegistryMetadata(selected)) {
        return { error: `registry metadata does not contain requested version ${JSON.stringify(version)}`, status: "registry-not-found", provenance: url, requests };
      }
      const admissionError = registryMetadataAdmissionError(selected, name, version);
      if (admissionError) return { error: `registry returned malformed package metadata (${admissionError})`, status: "malformed-metadata", provenance: url, requests };
      if (cacheDir && cachePath) {
        await mkdir(cacheDir, { recursive: true });
        await writeFile(cachePath, `${JSON.stringify({ schemaVersion: 2, coordinate, observedAt: new Date().toISOString(), sourceUrl: url, body: selected })}\n`, { mode: 0o600 });
      }
      return { body: selected, status: "registry", provenance: url, requests };
    }
    lastStatus = res.status;
    if (lastStatus === 401 || lastStatus === 403) return { error: `registry access denied (HTTP ${lastStatus})`, status: "registry-access-denied", provenance: url, requests };
  }
  return { error: `registry returned HTTP ${lastStatus}`, status: lastStatus === 404 ? "registry-not-found" : "network-denied", provenance: urls.at(-1)!, requests };
}

function isRegistryMetadata(value: unknown): value is NpmPackument {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function checkLockfilePresence(projectDir: string, label = projectDir, inventory: OsvInputInventory = inventoryOsvInputs(projectDir)): Finding[] {
  return inventory.inputs.filter((input) => input.disposition === "missing-input").map((input) => mechanicalFinding({
    id: input.path === "package.json" ? "SUP-NO-LOCKFILE" : `SUP-NO-LOCKFILE-${input.path}`,
    title: "No supported lockfile resolves this manifest",
    severity: "Medium",
    category: "Supply chain",
    taxonomy: "Missing lockfile",
    location: input.path === "package.json" ? label : input.path,
    evidence: `${input.path}: ${input.reason}`,
    impact: "No reproducible dependency tree was assessed for this manifest; resolved versions and dependency CVE coverage remain unmeasured.",
    fix: "Commit a supported lockfile or record this manifest in its workspace lockfile, then run frozen installs and repeat the dependency assessment.",
    precisionTier: "high",
  }));
}

/** GitLab #1719: one row per direct dependency a manifest declares that its covering lockfile does not record. */
// The frozen install each package manager refuses to run from a lockfile that does not match its manifest.
function frozenInstall(lockfile: string): { refuses: string; regenerate: string } {
  if (lockfile.endsWith("pnpm-lock.yaml")) return { refuses: "`pnpm install --frozen-lockfile`", regenerate: "`pnpm install`" };
  if (lockfile.endsWith("yarn.lock")) return { refuses: "`yarn install --immutable` (Yarn 2+) or `yarn install --frozen-lockfile` (Yarn 1)", regenerate: "`yarn install`" };
  return { refuses: "`npm ci`", regenerate: "`npm install`" };
}

/**
 * GitLab #3279: `elsewhere` when the lockfile records the package, but not in the entry of the manifest declaring it.
 * `recordedAs` is the name the lockfile holds, which for an `npm:` or `jsr:` alias is not the declared one.
 */
export type JudgedSyncUnit = LockfileSyncUnit & { elsewhere?: { recordedAs: string; refusesFrozen: boolean }; leftOut?: true };

export function checkLockfileSync(units: readonly JudgedSyncUnit[]): Finding[] {
  // One row for a name declared in two sections of the manifest whose entry lists it in neither.
  const elsewhere = new Map(units.filter((unit) => unit.elsewhere).map((unit) => [`${unit.manifest}#${unit.name}`, unit] as const));
  const drift = [...units.filter((unit) => !unit.recorded && !unit.leftOut), ...elsewhere.values()].map((unit) => { const frozen = frozenInstall(unit.lockfile); return mechanicalFinding({
    id: `SUP-LOCKFILE-DRIFT-${unit.manifest}#${unit.name}`,
    title: unit.elsewhere ? `Lockfile does not record ${unit.name} for ${unit.manifest}, which declares it` : `Lockfile does not record ${unit.name}, which ${unit.manifest} declares`,
    severity: "Medium",
    category: "Supply chain",
    taxonomy: "Lockfile out of sync with manifest",
    location: unit.manifest,
    evidence: `${unit.manifest} declares ${unit.name} \`${declaredSpecForReport(unit.range)}\` in ${unit.section}, but ${unit.lockfile} ${unit.elsewhere ? `does not record this declaration for this manifest, although it records ${unit.elsewhere.recordedAs} elsewhere` : "has no entry for it"}. The lockfile is out of sync with its manifest.`,
    impact: unit.elsewhere ? `${unit.lockfile} does not show which version of ${unit.name} an install of ${unit.manifest} gets: what it records elsewhere was locked for another declaration.${unit.elsewhere.refusesFrozen ? ` ${frozen.refuses} refuses to install from it.` : ""} The vulnerability, license and metadata assessments of ${unit.elsewhere.recordedAs} cover the versions ${unit.lockfile} records, and none of those is recorded for this declaration.` : `${unit.lockfile} does not describe what an install of ${unit.manifest} produces: ${frozen.refuses} refuses to install from it, and a fresh install resolves ${unit.name} to whatever version the registry serves that day. The vulnerability, license and metadata assessments of ${unit.name} therefore rest on an unlocked version, and no version of it was assessed.`,
    fix: `Regenerate ${unit.lockfile} with the package manager (${frozen.regenerate}) so it records ${unit.name}, commit it, and install with a frozen lockfile in CI.`,
    precisionTier: "high",
  }); });
  const leftOut = [...new Map(units.filter((unit) => unit.leftOut).map((unit) => [JSON.stringify([unit.manifest, unit.name, unit.range]), unit])).values()];
  if (leftOut.length === 0) return drift;
  const items = leftOut.map((unit) => `${unit.manifest} declares ${unit.name} "${declaredSpecForReport(unit.range)}", and ${unit.lockfile} does not record this declaration for this manifest`);
  // GitLab #3374: the operator approved these sentences; a change to any of them needs a new approval.
  return [...drift, mechanicalFinding({
    id: "SUP-LOCKFILE-SYNC-00",
    title: `Lockfile sync was not checked for ${leftOut.length} declaration(s) the lockfile leaves out`,
    severity: "Info",
    category: "Supply chain",
    taxonomy: "Lockfile out of sync with manifest — coverage not assessed",
    coverageClass: "optional-scope",
    location: new Set(leftOut.map((unit) => unit.manifest)).size === 1 ? leftOut[0]!.manifest : "(repo-wide)",
    evidence: `Not assessed: ${items.join("; ")}. An override, a pnpmfile hook or ignoredOptionalDependencies can leave a declaration out on purpose, and whether one accounts for this was not established.`,
    impact: "The absence of a lockfile-drift row for a declaration listed here is not a finding that it is locked.",
    fix: "Check each named declaration against the override, hook or ignored dependency. If none accounts for it, run pnpm install and commit the lockfile.",
    precisionTier: "high",
    confidence: "N/A",
  })];
}
