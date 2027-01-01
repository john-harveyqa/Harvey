// Secret exposure: TruffleHog (--only-verified) + gitleaks (custom Supabase rules).
//
// Both are external CLI binaries this module shells out to — neither is an npm dependency.
// Install: `brew install trufflehog gitleaks` (or see their GitHub releases). Requires each binary
// on PATH; since #950 a missing binary is a disclosed coverage gap (SEC-TH-00/SEC-GL-00), not a
// throw, and since #1754 so is a run that started and did not finish.
//
// Invocations (three passes each — source tree, git history, built bundle; truffleHogPasses below):
//   none:  one --no-verification run over every default detector, which is the default (GitLab #2898)
//   paid:  trufflehog filesystem --only-verified --json <dir>      (and `git ... file://<repo>`)
//   free:  two runs (truffleHogPasses): the vendor-verified detectors with --only-verified, and the
//          connect-to-host detectors with --no-verification, each named with --include-detectors
//   check: when testing is agreed, first one run over made-up credentials only (checkCredentialTesting, GitLab#3519)
//   gitleaks detect --no-git -s <dir> --config src/scan/rules/gitleaks-supabase.toml \
//     --max-decode-depth 2 --report-format json --report-path <tmp>
// GitLab #2909: the free scan never verifies a credential by connecting to a host named in the scanned code
// (src/scan/trufflehog-verification-policy.ts); what those detectors find is reported as "found, not tested".
//
// TruffleHog verified hits and the gitleaks "supabase-service-role-jwt" rule are ~100%
// precision (live-verified / decoded-claim ground truth) → precisionTier "high". Every other
// gitleaks rule (default ruleset + our regex-only custom rules) is unverified pattern-match →
// "review".
//
// #1078 — allowlisting moved OUT of the gitleaks config and into this file, except for
// node_modules. The config's allowlist was `regexTarget = "line"`, so any line mentioning the anon
// key or a pk_ publishable key had EVERY rule suppressed on it; MEASURED 2026-07-26 (gitleaks
// 8.30.1) that deleted a real `sk_live_` Stripe secret sharing the line, reported nowhere. Public-
// by-design keys are now recognized by their own decoded identity and sample/template paths are
// dropped here, both COUNTED into SEC-GL-ALLOW-00. `scanSecrets` also emits SEC-SCOPE-00 stating
// the sweep's actual scope (verified-only, working-tree pattern pass) on every run.

import { execFileSync } from "node:child_process";
import { randomInt } from "node:crypto";
import { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { readWorkspaceYaml } from "../client-workspace-yaml.js";
import { toolDeadlineMs } from "../child-deadline.js";
import { lazyFetchRefusal } from "../client-git.js";
import { ownedRunSync, type SuiteRun } from "../client-run-sync.js";
import { isTestSourcePath } from "../detectors/load-sources.js";
import { readEntriesLstatSafe, readEntriesSafe, readRegularFileText, statSafe } from "../fs-walk.js";
import type { Finding } from "../findings.js";
import { auditedFolderPlace, auditedFolderSpellings, mechanicalFinding } from "./common.js";
import { gitHistoryInput, gitRepoRootStatus, type GitHistoryInput } from "./git-probe.js";
import { gitRefusalSummary } from "./git-refusal.js";
import { relativizeScanScope } from "./scan-scope.js";
import { scannerChildEnv } from "./scanner-root.js";
import { downgradesAsNonShipping, frameworkNotEstablished, isNonShippingPath, shippingDespitePath, type RouteTreeFramework } from "./shipping-path.js";
import { SourceBindings } from "./source-bindings.js";
import { CANARY_CREDENTIALS, connectToHostDetectors, freeScanCredentialTesting, vendorVerifiedDetectors } from "./trufflehog-verification-policy.js";
import { recordEgress } from "./egress.js";
import { TRUFFLEHOG_DETECTOR_LIST } from "./trufflehog-detectors.js";

const GITLEAKS_CONFIG = new URL("./rules/gitleaks-supabase.toml", import.meta.url).pathname;
// Rules whose match alone is ~100%-precision (no live verification needed): the decoded
// service_role JWT claim, the sb_secret_ / connection-string / private-key prefixes — all
// unambiguous committed credentials. Every other gitleaks rule (provider patterns that only
// TruffleHog verification would confirm, entropy/generic matches) stays "review".
const HIGH_PRECISION_GITLEAKS_RULES = new Set([
  "supabase-service-role-jwt",
  "supabase-secret-key",
  "harvey-db-uri-credentials",
  "private-key",
  // B9 (#71) additions — each is a dedicated-format prefix or a published constant whose match
  // alone is ~100% precision: the unrotated self-hosted default JWT secret, non-DB URIs with
  // inline creds, a hardcoded Authorization Bearer literal, an npm automation token (npm_ + 36),
  // and a Slack incoming-webhook URL (hooks.slack.com/services/…).
  "supabase-default-jwt-secret",
  "harvey-uri-credentials",
  "harvey-http-authorization-bearer",
  "npm-access-token",
  "slack-webhook-url",
]);

// Rule IDs used purely as internal correlation markers (gitleaks-supabase.toml) — never a
// user-facing finding on their own. See parseGitleaksFindings below.
const CORRELATION_MARKER_RULES = new Set(["supabase-demo-key-marker", "harvey-test-idp-marker"]);

// #934: documentation / example-deployment context. A gitleaks format match proves a string LOOKS
// like a credential, not that it is live — and in these paths the prior inverts: a credential-shaped
// string in docs, contrib/, an example file, or a *.dev.yml compose file is overwhelmingly a
// placeholder/default the project ships on purpose (measured on crbnos/carbon: all 14 Criticals the
// free tier graded F (0/100) on were exactly this — self-hosting docs, contrib/ deployment examples,
// dev docker-composes). The DECIDED product rule: such a hit is reported at Low, in full, with this
// reason stated — reclassified and routed to the free report's non-grading informational section
// (src/quick-scan.ts keys on the taxonomy below), NEVER dropped and never a graded Critical. A
// committed default password does get deployed, so it stays visible; it is just not the same finding
// as a live key in application source. TruffleHog VERIFIED hits are deliberately exempt — live
// verification against the provider outranks any path prior, so a real key pasted into docs still
// grades Critical.
const DOC_EXAMPLE_SEGMENT_RE = /(^|\/)(docs?|documentation|examples?|samples?|contrib)(\/|$)/i;
const DOC_EXAMPLE_FILE_RE = /(\.mdx?$)|(\.dev\.ya?ml$)|((example|sample)[^/]*$)/i;

export function isDocExamplePath(file: string): boolean {
  return DOC_EXAMPLE_SEGMENT_RE.test(file) || DOC_EXAMPLE_FILE_RE.test(file);
}

// The taxonomy quick-scan's non-grading routing keys on — the finding-level marker that this is a
// fact-precise format match whose exploitability prior is "placeholder until proven otherwise".
export const DOC_CONTEXT_CREDENTIAL_TAXONOMY = "Committed credential — docs/example context";

// GitLab #1715 extends the #934 rule to two more contexts with the same prior. (1) Non-shipping code
// by the shared classifier (src/scan/shipping-path.ts): test files, fixtures, seed and dev scripts,
// tooling dot-directories and patch files. On Langfuse @ 0ca8994 all 18 Critical secret rows were
// here or in (2) (MEASURED 2026-11-03). (2) A line that marks its own value as a placeholder to
// replace (`# CHANGEME`), as compose files and env templates do. Such a gitleaks hit is reported in
// full at Low with the reason stated and routed non-grading, never dropped. TruffleHog VERIFIED hits
// stay Critical in either context, on #934's reasoning: a live credential is a live credential.
// A committed `private-key` match follows the same rule (operator ruling 2026-11-10 on GitLab #1715,
// "both halves Low"): GitLab #1300's requirement is that a real committed credential in a test file
// stays reportable, and a Low row reported in full with its reason meets it. Only a key proved to be
// generated at test time is down-ranked with its own provenance sentence.
export const NON_SHIPPING_CREDENTIAL_TAXONOMY = "Committed credential — test, dev-tooling or marked-placeholder context";
// Anchored (fix round of GitLab #1715): the marker is the FIRST word of the line's comment (`# CHANGEME`,
// `// example`), not any word anywhere in it (`// see example in README`, an `example.com` host), or
// the matched value itself is a replace-me token.
const COMMENT_MARKER = /(?:^|\s)(?:#|\/\/)\s*(change[-_]?me|replace[-_]?me|placeholder|example)(?![\w.-])/i;
const VALUE_MARKER = /\b(change[-_]?me|replace[-_]?me)\b/i;

export function placeholderMarker(line: string | undefined, value?: string): string | undefined {
  return (line === undefined ? undefined : COMMENT_MARKER.exec(line)?.[1]) ?? (value === undefined ? undefined : VALUE_MARKER.exec(value)?.[1]);
}

// The matched source line, read from the scanned tree: gitleaks' JSON report carries no line text.
// A history finding's line belongs to another revision, and a line over 4 KiB (minified code) is no
// hand-written placeholder, so neither is read.
function matchedLine(r: GitleaksResult, lines: Map<string, string[] | undefined>): string | undefined {
  if (r.Commit || !r.StartLine) return undefined;
  if (!lines.has(r.File)) {
    let text: string | undefined;
    try {
      // GitLab #3428: a hit can be in a settings file, so an over-bound one is not split into lines here either.
      text = readRegularFileText(r.File);
    } catch {
      text = undefined;
    }
    lines.set(r.File, text?.split("\n"));
  }
  const line = lines.get(r.File)?.[r.StartLine - 1];
  return line !== undefined && line.length <= 4096 ? line : undefined;
}

// GitLab #1871: a patch file the package manager applies on every install is shipping code: it is
// written into the installed dependency, and the deployed application runs that dependency. Such a
// file is an install-time patch only when a manifest declares it, never by its name or folder:
//   - pnpm (`pnpm.patchedDependencies` in package.json, or `patchedDependencies` in
//     pnpm-workspace.yaml) and bun (top-level `patchedDependencies`) list each patch path;
//   - Yarn's `patch:` protocol names the file after `#` in a dependency or resolution;
//   - patch-package, named in a dependency or a script, reads `<package dir>/patches/` (or the
//     script's `--patch-dir`).
// A manifest that is itself test or tooling code (`fixtures/app/package.json`) declares fixture
// patches, which stay Low. Manifests are read only for a `.patch`/`.diff` hit, walking from the
// hit's directory up to the scan root, each directory read once per parse.
interface PatchManifest {
  declared: Set<string>;
  /** GitLab #3428: its pnpm-workspace.yaml is there but was not read or does not parse, so what it declares is unknown. */
  unread?: true;
  patchPackageDir?: string;
}

const PATCH_FILE = /\.(?:patch|diff)$/i;

function readText(path: string): string | undefined {
  try {
    return readRegularFileText(path);
  } catch {
    return undefined;
  }
}

function jsonRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function parseJsonRecord(text: string): Record<string, unknown> {
  try {
    return jsonRecord(JSON.parse(text));
  } catch {
    return {};
  }
}

function patchManifest(root: string, dir: string): PatchManifest {
  const declared = new Set<string>();
  const at = (p: string): string => posix.normalize(posix.join(dir, p.replace(/^~\//, "")));
  const addMap = (value: unknown): void => {
    for (const p of Object.values(jsonRecord(value))) if (typeof p === "string") declared.add(at(p));
  };
  let patchPackageDir: string | undefined;
  const pkgText = readText(join(root, dir, "package.json"));
  if (pkgText !== undefined) {
    const pkg = parseJsonRecord(pkgText);
    addMap(jsonRecord(pkg.pnpm).patchedDependencies);
    addMap(pkg.patchedDependencies);
    const deps = ["dependencies", "devDependencies", "optionalDependencies", "resolutions"].map((k) => jsonRecord(pkg[k]));
    for (const spec of deps.flatMap((d) => Object.values(d))) {
      const yarnPatch = typeof spec === "string" ? /^patch:[^#]*#(.+?\.(?:patch|diff))(?:::.*)?$/i.exec(spec) : null;
      if (yarnPatch?.[1] !== undefined) declared.add(at(yarnPatch[1]));
    }
    const script = Object.values(jsonRecord(pkg.scripts)).find((v): v is string => typeof v === "string" && /\bpatch-package\b/.test(v));
    if (script !== undefined || deps.some((d) => "patch-package" in d)) {
      patchPackageDir = at(/--patch-dir[= ]\s*['"]?([^\s'"]+)/.exec(script ?? "")?.[1] ?? "patches");
    }
  }
  const workspacePath = join(root, dir, "pnpm-workspace.yaml");
  const workspace = readText(workspacePath);
  let unread: true | undefined = workspace === undefined && existsSync(workspacePath) ? true : undefined;
  if (workspace !== undefined) {
    const parsed = readWorkspaceYaml(workspace, ["patchedDependencies"]);
    if (parsed.refused) unread = true;
    else addMap(parsed.entries?.patchedDependencies);
  }
  return { declared, patchPackageDir, unread };
}

function installTimePatchResolver(root: string): (relPath: string) => "declared" | "unknown" | undefined {
  const manifests = new Map<string, PatchManifest>();
  return (relPath) => {
    if (!PATCH_FILE.test(relPath)) return undefined;
    const file = posix.normalize(relPath.split("\\").join("/"));
    if (file.startsWith("../") || file.startsWith("/")) return undefined;
    let answer: "unknown" | undefined;
    for (let dir = posix.dirname(file); ; dir = posix.dirname(dir)) {
      const key = dir === "." ? "" : dir;
      if (key === "" || !isNonShippingPath(`${key}/`)) {
        if (!manifests.has(key)) manifests.set(key, patchManifest(root, key));
        const m = manifests.get(key)!;
        if (m.declared.has(file)) return "declared";
        if (m.patchPackageDir !== undefined && file.startsWith(`${m.patchPackageDir}/`) && /\.patch$/i.test(file)) return "declared";
        if (m.unread) answer = "unknown";
      }
      if (key === "") return answer;
    }
  };
}

// DECISION (#308): findings render into a client-facing HTML/PDF report, so evidence must NOT
// reproduce a matched credential verbatim — on a real engagement that string is a LIVE secret.
// Default is to REDACT the matched value to a short identifying prefix + its length, e.g.
// `sk_test_51Q…[redacted, 44 chars]`. That keeps enough for triage to tell two hits on the same
// rule+file apart (prefix format marker + a few discriminating chars + length, plus file:line in
// the location) without quoting the secret back. Exception: rules whose "match" is a structural,
// non-secret claim — the decoded "role":"service_role" JWT body — are quoted as-is; they reveal
// nothing sensitive and the literal string is the whole signal. (TruffleHog evidence already
// carries only its own pre-redacted representation, so it needs no handling here.)
const NON_SECRET_MATCH_RULES = new Set(["supabase-service-role-jwt"]);

function redactMatch(raw: string): string {
  const prefixLen = Math.min(12, Math.ceil(raw.length / 2));
  return `${raw.slice(0, prefixLen)}…[redacted, ${raw.length} chars]`;
}

function gitleaksEvidenceMatch(r: GitleaksResult): string {
  const raw = r.Match ?? r.Secret;
  if (raw === undefined) return "(match redacted)";
  return NON_SECRET_MATCH_RULES.has(r.RuleID) ? raw : redactMatch(raw);
}

// Per-rule "why it matters" text for high-precision hits. Only supabase-service-role-jwt's claim
// is actually about a decoded JWT role — every other high-precision rule (private-key,
// sb_secret_, DB URIs, …) was previously getting that same JWT-specific sentence (#211).
const HIGH_PRECISION_IMPACT: Partial<Record<string, string>> = {
  "supabase-service-role-jwt": "Decoded JWT role claim confirms this is a service-role key — full database bypass of RLS.",
};
const DEFAULT_HIGH_IMPACT = "An unambiguous committed credential; treat it as live until proven otherwise.";

const CI_WORKFLOW_PATH = /(^|\/)\.github\/workflows\//;

export interface TruffleHogResult {
  DetectorName?: string;
  Verified?: boolean;
  Redacted?: string;
  // The fuller form of Raw some detectors add (a URL with its path). Compared in memory only; never printed.
  RawV2?: string;
  // #1078: MEASURED trufflehog 3.96.0 — every result carries these and Harvey dropped them.
  // ExtraData holds the provider's own rotation_guide URL, which on a Critical finding whose
  // entire remediation IS rotation is the single most useful field the tool produces. DecoderName
  // says how the secret was found ("PLAIN", "BASE64", …) — a base64-buried credential is a
  // materially different finding from a plaintext one. The Git metadata's email/timestamp answer
  // the incident-response question: whose credential, and how long has it been exposed.
  DecoderName?: string;
  ExtraData?: Record<string, string>;
  // The matched text, unredacted. Read only for the placeholder check (GitLab #2909); never printed.
  Raw?: string;
  // Why a test gave no answer, such as an HTTP 429; absent when the provider answered. Never printed.
  VerificationError?: string;
  // Set by Harvey, not TruffleHog (GitLab#3519): the tool called this match live on a machine whose test for that
  // detector did not refuse a made-up credential, so the answer was discarded.
  answerDiscarded?: true;
  SourceMetadata?: {
    Data?: {
      Filesystem?: { file?: string; line?: number };
      Git?: { file?: string; line?: number; commit?: string; email?: string; timestamp?: string; repository?: string };
    };
  };
}

export interface GitleaksResult {
  RuleID: string;
  Description?: string;
  File: string;
  StartLine?: number;
  StartColumn?: number;
  EndLine?: number;
  EndColumn?: number;
  Commit?: string;
  Match?: string;
  Secret?: string;
}

function location(r: TruffleHogResult, place: BundleFilePlace = (file) => file): string {
  const fs = r.SourceMetadata?.Data?.Filesystem;
  const git = r.SourceMetadata?.Data?.Git;
  if (git?.file) return `${git.file}:${git.line ?? "?"} (commit ${git.commit?.slice(0, 12) ?? "?"})`;
  if (fs?.file) return `${place(fs.file)}:${fs.line ?? "?"}`;
  return "unknown location";
}

// #1078: the commit author and the commit date are the incident-response facts on a history
// secret — whose credential, and how long has it been exposed. A non-PLAIN decoder is reported
// too: a base64-buried credential is a different finding (and a different search) from a
// plaintext one. All three come straight out of the tool and were previously discarded.
function truffleHogProvenance(r: TruffleHogResult): string {
  const git = r.SourceMetadata?.Data?.Git;
  const parts: string[] = [];
  if (git?.email) parts.push(`committed by ${git.email}`);
  if (git?.timestamp) parts.push(`on ${git.timestamp}`);
  if (r.DecoderName && r.DecoderName !== "PLAIN") parts.push(`found via the ${r.DecoderName} decoder (the secret is encoded, not plaintext)`);
  return parts.length > 0 ? ` Exposure provenance: ${parts.join(", ")}.` : "";
}

// scope labels the pass this batch of results came from (source / git-history / built bundle)
// so the Finding location makes clear where the secret actually lives.
// `routeTrees` is the scan's framework evidence (src/scan/route-tree-evidence.ts, GitLab #1993).
export function parseTruffleHogFindings(results: TruffleHogResult[], scope: string, routeTrees?: RouteTreeFramework, place?: BundleFilePlace, listed?: ListedCredentials): Finding[] {
  return results
    .filter((r) => r.Verified)
    .map((r, i) => {
      const file = r.SourceMetadata?.Data?.Filesystem?.file ?? r.SourceMetadata?.Data?.Git?.file;
      const nonShipping = scope !== "bundle" && file !== undefined && downgradesAsNonShipping(relativizeScanScope(file), false, routeTrees);
      // #1078: TruffleHog ships a per-provider rotation procedure with the result. Harvey's
      // generic "rotate the credential" sentence was replacing the exact instructions.
      const rotationGuide = r.ExtraData?.rotation_guide;
      // GitLab#3875: a verified row is listed too, so a second tool's row for its value was not left out.
      const at = r.SourceMetadata?.Data?.Filesystem;
      if (at?.file && r.Raw) addListed(listed, listedValueKey(at.file, at.line, r.Raw), r.Raw);
      return mechanicalFinding({
        id: `SEC-TH-${scope}-${i + 1}`,
        title: `Verified secret: ${r.DetectorName ?? "unknown detector"}`,
        severity: "Critical",
        category: "Secret exposure",
        taxonomy: "Committed credential",
        location: `[${scope}] ${location(r, place)}`,
        // #1099: real trufflehog v3 emits `"Redacted": ""` for most detectors (only populated
        // where a detector implements redaction) — `?? "(redacted)"` never falls back on an empty
        // string, so a Critical finding's evidence rendered with a dangling "...provider: .".
        evidence: `TruffleHog verified detector "${r.DetectorName ?? "unknown"}" against the live provider: ${r.Redacted || "(redacted)"}.${truffleHogProvenance(r)}${nonShipping ? " The file is test, fixture or dev-tooling code, which is normally reported at Low (GitLab #1715); this one stays Critical because the credential was verified live." : ""}`,
        impact: "A verified, live credential is exposed; anyone with repo/bundle access can use it directly.",
        fix:
          "Rotate the credential immediately, then remove it from source (and git history if committed)." +
          (rotationGuide ? ` Provider-specific rotation procedure: ${rotationGuide}` : ""),
        precisionTier: "high",
      });
    });
}

// GitLab #2909 (operator ruling 2026-12-13): what the free scan's connect-to-host detectors find is reported as
// "found, not tested". Nothing confirmed the credential works or that it does not, so the row says neither; it is
// a committed credential of the shape the detector parsed, graded High rather than the Critical a verified hit
// gets, and lowered to Low on the docs/example and non-shipping rules a verified TruffleHog row reads, and on a
// replace-me value.
// A hit on a line where a gitleaks connection-URI row is reported is the same string, so it is not a second row:
// that gitleaks row carries the "found, not tested" note instead (`untestedHitLines`).
// The row quotes nothing from the scanned file: no matched value (TruffleHog's Redacted form of a URL keeps its host
// and user), no source line and no path beyond its location, and it names the detector only from Harvey's reviewed
// list (GitLab #1959: a producer's finding text quotes source only through the shared step).
const UNTESTED_REASON = "the free scan does not contact hosts named in your code";
const NOT_AGREED_REASON = "credential testing was not switched on for this run, which needs your agreement";
const discardedReason = (detector: string): string => `the scanning machine's ${detector} test did not refuse a made-up credential, so its answer about this one was discarded (SEC-TH-CANARY-00 says why)`;
// The gitleaks rules whose match is a whole scheme://user:password@host URL, the string a connect-to-host
// detector also parses on that line.
const URI_CREDENTIAL_RULES = new Set(["harvey-db-uri-credentials", "harvey-uri-credentials"]);

function hitKey(file: string, line: number | undefined): string {
  return `${resolve(file)}:${line ?? 0}`;
}

/** Each working-tree line a found-not-tested TruffleHog hit sits on. */
export function untestedHitLines(results: readonly TruffleHogResult[]): Set<string> {
  const lines = new Set<string>();
  const connectToHost = connectToHostDetectors();
  for (const r of results.filter((hit) => connectToHost.includes(hit.DetectorName ?? ""))) {
    const at = r.SourceMetadata?.Data?.Filesystem;
    if (at?.file) lines.add(hitKey(at.file, at.line));
  }
  return lines;
}

function untestedSortKey(r: TruffleHogResult): string {
  const at = r.SourceMetadata?.Data?.Filesystem ?? r.SourceMetadata?.Data?.Git;
  return `${at?.file ?? ""}\0${String(at?.line ?? 0).padStart(9, "0")}\0${r.DetectorName ?? ""}`;
}

// GitLab #2898: with testing off every default detector reports, and most match a value by a keyword near it (a lockfile
// hash near "circle"). Only two kinds of match are graded: the connect-to-host detectors graded before this change, and
// a match whose own text carries the issuer's distinctive prefix. The shape is read from the matched value, because one
// detector name covers both a prefixed and a keyword-only pattern (GitHub, GitLab, npm).
const DISTINCTIVE_CREDENTIAL_SHAPES: Readonly<Record<string, RegExp>> = {
  Anthropic: /^sk-ant-[A-Za-z0-9_-]{20,}$/,
  AWS: /^(?:AKIA|ASIA)[A-Z0-9]{16}$/,
  Github: /^(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})$/,
  Gitlab: /^glpat-[A-Za-z0-9_.-]{20,}$/,
  NpmToken: /^npm_[A-Za-z0-9]{36}$/,
  OpenAI: /^sk-[A-Za-z0-9_-]*T3BlbkFJ[A-Za-z0-9_-]+$/,
  PrivateKey: /^-----BEGIN[ A-Z]*PRIVATE KEY/,
  SendGrid: /^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$/,
  Slack: /^xox[abeoprs]-[0-9A-Za-z-]{10,}$/,
  SlackWebhook: /^https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]+$/,
  Stripe: /^(?:sk|rk)_live_[A-Za-z0-9]{16,}$/,
};

/** The taxonomy of an untested match whose pattern alone does not prove a credential: reported, never graded. */
export const UNCONFIRMED_CREDENTIAL_TAXONOMY = "Committed credential — unconfirmed pattern match, not tested";
const UNCONFIRMED_NOTE = " Not graded: this detector's pattern can also match ordinary text, such as a hash, and the match was not tested.";

// GitLab#3470: where one value was found. The key holds the value itself, so it stays in memory: never stored or printed.
function listedValueKey(file: string, line: number | undefined, value: string): string {
  return `${hitKey(file, line)}\0${sameSpelling(value)}`;
}

/**
 * Listed values, keyed by file, line and one respelling, each key holding spellings as a scanner reported them: TruffleHog's
 * for each filesystem hit it gives a row, and, in the map scanSecrets fills for its caller, also gitleaks' for a source-tree
 * row that is high precision or repeats one of those hits. Only one spelling may be the file's own (TruffleHog rewrites a
 * private key's line ends and indentation). Never stored or printed.
 */
export type ListedCredentials = Map<string, Set<string>>;

function addListed(listed: ListedCredentials | undefined, key: string, value: string): void {
  if (listed === undefined) return;
  const written = listed.get(key);
  if (written) written.add(value);
  else listed.set(key, new Set([value]));
}

/**
 * GitLab#3921: whether a match at bytes [start, end) on `line` of `file` is one of `listed`'s values again. It is one only where the
 * file spells a whole listed value from the match's first byte (a quote around the match aside) and the match ends inside
 * it, so another value on the line, or the same value in another file or on another line, is not. A scanner that matches
 * less than the whole value (a fixed-length pattern on a longer key) still matches.
 */
export function listedCredentialMatcher(listed: ReadonlyMap<string, ReadonlySet<string>>): (file: string, line: number, start: number, end: number) => boolean {
  // Indexed once, and compared once per distinct length on the line, so many values on one line stay linear.
  const places = new Map<string, { values: Set<string>; lengths: Set<number> }>();
  for (const [key, written] of listed) {
    const place = key.slice(0, key.indexOf("\0"));
    const at = places.get(place) ?? { values: new Set<string>(), lengths: new Set<number>() };
    for (const value of written) {
      at.values.add(value);
      at.lengths.add(Buffer.byteLength(value));
    }
    places.set(place, at);
  }
  const sources = new Map<string, Buffer | undefined>();
  return (file, line, start, end) => {
    const at = places.get(hitKey(file, line));
    if (at === undefined) return false;
    if (!sources.has(file)) {
      try {
        sources.set(file, readFileSync(file));
      } catch {
        // Unread, the match is left unmarked and so still counted.
        sources.set(file, undefined);
      }
    }
    const bytes = sources.get(file);
    if (bytes === undefined) return false;
    const quoted = end - start > 1 && bytes[start] === bytes[end - 1] && "\"'`".includes(String.fromCharCode(bytes[start] ?? 0));
    const from = quoted ? start + 1 : start;
    const length = (quoted ? end - 1 : end) - from;
    return length > 0 && [...at.lengths].some((size) => size >= length && at.values.has(bytes.subarray(from, from + size).toString("utf8")));
  };
}

/** `mergedLines` are the lines a gitleaks connection-URI row already reports (reportedUriCredentialLines); `listed` is filled with each row's place and value, for parseGitleaksFindings. */
export function parseUntestedTruffleHogFindings(results: TruffleHogResult[], scope: string, mergedLines: ReadonlySet<string> = new Set(), routeTrees?: RouteTreeFramework, place: BundleFilePlace = (file) => file, tier: SecretVerificationTier = "free", listed?: ListedCredentials): Finding[] {
  const connectToHost = connectToHostDetectors();
  return results
    .filter((r) => {
      const at = r.SourceMetadata?.Data?.Filesystem;
      // Only a connection credential is the same string as a connection-URI row; another detector's hit on that line is not.
      return !(at?.file && mergedLines.has(hitKey(at.file, at.line)) && connectToHost.includes(r.DetectorName ?? ""));
    })
    // TruffleHog streams results in the order its workers finish (two calibration dry-runs swapped them), so the ids
    // are numbered in location order to keep the committed dry-run artifact reproducible.
    .sort((a, b) => untestedSortKey(a).localeCompare(untestedSortKey(b)))
    .map((r, i) => {
      const file = r.SourceMetadata?.Data?.Filesystem?.file ?? r.SourceMetadata?.Data?.Git?.file;
      // GitLab#3153: classified by the path as placed (below the audited folder or the build), never by the folders above it.
      const relPath = file === undefined ? undefined : relativizeScanScope(place(file));
      const discarded = r.answerDiscarded === true;
      // With testing off, or its answer discarded, any default detector reports here; otherwise only the connect-to-host ones do.
      const anyDetector = tier === "none" || discarded;
      const reviewed: readonly string[] = anyDetector ? TRUFFLEHOG_DETECTOR_LIST.detectorTypes : connectToHost;
      const docContext = relPath !== undefined && (isDocExamplePath(relPath) || (discarded && SAMPLE_PATH_RE.test(relPath)));
      const nonShipping = scope !== "bundle" && relPath !== undefined && !docContext && downgradesAsNonShipping(relPath, false, routeTrees);
      const placeholder = !docContext && !nonShipping && placeholderMarker(undefined, r.Raw) !== undefined;
      const detector = reviewed.find((name) => name === r.DetectorName) ?? (anyDetector ? "unnamed" : "connection-credential");
      const context = docContext
        ? " Reported at Low: the file sits in documentation or example-deployment content, where a credential is usually a shipped placeholder (GitLab #546)."
        : nonShipping
          ? " Reported at Low: the file is test, fixture, seed or dev-tooling code that does not ship in the deployed application (GitLab #1715)."
          : placeholder
            ? " Reported at Low: the value is a replace-me placeholder (GitLab #1715)."
            : "";
      const low = docContext || nonShipping || placeholder;
      const at = r.SourceMetadata?.Data?.Filesystem;
      if (at?.file && r.Raw) addListed(listed, listedValueKey(at.file, at.line, r.Raw), r.Raw);
      const unconfirmed = anyDetector && !low && !connectToHost.includes(r.DetectorName ?? "") && !(Object.hasOwn(DISTINCTIVE_CREDENTIAL_SHAPES, r.DetectorName ?? "") && DISTINCTIVE_CREDENTIAL_SHAPES[r.DetectorName!]!.test(r.Raw ?? ""));
      return mechanicalFinding({
        id: `SEC-TH-UNTESTED-${scope}-${i + 1}`,
        title: `Credential found, not tested: ${detector}`,
        severity: low ? "Low" : unconfirmed ? "Medium" : "High",
        category: "Secret exposure",
        taxonomy: docContext ? DOC_CONTEXT_CREDENTIAL_TAXONOMY : low ? NON_SHIPPING_CREDENTIAL_TAXONOMY : unconfirmed ? UNCONFIRMED_CREDENTIAL_TAXONOMY : "Committed credential",
        location: `[${scope}] ${location(r, place)}`,
        evidence: anyDetector
          ? `TruffleHog's ${detector} detector matched a credential here (value withheld). Found, not tested: ${discarded ? discardedReason(detector) : NOT_AGREED_REASON}. It is unverified: neither confirmed live nor confirmed dead, and the match alone does not prove the value is a real credential.${truffleHogProvenance(r)}${context}${unconfirmed ? UNCONFIRMED_NOTE : ""}`
          : `TruffleHog's ${detector} detector found a credential here (value withheld). Found, not tested: ${UNTESTED_REASON}, so whether it still works is unknown; it is neither confirmed live nor confirmed dead.${truffleHogProvenance(r)}${context}`,
        impact: anyDetector
          ? "A committed credential can be read by anyone with repository access. This scan did not check whether it still works, so treat it as live until you have rotated it."
          : "A committed credential for a service your code connects to. Anyone with repository access can read it. This scan did not check whether it still works, so treat it as live until you have rotated it.",
        fix: anyDetector
          ? `Rotate the credential, remove it from source (and from git history if it was committed), and load it from the environment at runtime. To have found credentials tested, ${discarded ? "re-run the scan with credential testing on a machine that reaches the service directly" : "agree to credential testing and re-run the scan"}.`
          : "Rotate the credential, remove it from source (and from git history if it was committed), and load it from the environment at runtime. A paid audit tests credentials of this kind by connecting to the host your code names.",
        precisionTier: unconfirmed ? "review" : "high",
      });
    });
}

// Known-public/test-credential recognizer (#225, generalizing #210 + #211). gitleaks decodes JWT
// bodies and reports each rule match independently, so a demo/test credential and the marker that
// identifies it as such land as separate GitleaksResult entries sharing a file (and often a line):
//   - a high-precision hit sharing a file+line with the decoded "supabase-demo" iss claim is the
//     well-known local-dev demo key (public by design, ships with every `supabase start`) —
//     dropped entirely, same as the anon key allowlist above (#210).
//   - a `private-key` hit sharing a FILE with a test/example SAML IdP marker, inside a CI
//     workflow, is a test-fixture keypair — down-ranked to review instead of dropped, since a
//     private key still deserves a human look (#211).
// gitleaks scans files concurrently and reports matches in whatever order its workers finish,
// so two runs over the same target can return the same finding set in different order — and
// since ids below are assigned positionally (SEC-GL-<scope>-N), that reshuffles ids across
// identical findings (#302). Sort into a stable order — file, line, rule, match — before the
// id-assigning map so reruns produce identical ids for the same finding.
function gitleaksSortKey(r: GitleaksResult): string {
  return `${r.File} ${String(r.StartLine ?? 0).padStart(10, "0")} ${r.RuleID} ${r.Match ?? r.Secret ?? ""}`;
}

// The only supported encoding helper is the complete pure byte-to-base64 algorithm
// used by AoP's generated-key fixture. Names alone (e.g. encode(pkcs8)) prove nothing.
const BYTE_ENCODER_BODY = `function base64UrlFromBytes(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}`;

function keyProofShape(source: string): string {
  const emitted = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext } }).outputText;
  const file = ts.createSourceFile("proof.js", emitted, ts.ScriptTarget.Latest, true);
  const fn = file.statements.find(ts.isFunctionDeclaration);
  const serialize = (node: ts.Node): unknown => {
    if (ts.isIdentifier(node) || ts.isStringLiteral(node) || ts.isRegularExpressionLiteral(node)
      || ts.isNumericLiteral(node)) return [node.kind, node.text];
    const children: unknown[] = [];
    ts.forEachChild(node, (child) => { children.push(serialize(child)); });
    return [node.kind, children];
  };
  return fn?.body ? JSON.stringify([fn.parameters.map(serialize), serialize(fn.body)]) : "";
}

function credentialReference(node: ts.Node, name: string): ts.Identifier | undefined {
  if (ts.isIdentifier(node) && node.text === name) return node;
  return ts.forEachChild(node, (child) => credentialReference(child, name));
}

function keyImport(source: ts.SourceFile, specifier: string): ts.SourceFile | undefined {
  if (!specifier.startsWith(".")) return undefined;
  const path = resolve(dirname(source.fileName), specifier);
  const stem = path.replace(/\.js$/, "");
  const target = [path, `${stem}.ts`, `${stem}.js`].find((candidate) => statSafe(candidate)?.isFile());
  return target ? ts.createSourceFile(target, readFileSync(target, "utf8"), ts.ScriptTarget.Latest, true) : undefined;
}

function inertKeyModule(source: ts.SourceFile, entry?: ts.Statement, seen = new Set<string>()): boolean {
  if (seen.has(source.fileName)) return false;
  const visited = new Set([...seen, source.fileName]);
  return new SourceBindings(source).inertModule((specifier) => {
    const dependency = keyImport(source, specifier);
    return Boolean(dependency && inertKeyModule(dependency, undefined, visited));
  }, entry);
}

function supportedKeyEntry(fn: ts.FunctionLikeDeclaration, bindings: SourceBindings): ts.Statement | undefined {
  if (fn.parameters.length || !ts.isCallExpression(fn.parent) || fn.parent.arguments.length !== 2
    || fn.parent.arguments[1] !== fn || !ts.isStringLiteral(fn.parent.arguments[0]!)
    || !ts.isExpressionStatement(fn.parent.parent) || !ts.isSourceFile(fn.parent.parent.parent)) return undefined;
  const registration = fn.parent.expression;
  const root = ts.isIdentifier(registration) && ["it", "test"].includes(registration.text) ? registration
    : ts.isPropertyAccessExpression(registration) && registration.name.text === "test"
      && ts.isIdentifier(registration.expression) && registration.expression.text === "Deno" ? registration.expression : undefined;
  return root && bindings.unboundWithin(root, new Set([root.text])) ? fn.parent.parent : undefined;
}

function isProvedByteEncoder(sf: ts.SourceFile, reference: ts.Identifier, bindings: SourceBindings): boolean {
  let source = sf;
  let declaration = bindings.declaration(reference);
  if (declaration && ts.isImportSpecifier(declaration)) {
    const clause = declaration.parent.parent;
    const stmt = clause.parent;
    if (declaration.isTypeOnly || clause.isTypeOnly || !ts.isImportDeclaration(stmt)
      || !ts.isStringLiteral(stmt.moduleSpecifier) || !stmt.moduleSpecifier.text.startsWith(".")) return false;
    const imported = keyImport(sf, stmt.moduleSpecifier.text);
    if (!imported || !inertKeyModule(imported)) return false;
    source = imported;
    const localName = declaration.propertyName?.text ?? declaration.name.text;
    const fn = source.statements.find((stmt): stmt is ts.FunctionDeclaration => ts.isFunctionDeclaration(stmt)
      && stmt.name?.text === localName && Boolean(stmt.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)));
    bindings = new SourceBindings(source);
    declaration = fn?.name ? bindings.declaration(fn.name) : undefined;
  }
  if (!declaration || !ts.isFunctionDeclaration(declaration) || !declaration.body) return false;
  const primitives = new Set(["String", "btoa"]);
  return bindings.unboundWithin(declaration.body, primitives) && !bindings.hasWrite(new Set([...primitives, declaration.name!.text]))
    && keyProofShape(declaration.getText(source)) === keyProofShape(BYTE_ENCODER_BODY);
}

function generatedPrivateKeyFixtureProvenance(r: GitleaksResult): string | undefined {
  // History findings must never be explained by a different working-tree revision.
  if (r.RuleID !== "private-key" || r.Commit || !r.StartLine || !r.Match || !existsSync(r.File)) return undefined;
  if (!isTestSourcePath(relativizeScanScope(r.File))) return undefined;
  const text = readFileSync(r.File, "utf8");
  const sf = ts.createSourceFile(r.File, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const matches: ts.TemplateExpression[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isTemplateExpression(node) && node.getText(sf).slice(1, -1) === r.Match) {
      const position = sf.getLineAndCharacterOfPosition(node.getStart(sf) + 1);
      // Gitleaks group columns differ from the PEM start by one in the real 8.30.1
      // output. Full Match + line + unique AST span binds identity without that offset.
      if (position.line + 1 === r.StartLine) matches.push(node);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  if (matches.length !== 1) return undefined;
  const pem = matches[0]!;
  if (pem.head.text !== "-----BEGIN PRIVATE KEY-----\n" || pem.templateSpans.length !== 1
    || pem.templateSpans[0]!.literal.text !== "\n-----END PRIVATE KEY-----") return undefined;
  if (!ts.isVariableDeclaration(pem.parent) || pem.parent.initializer !== pem) return undefined;
  const statement = pem.parent.parent.parent;
  if (!ts.isVariableStatement(statement) || !ts.isBlock(statement.parent)) return undefined;
  const block = statement.parent;
  if (!ts.isArrowFunction(block.parent) && !ts.isFunctionExpression(block.parent) && !ts.isFunctionDeclaration(block.parent)) return undefined;
  const index = block.statements.indexOf(statement);
  const constant = (node: ts.Statement | undefined): ts.VariableDeclaration | undefined => {
    if (!node || !ts.isVariableStatement(node) || !(node.declarationList.flags & ts.NodeFlags.Const)
      || node.declarationList.declarations.length !== 1) return undefined;
    const declaration = node.declarationList.declarations[0]!;
    return ts.isIdentifier(declaration.name) ? declaration : undefined;
  };
  const generated = constant(block.statements[index - 2]);
  const exported = constant(block.statements[index - 1]);
  if (!generated?.initializer || !exported?.initializer || !constant(statement)) return undefined;
  const bindings = new SourceBindings(sf);
  const entry = supportedKeyEntry(block.parent, bindings);
  if (!entry || !inertKeyModule(sf, entry)
    || !block.statements.slice(0, index - 2).every((statement) => bindings.inertStatement(statement))) return undefined;
  // After materialization, allow inert declarations or handing this exact PEM to
  // the external test consumer. Keep local setup/mutators out of repeated runs too.
  if (!block.statements.slice(index + 1).every((tail) => {
    if (bindings.inertStatement(tail)) return true;
    if (!ts.isExpressionStatement(tail)) return false;
    const expression = ts.isAwaitExpression(tail.expression) ? tail.expression.expression : tail.expression;
    return ts.isCallExpression(expression) && !expression.questionDotToken && ts.isIdentifier(expression.expression)
      && !bindings.declaration(expression.expression) && expression.arguments.length === 1
      && ts.isIdentifier(expression.arguments[0]!) && bindings.declaration(expression.arguments[0]) === pem.parent;
  })) return undefined;
  if (!ts.isIdentifier(generated.name) || !ts.isIdentifier(exported.name)
    || bindings.declaration(generated.name) !== generated || bindings.declaration(exported.name) !== exported) return undefined;
  const awaitedCall = (expr: ts.Expression): ts.CallExpression | undefined =>
    ts.isAwaitExpression(expr) && ts.isCallExpression(expr.expression) ? expr.expression : undefined;
  const generateCall = awaitedCall(generated.initializer);
  const exportCall = awaitedCall(exported.initializer);
  if (!generateCall || !exportCall || generateCall.expression.getText(sf) !== "crypto.subtle.generateKey"
    || exportCall.expression.getText(sf) !== "crypto.subtle.exportKey" || generateCall.arguments.length !== 3 || exportCall.arguments.length !== 2) return undefined;
  const algorithm = generateCall.arguments[0]!;
  if (!ts.isObjectLiteralExpression(algorithm) || algorithm.properties.length !== 2
    || !algorithm.properties.every((prop) => ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)
      && ts.isStringLiteral(prop.initializer) && ((prop.name.text === "name" && prop.initializer.text === "ECDSA")
        || (prop.name.text === "namedCurve" && prop.initializer.text === "P-256")))) return undefined;
  if (generateCall.arguments[1]!.kind !== ts.SyntaxKind.TrueKeyword) return undefined;
  const usages = generateCall.arguments[2]!;
  if (!ts.isArrayLiteralExpression(usages) || usages.elements.length !== 2
    || usages.elements.some((item, i) => !ts.isStringLiteral(item) || item.text !== ["sign", "verify"][i])) return undefined;
  const key = exportCall.arguments[1]!;
  if (!ts.isStringLiteral(exportCall.arguments[0]!) || exportCall.arguments[0].text !== "pkcs8"
    || !ts.isPropertyAccessExpression(key) || !ts.isIdentifier(key.expression) || key.name.text !== "privateKey"
    || bindings.declaration(key.expression) !== generated) return undefined;
  const pkcs8 = exported.name.getText(sf);
  // Adjacent immutable bindings prevent unrelated generation, reassignment, aliases and
  // intervening calls from being mistaken for the exported key's source.
  const interpolation = pem.templateSpans[0]!.expression;
  const expected = `function interpolate() { return base64UrlFromBytes(new Uint8Array(${pkcs8})).replace(/-/g, '+').replace(/_/g, '/'); }`;
  const encoder = credentialReference(interpolation, "base64UrlFromBytes");
  const exportedReference = credentialReference(interpolation, pkcs8);
  if (keyProofShape(`function interpolate() { return ${interpolation.getText(sf)}; }`) !== keyProofShape(expected)
    || !exportedReference || bindings.declaration(exportedReference) !== exported
    || !encoder || !isProvedByteEncoder(sf, encoder, bindings)) return undefined;
  // Shadowing/mutation of the platform functions or proven helper invalidates the certificate.
  const primitives = new Set(["crypto", "Uint8Array"]);
  if (![generateCall, exportCall, interpolation].every((node) => bindings.unboundWithin(node, primitives))
    || bindings.hasWrite(new Set([...primitives, "String", "btoa", encoder.text]))) return undefined;
  return `the exact matched PEM interpolation is bound to crypto.subtle.generateKey(ECDSA/P-256) -> exportKey(pkcs8, ${generated.name.getText(sf)}.privateKey) -> ${pkcs8}, followed by a source-proved byte encoder in one supported test callback with inert module initialization and setup`;
}

// #1078 — the two suppressions that used to happen inside the gitleaks config, where they left no
// trace. Both now happen here so they can be COUNTED and disclosed (SEC-GL-ALLOW-00):
//
//   "public-key"  — the match IS a credential that is public by design: a Stripe publishable key,
//                   or a Supabase JWT whose DECODED role claim is "anon". Keying on the decoded
//                   claim (not on what else shares the line) is what makes this safe: the
//                   service_role sibling is structurally identical and must never be cleared.
//   "sample-path" — the match sits in .env.example / *.sample / *.template. Overwhelmingly a
//                   placeholder, but a real value committed to a template file is a well-known
//                   leak class, so the count is stated and the reviewer is told to confirm.
//   "placeholder-webhook" — a Slack webhook URL in the shape of the documentation example (GitLab #3484).
//
// node_modules stays allowlisted in the gitleaks config itself — a dependency tree's own fixtures
// are not the audited party's code and counting them would bury the two categories above.
const PUBLISHABLE_KEY_RE = /\bpk_(?:live|test)_[A-Za-z0-9]{8,}/;
const SAMPLE_PATH_RE = /(^|\/)\.env\.example$|\.sample$|\.template$/;

function isPublicAnonJwt(raw: string): boolean {
  const [, payload] = raw.split(".");
  if (!payload) return false;
  try {
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { role?: unknown };
    return claims.role === "anon";
  } catch {
    return false;
  }
}

interface GitleaksSuppression {
  file: string;
  /** How the row names the file when the scanner's own path must not reach the document (a supplied build folder). */
  shown?: string;
  line?: number;
  rule: string;
  reason: "public-key" | "sample-path" | "placeholder-webhook" | "loopback-host" | "short-secret";
}

// GitLab #3484: every id all zeros, or a final part that is one repeated character. The whole matched value has to be the
// URL, so a match carrying anything else keeps its row.
const SLACK_WEBHOOK_URL_RE = /^(?:https?:\/\/)?hooks\.slack\.com\/(?:services|workflows|triggers)\/([A-Za-z0-9+/]+)$/;

function isPlaceholderSlackWebhook(raw: string): boolean {
  const parts = SLACK_WEBHOOK_URL_RE.exec(raw)?.[1]!.split("/") ?? [];
  if (parts.length < 2) return false;
  return /^(.)\1+$/.test(parts.at(-1)!) || parts.slice(0, -1).every((id) => /^[TAB]?0+$/.test(id));
}

// Defect review 108-R1-1 (GitLab #2909): a free-scan found-not-tested hit is held to the policy main already applies to
// the same connection strings, in this one place. The gitleaks connection-URI rules (harvey-db-uri-credentials and
// harvey-uri-credentials in src/scan/rules/gitleaks-supabase.toml) leave out a loopback host and a password under 6
// characters, and a sample/template path is counted here (SAMPLE_PATH_RE) rather than graded. Such a hit is counted in
// SEC-GL-ALLOW-00 with the same reasons, never dropped unseen. TruffleHog's Raw is read only for the two booleans and
// is neither printed nor stored; a Raw that is not a scheme://user:password@host URL keeps the row as it is.
// Security review 108-S2-1: a Raw is read only when it is provably simple, one `@` and one `:` in the authority's
// userinfo and no `@` or `,` after it, so a second host (a multi-host list, a second `@`) can never hide behind a
// first one. Loopback is the whole host part being localhost or 127.0.0.1 with an optional numeric port, and no
// `host`/`hostaddr` query parameter naming another server; anything else keeps its found-not-tested row.
const SIMPLE_URI_RE = /^[a-z][a-z0-9+.-]*:\/\/([^:@/?#,\s]*):([^:@/?#,\s]*)@([^@/?#,\s]+)((?:[/?#][^@,\s]*)?)$/i;
const LOOPBACK_AUTHORITY_RE = /^(?:localhost|127\.0\.0\.1)(?::\d+)?$/i;
const HOST_PARAMETER_RE = /[?&;]host(?:addr)?=/i;
const URI_MIN_SECRET_LENGTH = 6;

// Review 313-S1-1: a publishable key can be one part of a private value, such as an address's user name, so TruffleHog's
// hit is public-by-design only when its whole value is the key or token and RawV2 adds nothing.
const WHOLE_PUBLISHABLE_KEY_RE = /^pk_(?:live|test)_[A-Za-z0-9]{8,}$/;
const WHOLE_JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

function isWhollyPublic(r: TruffleHogResult): boolean {
  const whole = r.Raw?.trim() ?? "";
  if (r.RawV2 && r.RawV2.trim() !== whole) return false;
  return WHOLE_PUBLISHABLE_KEY_RE.test(whole) || (WHOLE_JWT_RE.test(whole) && isPublicAnonJwt(whole));
}

function untestedSuppression(r: TruffleHogResult, tier: SecretVerificationTier): GitleaksSuppression | undefined {
  const at = r.SourceMetadata?.Data?.Filesystem ?? r.SourceMetadata?.Data?.Git;
  if (!at?.file) return undefined;
  const named = tier === "none" ? TRUFFLEHOG_DETECTOR_LIST.detectorTypes : connectToHostDetectors();
  const rule = `TruffleHog ${named.find((name) => name === r.DetectorName) ?? "connection-credential"}, not tested`;
  // Public-key is asked first, as gitleaksSuppression asks it, so with testing off one key in a template file gets one
  // reason from both scanners. The free tier does not ask it here, so there such a key reads sample-path from TruffleHog.
  if (tier === "none" && isWhollyPublic(r)) return { file: at.file, line: at.line, rule, reason: "public-key" };
  if (SAMPLE_PATH_RE.test(at.file)) return { file: at.file, line: at.line, rule, reason: "sample-path" };
  if (r.DetectorName === "SlackWebhook" && isPlaceholderSlackWebhook(r.Raw ?? "")) return { file: at.file, line: at.line, rule, reason: "placeholder-webhook" };
  const uri = SIMPLE_URI_RE.exec(r.Raw ?? "");
  if (!uri) return undefined;
  if (LOOPBACK_AUTHORITY_RE.test(uri[3]!) && !HOST_PARAMETER_RE.test(uri[4]!)) return { file: at.file, line: at.line, rule, reason: "loopback-host" };
  if (uri[2]!.length < URI_MIN_SECRET_LENGTH) return { file: at.file, line: at.line, rule, reason: "short-secret" };
  return undefined;
}

export function gitleaksSuppression(r: GitleaksResult): GitleaksSuppression | undefined {
  const raw = r.Match ?? r.Secret ?? "";
  const reason: GitleaksSuppression["reason"] | undefined =
    PUBLISHABLE_KEY_RE.test(raw) || isPublicAnonJwt(raw)
      ? "public-key"
      : SAMPLE_PATH_RE.test(r.File)
        ? "sample-path"
        : r.RuleID === "slack-webhook-url" && isPlaceholderSlackWebhook(raw)
          ? "placeholder-webhook"
          : undefined;
  return reason ? { file: r.File, line: r.StartLine, rule: r.RuleID, reason } : undefined;
}

// GitLab #3541: two reports of an ungraded match are one only when reason, file, line and value all agree, so an older
// value the history pass finds on a line is never folded into the one there now. Values are compared in memory and are
// never printed or stored; a hit with no value to compare keeps its own entry.
interface HeldHit {
  s: GitleaksSuppression;
  key: string;
  raw?: string;
  value?: string;
  history: boolean;
}

const VALUE_CHARACTER_RE = /[A-Za-z0-9_.+/-]/;

function holdsWhole(text: string | undefined, raw: string): boolean {
  if (!text) return false;
  for (let at = text.indexOf(raw); at >= 0; at = text.indexOf(raw, at + 1)) {
    if (!VALUE_CHARACTER_RE.test(text[at - 1] ?? "") && !VALUE_CHARACTER_RE.test(text[at + raw.length] ?? "")) return true;
  }
  return false;
}

// Harvey's connection-URI rules stop at the host and TruffleHog goes on to the port or path (MEASURED 3.97.0), so on the
// working tree both read, the same user, password and host is the same credential.
const CONNECTION_URI_RULES = new Set(["harvey-db-uri-credentials", "harvey-uri-credentials"]);

function extendsRuleMatch(raw: string, g: { rule: string; match: string }): boolean {
  return CONNECTION_URI_RULES.has(g.rule) && !!g.match && raw.startsWith(g.match) && /^(?:[:/?#]|$)/.test(raw.slice(g.match.length));
}

// The scanners spell one credential differently (MEASURED gitleaks 8.30.1, TruffleHog 3.97.0), so both sides are
// respelled before they are compared: white space around a value is dropped, as is a `jdbc:` driver prefix; carriage
// returns, written-out line breaks and the indentation around a line break are respelled in a private key alone; and a
// URL's user and password are decoded once and encoded again each on its own. TruffleHog's Postgres value arrives
// already decoded, so in a real run two passwords that differ only by an encoded separator or one level of encoding are
// still counted as one (GitLab #3599).
const JDBC_PREFIX_RE = /\bjdbc:(?=[a-z0-9+]+:\/\/)/gi;
const URL_USERINFO_RE = /:\/\/([^\s/?#"'`:]*):([^\s/?#"'`]*)@/g;

// The blanks next to a line break, each looked at once: a `[ \t]*\n` pattern reads the rest of a run of blanks again from
// every blank in it, and a match is as long as the scanned file makes it (security review 439-S1-1).
function trimLineBreakBlanks(text: string): string {
  const lines = text.split("\n");
  const blank = (line: string, at: number): boolean => line[at] === " " || line[at] === "\t";
  return lines.map((line, i) => {
    let start = 0;
    let end = line.length;
    if (i > 0) while (start < end && blank(line, start)) start++;
    if (i < lines.length - 1) while (end > start && blank(line, end - 1)) end--;
    return line.slice(start, end);
  }).join("\n");
}

export function sameSpelling(text: string): string {
  let spelled = text.replace(JDBC_PREFIX_RE, "");
  if (spelled.includes("PRIVATE KEY")) spelled = trimLineBreakBlanks(spelled.replace(/\\r|\r/g, "").replace(/\\n/g, "\n"));
  return spelled.replace(URL_USERINFO_RE, (written, user: string, password: string) => {
    try {
      return `://${encodeURIComponent(decodeURIComponent(user))}:${encodeURIComponent(decodeURIComponent(password))}@`;
    } catch {
      return written;
    }
  }).trim();
}

// TruffleHog's Postgres detector drops the database name its JDBC detector keeps, so on one line the shorter is no
// second credential.
const DATABASE_URL_RE = /^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\//i;

function ungradedOnce(gitleaks: { s: GitleaksSuppression; key: string; result: GitleaksResult }[], held: HeldHit[]): GitleaksSuppression[] {
  const spelled = held.map((h) => ({ ...h, raw: h.raw && sameSpelling(h.raw), value: h.value && sameSpelling(h.value) }));
  const matched = gitleaks.map((g) => ({ key: g.key, rule: g.result.RuleID, match: sameSpelling(g.result.Match ?? ""), secret: sameSpelling(g.result.Secret ?? "") }));
  const tree = spelled.filter((h) => !h.history);
  // Sorted so that one value found in two commits is always listed under the same one.
  const history = spelled.filter((h) => h.history).sort((a, b) => a.s.rule.localeCompare(b.s.rule));
  const kept = new Map<string, GitleaksSuppression>();
  [...tree, ...history].forEach((h, at) => {
    const { value } = h;
    // A history hit is held to its fullest value: a two-part credential's Raw is often only the public half, which stays
    // on the line when the private half is replaced.
    const compared = h.history ? value : h.raw;
    const counted = !!compared && (
      matched.some((g) => g.key === h.key && (holdsWhole(g.match, compared) || holdsWhole(g.secret, compared) || (!h.history && extendsRuleMatch(compared, g))))
      || (h.history && tree.some((t) => t.key === h.key && t.value === value))
      || (!!value && DATABASE_URL_RE.test(value) && spelled.some((t) => t.history === h.history && t.key === h.key && !!t.value?.startsWith(`${value}/`)))
    );
    if (counted) return;
    const identity = value ? `${h.key}\0${value}` : `${h.key}\0\0${at}`;
    if (!kept.has(identity)) kept.set(identity, h.s);
  });
  return [...gitleaks.map((g) => g.s), ...kept.values()];
}

// One row for both categories across every gitleaks pass, mirroring SEC-TH-00/SEC-GL-00: the point
// is that the number is never zero-by-omission. Returns undefined when nothing was suppressed.
export function gitleaksAllowlistDisclosure(suppressed: GitleaksSuppression[]): Finding | undefined {
  if (suppressed.length === 0) return undefined;
  const sample = suppressed.filter((s) => s.reason === "sample-path");
  const publicKeys = suppressed.filter((s) => s.reason === "public-key");
  const webhookPlaceholders = suppressed.filter((s) => s.reason === "placeholder-webhook");
  const loopback = suppressed.filter((s) => s.reason === "loopback-host");
  const shortSecret = suppressed.filter((s) => s.reason === "short-secret");
  // gitleaks reports File as an absolute path under the mkdtemp scan-scope copy. Every other
  // finding's path reaches the report target-relative (relativizeScanScope, #285) because the
  // path lives in `location`, which the CLI seams relativize — this row puts paths in `evidence`,
  // which they do not, so it relativizes here. Two defects if it doesn't (#1104): the committed
  // dry-run artifact can never match another machine's run, and a client-facing report discloses
  // the auditor's temp-dir layout (on macOS, the operator's user folder hash).
  const where = (rows: GitleaksSuppression[]): string =>
    [...new Set(rows.map((s) => `${s.shown ?? relativizeScanScope(s.file)}${s.line ? `:${s.line}` : ""} (${s.rule})`))].sort().join(", ");
  const parts = [
    sample.length > 0
      ? `${sample.length} credential-shaped match(es) in sample/template files were NOT graded — confirm they are placeholders, not real values committed to a template: ${where(sample)}.`
      : "",
    publicKeys.length > 0
      ? `${publicKeys.length} match(es) were recognized as public-by-design credentials (Stripe publishable key, or a Supabase JWT whose decoded role claim is "anon") and not graded: ${where(publicKeys)}.`
      : "",
    webhookPlaceholders.length > 0
      ? `${webhookPlaceholders.length} match(es) are Slack webhook URLs written as placeholders (every id all zeros, or a final part that repeats one character), like Slack's documentation example, and were not graded: ${where(webhookPlaceholders)}.`
      : "",
    loopback.length > 0
      ? `${loopback.length} connection credential(s) found and not tested name a local-only host (localhost or 127.0.0.1), which Harvey's connection-URI rules treat as local-development defaults, and were not graded: ${where(loopback)}.`
      : "",
    shortSecret.length > 0
      ? `${shortSecret.length} connection credential(s) found and not tested carry a password shorter than ${URI_MIN_SECRET_LENGTH} characters, which Harvey's connection-URI rules treat as a placeholder fragment, and were not graded: ${where(shortSecret)}.`
      : "",
  ].filter(Boolean);
  return {
    id: "SEC-GL-ALLOW-00",
    title: "Secret matches suppressed by allowlist (not graded)",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — suppressed by allowlist",
    // gitleaks ran and reported these matches; the allowlist's choice not to grade them is a limit of the method (GitLab#3042).
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: parts.join(" "),
    impact:
      "These matches were deliberately not graded. They are listed because a suppression that leaves no trace reads as a clean result: a real credential committed to a .template/.sample file is a known leak class, and only the sample-path category needs your confirmation.",
    fix: "Confirm each sample/template match is an obviously-fake placeholder. If any is a real value, rotate it and replace it with a placeholder plus a rotate-me instruction.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// `root` is the directory gitleaks scanned; without it the path is read through relativizeScanScope.
// `routeTrees` is the scan's framework evidence for the route trees the path alone does not decide
// (src/scan/route-tree-evidence.ts, GitLab #1993); without it those keep the non-shipping Low.
function reportedGitleaksResults(results: GitleaksResult[]): GitleaksResult[] {
  const demoKeyLocations = new Set(
    results.filter((r) => r.RuleID === "supabase-demo-key-marker").map((r) => `${r.File}:${r.StartLine ?? 0}`),
  );
  return results
    .filter((r) => !CORRELATION_MARKER_RULES.has(r.RuleID))
    .filter((r) => !demoKeyLocations.has(`${r.File}:${r.StartLine ?? 0}`))
    .filter((r) => gitleaksSuppression(r) === undefined)
    .sort((a, b) => gitleaksSortKey(a).localeCompare(gitleaksSortKey(b)));
}

/** The lines on which parseGitleaksFindings reports a connection-URI credential row (GitLab #2909). */
export function reportedUriCredentialLines(results: GitleaksResult[]): Set<string> {
  return new Set(reportedGitleaksResults(results).filter((r) => URI_CREDENTIAL_RULES.has(r.RuleID) && !r.Commit).map((r) => hitKey(r.File, r.StartLine)));
}

/**
 * GitLab#4003 (operator ruling 2026-12-29): one credential at one place is one lower-confidence signal. `rows` are
 * parseGitleaksFindings' rows for `results`. A review-tier row for a value a high-precision row lists at that place is
 * marked as repeating it. Otherwise the first review-tier row for a value at a place stays counted and fills `counted`,
 * and each later one is marked as repeating that row. A row with no value to compare stays counted.
 */
function countGitleaksValuesOnce(results: GitleaksResult[], rows: Finding[], counted: ListedCredentials): Finding[] {
  const found = reportedGitleaksResults(results).map((r, i) => {
    const value = r.Secret || r.Match;
    return { row: rows[i]!, value, key: value ? listedValueKey(r.File, r.StartLine, value) : undefined };
  });
  const graded = new Set(found.filter(({ row }) => row.precisionTier === "high").map(({ key }) => key));
  return found.map(({ row, value, key }) => {
    if (!value || key === undefined || row.precisionTier !== "review" || row.repeatsListedRow) return row;
    if (graded.has(key)) return { ...row, repeatsListedRow: true };
    const repeats = counted.has(key);
    addListed(counted, key, value);
    return repeats ? { ...row, repeatsCountedRow: true } : row;
  });
}

// `untested` (GitLab #2909): the lines a free-scan connect-to-host detector also matched, from untestedHitLines;
// a connection-URI row on one of them says the credential was found and not tested.
export function parseGitleaksFindings(results: GitleaksResult[], scope: string, root?: string, routeTrees?: RouteTreeFramework, untested?: ReadonlySet<string>, place: BundleFilePlace = (file) => file, tier: SecretVerificationTier = "free", listed?: Pick<ReadonlySet<string>, "has" | "size">): Finding[] {
  const testIdpFiles = new Set(results.filter((r) => r.RuleID === "harvey-test-idp-marker").map((r) => r.File));
  const lines = new Map<string, string[] | undefined>();
  const installTimePatch = root !== undefined ? installTimePatchResolver(root) : (): undefined => undefined;

  return reportedGitleaksResults(results)
    .map((r, i) => {
      const untestedHere = URI_CREDENTIAL_RULES.has(r.RuleID) && !r.Commit && untested?.has(hitKey(r.File, r.StartLine)) === true;
      const untestedNote = untestedHere ? ` Found, not tested: a TruffleHog connection-credential detector also matched this line, and ${tier === "none" ? NOT_AGREED_REASON : UNTESTED_REASON}, so whether the credential still works is unknown.` : "";
      const testIdpPrivateKey = r.RuleID === "private-key" && CI_WORKFLOW_PATH.test(r.File) && testIdpFiles.has(r.File);
      const generatedPrivateKeyFixture = generatedPrivateKeyFixtureProvenance(r);
      const unresolvedKeyTemplate = r.RuleID === "private-key" && !generatedPrivateKeyFixture && (r.Match ?? "").includes("${");
      const high = !unresolvedKeyTemplate && HIGH_PRECISION_GITLEAKS_RULES.has(r.RuleID) && !testIdpPrivateKey && !generatedPrivateKeyFixture;
      // #934: doc/example context only reclassifies a hit that would otherwise be a graded
      // Critical — review-tier matches are already out of the free grade and keep their tier.
      // GitLab#3153: the folder names that decide this are the ones below the audited folder (source) or below the build
      // (a bundle, as placed): never a folder above either, which is the operator's own choice of where it is stored.
      const docPath = root !== undefined ? relative(root, r.File) : place(r.File);
      const docExample = isDocExamplePath(docPath);
      const docContext = high && docExample;
      // #1715: a built bundle ships by definition, so only the source tree is classified.
      const relPath = root !== undefined ? relative(root, r.File) : relativizeScanScope(r.File);
      // Docs and examples stay under #934 at every tier (its review-tier rows keep their taxonomy).
      const patch = scope !== "bundle" ? installTimePatch(relPath) : undefined;
      const patchApplied = patch === "declared";
      // A patch that may be applied on install is not lowered; no sentence says that it is applied.
      const nonShipping = scope !== "bundle" && patch !== "unknown" && !generatedPrivateKeyFixture && !docExample && downgradesAsNonShipping(relPath, patchApplied, routeTrees);
      // GitLab #1871: the folder reads as test or tooling, but the file is served, run by CI, or
      // applied on install, so the row keeps its severity and says why.
      const keptReason = scope !== "bundle" && !generatedPrivateKeyFixture && !docExample && !nonShipping ? shippingDespitePath(relPath, patchApplied, routeTrees) : undefined;
      // GitLab #1993: a lowered row in a route tree says why the framework evidence did not raise it.
      const frameworkNote = nonShipping ? frameworkNotEstablished(relPath, patchApplied, routeTrees) : undefined;
      const marker = !generatedPrivateKeyFixture && !docContext && !nonShipping ? placeholderMarker(matchedLine(r, lines), r.Secret ?? r.Match) : undefined;
      const contextual = nonShipping || marker !== undefined;
      const was = high ? "Critical" : "High";
      const evidence = `gitleaks rule "${r.RuleID}" matched: ${gitleaksEvidenceMatch(r)}.${untestedNote}`;
      // GitLab#3470: the same value on the same line as a listed TruffleHog row, verified or untested. With no value to compare, the row stands alone.
      const value = r.Secret || r.Match;
      // With nothing listed no key is built, so an ordinary scan does not respell every match.
      const repeats = !!value && !!listed?.size && listed.has(listedValueKey(r.File, r.StartLine, value));
      const finding = mechanicalFinding({
        id: `SEC-GL-${scope}-${i + 1}`,
        title: `${r.Description ?? r.RuleID} (${r.RuleID})`,
        severity: generatedPrivateKeyFixture || docContext || contextual ? "Low" : high ? "Critical" : "High",
        category: "Secret exposure",
        taxonomy: docContext ? DOC_CONTEXT_CREDENTIAL_TAXONOMY : contextual ? NON_SHIPPING_CREDENTIAL_TAXONOMY : high ? "Committed credential" : "Possible committed credential",
        // GitLab #1866 fix round 3 (306-R2-2): a multi-line match (a private-key block) prints its whole span,
        // so the excerpt credential mask in source-excerpt.ts withholds every line gitleaks flagged.
        location: `[${scope}] ${place(r.File)}${r.StartLine ? `:${r.StartLine}${r.EndLine && r.EndLine > r.StartLine ? `-${r.EndLine}` : ""}` : ""}${r.Commit ? ` (commit ${r.Commit.slice(0, 12)})` : ""}`,
        evidence: generatedPrivateKeyFixture
          ? `${evidence} Down-ranked from Critical with source-bound provenance: ${generatedPrivateKeyFixture}. This is still reported for review; test paths alone never suppress a credential.`
          : testIdpPrivateKey
          ? `${evidence} Down-ranked from Critical: this file also carries a test/example SAML IdP marker (ENTITY_ID / *.example.com) in a CI workflow — treat as a test fixture, confirm before escalating.`
          : docContext
            ? `${evidence} Reclassified from Critical (GitLab #546): the file sits in documentation/example-deployment content (docs, contrib, an example/sample file, or a *.dev.yml compose), where a credential-format match is overwhelmingly a shipped placeholder/default, not an application secret.`
            : nonShipping
            ? `${evidence} Reclassified from ${was} (GitLab #1715): ${relPath === ".." || relPath.startsWith(".." + sep) || isAbsolute(relPath) ? "a file outside the audited folder" : relPath} is test, fixture, seed or dev-tooling code that does not ship in the deployed application, where a credential-format match is overwhelmingly a fixture value. It is reported in full so you can confirm that.${frameworkNote !== undefined ? ` ${frameworkNote}` : ""}${r.RuleID !== "private-key" ? "" : unresolvedKeyTemplate ? " The matched source contains template interpolation, but its exact generated-key provenance was not proved; confirm whether any committed credential contributes to the value." : " This is a committed private key: confirm it is a throwaway test key and rotate it if it was ever used."}`
            : marker !== undefined
            ? `${evidence} Reclassified from ${was} (GitLab #1715): the matched line marks the value as a placeholder to replace ("${marker}"), so it is a shipped default, not an application secret.`
            : unresolvedKeyTemplate
              ? `${evidence} The matched source contains template interpolation, but its exact generated-key provenance was not proved; retain exposure review and confirm whether any committed credential contributes to the value.${keptReason !== undefined ? ` ${keptReason}` : ""}`
              : keptReason !== undefined
                ? `${evidence} ${keptReason}`
                : evidence,
        impact: generatedPrivateKeyFixture
          ? "A private-key-shaped value generated at test runtime from an ephemeral keypair, not a committed deployable credential. Confirm the dataflow remains generated and nonproduction."
          : docContext
          ? "A default/placeholder-shaped credential in docs or an example deployment file. Not graded as a live secret — but a committed default does get deployed by whoever copies this file, so confirm it is a placeholder and that your own deployment rotated it."
          : contextual
          ? "A credential-shaped value in test or dev-tooling code, or one its own line marks as a placeholder. Not graded as a live secret. A real credential committed here is still readable by anyone with repository access, and a marked default is deployed by whoever does not replace it, so confirm which this is."
          : high
            ? (HIGH_PRECISION_IMPACT[r.RuleID] ?? DEFAULT_HIGH_IMPACT)
            : "Pattern match on a potential secret; confirm before treating as a live credential.",
        fix: generatedPrivateKeyFixture
          ? "No rotation is needed if the source-bound generation path is intact. Keep the fixture generated at runtime; if a static key replaces it, treat that new finding as a committed credential."
          : docContext || contextual
          ? "If this is a real credential, rotate it and remove it; if it is the intended placeholder, keep an obviously-fake value and a rotate-me instruction next to it."
          : "Rotate the credential if live, remove from source/history, and add to .gitignore.",
        precisionTier: high ? "high" : "review",
      });
      return repeats ? { ...finding, repeatsListedRow: true } : finding;
    });
}

// #950: mirrors the osv-scanner pattern (#512, src/scan/dependencies.ts) — a missing/crashing
// trufflehog binary must degrade to a disclosed coverage gap, never an uncaught ENOENT that
// hard-exits the whole quick-scan CLI. `failure` set ⇒ the caller substitutes the tool's
// unavailable-finding instead of treating an empty result as "zero secrets found".
//
// #1754 — the #1664 classification, applied to the shape where it costs the most. The previous
// catch accepted ANY non-empty stdout from a FAILED run as a complete report, on the stated premise
// that "trufflehog/gitleaks exit non-zero when findings exist". MEASURED 2026-07-31 (trufflehog
// 3.96.0) with the exact production argv below: that premise is FALSE for every call site here —
// `--fail` is the only flag that makes a completed run exit non-zero on findings, and none of these
// invocations passes it (a completed scan of 253 verified hits exited 0). What the premise licensed
// instead was accepting a CRASHED scan's prefix, and trufflehog streams NDJSON, so the prefix is
// individually valid line by line — a truncated secret report is byte-for-byte indistinguishable
// from a complete one with fewer secrets in it. Measured against a 152 MB tree (500 planted
// credentials verified against a local endpoint; a complete run yields 253-268 records):
//   SIGTERM mid-scan   status 255, error ETIMEDOUT   73,802 bytes, 116/116 records parsed clean
//   SIGKILL mid-scan   signal SIGKILL                160,166 bytes, 252/252 records parsed clean
//   maxBuffer overflow status 255, error ENOBUFS      20,299 bytes,  32/32 records parsed clean
// All three were accepted by the old code as complete secret reports. Classify by exit status
// first: any signal, any non-zero exit, or any spawn error is an incomplete run and degrades to the
// #950 SEC-TH-00 disclosure, and a parse failure on ACCEPTED output degrades the same way instead
// of throwing out of the mechanical scan.
// GitLab #2898: a child that never started has neither an exit status nor a signal, whatever the error code. A run whose
// runner ended without a report may have started it, so that one counts as started.
function truffleHogStarted(r: SuiteRun): boolean {
  return typeof r.status === "number" || Boolean(r.signal) || r.end.state === "not-stopped";
}

function classifyTruffleHogRun(r: SuiteRun): { results: TruffleHogResult[]; failure?: string } {
  if (r.errorCode === "ENOENT") return { results: [], failure: "trufflehog not found on PATH" };
  const late = r.errorCode === "ETIMEDOUT" ? "; it passed its deadline (a named pipe, socket or device where it or its git clone reads a file makes it wait for ever)" : "";
  const left = r.end.state === "not-stopped" ? `; processes it started may still be running (${r.end.reason})` : "";
  // The runner stops a run at its stream limit with a signal, so the limit is named ahead of the signal.
  if (r.errorCode === "ENOBUFS") return { results: [], failure: `trufflehog run did not complete (report exceeded the 64 MiB stdout cap${left})` };
  if (r.signal) return { results: [], failure: `trufflehog run did not complete (killed by signal ${r.signal}${late}${left})` };
  if (r.status !== 0) return { results: [], failure: `trufflehog run did not complete (exited with code ${r.status ?? "unknown"}${late}${left})` };
  if (r.errorCode !== undefined) return { results: [], failure: `trufflehog run did not complete (${r.errorCode}${left})` };
  const lines = r.stdout.split("\n").filter((line) => line.trim().length > 0);
  try {
    return { results: lines.map((line) => JSON.parse(line) as TruffleHogResult) };
  } catch {
    return { results: [], failure: "trufflehog exited 0 but its JSON stream did not parse" };
  }
}

const TRUFFLEHOG_SCRATCH = /^harvey-trufflehog-(\d+)-/;

// A reused pid counts as alive, so its folder is left. client-install.ts has a sweep like this one; importing it here
// would bring the client sandbox into the scan's import graph.
function removeOrphanedTruffleHogFolders(): void {
  try {
    for (const entry of readEntriesLstatSafe(tmpdir())) {
      const owner = TRUFFLEHOG_SCRATCH.exec(entry.name)?.[1];
      if (owner === undefined || !entry.isDirectory || entry.isSymbolicLink) continue;
      try {
        process.kill(Number(owner), 0);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ESRCH") rmSync(entry.path, { recursive: true, force: true });
      }
    }
  } catch (error) {
    console.error(`harvey: a temporary folder an earlier TruffleHog run left was not removed (${(error as NodeJS.ErrnoException).code ?? "error"})`);
  }
}

// GitLab #2422: the git pass clones the client's repository, and the clone's upload-pack runs inside it, so TruffleHog
// and every git it starts get a built environment with no HARVEY_* or engagement variable; the operator's proxy settings
// are kept for its verification requests.
// GitLab #4258: TruffleHog leads a process group of its own, so the git clone it starts ends with it, at the deadline
// too, and its temporary folder, where that clone goes, is one Harvey made and removes. Harvey killed together with the
// runner removes nothing, so a run first removes the folders of owners that are gone.
function runTruffleHogJson(args: string[]): { results: TruffleHogResult[]; failure?: string; started: boolean } {
  removeOrphanedTruffleHogFolders();
  const scratch = mkdtempSync(join(tmpdir(), `harvey-trufflehog-${process.pid}-`));
  const run = ownedRunSync("trufflehog", args, { cwd: process.cwd(), env: scannerChildEnv({ network: true, git: false, tmpdir: scratch }), suite: {}, timeoutMs: toolDeadlineMs(60 * 60), removeAfter: scratch });
  const classified = classifyTruffleHogRun(run);
  // A completed run keeps its results; only the operator's machine is affected.
  if (classified.failure === undefined && run.end.state === "not-stopped") console.error(`harvey: processes trufflehog started may still be running (${run.end.reason})`);
  return { ...classified, started: truffleHogStarted(run) };
}

// GitLab #2898 (operator ruling 2026-12-24): testing a found credential against a live service needs the client's
// agreement, so anything that does not say runs "none" and tests nothing. "free" and "paid" are the agreed runs, and
// GitLab #2909 (operator ruling 2026-12-13) still bounds them: only "paid" connects to a host named in the scanned code.
export type SecretVerificationTier = "none" | "free" | "paid";

interface TruffleHogPass {
  untested: boolean;
  args: string[];
}

/**
 * The TruffleHog argument vectors one source, history or bundle pass runs, in order. Paid is the argv every scan used
 * before GitLab #2909. Free names the detectors each run may use: the vendor-verified ones with --only-verified, and the
 * connect-to-host ones (src/scan/trufflehog-verification-policy.ts) with --no-verification, whose hits are reported as
 * found, not tested. A detector neither list names, such as one a newer TruffleHog adds, does not run in the free scan.
 */
export function truffleHogPasses(target: string, source: "filesystem" | "git", tier: SecretVerificationTier): TruffleHogPass[] {
  const operand = source === "git" ? `file://${target}` : target;
  if (tier === "none") return [{ untested: true, args: ["--no-update", source, "--no-verification", "--results=unverified", "--json", operand] }];
  if (tier === "paid") return [{ untested: false, args: ["--no-update", source, "--only-verified", "--json", operand] }];
  return [
    { untested: false, args: ["--no-update", source, "--only-verified", "--json", `--include-detectors=${vendorVerifiedDetectors().join(",")}`, operand] },
    { untested: true, args: ["--no-update", source, "--no-verification", "--results=unverified", "--json", `--include-detectors=${connectToHostDetectors().join(",")}`, operand] },
  ];
}

interface TruffleHogPassResults {
  verified: TruffleHogResult[];
  untested: TruffleHogResult[];
  failure?: string;
}

// A failed run stops the passes after it; results from a run that completed before it are kept, and the failure is
// still disclosed (SEC-TH-00), so a partial sweep never reads as a complete one.
// A match whose detector's test is not trusted on this machine moves to the found-not-tested rows (GitLab#3519).
function runTruffleHogPasses(target: string, source: "filesystem" | "git", tier: SecretVerificationTier, untrusted: readonly string[]): TruffleHogPassResults {
  const verified: TruffleHogResult[] = [];
  const untested: TruffleHogResult[] = [];
  for (const pass of truffleHogPasses(target, source, tier)) {
    const run = runTruffleHogJson(pass.args);
    const discarded = run.results.filter((r) => r.Verified && untrusted.includes(r.DetectorName ?? ""));
    const answered = run.results.filter((r) => !discarded.includes(r));
    if (!pass.untested && tier !== "none" && run.started) {
      recordEgress("credential-test", tier);
      if (run.failure) recordEgress("credential-unfinished", `${source}:${target}`);
      // One item per verified result, as the findings are counted: two keys on one line share detector, file and line.
      recordEgress("credential-confirmed", ...answered.filter((r) => r.Verified).map((_, at) => JSON.stringify([source, target, at])));
    }
    if (run.failure) return { verified, untested, failure: run.failure };
    if (pass.untested) untested.push(...run.results);
    else {
      verified.push(...answered);
      untested.push(...discarded.map((r) => ({ ...r, answerDiscarded: true as const })));
    }
  }
  return { verified, untested };
}

const CANARY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
// TruffleHog can leave a value it did not confirm out of its output when it contains a false-positive word, so one missing
// record says nothing: any value accepted condemns the test, and one clean refusal among them is enough to trust it.
const CANARY_VALUES_PER_DETECTOR = 3;

interface CredentialTestingCheck {
  /** Detectors whose test accepted a made-up credential. */
  accepted: string[];
  /**
   * Detectors where no made-up credential got an answer: the test errored (a rate limit, HTTP 429), or TruffleHog did not
   * report it back. The scan's own request, seconds later, may be answered, so their answers are discarded too.
   */
  incomplete: string[];
}

// GitLab#3519 (operator ruling 2026-12-25): a proxy between the scanning machine and a provider can attach its own
// credential to every request, and TruffleHog then calls any string live. So before a run tests what it found, it sends
// made-up credentials for each CANARY_CREDENTIALS detector through the same TruffleHog runner. The values come from the
// operating system's random source, live in a private temporary folder for this one child, and are never put in an argv,
// a finding or a log line. COST: one extra TruffleHog run per agreed scan, and CANARY_VALUES_PER_DETECTOR failed sign-ins per
// detector at its provider (a provider that accepts the value may be asked a follow-up question or two). Nothing is sent when credential
// testing is off.
function checkCredentialTesting(): CredentialTestingCheck {
  const detectors = Object.keys(CANARY_CREDENTIALS);
  const dir = mkdtempSync(join(tmpdir(), "harvey-credential-check-"));
  try {
    for (const detector of detectors) {
      const { prefix, length } = CANARY_CREDENTIALS[detector]!;
      for (let n = 1; n <= CANARY_VALUES_PER_DETECTOR; n++) {
        const value = prefix + Array.from({ length }, () => CANARY_ALPHABET[randomInt(CANARY_ALPHABET.length)]).join("");
        writeFileSync(join(dir, `${detector}-${n}.txt`), `${detector.toLowerCase()}_token = ${value}\n`, { mode: 0o600 });
      }
    }
    // Every result, not only verified ones: a made-up credential the tool never reported was not tested.
    const run = runTruffleHogJson(["--no-update", "filesystem", "--results=verified,unverified,unknown", "--json", `--include-detectors=${detectors.join(",")}`, dir]);
    return {
      accepted: detectors.filter((name) => run.results.some((r) => r.DetectorName === name && r.Verified)),
      incomplete: detectors.filter((name) => !run.results.some((r) => r.DetectorName === name && (r.Verified || !r.VerificationError))),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * `confirmed` names the detector of each match still reported as verified, `discarded` of each one moved to found, not
 * tested. Undefined on a machine whose test refused every made-up credential, and where an unfinished check cost no match.
 */
export function credentialTestingCheckFinding(check: CredentialTestingCheck, confirmed: readonly string[], discarded: readonly string[]): Finding | undefined {
  const accepted = check.accepted.join(" and ");
  const untrusted = [...check.accepted, ...check.incomplete.filter((name) => discarded.includes(name))];
  if (untrusted.length === 0) return undefined;
  const checked = Object.keys(CANARY_CREDENTIALS);
  // Names come from the reviewed list, never from what TruffleHog printed, as in every finding's text (GitLab #1959).
  const unchecked = TRUFFLEHOG_DETECTOR_LIST.detectorTypes.filter((name) => confirmed.includes(name) && !checked.includes(name));
  const refused = checked.filter((name) => !check.accepted.includes(name) && !check.incomplete.includes(name));
  return {
    id: "SEC-TH-CANARY-00",
    title: `Credential testing could not be trusted on the scanning machine for ${untrusted.join(" and ")}`,
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — coverage not assessed",
    // Emitted only when the test of found credentials gave no answer that can be relied on for a named detector.
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: [
      `Before testing credentials found in your code, this run sent ${CANARY_VALUES_PER_DETECTOR} made-up credentials for each of ${checked.join(" and ")} through the same test, up to ${CANARY_VALUES_PER_DETECTOR} extra sign-in attempts per service; none of it came from your code.`,
      ...(accepted ? [`The scanning machine reported a made-up ${accepted} credential as working. That happens when the network between the machine and the service adds its own sign-in to every request, so any string would pass and the answer for ${accepted} says nothing about yours.`] : []),
      ...(check.incomplete.length ? [`The check did not finish for ${check.incomplete.join(" and ")} (the service may have limited or not answered the request), so whether that test can be trusted here is not known.`] : []),
      discarded.length === 0 ? "No match in your code depended on it." : `${discarded.length} ${discarded.length === 1 ? "match" : "matches"} called working by a test that could not be trusted ${discarded.length === 1 ? "is" : "are"} reported as found, not tested, instead of verified.`,
      ...(refused.length ? [`For ${refused.join(" and ")}, a made-up credential was refused, as expected.`] : []),
      `Tests for every other service were not checked this way${unchecked.length ? `, including the ones behind the verified ${unchecked.join(", ")} matches in this report` : ""}.`,
    ].join(" "),
    impact: "Which of the affected credentials still work is not known. Treat each one as live until you have rotated it: a disclosed coverage gap, not a finding that they are safe.",
    fix: "Re-run the scan with credential testing on a machine that reaches these services directly, without a proxy that signs requests in.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// trufflehog's git pass clones the target as a repo, so it only works when the scan target is a
// git repo ROOT. A subdirectory of a repo (e.g. targets/calibration inside this repo) has no
// clonable .git and would error — there's simply no separate history to scan, so skip it.
export function isGitRepoRoot(dir: string): boolean {
  return gitRepoRootStatus(dir).state === "root";
}

// GitLab #2421: TruffleHog's clone starts upload-pack inside the client's repository, which reads its configuration. On a
// git whose upload-pack lazy-fetches (no CVE-2024-32465 fix), a partial clone's missing object is fetched through the
// client's own remote, and a client `protocol.ext.allow` or `protocol.file.allow` with `remote.origin.uploadpack` runs
// the program it names. MEASURED 2026-12-01 with git 2.30.2 built from source: both planted programs ran three times
// each through `trufflehog git file://`. The pass is then not started; a missing git leaves the decision to TruffleHog.
function historyLazyFetchRefusal(repoDir: string): string | undefined {
  try {
    return lazyFetchRefusal(repoDir);
  } catch (error) {
    if ((error as { code?: unknown }).code === "ENOENT") return undefined;
    // The launcher's refusal to clone (408-S1-1) names no path, and TruffleHog's clone is not started either.
    if (error instanceof Error && error.message.startsWith("client-git: ")) return error.message;
    throw error;
  }
}

// Same disclosure contract as DEP-OSV-00/SEC-TH-GH-00: a visible not-assessed row, never a silent
// skip. Covers all three TruffleHog passes (source/git-history/bundle) — if the binary itself is
// missing, none of them can run, so one disclosure names the tool rather than three near-duplicate
// per-pass rows.
export function truffleHogUnavailableFinding(reason: string): Finding {
  return {
    id: "SEC-TH-00",
    title: "Secret scan (TruffleHog) did not run",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — coverage not assessed",
    // Emitted only when a TruffleHog pass failed to run (GitLab#3042).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `TruffleHog failed to run: ${reason}`,
    impact: "Verified-secret coverage for this engagement (source tree, git history, and built bundle) is incomplete — a disclosed coverage gap, not a finding of zero secrets.",
    fix: "Install TruffleHog on the scanning machine (see this file's header) and re-run the scan.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// #1078 — the scope of the secret sweep, stated to the client. Neither the report nor the tooling
// said it before, so the section read as an exhaustive credential sweep when it is a VERIFIED-
// credential sweep plus a working-tree pattern pass. Unconditional: an unstated limitation is the
// #345 clean-bill-of-health trap, and this one is always true.
//
// MEASURED 2026-07-26 (trufflehog 3.96.0, gitleaks 8.30.1) on a throwaway repo with a fake GitHub
// PAT added in one commit and removed in the next: `trufflehog git --no-verification
// --results=unverified` recovers it; `trufflehog git --only-verified` — Harvey's production flags —
// recovers nothing, and `gitleaks detect --no-git` never walks history at all.
// GitLab #2909: the free scan's sweep is narrower in what it tests and wider in what it reports, and says both.
export function secretScanScopeFinding(tier: SecretVerificationTier): Finding {
  if (tier === "none") return untestedScopeFinding();
  const testing = freeScanCredentialTesting();
  return {
    id: "SEC-SCOPE-00",
    title: tier === "paid"
      ? "Secret-scan scope: verified credentials only, and history is not pattern-scanned"
      : "Secret-scan scope: vendor-verified credentials, connection credentials found but not tested, and history is not pattern-scanned",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — scope of assessment",
    // What --only-verified and a working-tree gitleaks pass do not see: a limit of passes that ran (GitLab#3042).
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: tier === "paid"
      ? "TruffleHog runs with --only-verified on all three passes (source tree, git history, built bundle): a credential it detects but cannot verify against the live provider is not reported. gitleaks runs alongside with --no-git, so its pattern pass covers the WORKING TREE only and never walks git history."
      : `TruffleHog runs on all three passes (source tree, git history, built bundle) in two runs. Credentials it tests against the service that issued them run with --only-verified: one it detects but cannot verify is not reported. Credentials whose test would connect to a host named in your code (${testing.reportedFoundNotTested.map((group) => group.label).join("; ")}) run with --no-verification, because ${UNTESTED_REASON}: each one found is reported as "found, not tested", except one on a local-only host (localhost or 127.0.0.1), with a password under 6 characters, or in a sample/template file, which is counted in SEC-GL-ALLOW-00 instead, as the gitleaks connection-URI rules treat it. Between them the two runs cover every detector TruffleHog ${testing.trufflehogVersion} runs by default; a detector a newer TruffleHog release adds runs only once it is reviewed. gitleaks runs alongside with --no-git, so its pattern pass covers the WORKING TREE only and never walks git history.`,
    impact:
      "A credential that exists only in git history AND cannot be verified — already rotated or expired, an internal/custom provider TruffleHog has no verifier for, or any provider unreachable from the scanning host — falls between the two tools and is not covered. Working-tree secrets are covered by both tools; this gap is specific to history.",
    fix: "To close it for this engagement, run `trufflehog git --results=unverified --json file://<repo>` against the client repository from a host with outbound network access and triage the unverified hits by hand.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// GitLab #2898: the scope row of a run without the client's agreement to credential testing.
function untestedScopeFinding(): Finding {
  return {
    id: "SEC-SCOPE-00",
    title: "Secret-scan scope: credentials are found but not tested, and history is not pattern-scanned",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — scope of assessment",
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Credential testing was not switched on for this run (it needs your agreement), so TruffleHog ran with --no-verification on all three passes (source tree, git history, built bundle): no credential it found was sent to any service. Each one is reported as "found, not tested" (one whose pattern alone does not prove a credential is listed and not graded), except one on a local-only host (localhost or 127.0.0.1), with a password under 6 characters, a publishable key or anonymous-role token, a Slack webhook URL written as a placeholder, or in a sample/template file, which is counted in SEC-GL-ALLOW-00 instead. A match is not proof that the value is a real or working credential. gitleaks runs alongside with --no-git, so its pattern pass covers the WORKING TREE only and never walks git history.`,
    impact: "Which of the found credentials still work is not known. A credential that exists only in git history is covered only where TruffleHog has a detector for it.",
    fix: "To have found credentials tested against the services they belong to, agree to credential testing and re-run the scan with `--verify-credentials`.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

export function deterministicSecretCandidateScopeFinding(identity: string): Finding {
  return {
    id: "SEC-CI-CANDIDATE-00",
    title: "Corpus regression secret lane uses deterministic candidates, not live provider verification",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Corpus CI — deterministic secret-candidate provenance",
    // Emitted only when live provider verification was not run, so the verified-credential step did not run (GitLab#3042).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `This corpus-regression run pattern-scanned the pinned working tree with gitleaks under candidate identity ${identity}. It deliberately did not call TruffleHog's live providers; the daily corpus lane performs that current-state verification separately.`,
    impact: "This row describes corpus-CI architecture, not a client audit limitation. It must never be presented as current provider verification or reused by an engagement scan.",
    fix: "No client action. Consult the daily live corpus run for provider-state drift; client audits continue to run live verification.",
    value: 1,
    ease: 5,
    safety: 5,
  };
}

// Same contract, for gitleaks (source + bundle passes).
export function gitleaksUnavailableFinding(reason: string): Finding {
  return {
    id: "SEC-GL-00",
    title: "Secret scan (gitleaks) did not run",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — coverage not assessed",
    // Emitted only when gitleaks failed to run (GitLab#3042).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `gitleaks failed to run: ${reason}`,
    impact: "Pattern-match secret coverage for this engagement (source tree and built bundle) is incomplete — a disclosed coverage gap, not a finding of zero secrets.",
    fix: "Install gitleaks on the scanning machine (see this file's header) and re-run the scan.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// #528: previously the isGitRepoRoot guard (added for #55) just returned [] with no disclosure,
// so a cold engagement delivered as an archive/subdirectory had the git-history secret tier
// silently unassessed — an unstated limitation that reads as a clean bill of health. Same
// disclosure contract as DEP-OSV-00/M4-99/M5-00: a visible not-assessed row, never a silent skip.
export function gitHistorySecretsUnavailableFinding(reason: string, fix = "Deliver the engagement as a full git checkout (not an archive/subdirectory export) and re-run the scan, or run `trufflehog git` directly against the client's repository."): Finding {
  return {
    id: "SEC-TH-GH-00",
    title: "Git-history secret scan (TruffleHog) did not run",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — coverage not assessed",
    // Emitted only for a repository git refused to read, or a git that would lazy-fetch: a step that did not run on the history it was given (GitLab#3042). A target with no history is gitHistoryNotSuppliedFinding (GitLab#3216).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `TruffleHog git-history pass did not run: ${reason}`,
    impact: "Git-history secret coverage for this engagement is incomplete for this pass — a disclosed coverage gap, not a finding of zero secrets committed to history.",
    fix,
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// GitLab#3216 (operator ruling 2026-12-20): a target that is not a git repository root (an archive export, or a folder inside a
// repository) was given no history to scan, which is an input the run was never given, so the row reads not assessed in this run
// and M1 stays assessed on it. Git refusing to read a repository that is there, or a git that would lazy-fetch, are steps that
// did not run on an input the run was given, and keep gitHistorySecretsUnavailableFinding's class.
export function gitHistoryNotSuppliedFinding(): Finding {
  return {
    id: "SEC-TH-GH-00",
    title: "Git-history secret scan not assessed in this run: no git history was supplied",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Committed credential — coverage not assessed",
    coverageClass: "optional-scope",
    location: "(repo-wide)",
    status: "Open",
    evidence: "The target directory is not a git repository root (an archive export, or a folder inside a repository), so no git history was supplied and the TruffleHog git-history pass was not started. The git-history tier is not assessed in this run, and M1's other secret passes ran as reported.",
    impact: "A secret that was committed and later removed from the files stays in history, and this run does not cover it: a disclosed coverage gap, not a finding of zero secrets committed to history.",
    fix: "To scan git history, run the audit on a full git checkout (the folder that holds `.git`, not an archive export or a subdirectory), which adds the commits' earlier versions of every file to what is checked, or run `trufflehog git` directly against the client's repository.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

/**
 * The row for a history pass that is not started because of what git answered about the target (GitLab#3216): a repository git refused
 * to read is a step that did not run (#1663), a target that is not a repository root was given no history (not assessed in this run),
 * and a repository root has no row here. Undefined when the pass may start.
 */
export function gitHistoryRootDisclosure(historyRoot: GitHistoryInput | undefined, scopeGitRefusal: string | undefined, historyDir: string): Finding | undefined {
  if (scopeGitRefusal !== undefined || historyRoot?.state === "refused") {
    // Git refused to answer (dubious ownership, a corrupt .git), which is not "not a repository":
    // the scope fell back to the working tree and the history pass could not run (#1663).
    const refusal = scopeGitRefusal ?? (historyRoot?.state === "refused" ? gitRefusalSummary(historyRoot.reason, historyDir) : "");
    return gitHistorySecretsUnavailableFinding(`git refused to read the repository (${refusal})${scopeGitRefusal !== undefined ? "; the scan scope fell back from tracked files to the working tree, so untracked files may be included, and" : ", so"} git history was not scanned`);
  }
  // History that is in the tree and was not scanned (a damaged .git, a nested repository, a search that could not finish) is not an input the run was never given.
  if (historyRoot?.state === "unusable") return gitHistorySecretsUnavailableFinding(`${historyRoot.reason}`, "Deliver the engagement as a full git checkout that git reads (run `git status` in it), or run `trufflehog git` directly against the client's repository.");
  return historyRoot?.state === "absent" ? gitHistoryNotSuppliedFinding() : undefined;
}

// #588 — the built bundle is where a client-inlined secret (Vite VITE_*, CRA REACT_APP_*, Next
// NEXT_PUBLIC_*) actually lands: the source has the reference, the BUILD OUTPUT has the value baked
// in. Auto-detect the build output generically when the caller passes no explicit --bundle:
// `.next/static` (Next) or `dist/` (Vite/rollup). The build output is normally gitignored, so this
// resolves against the real target dir (not the tracked-only scan copy). If neither exists, DISCLOSE
// that the bundle pass did not run rather than skipping silently — a "no bundle scanned" that reads
// as "no bundle secrets" is the #345 clean-bill-of-health trap.
const BUNDLE_CANDIDATES = [join(".next", "static"), "dist"];

// GitLab#3145: a build folder the operator supplies from outside the audited tree has no place in the audited source, and its
// absolute path names the operator's machine (usually the account). Its findings are located by the path below that folder,
// behind this fixed label, in every document. A folder inside the audited tree keeps its ordinary repository-relative path.
const SUPPLIED_BUILD_LABEL = "(supplied build)";

/** How a scanner's absolute file path is written into a finding location. */
type BundleFilePlace = (file: string) => string;

function suppliedBuildPlace(root: string): BundleFilePlace {
  return (file) => {
    const below = relative(root, file);
    const outside = below === ".." || below.startsWith(`..${sep}`) || isAbsolute(below);
    // A path the scanner reports from somewhere else is named by its file name alone: its folders are the operator's.
    return `${SUPPLIED_BUILD_LABEL}/${outside ? basename(file) : below.split(sep).join("/")}`;
  };
}

// GitLab#3119 (operator ruling 2026-12-18): "no build output was supplied or found" is a different fact from "a build was
// supplied or found and the scan failed". The first reads not assessed in this run (the tier was not requested, M1 stays
// assessed); the second is a step that did not run (M1 reads partial). Only a measured absence (ENOENT) is the first: a
// path that is there but is a link, is no folder, or fails to stat or list is the second. The locations looked at are
// the two main always looked at; a wider search is GitLab#3136.
type BuildProbe = { kind: "absent" } | { kind: "dir" } | { kind: "problem"; why: string };

const errorCode = (error: unknown): string => (error as NodeJS.ErrnoException)?.code ?? "unknown error";
const LOCATIONS_CHECKED = ".next/static, dist";

// A path is never echoed from the caller's arguments: the row names a found build by the location it was looked for at (a
// constant) and a supplied one as "the supplied path", so a client document carries no machine path and no OS message.
// `below` is the audited folder the candidate lies under, or undefined for a path the operator supplied: every component
// from that folder down must be a real folder (a link anywhere, even back inside the tree, is not followed), and the
// resolved path must lie inside the folder's own resolved path, which keeps a client tree from pointing a scanner at files outside it.
function probeBuild(path: string, label = "the supplied path", below?: string): BuildProbe {
  const behindLink = `${label} is or lies behind a symbolic link, which is not followed, so it was not scanned`;
  try {
    if (below !== undefined) {
      let current = below;
      for (const part of relative(below, path).split(sep)) {
        current = join(current, part);
        const step = lstatSync(current);
        if (step.isSymbolicLink()) return { kind: "problem", why: behindLink };
      }
      const root = realpathSync.native(below);
      if (!(realpathSync.native(path) + sep).startsWith(root + sep)) return { kind: "problem", why: behindLink };
    }
    const stat = lstatSync(path);
    if (stat.isSymbolicLink()) return { kind: "problem", why: behindLink };
    if (!stat.isDirectory()) return { kind: "problem", why: `${label} exists but is not a directory` };
    readEntriesSafe(path);
    return { kind: "dir" };
  } catch (error) {
    return (error as NodeJS.ErrnoException)?.code === "ENOENT" ? { kind: "absent" } : { kind: "problem", why: `${label} cannot be examined (${errorCode(error)})` };
  }
}

// The build the audited folder holds, as main looks for it: the first location that exists. A supplied path is the
// operator's own choice, so it may lie anywhere; it is held to the same final-folder link rule and is never weaker than main.
//
// A supplied path is read twice and the two readings must name one folder (GitLab#3145, 173-R1-1, 173-S1-2). The operating
// system's reading is the real path of the string as typed, which follows a link before it applies a `..` after it; main
// handed that string to the scanners, so it is the folder the operator named. The by-spelling reading is `resolve`, which
// takes out trailing separators and every `.` and `..` as text; the link and not-a-folder rules judge that folder's own final
// component. If the by-spelling folder is absent, is not the folder the system names, or its final component is a link, the
// path is refused as a link that is not followed, and nothing is scanned: a `..` after a link is never read as text, so a
// folder the operator did not name is never scanned. A link above the folder with no `..` after it is read by both
// readings as one folder and is scanned, as on main. The scanners receive the real path of that folder.
// `bundleLabel` is set only for a folder outside the audited tree; a folder inside it is handed over as a path below the
// audited folder, which the phase makes repository-relative like a found build.
export function resolveBundleScan(dir: string, explicit?: string): { bundleDir?: string; bundleLabel?: string; disclosure?: Finding } {
  const unreadable = (why: string) => bundleScanUnavailableFinding(why, "supplied-unreadable");
  const root = resolve(dir);
  if (explicit) {
    const behindLink = unreadable("the --bundle path was supplied but the supplied path is or lies behind a symbolic link, which is not followed, so it was not scanned");
    const named = resolve(explicit);
    const probe = probeBuild(named);
    let real: string | undefined;
    let realError: unknown;
    try {
      real = realpathSync.native(explicit);
    } catch (error) {
      realError = error;
    }
    const refuse = (): { disclosure: Finding } => ({ disclosure: probe.kind === "absent" ? unreadable("the --bundle path you supplied does not exist") : probe.kind === "problem" ? unreadable(`the --bundle path was supplied but ${probe.why}`) : behindLink });
    if (real === undefined) {
      // The system names no folder here (the path is missing or unreadable), so a by-spelling folder that exists differs from it.
      if ((realError as NodeJS.ErrnoException)?.code !== "ENOENT") return { disclosure: unreadable(`the --bundle path was supplied but the supplied path cannot be examined (${errorCode(realError)})`) };
      return refuse();
    }
    if (probe.kind !== "dir") return probe.kind === "absent" ? { disclosure: behindLink } : refuse();
    let spelled: string;
    let below: string;
    try {
      spelled = realpathSync.native(named);
      below = relative(realpathSync.native(root), real);
    } catch (error) {
      return { disclosure: unreadable(`the --bundle path was supplied but the supplied path cannot be examined (${errorCode(error)})`) };
    }
    if (spelled !== real) return { disclosure: behindLink };
    const inside = below !== ".." && !below.startsWith(`..${sep}`) && !isAbsolute(below);
    return inside ? { bundleDir: join(root, below) } : { bundleDir: real, bundleLabel: SUPPLIED_BUILD_LABEL };
  }
  // As on main, the first location that yields a build is the one scanned. A problem at an EARLIER location is reported beside
  // it, in its own wording (the build WAS scanned, the passed-over location was not); one at a LATER location is not reached,
  // so a build that is scanned never draws a "did not run" row.
  const problems: string[] = [];
  for (const rel of BUNDLE_CANDIDATES) {
    const candidate = join(root, rel);
    const probe = probeBuild(candidate, rel.split(sep).join("/"), root);
    if (probe.kind === "dir") return { bundleDir: candidate, ...(problems.length > 0 ? { disclosure: bundleScanUnavailableFinding(`the default location ${problems.join("; ")}`, "partly-scanned", rel.split(sep).join("/")) } : {}) };
    if (probe.kind === "problem") problems.push(probe.why);
  }
  if (problems.length > 0) return { disclosure: unreadable(`a path exists at a default build location and was not scanned: ${problems.join("; ")}`) };
  return { disclosure: bundleScanUnavailableFinding(`none was supplied, and none was found at the two default locations checked (${LOCATIONS_CHECKED}); a build in another location is not looked for: supply it with the bundle option`, "none-supplied") };
}

// Same disclosure contract as SEC-TH-GH-00/DEP-OSV-00: a visible not-assessed row, never a silent
// skip. Info severity — a coverage gap, not a finding of zero bundle secrets.
// The deterministic variant, for the committed-artifact path (dry-run.ts). Distinct wording from the
// auto-detect miss on purpose: "we did not look" is a different statement from "we looked and there
// was no build", and the artifact should say which one it means. The dry-run supplies no build output at all, so its
// class is the same as a run that was given none.
export function bundleScanSkippedFinding(): Finding {
  return bundleScanUnavailableFinding(
    "the bundle pass is pinned off in this run so the committed artifact stays deterministic: local build state must not change it, so no build output was looked for and none was supplied",
    "none-supplied",
  );
}

function bundleScanUnavailableFinding(reason: string, situation: "none-supplied" | "supplied-unreadable" | "partly-scanned", scanned?: string): Finding {
  const none = situation === "none-supplied";
  if (situation === "partly-scanned") {
    // A build at a later default location WAS scanned; an earlier default location could not be, so its secrets are not covered.
    return {
      id: "SEC-BUNDLE-00",
      title: `Built-bundle secret scan covered ${scanned} only: another default build location could not be scanned`,
      severity: "Info",
      confidence: "N/A",
      category: "Secret exposure",
      taxonomy: "Client-inlined secret — coverage not assessed",
      location: "(bundle)",
      status: "Open",
      coverageClass: "core-not-run",
      evidence: `The build at ${scanned} was scanned. ${reason.charAt(0).toUpperCase()}${reason.slice(1)}, so that location was passed over and not scanned.`,
      impact: "Client-inlined secrets (VITE_*/NEXT_PUBLIC_*/REACT_APP_* baked into the shipped JS) in the location that was passed over are not covered — a disclosed coverage gap, not a finding of zero secrets there, and M1 reads partial on this account.",
      fix: "Make the other default build location a readable folder that holds the built assets (not a link, and readable), or remove it if it is stale, and re-run the scan; or pass the build you want scanned with `--bundle <dir>` to `quick-scan` or `scan`.",
      value: 1,
      ease: 3,
      safety: 5,
    };
  }
  return {
    id: "SEC-BUNDLE-00",
    title: none ? "Built-bundle secret scan not assessed in this run: no build output was supplied" : "Built-bundle secret scan did not run: the build output supplied could not be read",
    severity: "Info",
    confidence: "N/A",
    category: "Secret exposure",
    taxonomy: "Client-inlined secret — coverage not assessed",
    location: "(bundle)",
    status: "Open",
    // GitLab#3119: the class follows what was measured. No build output supplied or found is a tier that was not requested
    // (optional scope); a build that was supplied or found and could not be scanned is a step of M1's secret scan that did not run.
    coverageClass: none ? "optional-scope" : "core-not-run",
    evidence: none
      ? `Built-bundle secret pass did not run: ${reason}. The built-bundle tier was not requested: it is not assessed in this run, and M1's other secret passes ran as reported.`
      : `Built-bundle secret pass did not run: ${reason}. A build output was supplied or found, so this is a step that did not run, not a tier that was left out.`,
    impact: none
      ? "Client-inlined secrets (VITE_*/NEXT_PUBLIC_*/REACT_APP_* baked into the shipped JS) are not covered by this run — a disclosed coverage gap, not a finding of zero secrets in the bundle."
      : "Client-inlined secrets (VITE_*/NEXT_PUBLIC_*/REACT_APP_* baked into the shipped JS) are not covered, although a build was supplied — a disclosed coverage gap, not a finding of zero secrets in the bundle, and M1 reads partial on this account.",
    fix: none
      ? "To scan the built bundle, build the app in the audited folder before the run (`next build` -> .next/static, or `vite build` -> dist/), or pass the built assets with `--bundle <dir>` to `quick-scan` or `scan`."
      : "Make the supplied build output a readable folder that holds the built assets (`next build` -> .next/static, or `vite build` -> dist/), or pass a different one with `--bundle <dir>`, and re-run the scan.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// gitleaks writes its report to a file (no stdout JSON mode), so scan into a scratch dir
// and read the report back. #950: a missing/crashing gitleaks binary degrades to a disclosed
// coverage gap (failure set) rather than an uncaught ENOENT, mirroring runTruffleHogJson above.
//
// #1754 asked whether gitleaks shares trufflehog's partial-output hazard. MEASURED 2026-07-31
// (gitleaks 8.30.1, this exact argv, a 152 MB tree whose full scan takes ~28s): a run SIGKILLed at
// 5s leaves NO report file at all — gitleaks writes the report once, at the end — so the truncated-
// prefix shape trufflehog has is not reachable here, and the absent file already lands in the catch
// below as a disclosed failure. Its own silent-clean shape is different and NOT reachable from this
// module: pointed at a path that does not exist, gitleaks exits 0 and writes a valid empty `[]`
// report. Both call sites below pass a directory this process created or one `resolveBundleScan`
// put through existsSync, so that population is zero today; a caller that ever passes a path it has
// not checked needs an existence check here rather than trusting the empty report.
function runGitleaks(dir: string): { results: GitleaksResult[]; failure?: string } {
  const scratch = mkdtempSync(join(tmpdir(), "harvey-gitleaks-"));
  const reportPath = join(scratch, "report.json");
  try {
    execFileSync(
      "gitleaks",
      [
        "detect", "--no-git", "-s", dir,
        "--config", GITLEAKS_CONFIG,
        "--max-decode-depth", "2",
        "--report-format", "json",
        "--report-path", reportPath,
        "--exit-code", "0",
      ],
      { encoding: "utf8", maxBuffer: 1024 * 1024 * 64, timeout: toolDeadlineMs(60 * 60), killSignal: "SIGKILL" },
    );
    const data = JSON.parse(readFileSync(reportPath, "utf8")) as GitleaksResult[] | null;
    return { results: data ?? [] };
  } catch (err) {
    // execFileSync's message is the command line, which names the folder scanned (a supplied build folder among them) and
    // Harvey's own scratch and configuration paths, so the row is built from the exit facts and never from the message.
    const e = err as { code?: string; status?: number | null; signal?: string | null };
    const why = e.code === "ETIMEDOUT" ? "it passed its deadline, so Harvey stopped it" : e.signal ? `killed by signal ${e.signal}` : typeof e.status === "number" ? `exited with code ${e.status}` : (e.code ?? "no readable report");
    return { results: [], failure: e.code === "ENOENT" ? "gitleaks not found on PATH" : `gitleaks run did not complete (${why})` };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// Runs all three secret-scan passes (source tree, git history, built .next/static bundle if
// present) and merges the results. bundleDir is optional — pass it only when a production
// build exists (`.next/static` after `next build`).
//
// sourceDir and historyDir are usually the same directory, but mechanical.ts passes a scoped,
// tracked-files-only copy as sourceDir (issue #101) — that copy has no `.git`, so the
// git-history pass needs the real, clonable original directory instead (historyDir).
export function scanSecrets(
  sourceDir: string,
  historyDir: string,
  bundleDir?: string,
  options: { providerVerification?: "live" | "deterministic-candidates"; candidateIdentity?: string; scopeGitRefusal?: string; routeTrees?: RouteTreeFramework; verificationTier?: SecretVerificationTier; bundleLabel?: string; placeInAuditedFolder?: boolean; listedCredentials?: ListedCredentials; countedCredentials?: ListedCredentials } = {},
): Finding[] {
  const findings: Finding[] = [];
  const liveProviderVerification = (options.providerVerification ?? "live") === "live";
  const tier: SecretVerificationTier = options.verificationTier === "paid" || options.verificationTier === "free" ? options.verificationTier : "none";
  if (!liveProviderVerification && !options.candidateIdentity) throw new Error("deterministic secret-candidate mode requires an exact candidate identity");
  // #950: once a pass reports the binary itself is unavailable, every later pass with the same
  // tool would fail identically — skip the redundant invocation and emit ONE disclosure for the
  // tool below, instead of one near-duplicate row per pass.
  let truffleHogFailure: string | undefined;
  let gitleaksFailure: string | undefined;
  // #1078: allowlist drops are pooled across passes so the report carries ONE counted row rather
  // than one per pass — and, critically, so the count exists at all.
  const suppressed: { s: GitleaksSuppression; result: GitleaksResult }[] = [];
  const collectSuppressions = (results: GitleaksResult[], place?: BundleFilePlace): void => {
    for (const r of results) {
      const s = gitleaksSuppression(r);
      if (s) suppressed.push({ s: place ? { ...s, shown: place(s.file) } : s, result: r });
    }
  };
  // A found-not-tested hit of a shape main does not grade is counted with the gitleaks drops, once per match
  // (ungradedOnce). The history pass names a file from the repository root and the other passes under the folder scanned,
  // and gitleaks may run after the hit is held back, so the two are merged once every pass has run.
  const held: HeldHit[] = [];
  const matchKey = (s: GitleaksSuppression, fromHistory: boolean): string => `${s.reason}\0${fromHistory ? s.file : relative(sourceDir, s.file)}:${s.line ?? 0}`;
  const holdBackUntested = (results: TruffleHogResult[], place?: BundleFilePlace): TruffleHogResult[] => results.filter((r) => {
    // A match a test called live keeps its own row whatever its shape, as it had before the answer was discarded.
    if (r.answerDiscarded) return true;
    const found = untestedSuppression(r, tier);
    if (found === undefined) return true;
    const git = r.SourceMetadata?.Data?.Git;
    const s = git
      ? { ...found, rule: `${found.rule}, git history${git.commit ? ` commit ${git.commit.slice(0, 12)}` : ""}` }
      : place ? { ...found, shown: place(found.file) } : found;
    held.push({ s, key: matchKey(s, git !== undefined), raw: r.Raw, value: r.RawV2 || r.Raw, history: git !== undefined });
    return false;
  });

  const credentialTesting = liveProviderVerification && tier !== "none" ? checkCredentialTesting() : { accepted: [], incomplete: [] };
  const confirmedBy: string[] = [];
  const discardedBy: string[] = [];
  const testAndTally = (target: string, source: "filesystem" | "git"): TruffleHogPassResults => {
    const run = runTruffleHogPasses(target, source, tier, [...credentialTesting.accepted, ...credentialTesting.incomplete]);
    confirmedBy.push(...run.verified.filter((r) => r.Verified).map((r) => r.DetectorName ?? "unknown detector"));
    discardedBy.push(...run.untested.filter((r) => r.answerDiscarded).map((r) => r.DetectorName ?? "unknown detector"));
    return run;
  };

  const listedSource: ListedCredentials = new Map();
  // Found-not-tested source hits wait for the source gitleaks pass, which reports a connection-URI line once.
  let untestedSource: TruffleHogResult[] = [];
  const sourcePlace = options.placeInAuditedFolder ? auditedFolderPlace(auditedFolderSpellings(historyDir, sourceDir)) : undefined;
  if (liveProviderVerification) {
    const fsScan = testAndTally(sourceDir, "filesystem");
    if (fsScan.failure) truffleHogFailure = fsScan.failure;
    findings.push(...parseTruffleHogFindings(fsScan.verified, "source", options.routeTrees, sourcePlace, listedSource));
    untestedSource = fsScan.untested;
  }

  // Reason deliberately omits historyDir itself: on a real engagement the path is just the
  // target root (no signal beyond what location "(repo-wide)" already says), and on the
  // deterministic dry-run harness (src/cli/dry-run.ts) historyDir is a freshly minted scratch
  // path — embedding it would make the committed findings.json non-reproducible across runs.
  const historyRoot = liveProviderVerification ? gitHistoryInput(historyDir) : undefined;
  const rootRow = gitHistoryRootDisclosure(historyRoot, options.scopeGitRefusal, historyDir);
  if (rootRow) {
    findings.push(rootRow);
  } else if (liveProviderVerification && !truffleHogFailure) {
    const lazyFetch = historyLazyFetchRefusal(historyDir);
    // Running `trufflehog git` by hand on the same git would run the client's program, so the row says what to change.
    if (lazyFetch) findings.push(gitHistorySecretsUnavailableFinding(`${lazyFetch}; TruffleHog's clone was not started, so git history was not scanned`, "Re-run the scan on a machine whose git carries the CVE-2024-32465 fix (2.39.4, 2.40.2, 2.41.1, 2.42.2, 2.43.4, 2.44.1, 2.45.1 or later), or deliver a full clone rather than a partial one."));
    else {
      const ghScan = testAndTally(historyDir, "git");
      if (ghScan.failure) truffleHogFailure = ghScan.failure;
      findings.push(...parseTruffleHogFindings(ghScan.verified, "git-history"));
      findings.push(...parseUntestedTruffleHogFindings(holdBackUntested(ghScan.untested), "git-history", undefined, undefined, undefined, tier));
    }
  }

  const glScan = runGitleaks(sourceDir);
  const untestedSourceRows = parseUntestedTruffleHogFindings(holdBackUntested(untestedSource, sourcePlace), "source", glScan.failure ? undefined : reportedUriCredentialLines(glScan.results), options.routeTrees, sourcePlace, tier, listedSource);
  if (glScan.failure) gitleaksFailure = glScan.failure;
  else {
    collectSuppressions(glScan.results, sourcePlace);
    const parsed = parseGitleaksFindings(glScan.results, "source", sourceDir, options.routeTrees, untestedHitLines(untestedSource), sourcePlace, tier, listedSource);
    const gitleaksRows = options.countedCredentials ? countGitleaksValuesOnce(glScan.results, parsed, options.countedCredentials) : parsed;
    findings.push(...gitleaksRows);
    // GitLab#3921: a high-precision gitleaks row is listed too, and a row repeating a listed value may spell it as the file
    // does. One row per reported result, in this order.
    reportedGitleaksResults(glScan.results).forEach((r, i) => {
      const value = r.Secret || r.Match;
      const row = gitleaksRows[i];
      if (value && (row?.precisionTier === "high" || row?.repeatsListedRow)) addListed(options.listedCredentials, listedValueKey(r.File, r.StartLine, value), value);
    });
  }
  findings.push(...untestedSourceRows);
  for (const [key, values] of listedSource) for (const value of values) addListed(options.listedCredentials, key, value);

  if (bundleDir) {
    // A supplied folder outside the audited tree is named by its label, and a build inside it by its relative path, in every finding and suppression row; the failure rows
    // below carry exit facts only, never the folder (runGitleaks, classifyTruffleHogRun).
    const place = options.bundleLabel === undefined ? sourcePlace : suppliedBuildPlace(bundleDir);
    let untestedBundle: TruffleHogResult[] = [];
    const listedBundle: ListedCredentials = new Map();
    if (liveProviderVerification && !truffleHogFailure) {
      const bundleTh = testAndTally(bundleDir, "filesystem");
      if (bundleTh.failure) truffleHogFailure = bundleTh.failure;
      findings.push(...parseTruffleHogFindings(bundleTh.verified, "bundle", undefined, place, listedBundle));
      untestedBundle = bundleTh.untested;
    }
    let bundleGitleaks: GitleaksResult[] | undefined;
    if (!gitleaksFailure) {
      const bundleGl = runGitleaks(bundleDir);
      if (bundleGl.failure) gitleaksFailure = bundleGl.failure;
      else bundleGitleaks = bundleGl.results;
    }
    const untestedBundleRows = parseUntestedTruffleHogFindings(holdBackUntested(untestedBundle, place), "bundle", bundleGitleaks && reportedUriCredentialLines(bundleGitleaks), undefined, place, tier, listedBundle);
    if (bundleGitleaks) {
      collectSuppressions(bundleGitleaks, place);
      const parsed = parseGitleaksFindings(bundleGitleaks, "bundle", undefined, undefined, untestedHitLines(untestedBundle), place, tier, listedBundle);
      findings.push(...(options.countedCredentials ? countGitleaksValuesOnce(bundleGitleaks, parsed, options.countedCredentials) : parsed));
    }
    findings.push(...untestedBundleRows);
  }

  const allowlistRow = gitleaksAllowlistDisclosure(ungradedOnce(suppressed.map((g) => ({ ...g, key: matchKey(g.s, false) })), held));
  if (allowlistRow) findings.push(allowlistRow);
  findings.push(liveProviderVerification
    ? secretScanScopeFinding(tier)
    : deterministicSecretCandidateScopeFinding(options.candidateIdentity!));

  const testingRow = credentialTestingCheckFinding(credentialTesting, confirmedBy, discardedBy);
  if (testingRow) findings.push(testingRow);
  if (truffleHogFailure) findings.push(truffleHogUnavailableFinding(truffleHogFailure));
  if (gitleaksFailure) findings.push(gitleaksUnavailableFinding(gitleaksFailure));

  return findings;
}
