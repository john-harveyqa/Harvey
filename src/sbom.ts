// CycloneDX 1.5 SBOM export (#887) — the procurement artifact. Not a detection capability: an SBOM
// finds nothing. It exists because enterprise and public-sector buyers require one contractually
// and it is a line on every vendor security questionnaire. Hand-rolled: CycloneDX is plain JSON.
//
// ── Where the component list comes from ──────────────────────────────────────────────────────────
// The issue that asked for this assumed Harvey already parses lockfiles. It does not — measured
// 2026-07-23: `checkLockfilePresence` only checks that a lockfile EXISTS, and osv-scanner (an
// external binary) does the parsing, reporting back only the packages that have vulnerabilities
// (7 of 393 on targets/calibration). So the parsing is here, dependency-free, per format.
//
// ── Completeness is the whole risk with an SBOM ──────────────────────────────────────────────────
// An SBOM's failure mode is identical to the coverage ledger's: a partial one presented as whole is
// worse than none, because the buyer's tooling will treat the missing components as absent rather
// than unlisted. So completeness is stated in the document, three ways:
//   • `compositions[].aggregate` — CycloneDX's own field for exactly this ("complete" only when a
//     lockfile was fully parsed; "incomplete" for a manifest-only fallback; "unknown" otherwise).
//   • `metadata.properties` — a plain-text "harvey:completeness" note naming the source and, when
//     the tree is not resolved, saying so in a sentence a human reads.
//   • buildSbom returns `warning`, so the CLI prints it and the operator sees it at generation time.
// A lockfile Harvey cannot parse never yields a silently-thinner BOM: it degrades to the manifest's
// direct dependencies and says that is what happened. #1079 closed the remaining hole: completeness
// used to be `components.length > 0`, so a parser recovering 1 of 900 entries still said "complete".
// Each parser now COUNTS the entries it could not resolve and completeness is derived from that.
//
// ── What the BOM carries per component ───────────────────────────────────────────────────────────
// name, version, purl, dev scope, plus (#1079) CycloneDX `licenses[]` and `hashes[]` — the two
// fields an enterprise buyer's checklist actually looks for. Both come from the lockfile Harvey
// already parses (MEASURED 2026-07-27 on targets/calibration/package-lock.json: 396 resolved
// components, 390 with `license`, 395 with `integrity` — the single entry carrying neither is
// #1231's deliberately name-only `crossenv` IOC plant), so they cost nothing and require no network.

import { existsSync, lstatSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, posix } from "node:path";
import { isMap, isScalar, LineCounter, parse as parseYaml, parseAllDocuments, stringify as stringifyYaml } from "yaml";
import parseSpdxExpression from "spdx-expression-parse";
import { pnpmAliasesPastBounds, resolvePnpmLockfileMerges } from "./client-workspace-yaml.js";
import { errorCause, renderClientText, reportFrame } from "./client-path-text.js";
import { DIRECTORY_ENTRY_LIMIT, findEntriesNamed, readBytesInside, readEntriesLstatSafe, readEntriesSafe, readFileInside, RefusedTargetFileError, statSafe } from "./fs-walk.js";
import { stripTrailingComment } from "./line-rest.js";
import { hideDottedPasswdAfter, hideDottedPasswdUntilStable, redactSecrets } from "./secret-redact.js";
import { collectWorkspaceManifests, type SearchGaps } from "./workspaces.js";

const SPEC_VERSION = "1.5";

type SbomCompleteness = "complete" | "incomplete" | "unknown";

interface SbomComponent {
  name: string;
  version: string;
  dev?: boolean;
  // #1079: both sit in the lockfile Harvey already parses, and both are on the checklist an
  // enterprise buyer runs against a delivered SBOM. `license` is npm's SPDX string (id or
  // expression); `integrity` is the Subresource-Integrity string (`sha512-<base64>`) that lets a
  // consumer verify the artifact they have is the one this BOM describes.
  license?: string;
  integrity?: string;
  // #1351: npm's package-lock.json v2/v3 records this per RESOLVED package, transitive ones
  // included — carried through so checkDependencyInstallScripts can flag the tree, not just this
  // project's own manifests. pnpm-lock.yaml and yarn.lock do not carry an equivalent per-package
  // flag Harvey can parse (MEASURED 2026-07-30: this repo's own pnpm-lock.yaml has zero
  // `hasInstallScript`/`requiresBuild` occurrences despite esbuild, which ships a real postinstall,
  // resolving twice), so it stays undefined for those formats.
  hasInstallScript?: boolean;
}

// The parser's public component identity is the package that npm resolved, while package-lock
// records where npm installed it separately. License scope needs both facts: a manifest can
// declare `alias: npm:actual@version`, and that declaration applies only when that alias path
// actually resolved. Parser metadata retains this provenance; buildSbom emits the components.
interface DependencyInstallation {
  path: string;
  // Unresolved entries and links occupy a path and stop resolution before farther ancestors.
  // Resolved published packages carry their identity here.
  name?: string;
  version?: string;
  /** Repo-relative workspace directory proven by a package-lock `link` entry. */
  localPath?: string;
}

interface LicenseOrigin {
  component: SbomComponent;
  path?: string;
  // An npm path fallback does not prove the package's published name when an alias
  // declaration reaches that installation. Yarn selectors likewise need resolution.
  explicitName: boolean;
  aliasSpecifier?: string;
}

interface UnresolvedLockAlias {
  name: string;
  declared: string;
  path: string;
}

// GitLab #2672: a copy the lockfile records without a version a consumer can place against an advisory
// range. Each parser reports the ones it met, so the curated checks and the not-assessed row that names
// what they left out are decided from one reading of the lockfile (a second reader disagreed with the
// first on a link that has a target entry and on a pnpm source entry that records a version).
interface UncomparableCopy {
  name: string;
  /** The git, file or URL source or specifier as the lockfile wrote it, which can carry a credential; undefined when none is recorded. */
  source?: string;
  why: string;
}

// Yarn Berry gives a workspace, link, portal or file-protocol package this fixed number; it names no release.
const BERRY_LOCAL_VERSION = "0.0.0-use.local";

/** A version a consumer can place against an advisory range. A source string in the version slot reads as 0.0.0 and is not one. */
export function isComparableVersion(version: string): boolean {
  return /^v?\d/.test(version) && version !== BERRY_LOCAL_VERSION;
}

const COMMIT_ISH = /^(?:commit=)?(?:[0-9a-f]{7,40}|[0-9a-f]{12}…)$/i;
const SEMVER_RANGE = /^semver:[\w.^~<>=*| -]{1,64}$/;
// GitLab#2773, #2789: a fragment prints through the one rule of maskFragment (a long commit as a short prefix, a token-shaped value hidden); the strip keeps only a commit or a `semver:` range, and hides a range the shared redactor reads a credential in (GitLab#3606).
const safeFragment = (fragment: string): string => {
  if (SEMVER_RANGE.test(fragment) && redactSecrets(fragment) !== fragment) return `#semver:${TOKEN_MASK}`;
  return COMMIT_ISH.test(fragment) || SEMVER_RANGE.test(fragment) ? maskFragment(`#${fragment}`) : "";
};
const MAX_SOURCE_CHARS = 160;
const ABSOLUTE_PATH = /^(?:[\\/]|~|[A-Za-z]:)/;

/**
 * GitLab #2708 and #2709 (operator ruling 2026-12-08): the last path segment and every host label of a printed source
 * are masked when they look like a token. One rule decides, per WHOLE part, never per run inside it: a part is masked
 * whole (its known archive extension stays, so `<token>.tgz` prints `redacted.tgz`) or printed whole. Main's
 * redaction (redactSecrets) still runs over the printed text afterwards and sees every part this rule leaves, so the
 * rule only ever hides more than main did.
 *
 * READABLE (printed as they are), each only when the part has 20 or more characters (a shorter part is not judged at all):
 *  - a host label written in lower case whose hyphen-separated words are letters (24 at most) with up to 12 trailing
 *    numerals, or numerals only (`contosobuildartifacts01`, `my-domain-123456789012`), at most 63 characters;
 *  - a last segment that is name-shaped: its stem (the part before a known archive extension, read after one percent-decoding)
 *    is one camel-case word of letters with up to four trailing numerals (one case up to 40 characters; mixed case up to 31
 *    characters with at most four lower-to-upper changes and 35 per cent capitals), or several words, versions and 7 to 64
 *    character hex commits split by `-`, `_`, `.`, `+`, `~`, `@` or `/`, where only the first may be camel case and a word is
 *    lower case letters (24 at most), letters with at most four numerals (16 at most), eight letters and numerals,
 *    Capitalised, ALL CAPS, or a version; at most 128 characters (N: a package or repository name stays far below it and an
 *    asset named `<name>-<sha256>.zip` fits, so a longer name is hidden on the fail-safe side);
 *  - a last segment of 13 to 64 hex characters, or an archive name whose stem is 13 or more hex characters,
 *    that follows a commit or archive route or a version folder (a commit or content hash the client needs) prints as its
 *    first 12 characters and an ellipsis (GitLab#2773, operator ruling 2026-12-10); a lone hex stem of 7 to 31 characters
 *    and `<name>-<hex commit>.tar.gz` style names are name-shaped. A version folder is a version: dotted numerals
 *    (`1.2.3`, `2024.10`, with an optional pre-release) or `v` and numerals, not any digits.
 * HIDDEN: every other part of 20 or more characters, whatever characters it holds (`-`, `_`, `~`, `+`, `=` and
 * percent-encoded forms are token characters), a UUID, a key written as groups (three or more hex groups of 4 or more with a
 * numeral, or four or more groups of 4 or more capitals and numerals), and the cases past a threshold: a single run of 32 or
 * more mixed-case characters, a camel-case name with a numeral inside it, a word over 24 letters in a host label. Left to
 * GitLab#2773 (ruled): a lower-case word of 20 to 40 letters. Not caught: underscore groups of lower-case letters and numerals,
 * and a hash written inside a name (`<name>-<sha256>.zip`).
 *
 * A fragment (maskFragment) follows the same rule: a hex value of 13 or more characters, with or without `commit=`, prints as
 * its first 12 characters and an ellipsis; any other value that is 20 or more characters and not name-shaped is hidden whole
 * (a `semver:`, `path:` or key label stays, and a range is judged piece by piece); a tag, a branch or a semver range prints as written.
 * A URL written as a fragment is a source of its own and goes through this rule again.
 * MEASURED 2026-12-10 (src/url-token-mask.test.ts and the executor's generator): random url-safe tokens of 32, 40 and 43
 * characters as a last segment and as a host label, none printed whole or in part by any helper; 0 of 382 public sources and
 * of 1105 source URLs of this repository hidden.
 */
export const TOKEN_MASK = "redacted";
const ARCHIVE_EXTENSION = /(?:\.tar\.gz|\.tar\.bz2|\.tar\.xz|\.tgz|\.tar|\.zip|\.whl|\.jar|\.gem|\.nupkg|\.crate|\.git)$/i;
const MAX_NAME_CHARS = 128;
const HEX_PREFIX_CHARS = 12;
const SHORT_HEX = /^[0-9a-f]{12}…$/i;
const shortHex = (hex: string): string => `${hex.slice(0, HEX_PREFIX_CHARS)}…`;
// A version folder: dotted numerals, or `v` and numerals. A pre-release or build tail is no part of it (main hid a hash after one, and still does).
const VERSION_FOLDER = /^(?:v?\d{1,6}(?:\.\d{1,6}){1,3}|v\d{1,6})$/;
const COMMIT_ROUTES: ReadonlySet<string> = new Set(["tar.gz", "zip", "tarball", "zipball", "archive", "get", "commit", "commits"]);
// The routes and version folders main's rule read (the ellipsis stood in for a dropped route; any all-digit folder was a version).
const MAIN_ROUTES: ReadonlySet<string> = new Set([...COMMIT_ROUTES, "…", "%e2%80%a6"]);
const MAIN_VERSION_FOLDER = /^v?\d+(?:\.\d+)*$/;
// A word of a name: lower case letters up to 24 characters, or letters and at most four digits up to 16, or up to 8 letters and digits; Capitalised and ALL CAPS likewise shorter; a version number.
const NAME_WORDS: readonly RegExp[] = [/^[a-z]{1,24}$/, /^[a-z][a-z0-9]{0,15}$/, /^[a-z0-9]{1,8}$/, /^[A-Z][a-z]{1,23}$/, /^[A-Z][a-z0-9]{1,8}$/, /^[A-Z0-9]{2,12}$/, /^v?\d{1,12}$/];
const isNameWord = (token: string): boolean => NAME_WORDS.some((word) => word.test(token)) && (token.match(/\d/g)?.length ?? 0) <= (/^v?\d+$/.test(token) ? 12 : /^[a-z0-9]{1,8}$/.test(token) ? 8 : 4);

function percentDecoded(part: string): string {
  try { return decodeURIComponent(part); } catch { return part; }
}

// A key written as groups split by `-` or `_`: three or more groups of 4 or more hex digits with a numeral among them (a digest in parts), or four or more groups of 4 or more capitals and numerals (a licence key).
function groupedKey(stem: string): boolean {
  const groups = stem.split(/[-_]/);
  return (groups.length >= 3 && groups.every((group) => /^[0-9a-f]{4,}$/i.test(group)) && /\d/.test(stem)) || (groups.length >= 4 && groups.every((group) => /^[A-Z0-9]{4,}$/.test(group)));
}

function nameShaped(stem: string, archive: boolean): boolean {
  const tokens = stem.split(/[-_.+~@/]/).filter((token) => token !== "");
  if (tokens.length === 0) return true;
  if (!/^[A-Za-z0-9._+~@/-]+$/.test(stem) || groupedKey(stem)) return false;
  // A lone hex stem of an archive is a hash only below 32 digits; a stem of 20 or more digits is never a name.
  if (tokens.length === 1) return (archive && /^[0-9a-f]{7,31}$/i.test(tokens[0]!) && !/^\d{20,}$/.test(tokens[0]!)) || camelName(tokens[0]!);
  // Only the first word of a name with several may be in camel case; the others are words, versions or commits.
  return tokens.every((token, index) => /^[0-9a-f]{7,64}$/i.test(token) || isNameWord(token) || (index === 0 && camelName(token)));
}

// A fragment is a branch or tag name, and a branch name is written as `topic/camelCaseWords` (GitLab#2789). The part before the first slash is judged as main judges a name. A part after a slash is a name of its own: a word of it may be in camel case only when it is built of words (humps of a capital and a lower case run of three or more letters, or a short word such as Of), which a random token is not. Never used for a path segment or a host label, whose rule stays as it was.
const HUMPED = /^(?:[a-z]{2,}|[A-Z][a-z]{1,})(?:(?:[A-Z][a-z]{2,}|(?:Of|To|In|On|As|Or|By|At|Is|It)(?![a-z])){1,4})[A-Z]?\d{0,4}$/;
// GitLab#2843: a word of a branch name after a slash that is built of components a random token almost never is made of. Each
// component is a hump (a capital and a lower case run of three or more letters, or a short word such as Of), an acronym from a fixed list
// (OAuth, JSON, SSO, QL in GraphQL), a fixed token (iOS, IPv6, a11y, v2) or a number of up
// to three digits. The first component is a lower case run of two or more letters or a hump. At most eight components, 48 characters
// and four digits; every run is bounded, so the rule stays linear.
const HUMP = String.raw`(?:[A-Z][a-z]{2,23}|(?:Of|To|In|On|As|Or|By|At|Is|It)(?![a-z]))`;
const FIXED_WORD = String.raw`(?:iOS|IPv[46]|a11y|i18n|l10n|2FA|[vV]\d{1,2})`;
const ACRONYM = String.raw`(?:JSON|HTTPS?|API|SSO|OAuth|CICD|CI|CD|UI|UX|URL|SQL|XML|HTML|CSS|JWT|SDK|CLI|MFA|TLS|SSL|DNS|AWS|GCP|OS|ID|IO|PR|DB|JS|TS|QA|QL|UTF8)(?![a-z])`;
const COMPONENT = String.raw`(?:${HUMP}|${ACRONYM}|${FIXED_WORD}|\d{1,3})`;
const COMPOSED_WORD = new RegExp(String.raw`^(?:[a-z]{2,24}|[A-Z][a-z]{2,23}|${FIXED_WORD})${COMPONENT}{1,7}$`);
function composedWord(token: string): boolean {
  // A capital after the first letter: a lower case word and a number alone is no hump (it is how a short hex group reads).
  return token.length <= 48 && (token.match(/\d/g)?.length ?? 0) <= 4 && /[A-Z]/.test(token.slice(1)) && COMPOSED_WORD.test(token);
}

// GitLab#2843: a composed word is accepted only when every word of the stem is provably ordinary; anything else in the stem leaves main's answer for the whole fragment (main did not take the composed word for a name). Ordinary is a word of letters only (lower case, or a capital and lower case; never one made only of the letters a to f, which is how a hex value reads), a plain number of up to three digits (one in the stem), a version token such as v2, or a word that is itself built of humps.
function ordinaryStem(stem: string): boolean {
  let numbers = 0;
  return stem.split(/[-_.+~@/]/).filter((token) => token !== "").every((token) => {
    if (/^\d{1,3}$/.test(token)) return ++numbers <= 1;
    if (/^[vV]\d{1,3}$/.test(token)) return true;
    if (/^(?:[a-z]{1,24}|[A-Z][a-z]{1,23})$/.test(token)) return !/^[a-f]+$/i.test(token);
    return (camelName(token) && HUMPED.test(token)) || composedWord(token);
  });
}

function nameShapedByPart(stem: string, archive: boolean): boolean {
  if (!/^[A-Za-z0-9._+~@/-]+$/.test(stem) || groupedKey(stem)) return false;
  // A stem of one word, whatever its slashes, is left to the whole-name rule.
  if (stem.split(/[-_.+~@/]/).filter((token) => token !== "").length < 2) return false;
  let ordinary: boolean | undefined;
  return stem.split("/").every((part, index) => {
    if (part === "") return true;
    if (index === 0) return nameShaped(part, archive);
    const tokens = part.split(/[-_.+~@]/).filter((token) => token !== "");
    const humped = (token: string): boolean => (camelName(token) && HUMPED.test(token)) || (composedWord(token) && (ordinary ??= ordinaryStem(stem)));
    // Each word is judged, never the part with its separators: a separator at either end of a part is no part of the word.
    return tokens.every((token) => /^[0-9a-f]{7,64}$/i.test(token) || isNameWord(token) || humped(token));
  });
}

// A name written in camel case: letters and at most four trailing digits, one case up to 40 characters, mixed case up to 31 with at most four lower-to-upper changes and at most 35 per cent capitals.
function camelName(word: string): boolean {
  if (!/^[A-Za-z]+\d{0,4}$/.test(word)) return false;
  const letters = word.replace(/\d/g, "");
  if (letters === letters.toLowerCase() || letters === letters.toUpperCase()) return word.length <= 40;
  return word.length <= 31 && (letters.match(/[a-z](?=[A-Z])/g)?.length ?? 0) <= 4 && (letters.match(/[A-Z]/g)?.length ?? 0) * 100 <= letters.length * 35;
}

type SegmentVerdict = "print" | "mask" | "short";

// GitLab#2844: a value the shared redactor takes for a vendor key (an AWS access-key id, a fixed-prefix token) is never printed, whatever its shape as a name.
// GitLab#2844: a match counts only where a key may start, the redactor's own start rule: at the start of the part or after a character that is no letter or digit. A key after a hyphen, underscore, dot or slash is hidden; one glued onto a letter or digit prints, as on main. Several of the redactor's older patterns have no left boundary and would otherwise take the end of `task`, `disk` or `inbox-app` for the start of a key.
function vendorKeyStarts(part: string): boolean {
  let text = part;
  // Each pass moves past a match that began inside a word; a part that holds more of them than this is hidden.
  for (let pass = 0; pass < 8; pass++) {
    const redacted = redactSecrets(text);
    if (redacted === text) return false;
    let at = 0;
    while (text[at] === redacted[at]) at++;
    if (at === 0 || !/[A-Za-z0-9]/.test(text[at - 1]!)) return true;
    text = `${"a".repeat(at + 1)}${text.slice(at + 1)}`;
  }
  return true;
}

// GitLab#2933: a middle path segment is asked of the shared redactor WHOLE, as it was written and after each percent-decoding, before anything
// splits it: the redactor knows an assignment (a credential word, `=`, a value), a Bearer word and a colon form only by the word in front of the
// value, and a check that splits on `=` and on whitespace judges the word and the value apart. Fail safe: a change at the start of the segment or
// after a character that is no letter or digit hides it. A change that begins inside a word (a key glued onto a letter or digit) hides it unless
// the redacted span, read to its end, is made only of ordinary words (`disk-configurationmanager` is a name, `xAKIA...` is not).
const MAX_WHOLE_SEGMENT_CHARS = 4096;
function credentialStarts(text: string): boolean {
  let current = text;
  // Each pass moves past a match that began inside an ordinary word; a segment that holds more of them than this is hidden.
  for (let pass = 0; pass < 8; pass++) {
    const redacted = redactSecrets(current);
    if (redacted === current) return false;
    let at = 0;
    while (current[at] === redacted[at]) at++;
    if (at === 0 || !/[A-Za-z0-9]/.test(current[at - 1]!)) return true;
    let end = current.length;
    let redactedEnd = redacted.length;
    while (end > at + 1 && redactedEnd > at && current[end - 1] === redacted[redactedEnd - 1]) { end--; redactedEnd--; }
    if (!ordinarySpan(current.slice(at, end))) return true;
    current = `${"a".repeat(at + 1)}${current.slice(at + 1)}`;
  }
  return true;
}

// The span of a glued match is ordinary when every word of it is a name word of the rule the last segment uses (isNameWord), with no long hex run or mixed-case run (those are no name word) and few digits in all.
const MAX_SPAN_DIGITS = 8;
function ordinarySpan(span: string): boolean {
  return (span.match(/\d/g)?.length ?? 0) <= MAX_SPAN_DIGITS && span.split(/[-_.+~@/]/).filter((token) => token !== "").every(isNameWord);
}

// Percent-decoding that never gives up: each run of valid escapes is decoded on its own, and an escape that is malformed (or a byte that is no text) stays as written.
function lenientDecoded(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try { return decodeURIComponent(run); } catch { return run.replace(/%([0-7][0-9A-Fa-f])/g, (_all, hex: string) => String.fromCharCode(Number.parseInt(hex, 16))); }
  });
}

const MAX_DECODE_ROUNDS = 5;
// The text as written and after each decoding, until it stops changing. `settled` is false when the bound is reached with the text still changing: a caller hides then, as the text is still unread.
function decodedForms(text: string): { forms: string[]; settled: boolean } {
  const forms = [text];
  for (let round = 0; round < MAX_DECODE_ROUNDS; round++) {
    const next = lenientDecoded(forms[forms.length - 1]!);
    if (next === forms[forms.length - 1]) return { forms, settled: true };
    forms.push(next);
  }
  return { forms, settled: lenientDecoded(forms[forms.length - 1]!) === forms[forms.length - 1] };
}

function credentialInSegment(segment: string): boolean {
  if (segment.length > MAX_WHOLE_SEGMENT_CHARS) return true;
  const { forms, settled } = decodedForms(segment);
  return !settled || forms.some(credentialStarts);
}

// A marker an earlier strip wrote (`?[redacted]`) is no credential, so it is read in the redactor's own spelling.
function textHoldsCredential(text: string, holds: (form: string) => boolean = credentialStarts): boolean {
  const { forms, settled } = decodedForms(text.replace(/\[redacted\]/gi, "[REDACTED]"));
  return !settled || forms.some(holds);
}

// The redactor rewrites whatever follows the `?` or `#` of an http address, a branch or a commit too, so such an address is read under a scheme that rule skips.
const credentialInAddress = (text: string): boolean => credentialStarts(text.replace(/https?:\/\//gi, "ssh://"));

// User info after exactly two slashes, where every caller's URL parse drops it or refuses the source. After three it can be a `file:` path, which prints.
const DROPPED_USER_INFO = /^((?:[a-z][a-z0-9+.\t\r\n-]*:[\t\r\n]*)?[/\\][\t\r\n]*[/\\])[^/?#\\]*@/i;

/**
 * GitLab#2971: whether a source written with a tab or line break inside it holds a credential. A URL parser deletes those characters, which glues a
 * credential word to its value, so no check of the parsed text reads the two as an assignment. The source is judged as written, and with the
 * characters taken out (one can also split the word itself), without the parts whose text is never printed: the user info, the query, a keyed
 * fragment and the marker a print leaves for one. A keyed `semver:` fragment is judged, because the lockfile strip prints it (GitLab#3606). A plain
 * fragment is judged together with the text before it, since the character can stand at the hash mark. A source without such a character loses nothing
 * to the parser and is not judged here.
 */
export function brokenSourceHoldsCredential(source: string): boolean {
  const written = source.trim();
  if (!/[\t\r\n]/.test(written)) return false;
  const body = written.replace(DROPPED_USER_INFO, "$1").replace(/\?[^#]*/g, "");
  const hash = body.indexOf("#");
  const fragment = hash === -1 ? "" : body.slice(hash + 1).replace(/[\t\r\n]/g, "");
  const dropped = fragment === "[redacted]" || (/[=&]/.test(fragment) && !fragment.startsWith("semver:"));
  const printable = dropped ? body.slice(0, hash) : body;
  return textHoldsCredential(printable, credentialInAddress) || textHoldsCredential(printable.replace(/[\t\r\n]/g, ""), credentialInAddress);
}

// The redactor's shortest fixed-prefix match is 15 characters (a five-character prefix and ten more: the chat bot and app tokens), read from its patterns in src/secret-redact.ts, so a shorter part is no key.
const MIN_KEY_CHARS = 15;

// Judged per part between separators. Where main judges the part itself (a last segment, a fragment, a host label) a part over MAX_NAME_CHARS is hidden whole already, so only 16 to MAX_NAME_CHARS characters are looked at, and the cost does not grow with a nested fragment. A middle segment of a path is never judged by main, so there (`anyLength`) a long part is looked at too, and a part of more than 4096 characters is hidden whole.
function vendorKeyShaped(text: string, anyLength = false): boolean {
  return text.split(/[/#?&=|\s]/).some((part) => {
    if (part.length < MIN_KEY_CHARS) return false;
    if (part.length <= MAX_NAME_CHARS) return vendorKeyStarts(part);
    return anyLength && (part.length > 4096 || vendorKeyStarts(part));
  });
}

// Main's rule (GitLab#2708, #2709), kept whole: is the part hidden? `local` is a path on the client's own disk (`file:`, `link:`): an archive named by its commit there is a vendored copy, not a credential.
function mainSegmentTokenLike(part: string, previous: string, local = false, fragment = false): boolean {
  const text = percentDecoded(part);
  if (text.length < 20) return false;
  const route = percentDecoded(previous).toLowerCase();
  const hashContext = MAIN_ROUTES.has(route) || MAIN_VERSION_FOLDER.test(route);
  if (/^[0-9a-f]{40,64}$/i.test(text)) return !hashContext;
  const extension = ARCHIVE_EXTENSION.exec(text)?.[0] ?? "";
  const stem = text.slice(0, text.length - extension.length);
  if (/^[0-9a-f]{32,64}$/i.test(stem) || /^\d{20,}$/.test(stem)) return !((hashContext || local) && extension !== "" && extension.toLowerCase() !== ".git");
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(stem)) return true;
  const archiveName = extension !== "" && extension.toLowerCase() !== ".git";
  return !(text.length <= MAX_NAME_CHARS && (nameShaped(stem, archiveName) || (fragment && nameShapedByPart(stem, archiveName))));
}

/**
 * GitLab#2773: main's decision comes first and is never loosened. A part main hides stays hidden. A part main prints whole
 * prints as its first 12 characters when it is hex of 13 to 64 characters (or an archive named by such a hex) that follows a
 * commit route or a version folder; a hex of 32 or more characters that follows neither (main printed it after a folder of
 * digits only) is hidden, and any other prints as main printed it.
 */
function segmentVerdict(part: string, previous: string, local = false): SegmentVerdict {
  const text = percentDecoded(part);
  const extension = ARCHIVE_EXTENSION.exec(text)?.[0] ?? "";
  const stem = text.slice(0, text.length - extension.length);
  if (SHORT_HEX.test(stem)) return "print";
  if (mainSegmentTokenLike(part, previous, local) || vendorKeyShaped(text)) return "mask";
  const archive = extension !== "" && extension.toLowerCase() !== ".git";
  const hex = /^[0-9a-f]{13,64}$/i.test(text) ? text : archive && /^[0-9a-f]{13,64}$/i.test(stem) ? stem : "";
  if (hex === "" || local) return "print";
  const route = percentDecoded(previous).toLowerCase();
  if (COMMIT_ROUTES.has(route) || VERSION_FOLDER.test(route)) return "short";
  // Main printed a long hash whole after a folder of digits only; that is no version, so it is hidden.
  return hex.length >= 32 ? "mask" : "print";
}

// A label is judged as it was written: a host name is written in lower case, so a label with a capital in it is not a name.
function hostLabelTokenLike(label: string): boolean {
  return (label.length >= 20 && !(label.length <= 63 && label.split("-").every((word) => word === "" || /^(?:[a-z]{1,24}\d{0,12}|\d{1,12})$/.test(word)))) || vendorKeyShaped(label);
}

/** GitLab #2807: whether the rule above would hide this part whole, as a path segment or as a host label. */
export function sourcePartTokenLike(part: string): boolean {
  return segmentVerdict(part, "") !== "print" || hostLabelTokenLike(part);
}

function maskLastSegment(path: string, local = false): string {
  const segments = path.split("/");
  let last = segments.length - 1;
  while (last >= 0 && segments[last] === "") last--;
  if (last < 0) return path;
  let before = last - 1;
  while (before >= 0 && segments[before] === "") before--;
  // A vendor-shaped key is hidden in any segment of the path, not only the last one that is judged; so is a credential the redactor knows by the word in front of it (GitLab#2933).
  const judged = new Map<string, boolean>();
  for (let at = 0; at < last; at++) {
    const written = segments[at]!;
    let hide = judged.get(written);
    if (hide === undefined) judged.set(written, hide = vendorKeyShaped(percentDecoded(written), true) || credentialInSegment(written));
    if (hide) segments[at] = TOKEN_MASK;
  }
  const verdict = segmentVerdict(segments[last]!, before >= 0 ? segments[before]! : "", local);
  const decoded = percentDecoded(segments[last]!);
  const extension = ARCHIVE_EXTENSION.exec(decoded)?.[0] ?? "";
  const stem = decoded.slice(0, decoded.length - extension.length);
  if (verdict !== "print") segments[last] = `${verdict === "mask" ? TOKEN_MASK : shortHex(stem)}${extension}`;
  // A URL parser writes the ellipsis of a printed prefix in percent form; it prints again as the ellipsis.
  else if (SHORT_HEX.test(stem)) segments[last] = decoded;
  return segments.join("/");
}

// The schemes whose address a URL parser reads the same with no slash, one, three or more, or backslashes (GitLab#3756).
const SLASH_FREE_SCHEME = /^(?:git\+)*(?:https?|ftp|wss?):$/i;

const FRAGMENT_LABEL = /^(?:semver|path|commit|branch|tag|head|workspace|cwd)[:=]/i;

// One whitespace-free piece of a fragment: a hex value of 13 or more characters prints as its prefix; any other value of 20 or more characters that is not name-shaped (a range is judged piece by piece) is hidden whole.
function fragmentPiece(written: string, nested: boolean): string {
  // A URL parser writes the ellipsis of a printed prefix in percent form.
  const piece = written.replace(/%E2%80%A6/gi, "…");
  // A URL written as a fragment is a source of its own: its host labels and last segment are judged by the rule above, as any source's are.
  // The first URL in a fragment goes through this rule again; a URL inside that one is a plain part and is judged as any part is.
  if (!nested && /^[a-z][a-z0-9+.-]*:\/\//i.test(piece)) return maskSourceTokens(piece, "multi", true);
  const label = FRAGMENT_LABEL.exec(piece)?.[0] ?? "";
  const value = piece.slice(label.length);
  if (/^[0-9a-f]{13,}$/i.test(value)) return `${label}${shortHex(value)}`;
  if (vendorKeyShaped(percentDecoded(value))) return `${label}${TOKEN_MASK}`;
  const tokenLike = value.split("||").some((range) => {
    const core = range.replace(/^[\^~<>=]+/, "");
    return /^[0-9a-f]{13,}$/i.test(core) ? true : !SHORT_HEX.test(core) && mainSegmentTokenLike(core, "", false, true);
  });
  return tokenLike ? `${label}${TOKEN_MASK}` : piece;
}

// GitLab#2773, #2789: the text from the hash mark on, as it may print.
function maskFragment(fragment: string, nested = false): string {
  return fragment === "" ? "" : `#${fragment.slice(1).replace(/\S+/g, (piece) => fragmentPiece(piece, nested))}`;
}

/**
 * The text of a source with its host labels and last path segment masked by the rule above, and nothing else changed. A
 * fragment, a query, user-info and the port are left to the caller. `tarball` is how an http(s) tarball URL prints its path:
 * `always` is the lockfile strip's host, ellipsis and file name; `multi` prints the same for a path of two or more segments and
 * leaves a single segment where it is. Either way no middle segment is printed, so none is judged, and the file name is the
 * last segment, which is. A repository URL (`git+`, `.git`), a `file:` path and a shorthand judge only their last
 * segment. Applying it to its own result changes nothing.
 *
 * GitLab#3756: every spelling a URL parser reads as the same address is judged as that address. An http(s), ftp or ws(s)
 * source, with or without `git+`, written with no slash, one slash, three or more, or with backslashes, and a source with no
 * scheme that starts with two or more slashes or backslashes, is read with two slashes and its backslashes as slashes, and
 * prints that way (the one with no scheme only when a part of it is hidden; otherwise it prints as written). Text that holds whitespace may be prose around a source, so it keeps its spelling and its structure: each
 * piece between slashes, backslashes and whitespace is judged as a last segment is, each label of a host too, and the
 * fragment as any fragment is (before, such text was returned as written unless the shared redactor knew a credential in it).
 */
export function maskSourceTokens(text: string, ellipsis: "always" | "multi" = "multi", nested = false): string {
  return hideDottedPasswdAfter(() => maskTokensOf(text, ellipsis, nested));
}

function maskTokensOf(text: string, ellipsis: "always" | "multi", nested: boolean): string {
  const hash = text.indexOf("#");
  let body = hash === -1 ? text : text.slice(0, hash);
  // GitLab#2933: across whitespace a credential word and its value stand in different pieces, so the shared redactor reads the whole body.
  if (/\s/.test(body)) {
    // Every decoded form is judged by the rule a middle segment gets (a match at a word start, or inside a word whose span is no name): a body that fails it in any form prints as one fixed mask, never as the redactor's partial output (that is no source when printed again); a body whose match sits inside an ordinary name prints as written.
    if (textHoldsCredential(body)) return `${TOKEN_MASK}${text.slice(body.length)}`;
    const local = /^(?:git\+)*(?:file|link|portal|workspace):/i.test(body);
    const scheme = /^(?:git\+)*[a-z][a-z0-9+.-]*:/i;
    const parts = body.split(/([\s/\\]+)/);
    const judged = parts.map((part, at) => {
      if (at % 2 === 1 || part === "") return part;
      // A scheme opens the text or follows whitespace; after a slash the same spelling is a host and its port.
      const written = at === 0 || /^\s+$/.test(parts[at - 1]!) ? (scheme.exec(part)?.[0] ?? "") : "";
      const rest = part.slice(written.length);
      // A host is judged label by label. It is the piece after two or more slashes that open the text or follow a scheme, and
      // the first piece after an http(s), ftp or ws(s) scheme however many slashes stand between them.
      const separator = written !== "" ? "" : (parts[at - 1] ?? "");
      // Slashes after whitespace open a new address with no scheme, as slashes that open the text do.
      const opens = /\s/.test(separator) || (at === 2 && parts[0] === "");
      const before = written !== "" ? written : opens ? "" : at >= 2 && scheme.exec(parts[at - 2]!)?.[0] === parts[at - 2] ? parts[at - 2]! : undefined;
      const slashes = separator.replace(/^[\s\S]*\s/, "");
      const host = before !== undefined && (SLASH_FREE_SCHEME.test(before) || /^[/\\]{2,}$/.test(slashes));
      if (host) return `${written}${rest.split(".").map((label) => (hostLabelTokenLike(label) ? TOKEN_MASK : label)).join(".")}`;
      // The piece one slash before it is its folder, so a commit after a commit route or a version folder prints as it does elsewhere.
      const folder = written === "" && at >= 2 && /^[/\\]$/.test(separator) ? parts[at - 2]!.replace(scheme, "") : "";
      const judgedPiece = folder === "" ? maskLastSegment(rest, local) : maskLastSegment(`${folder}/${rest}`, local).slice(maskLastSegment(`${folder}/${rest}`, local).lastIndexOf("/") + 1);
      return `${written !== "" && written.slice(0, -1).split(".").some(hostLabelTokenLike) ? `${TOKEN_MASK}:` : written}${judgedPiece}`;
    });
    // Each piece of the fragment is judged as the fragment of a source without whitespace is: a long hexadecimal value prints as its prefix.
    const proseFragment = hash === -1 ? "" : `#${text.slice(hash + 1).replace(/\S+/g, (piece) => maskFragment(`#${piece}`, nested).slice(1))}`;
    return `${judged.join("")}${proseFragment}`;
  }
  const fragment = hash === -1 ? "" : maskFragment(text.slice(hash), nested);
  const lead = /^((?:git\+)*(?:https?|ftp|wss?):)[/\\]*|^[/\\]{2,}/i.exec(body);
  // An address already written with two forward slashes is left to the rule below, as it always was.
  if (lead && lead[0].slice((lead[1] ?? "").length) !== "//") {
    const rest = body.slice(lead[0].length);
    const query = rest.indexOf("?");
    const read = `${lead[1] ?? ""}//${(query === -1 ? rest : rest.slice(0, query)).replace(/\\/g, "/")}${query === -1 ? "" : rest.slice(query)}`;
    if (lead[1] === undefined) {
      // A source with no scheme (a share on a file server is written this way) keeps its spelling when nothing in it is hidden.
      const asRead = `${read}${text.slice(body.length)}`;
      const printed = maskSourceTokens(asRead, ellipsis, nested);
      return printed === asRead ? text : printed;
    }
    body = read;
  }
  const url = /^((?:git\+)*(?:[a-z][a-z0-9+.-]*:)?)\/\/([^/?]*)([^?]*)(\?[\s\S]*)?$/i.exec(body);
  if (url) {
    const [, prefix = "", authority = "", path = "", query = ""] = url;
    const at = authority.lastIndexOf("@");
    const hostPort = authority.slice(at + 1);
    // GitLab#3600: a `file:` URL with no host is a path on the client's disk, judged as a relative `file:` path is.
    // GitLab#3756: any other source with no host has its last segment and its fragment judged too; before, it printed as written.
    if (hostPort === "") return `${prefix}//${authority}${maskLastSegment(path, authority === "" && /^(?:git\+)*file:$/i.test(prefix))}${query}${fragment}`;
    const port = /:\d*$/.exec(hostPort)?.[0] ?? "";
    const host = hostPort.slice(0, hostPort.length - port.length);
    const masked = host.startsWith("[") ? host : host.split(".").map((label) => (hostLabelTokenLike(label) ? TOKEN_MASK : label)).join(".");
    const isTarball = /^https?:$/i.test(prefix) && !/\.git$/i.test(path);
    const segments = path.split("/").filter((segment) => segment !== "");
    const maskedPath = maskLastSegment(path);
    const printedPath = isTarball && segments.length >= (ellipsis === "always" ? 1 : 2) ? `/…/${maskedPath.split("/").filter((segment) => segment !== "").at(-1)!}` : maskedPath;
    return `${prefix}//${authority.slice(0, at + 1)}${masked}${port}${printedPath}${query}${fragment}`;
  }
  // GitLab#3756: `git+` before a local scheme is the same path on the client's disk.
  const local = /^((?:(?:git\+)*(?:file|link|portal|workspace)|github|gitlab|bitbucket|gist):)([\s\S]*)$/i.exec(body);
  if (local) {
    const [path = "", ...query] = local[2]!.split("?");
    return `${local[1]}${maskLastSegment(path, /^(?:git\+)*(?:file|link|portal|workspace):$/i.test(local[1]!))}${query.length === 0 ? "" : `?${query.join("?")}`}${fragment}`;
  }
  return /^[\w.-]+\/[\w.-]+$/.test(body) ? `${maskLastSegment(body)}${fragment}` : text;
}

// What the strips print in place of a source's text. Handed exactly one of these, the strip returns it: printing twice changes nothing.
// A protocol the manifest helper names in its wording; any other is printed as "another protocol", so the set of wordings is fixed and a value is recognised only by equalling one.
const KNOWN_PROTOCOLS: ReadonlySet<string> = new Set(["bun", "deno", "exec", "jsr", "pnpm", "yarn", "resolution", "virtual", "ftp", "hg", "svn"]);
const STRIP_PHRASES: ReadonlySet<string> = new Set(["no source recorded", "an absolute path outside the project", "a git source", "a URL source", "a source that is not a URL", "a pnpm catalog reference", "a Yarn patch", "a specifier with another protocol",
  ...[...KNOWN_PROTOCOLS].map((protocol) => `a specifier with the ${protocol}: protocol`)]);

function localSource(scheme: string, rest: string): string {
  const path = rest.replace(/[?#][\s\S]*$/, "");
  // `file:///abs/path` and `file://host/share` name a place outside the project, as does any rooted or home path.
  // The printed text loses a tab or line break, so the place is read without one (GitLab#2971).
  return ABSOLUTE_PATH.test(path.replace(/[\t\r\n]/g, "")) ? "an absolute path outside the project" : `${scheme}:${path}`;
}

function sourceKind(raw: string): string {
  if (/^git\+|^(?:ssh|git):/i.test(raw) || /\.git(?:[#?]|$)/i.test(raw) || /^[^\s/:@]+@[^\s/:@]+:/.test(raw)) return "a git source";
  if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.includes("/")) return "a URL source";
  return "a source that is not a URL";
}

/**
 * A lockfile source as the client report may print it. Built from the source's structure, never from a
 * pattern that recognises a credential: a `git+` prefix is dropped; the user name and password of a URL
 * are dropped whole (a token is as often the user name as the password); the whole query is dropped; the
 * fragment stays only when it is a commit hash or a `semver:` range; a git URL keeps scheme, host and path;
 * an http(s) tarball keeps scheme, host and its last path segment, because registries that put a token in
 * a path segment put it before the file name; a relative `file:` or `link:` path stays and an absolute one
 * is not printed. A source that does not parse is reduced to its kind (a git source, a URL source), so the
 * helper fails closed. redactSecrets runs over the result as a second layer.
 */
export function lockfileSourceForReport(source: string | undefined): string {
  return hideDottedPasswdUntilStable(source, sourceForReport, "a source that is not a URL");
}

function sourceForReport(source: string | undefined): string {
  if (source === undefined || source.trim() === "") return "no source recorded";
  if (STRIP_PHRASES.has(source.trim())) return source.trim();
  if (!ABSOLUTE_PATH.test(source.trim()) && brokenSourceHoldsCredential(source)) return sourceKind(source.trim());
  const stripped = structurallyStripped(source.trim());
  // The fragment is already known to be a commit hash or a semver range, which redactSecrets would read as a token.
  const hash = stripped.indexOf("#");
  const [head, fragment] = hash === -1 ? [stripped, ""] : [stripped.slice(0, hash), stripped.slice(hash)];
  // The row is checked whole: once its other characters are dropped and it is cut, a part of a user name or value can stand in it unrecognised.
  const whole = `${redactSecrets(head)}${fragment}`;
  return showsNestedUserInfo(source.trim(), whole) ? sourceKind(source.trim()) : whole.replace(/[^\x20-\x7e…]/g, "").slice(0, MAX_SOURCE_CHARS);
}

const REDACTOR_MARK = "[REDACTED]";

/**
 * GitLab #3702: whether `printed` shows the user name and password of an address written inside the source's path. The token
 * rule can write its mask over the scheme of such an address (the path segment that ends in `https:` also holds a credential
 * word, or is a vendor key), and the shared redactor's pass over the masked text then no longer knows the address. So each
 * `//user@host` of the stripped source is judged with no mask in it, as the https address it would be alone: the part the
 * redactor hides there is hidden in the row too, which prints as its kind when that part still stands in it.
 */
function showsNestedUserInfo(raw: string, printed: string): boolean {
  if (STRIP_PHRASES.has(printed)) return false;
  const plain = structurallyStripped(raw, false).replace(/#[\s\S]*$/, "");
  for (const [, authority = ""] of plain.matchAll(/\/\/([^/?#\s]*@[^/?#\s]*)/g)) {
    const address = `https://${authority}`;
    const pieces = redactSecrets(address).split(REDACTOR_MARK);
    if (pieces.length < 2) continue;
    const [first, last] = [pieces[0]!, pieces[pieces.length - 1]!];
    const placed = address.startsWith(first) && address.endsWith(last) && first.length + last.length <= address.length;
    const hidden = placed ? address.slice(Math.max(first.length, "https://".length), address.length - last.length) : authority;
    // A mark the source already held (a row printed before) is no hidden part.
    if (hidden.replaceAll(REDACTOR_MARK, "") !== "" && printed.includes(hidden)) return true;
  }
  return false;
}

// The host as the source wrote it (URL parsing lower-cases it), so that a mixed-case label can be told from a name; the port follows.
const writtenHost = (raw: string, url: URL): string => {
  const written = /^(?:git\+)?[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?([^/?#:]*)/i.exec(raw)?.[1];
  return written !== undefined && written.toLowerCase() === url.hostname ? `${written}${url.port === "" ? "" : `:${url.port}`}` : url.host;
};

// Masks the written host and the path, then prints the host in lower case, as the strip always did.
function maskStrippedSource(text: string): string {
  return maskSourceTokens(text, "always").replace(/^((?:git\+)*https?:\/\/)([^/?#]*)/i, (_all, prefix: string, host: string) => `${prefix}${host.toLowerCase()}`);
}

// `masked` false leaves the token rule out: the stripped source as showsNestedUserInfo reads it.
function structurallyStripped(raw: string, masked = true): string {
  const tokens: (text: string, ellipsis: "always") => string = masked ? maskSourceTokens : (text) => text;
  const strip: (text: string) => string = masked ? maskStrippedSource : (text) => text;
  const local = /^(file|link|portal|workspace):([\s\S]*)$/i.exec(raw);
  if (local) return tokens(localSource(local[1]!.toLowerCase(), local[2]!), "always");
  if (ABSOLUTE_PATH.test(raw)) return "an absolute path outside the project";
  if (/^\.\.?\//.test(raw)) return tokens(localSource("file", raw), "always");
  const shorthand = /^(github|gitlab|bitbucket|gist):([\w.-]+(?:\/[\w.-]+)?)(?:#([\s\S]*))?$/i.exec(raw);
  if (shorthand) return tokens(`${shorthand[1]!.toLowerCase()}:${shorthand[2]}${safeFragment(shorthand[3] ?? "")}`, "always");
  const alias = /^npm:((?:@[\w.-]+\/)?[\w.-]+)(?:@([\w.^~<>=*| -]{0,64}))?$/.exec(raw);
  if (alias) return `npm:${alias[1]}${alias[2] === undefined ? "" : `@${registryRangeForReport(alias[2])}`}`;
  // A manifest's bare `owner/repo` is npm's GitHub shorthand (GitLab #2700); it keeps its fragment on the same terms.
  const bare = /^([\w.-]+\/[\w.-]+)(?:#([\s\S]*))?$/.exec(raw);
  if (bare) return tokens(`${bare[1]}${safeFragment(bare[2] ?? "")}`, "always");
  const gitPrefixed = /^git\+/i.test(raw);
  let url: URL;
  try {
    url = new URL(raw.replace(/^git\+/i, ""));
  } catch {
    return sourceKind(raw);
  }
  const scheme = url.protocol.toLowerCase();
  if (!["http:", "https:", "ssh:", "git:"].includes(scheme) || url.host === "") return sourceKind(raw);
  // URL parsing writes an ellipsis in percent form; a source this strip printed holds the ellipsis itself and prints again unchanged.
  const unencoded = (text: string): string => text.replace(/%E2%80%A6/gi, "…");
  const pathname = unencoded(url.pathname);
  const fragment = safeFragment(unencoded(url.hash.slice(1)));
  if (gitPrefixed || scheme === "ssh:" || scheme === "git:" || /\.git$/i.test(url.pathname)) {
    // An http(s) path that does not end in `.git` reads as a tarball when printed again, so such a repository keeps its `git+`.
    const prefix = gitPrefixed && (scheme === "http:" || scheme === "https:") && !/\.git$/i.test(url.pathname) && url.pathname !== "/" ? "git+" : "";
    return strip(`${prefix}${scheme}//${writtenHost(raw, url)}${pathname}${fragment}`);
  }
  // A URL with no path has no file name to keep; an ellipsis would be read as the file name when printed again.
  if (url.pathname.split("/").every((segment) => segment === "")) return `${scheme}//${url.host}/${fragment}`;
  return strip(`${scheme}//${writtenHost(raw, url)}${pathname}${fragment}`);
}

/**
 * GitLab #2688: what a lockfile's version slot may be printed and carried as. A release version is kept; anything
 * else is a source (package-lock v1 writes `https://user:pass@host/pkg.tgz?token=…` there), so it goes through
 * lockfileSourceForReport before it becomes a component's version or a package identity. Yarn's placeholder for a
 * local package is kept as it is: the parsers and the OSV inventory recognise it by that text.
 *
 * A release version is numbers and dots with at most a prerelease or build part, and no `:`, `/`, `@` or space
 * (509-S1-3); a value that starts like one and goes on past it (`9.0.0-beta.1+https://u:p@host/x.tgz`, `v1:p@host`,
 * a digest that starts with a digit) keeps its leading numbers and any prerelease part, followed by an ellipsis, and
 * prints nothing after them. That kept part is exactly what the curated checks read of a version (`parseVersion` and
 * `prerelease` in src/scan/dependencies.ts read `v?N.N.N` and a `-[0-9A-Za-z.-]+` prerelease, and stop there), so the
 * copy is placed against an advisory range as main placed the raw slot (509-R2-2). A short single word with no
 * scheme, host, path, user or query (a dist-tag, a hand-written value such as `not-a-version`) addresses nothing a
 * credential could open and is part of a row id (`SUP-LICENSE-COPYLEFT-<name>@<version>`), so it is kept, through
 * redactSecrets. A word of 20 characters or more is not kept: no package manager writes one there, and that is the
 * length of a bare token (a 40-hex digest, an npm_ or base64url token), so it prints as its kind.
 */
function lockfileVersionForReport(version: string): string {
  if (version === BERRY_LOCAL_VERSION || RELEASE_VERSION.test(version)) return version;
  if (isComparableVersion(version)) return `${/^v?\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?/.exec(version)![0]}…`;
  return SHORT_WORD.test(version) ? redactSecrets(version) : lockfileSourceForReport(version);
}

// Numbers and dots, then at most a prerelease or build part: what npm and Yarn write for a published version.
const RELEASE_VERSION = /^v?\d+(?:\.\d+)*(?:[-+][\w.+-]+)?$/;
const SHORT_WORD = /^[\w.+-]{1,19}$/;

/**
 * GitLab #2688, 509-R1-1: the printed version of each copy a lockfile records, told apart by its raw version slot and
 * never by the printed text. Two different sources of one package can print the same (an upstream and a fork tarball
 * with one file name, two private-registry projects, two tags of one repository, or two that differ only in a
 * credential); each of those is followed by where its first copy sits (`where`: an install path or a lockfile line),
 * which names no credential, so each stays its own component, identity and bom-ref.
 */
export function reportVersions(copies: readonly { name: string; raw: string; where: string }[], print: (raw: string) => string = lockfileVersionForReport): (name: string, raw: string) => string {
  const first = new Map<string, { name: string; where: string; printed: string }>();
  for (const copy of copies) {
    const key = JSON.stringify([copy.name, copy.raw]);
    if (!first.has(key)) first.set(key, { name: copy.name, where: copy.where, printed: print(copy.raw) });
  }
  const sharing = new Map<string, number>();
  for (const copy of first.values()) {
    const printedKey = JSON.stringify([copy.name, copy.printed]);
    sharing.set(printedKey, (sharing.get(printedKey) ?? 0) + 1);
  }
  return (name, raw) => {
    const copy = first.get(JSON.stringify([name, raw]));
    if (!copy) return print(raw);
    return (sharing.get(JSON.stringify([name, copy.printed])) ?? 0) > 1 ? `${copy.printed} (${copy.where})` : copy.printed;
  };
}

// A registry range: comparators, numbers, wildcards and `||`, with no scheme, host, path or user, so it addresses nothing.
const REGISTRY_RANGE = /^[\w.^~<>=*|+ -]{0,512}$/;

// A semantic version or x-range written as one token: `1.2.3`, `v1.2.3`, `1.x`, `1.2.3-beta.1+build.5`.
const VERSION_TOKEN = /^v?\d+(?:\.(?:\d+|[xX*])){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/**
 * 512-S1-1: a registry range as the report may print it. A range is kept whole, but a range that is one word (a
 * dist-tag such as `latest`) gets the treatment lockfileVersionForReport gives a word in a version slot: a version
 * token is kept, a word under 20 characters goes through redactSecrets, and a longer one, the length of a bare token
 * (`ghp_…`, a 40-hex digest), prints as its kind.
 */
function registryRangeForReport(range: string): string {
  if (!/^[\w.+-]+$/.test(range) || VERSION_TOKEN.test(range)) return range;
  return SHORT_WORD.test(range) ? redactSecrets(range) : lockfileSourceForReport(range);
}

/** 509-R1-2: the target range of an `npm:` alias as the report may print it: a registry range whole, anything else through lockfileSourceForReport. */
export function aliasRangeForReport(range: string): string {
  return REGISTRY_RANGE.test(range) ? registryRangeForReport(range) : lockfileSourceForReport(range);
}

/**
 * 509-R1-2: an `npm:<name>@<target>` alias declaration as the report may print it. A registry range is kept whatever its
 * length; any other target goes through lockfileSourceForReport and keeps the package name. This is a print step only
 * (509-R2-1): the parsers and licenseScope keep and match the raw declaration, and only the places that turn a
 * declaration into text (licenseCandidateIdentity, the SUP-METADATA-00 detail, the SBOM alias note) call it.
 */
export function aliasForReport(declared: string): string {
  const alias = /^npm:((?:@[^/@\s]+\/)?[^/@\s]+)@([\s\S]*)$/.exec(declared);
  if (alias && validPackageName(alias[1]!)) return `npm:${alias[1]}@${aliasRangeForReport(alias[2]!)}`;
  const bare = /^npm:((?:@[^/@\s]+\/)?[^/@\s]+)$/.exec(declared);
  return bare && validPackageName(bare[1]!) ? declared : lockfileSourceForReport(declared);
}

/**
 * GitLab #2700: a specifier a package.json declares, as the report may print it. A registry range or dist-tag is
 * printed exactly as declared, an `npm:` alias through aliasForReport, and any other specifier (a git, tarball or file
 * source, which can carry a credential) through lockfileSourceForReport. This is a print step only: the scan matches,
 * compares and dedups the raw declaration, and calls this where a declaration becomes text (a finding, an SBOM field).
 *
 * 512-R1-2: a package-manager protocol that addresses no host is not a URL and is printed as what it is: pnpm's
 * `catalog:` and `catalog:<name>` as written, `jsr:<@scope/name>@<range>` with its range, Yarn's `patch:` as the
 * package it patches, and any other `<scheme>:` as a specifier with that protocol. A drive letter (`C:`) is a path.
 */
export function declaredSpecForReport(spec: string): string {
  // A value that equals one of this function's own wordings exactly (a fixed set) is returned as it is, so printing twice
  // changes nothing; a value that merely starts like one is not. A Yarn patch of an unscoped package prints that name as it
  // always did; the wording it prints for a scoped package is not a fixed point (fed back, it is main's "a URL source").
  if (STRIP_PHRASES.has(spec)) return lockfileSourceForReport(spec);
  if (spec.startsWith("npm:")) return aliasForReport(spec);
  const scheme = /^([a-z][a-z+.-]{1,15}):/i.exec(spec)?.[1]?.toLowerCase();
  const rest = scheme === undefined ? "" : spec.slice(scheme.length + 1);
  if (scheme === undefined || SOURCE_SCHEMES.has(scheme) || scheme.startsWith("git+") || rest.startsWith("//")) return aliasRangeForReport(spec);
  if (scheme === "catalog") return rest === "" ? "catalog:" : SHORT_WORD.test(rest) ? `catalog:${redactSecrets(rest)}` : "a pnpm catalog reference";
  if (scheme === "jsr") {
    const jsr = /^(@[\w.-]+\/[\w.-]+)(?:@([\s\S]*))?$/.exec(rest);
    if (jsr && jsr[2] === undefined) return `jsr:${jsr[1]}`;
    return jsr && REGISTRY_RANGE.test(jsr[2]!) ? `jsr:${jsr[1]}@${registryRangeForReport(jsr[2]!)}` : "a specifier with the jsr: protocol";
  }
  if (scheme === "patch") {
    let descriptor = rest.split("#")[0]!;
    try { descriptor = decodeURIComponent(descriptor); } catch { /* an undecodable descriptor names no package */ }
    const patched = /^((?:@[\w.-]+\/)?[\w.-]+)@/.exec(descriptor)?.[1];
    return patched && validPackageName(patched) ? `a Yarn patch of ${patched}` : "a Yarn patch";
  }
  return KNOWN_PROTOCOLS.has(scheme) ? `a specifier with the ${scheme}: protocol` : "a specifier with another protocol";
}

// Schemes the structural strip reads as a source or a local path, so a specifier with one goes through it.
const SOURCE_SCHEMES = new Set(["http", "https", "git", "ssh", "file", "link", "portal", "workspace", "github", "gitlab", "bitbucket", "gist", "npm"]);

/** The version text a registry lookup may carry (GitLab #2700): an exact semantic version, never a range or a source. */
export function isPublishedRelease(version: string): boolean {
  return /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version);
}

const WHY_NO_VERSION = "the lockfile entry records no version";
const WHY_SOURCE_VERSION = "the lockfile's version field holds a source, not a release version";
const WHY_LINK = "the lockfile records it as a link to a local directory, so no registry release is installed";
const WHY_ALIAS = "the lockfile records an alias descriptor, not the release it selected";
const WHY_PNPM_KEY = "the lockfile's package key holds a source, not a release version";
const WHY_BERRY_LOCAL = "Yarn gives a local package the placeholder version 0.0.0-use.local, which names no release";

// #1079: `unmatched` is the whole point of this shape. Completeness used to be derived from
// `components.length > 0`, so a parser that recovered 1 of 900 entries still reported "complete"
// — the partial-presented-as-whole failure the module header calls THE risk with an SBOM. Every
// parser now counts the lockfile entries it saw and could not resolve, and completeness is
// derived from that count.
interface ParsedLock {
  components: SbomComponent[];
  installations: DependencyInstallation[];
  licenseOrigins: LicenseOrigin[];
  unresolvedLockAliases: UnresolvedLockAlias[];
  unmatched: number;
  ranges: DependencyRangeScope;
  uncomparable: UncomparableCopy[];
  /** pnpm source entries that record a release version: components, not missing entries, in a lockfile osv-scanner is not run on. */
  sourceComponents: number;
  /** GitLab#4166: pnpm entries that state another name or version than their key. Each is listed under its key AND counted in `unmatched`. */
  conflicting?: string[];
  /** Why a pnpm lockfile's YAML value was not used: its entries were read line by line, which can leave some out. */
  notRead?: PnpmUnread;
}

interface DependencySource {
  components: SbomComponent[];
  installations: DependencyInstallation[];
  licenseOrigins: LicenseOrigin[];
  unresolvedLockAliases: UnresolvedLockAlias[];
  source: string; // the file the components came from
  completeness: SbomCompleteness;
  note: string;
  rangeScopes: DependencyRangeScope[];
  /** Measured: no lockfile of any kind sits in the target, so the inventory is the manifests alone (GitLab#3216). */
  lockfileAbsent?: true;
}

export type DependencyRangeSection = "dependencies" | "devDependencies" | "optionalDependencies";
export type DependencyRangeFormat = "package-json" | "package-lock" | "pnpm" | "yarn" | "npm-shrinkwrap";

/** A declaration edge, not the resolved component at its destination (#1774). */
export interface DependencyRangeEdge {
  schemaVersion: 1;
  identity: string;
  source: string;
  format: DependencyRangeFormat;
  sourceVersion: string;
  ownerPath: string;
  ownerName: string;
  ownerVersion?: string;
  name: string;
  range: string;
  section: DependencyRangeSection;
  direct: boolean;
}

export interface DependencyRangeScope {
  schemaVersion: 1;
  source: string;
  format: DependencyRangeFormat;
  sourceVersion: string;
  status: "read" | "partial" | "present-but-unread" | "unsupported" | "unreadable";
  edges: DependencyRangeEdge[];
  /** Candidate range values, including malformed maps counted as one unread unit. */
  examined: number;
  unread: number;
  /** Unsupported source schemas, not a guessed count of missing dependency edges. */
  unsupported: number;
  excluded: { root: number; workspace: number; link: number; peer: number };
  detail: string;
}

const RANGE_SECTIONS: readonly DependencyRangeSection[] = ["dependencies", "devDependencies", "optionalDependencies"];
const PACKAGE_NAME = /^(?:@[a-z0-9_.~-]+\/)?[a-z0-9_.~-]+$/i;
const validPackageName = (name: string): boolean => PACKAGE_NAME.test(name) && name.split("/").every((part) => part !== "." && part !== "..");
// npm installs aliases under the alias path, but records the package's registry identity in
// metadata. A path remains the fallback for ordinary entries and older lockfile shapes that do
// not carry `name`.
function packageMetadataName(meta: { name?: unknown }, pathName: string): string {
  return typeof meta.name === "string" && validPackageName(meta.name) ? meta.name : pathName;
}

function npmAliasTarget(specifier: unknown): { name: string; range: string } | undefined {
  if (typeof specifier !== "string" || !specifier.startsWith("npm:")) return undefined;
  const target = specifier.slice("npm:".length);
  const versionAt = target.lastIndexOf("@");
  const name = versionAt > 0 ? target.slice(0, versionAt) : target;
  return validPackageName(name) ? { name, range: versionAt > 0 ? target.slice(versionAt + 1) : "*" } : undefined;
}

interface AliasVersion {
  parts: number[];
  prerelease: string[];
}

function aliasVersion(text: string): AliasVersion | undefined {
  // npm's version parser rejects strings longer than 256 characters.
  if (text.length > 256) return undefined;
  const match = /^v?([\dxX*]+)(?:\.([\dxX*]+))?(?:\.([\dxX*]+))?(?:-([\w.-]+))?(?:\+([\w.-]+))?$/.exec(text);
  if (!match) return undefined;
  const parts: number[] = [];
  let wildcard = false;
  for (const part of match.slice(1, 4)) {
    if (part === undefined || /^[xX*]$/.test(part)) { wildcard = true; continue; }
    if (wildcard || !/^(0|[1-9]\d*)$/.test(part) || !Number.isSafeInteger(Number(part))) return undefined;
    parts.push(Number(part));
  }
  const prerelease = match[4]?.split(".") ?? [];
  if ((match[4] || match[5]) && parts.length !== 3) return undefined;
  if ([...prerelease, ...(match[5]?.split(".") ?? [])].some((part) => !/^[0-9A-Za-z-]+$/.test(part))) return undefined;
  // Larger numeric prerelease identifiers can round together in npm's comparisons;
  // this offline proof leaves those declarations unresolved.
  if (prerelease.some((part) => /^\d+$/.test(part) && (!/^(0|[1-9]\d*)$/.test(part) || !Number.isSafeInteger(Number(part))))) return undefined;
  return { parts, prerelease };
}

function compareAliasVersions(a: AliasVersion, b: AliasVersion): number {
  for (let i = 0; i < 3; i++) {
    const diff = (a.parts[i] ?? 0) - (b.parts[i] ?? 0);
    if (diff) return diff;
  }
  if (a.prerelease.length === 0 || b.prerelease.length === 0) return b.prerelease.length - a.prerelease.length;
  for (let i = 0; i < Math.max(a.prerelease.length, b.prerelease.length); i++) {
    const x = a.prerelease[i], y = b.prerelease[i];
    if (x === y) continue;
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    const xNumeric = /^\d+$/.test(x), yNumeric = /^\d+$/.test(y);
    if (xNumeric !== yNumeric) return xNumeric ? -1 : 1;
    if (xNumeric && x.length !== y.length) return x.length - y.length;
    return x < y ? -1 : 1;
  }
  return 0;
}

// Offline proof for npm alias version/range declarations. Dist-tags and unfamiliar syntax do
// not prove which version was selected; they keep the unresolved-declaration candidate. This
// deliberately does not use a transitive tool dependency as a production semver dependency.
function aliasVersionMatches(version: string, range: string): boolean {
  const actual = aliasVersion(version);
  if (!actual || actual.parts.length !== 3) return false;
  type Comparator = { operator: string; version: AliasVersion };
  const alternatives = range.split("||").map((branch): Comparator[] | undefined => {
    const comparators: Comparator[] = [];
    // npm expands a hyphen range only when it occupies the whole alternative.
    const tokens = branch.trim().replace(/^(\S+)\s+-\s+(\S+)$/, ">=$1 <=$2").replace(/([<>=~^]+)\s+/g, "$1").split(/\s+/).filter(Boolean);
    for (const token of tokens) {
      const match = /^(<=|>=|<|>|=|\^|~>?)?(.*)$/.exec(token)!;
      const operator = match[1] ?? "=", value = aliasVersion(match[2]!);
      if (!value) return undefined;
      const size = value.parts.length;
      const floor: AliasVersion = { parts: [0, 1, 2].map((i) => value.parts[i] ?? 0), prerelease: value.prerelease };
      const upper = (index: number): AliasVersion => ({ parts: floor.parts.map((part, i) => i < index ? part : i === index ? part + 1 : 0), prerelease: ["0"] });
      const add = (op: string, v: AliasVersion, collapseZero = true): void => {
        if (collapseZero && op === ">=" && !v.prerelease.length && v.parts.every((part) => part === 0)) return;
        comparators.push({ operator: op, version: v });
      };
      if (size === 0) {
        if (operator === "<" || operator === ">") add("<", { parts: [0, 0, 0], prerelease: ["0"] });
      } else if (operator === "^" || operator.startsWith("~")) {
        add(">=", floor);
        const firstNonzero = value.parts.findIndex((part) => part !== 0);
        add("<", upper(operator === "^" ? firstNonzero < 0 ? size - 1 : firstNonzero : Math.min(size - 1, 1)));
      } else if (size === 3) {
        // npm preserves the full v-prefixed comparator instead of collapsing >=0.0.0.
        add(operator, floor, !match[2]!.startsWith("v"));
      } else if (operator === "=") {
        add(">=", floor); add("<", upper(size - 1));
      } else if (operator === ">") {
        add(">=", { ...upper(size - 1), prerelease: [] });
      } else if (operator === "<=") {
        add("<", upper(size - 1));
      } else {
        add(operator, operator === "<" ? { ...floor, prerelease: ["0"] } : floor);
      }
    }
    return comparators.some(({ version: bound }) => bound.parts.some((part) => !Number.isSafeInteger(part))) ? undefined : comparators;
  });
  if (alternatives.some((comparators) => comparators === undefined)) return false;
  // npm collapses a union containing an unconstrained alternative to *, which excludes prereleases.
  if (alternatives.some((comparators) => comparators!.length === 0)) return actual.prerelease.length === 0;
  return alternatives.some((comparators) => {
    if (actual.prerelease.length && !comparators!.some(({ version: bound }) => bound.prerelease.length &&
      actual.parts.every((part, i) => part === bound.parts[i]))) return false;
    return comparators!.every(({ operator, version: bound }) => {
      const comparison = compareAliasVersions(actual, bound);
      return operator === ">=" ? comparison >= 0 : operator === ">" ? comparison > 0 :
        operator === "<=" ? comparison <= 0 : operator === "<" ? comparison < 0 : comparison === 0;
    });
  });
}

function visibleInstallation(installations: Map<string, DependencyInstallation>, manifest: string, name: string): DependencyInstallation | undefined {
  if (!validPackageName(name)) return undefined;
  let directory = posix.dirname(manifest);
  for (;;) {
    if (posix.basename(directory) !== "node_modules") {
      const installation = installations.get(posix.join(directory, "node_modules", name));
      if (installation) return installation;
    }
    if (directory === ".") return undefined;
    directory = posix.dirname(directory);
  }
}
const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const rangeSlots = (value: unknown): number => value === undefined ? 0 : isRecord(value) ? Object.keys(value).length : 1;
const rangeCount = (value: Record<string, unknown>): number => RANGE_SECTIONS.reduce((n, section) => n + rangeSlots(value[section]), 0);

export function dependencyRangeEdge(input: Omit<DependencyRangeEdge, "schemaVersion" | "identity">): DependencyRangeEdge {
  // The tuple avoids delimiter collisions. Digests keep credentials in arbitrary package metadata
  // and ranges out of receipt identities; raw values are projected safely for client output.
  const digest = (value: string): string => createHash("sha256").update(value).digest("hex");
  const identity = JSON.stringify([1, input.source, input.format, input.sourceVersion, input.ownerPath,
    digest(input.ownerName), input.ownerVersion === undefined ? null : digest(input.ownerVersion), input.section, input.name,
    digest(input.range), input.direct]);
  return { schemaVersion: 1, identity, ...input };
}

function rangeScope(source: string, format: DependencyRangeFormat, sourceVersion: string): DependencyRangeScope {
  return { schemaVersion: 1, source, format, sourceVersion, status: "read", edges: [], examined: 0,
    unread: 0, unsupported: 0, excluded: { root: 0, workspace: 0, link: 0, peer: 0 }, detail: "" };
}

function packageLockRanges(lock: Record<string, unknown>): DependencyRangeScope {
  const version = typeof lock.lockfileVersion === "number" ? String(lock.lockfileVersion) : "unknown";
  const scope = rangeScope("package-lock.json", "package-lock", version);
  const supported = version === "2" || version === "3";
  if (!supported) {
    scope.status = "unsupported";
    scope.unsupported = 1;
    const walk = (value: unknown): void => {
      if (!isRecord(value)) return;
      for (const entry of Object.values(value)) {
        if (!isRecord(entry)) { scope.unread++; continue; }
        scope.unread += rangeSlots(entry.requires);
        walk(entry.dependencies);
      }
    };
    if (isRecord(lock.packages)) for (const value of Object.values(lock.packages)) {
      if (isRecord(value)) { scope.unread += rangeCount(value); scope.excluded.peer += rangeSlots(value.peerDependencies); }
      else scope.unread++;
    }
    walk(lock.dependencies);
    scope.examined = scope.unread;
    scope.detail = `npm lockfile version ${version} is not admitted by the v2/v3 range parser; ${scope.unread} observed range value(s) or malformed record(s) are present but unread. v1 requires maps can retain declared ranges.`;
    return scope;
  }
  if (!isRecord(lock.packages)) {
    scope.status = "unreadable";
    scope.examined = scope.unread = 1;
    scope.detail = "The npm v2/v3 packages map is missing or malformed; declared ranges were not assessed.";
    return scope;
  }
  const workspacePaths = new Set(Object.values(lock.packages).flatMap((entry) =>
    isRecord(entry) && entry.link === true && typeof entry.resolved === "string" ? [entry.resolved.replace(/^\.\//, "")] : []));
  for (const [path, value] of Object.entries(lock.packages)) {
    if (!isRecord(value)) { scope.examined++; scope.unread++; continue; }
    const count = rangeCount(value);
    const peers = rangeSlots(value.peerDependencies);
    scope.excluded.peer += peers;
    if (path === "") { scope.excluded.root += count; continue; }
    if (value.link === true) { scope.excluded.link += count; continue; }
    if (workspacePaths.has(path)) { scope.excluded.workspace += count; continue; }
    const owners = path.startsWith("node_modules/") ? path.slice("node_modules/".length).split("/node_modules/") : [];
    const pathName = owners.length > 0 && owners.every(validPackageName) ? owners.at(-1) : undefined;
    const name = pathName === undefined ? undefined : packageMetadataName(value, pathName);
    const ownerValid = name !== undefined && typeof value.version === "string" && value.version.length > 0 &&
      (value.link === undefined || value.link === false);
    if (!ownerValid) { scope.examined += Math.max(count, 1); scope.unread += Math.max(count, 1); continue; }
    for (const section of RANGE_SECTIONS) {
      const map = value[section];
      if (map === undefined) continue;
      if (!isRecord(map)) { scope.examined++; scope.unread++; continue; }
      for (const [child, raw] of Object.entries(map)) {
        scope.examined++;
        if (typeof raw !== "string" || !validPackageName(child)) { scope.unread++; continue; }
        scope.edges.push(dependencyRangeEdge({ source: scope.source, format: scope.format, sourceVersion: version,
          ownerPath: path, ownerName: name!, ownerVersion: value.version as string, name: child, range: raw, section, direct: false }));
      }
    }
  }
  scope.edges.sort((a, b) => a.identity < b.identity ? -1 : a.identity > b.identity ? 1 : 0);
  scope.status = scope.unread > 0 ? "partial" : "read";
  scope.detail = "Read npm v2/v3 third-party dependency, devDependency and optionalDependency declarations. Root/workspace/link copies are excluded because manifests are authoritative; peer ranges are intentionally excluded compatibility constraints.";
  return scope;
}

function pnpmRanges(text: string): DependencyRangeScope {
  const scope = rangeScope("pnpm-lock.yaml", "pnpm", "unknown");
  try {
    const value: unknown = parseYaml(text);
    if (!isRecord(value)) throw new Error("missing YAML mapping");
    scope.sourceVersion = typeof value.lockfileVersion === "string" || typeof value.lockfileVersion === "number" ? String(value.lockfileVersion) : "unknown";
    let malformedMaps = 0;
    const mapEntries = (map: unknown): [string, unknown][] => {
      if (map === undefined) return [];
      if (!isRecord(map)) { malformedMaps++; return []; }
      return Object.entries(map);
    };
    const importers: [string, unknown][] = value.importers === undefined ? [[".", value]] : mapEntries(value.importers);
    let orphanSpecifiers = 0;
    for (const [importerPath, importer] of importers) {
      if (!isRecord(importer)) { malformedMaps++; continue; }
      const legacySpecifiers = isRecord(importer.specifiers) ? importer.specifiers : {};
      const consumedLegacySpecifiers = new Set<string>();
      if (importer.specifiers !== undefined && !isRecord(importer.specifiers)) malformedMaps++;
      for (const section of RANGE_SECTIONS) {
        for (const [name, dependency] of mapEntries(importer[section])) {
          scope.examined++;
          const specifier = isRecord(dependency) && typeof dependency.specifier === "string"
            ? dependency.specifier
            : typeof legacySpecifiers[name] === "string" ? legacySpecifiers[name] : undefined;
          if (typeof legacySpecifiers[name] === "string") consumedLegacySpecifiers.add(name);
          if (!validPackageName(name) || specifier === undefined) { scope.unread++; continue; }
          const ownerPath = importerPath === "." ? "package.json" : `${importerPath.replace(/^\.\//, "")}/package.json`;
          scope.edges.push(dependencyRangeEdge({ source: scope.source, format: scope.format, sourceVersion: scope.sourceVersion,
            ownerPath, ownerName: importerPath, name, range: specifier, section, direct: true }));
        }
      }
      orphanSpecifiers += Object.keys(legacySpecifiers).filter((name) => !consumedLegacySpecifiers.has(name)).length;
    }
    let resolvedReferences = 0;
    for (const section of ["packages", "snapshots"]) {
      for (const [, entry] of mapEntries(value[section])) {
        if (!isRecord(entry)) { malformedMaps++; continue; }
        resolvedReferences += RANGE_SECTIONS.reduce((count, field) => count + mapEntries(entry[field]).length, 0);
        scope.excluded.peer += mapEntries(entry.peerDependencies).length;
      }
    }
    scope.unread += resolvedReferences + malformedMaps + orphanSpecifiers;
    scope.examined += resolvedReferences + malformedMaps + orphanSpecifiers;
    scope.unsupported = resolvedReferences > 0 ? 1 : 0;
    scope.edges.sort((a, b) => a.identity.localeCompare(b.identity));
    scope.status = scope.unread > 0 ? "partial" : "read";
    scope.detail = `pnpm ${scope.sourceVersion}: ${scope.edges.length} importer/root specifier value(s) were validated and admitted as declaration edges. ${orphanSpecifiers} orphan importer/root specifier value(s) had no dependency declaration to bind and remain present but unread. ${malformedMaps} malformed map ${malformedMaps === 1 ? "boundary was" : "boundaries were"} counted as present but unread input units, not guessed dependency edges. ${resolvedReferences} package/snapshot dependency reference(s) lack declaration specifiers and remain explicitly present but unread; resolved versions were not substituted as ranges. ${scope.excluded.peer} peer range(s) are intentionally excluded compatibility constraints.`;
  } catch {
    scope.status = "unreadable";
    scope.examined = scope.unread = 1;
    scope.detail = "pnpm YAML is unreadable; declared-range coverage is not assessed, not empty.";
  }
  return scope;
}

function yarnRanges(text: string): DependencyRangeScope {
  // GitLab #4256: `^\s+version:` in two linear parts: an indented key, or a key right after a blank line.
  const berry = /^__metadata:/m.test(text) || /^[^\S\n\r\u2028\u2029]+version:|^[^\S\n\r\u2028\u2029]*[\n\r\u2028\u2029]version:/m.test(text);
  const metadata = /^__metadata:\s*\n((?:[ \t]+[^\n]*\n?)*)/m.exec(text)?.[1] ?? "";
  const metadataVersion = /^\s{2}version:\s*["']?([\d.]+)/m.exec(metadata)?.[1];
  const scope = rangeScope("yarn.lock", "yarn", berry ? `Berry ${metadataVersion ?? "unknown"}` : "classic v1");
  scope.status = "present-but-unread";
  scope.unsupported = 1;
  let selectors = 0;
  let requested = 0;
  let section = "";
  for (const line of text.split("\n")) {
    if (/^\S.*:\s*$/.test(line)) {
      section = "";
      if (/^"?(@?[^@"\s][^@"]*)@/.test(line)) selectors += line.replace(/:\s*$/, "").split(/,\s*/).length;
    }
    const header = /^\s{2}(dependencies|optionalDependencies|peerDependencies):\s*$/.exec(line);
    if (header) { section = header[1]!; continue; }
    if (/^\s{2}\S/.test(line)) section = "";
    if (section && /^\s{4}\S/.test(line)) {
      if (section === "peerDependencies") scope.excluded.peer++;
      else requested++;
    }
  }
  scope.examined = scope.unread = selectors + requested;
  if (selectors === 0) { scope.status = "unreadable"; scope.examined = scope.unread = 1; }
  scope.detail = `Yarn ${scope.sourceVersion}: ${selectors} selector range(s) and ${requested} dependency-block value(s) are present but unread by the declared-range consumer; the component line parser discards their declaration provenance. ${scope.excluded.peer} peer range(s) are intentionally excluded compatibility constraints. No Yarn range edges are admitted.`;
  return scope;
}

// package-lock.json v2/v3 keys every installed package by its node_modules path; v1 nests them
// under `dependencies`. Both carry the RESOLVED version, which is what an SBOM needs.
export function parsePackageLock(text: string): ParsedLock {
  interface LockEntry {
    name?: unknown;
    version?: string;
    dev?: boolean;
    // npm normally records an SPDX string here, but older/generated package-lock files can
    // preserve package.json's deprecated `{ type, url }` license object. Keep the parse boundary
    // honest: JSON is untrusted and must not smuggle an object into LicenseCandidate's string.
    license?: unknown;
    integrity?: string;
    link?: boolean;
    resolved?: unknown;
    hasInstallScript?: boolean;
    dependencies?: Record<string, unknown>;
  }
  const raw: unknown = JSON.parse(text);
  if (!isRecord(raw)) throw new Error("package-lock.json is not an object");
  const lock = raw as { packages?: Record<string, LockEntry>; dependencies?: Record<string, LockEntry> };
  const out = new Map<string, SbomComponent>();
  const installations = new Map<string, DependencyInstallation>();
  const licenseOrigins: LicenseOrigin[] = [];
  const unresolvedLockAliases: UnresolvedLockAlias[] = [];
  const uncomparable: UncomparableCopy[] = [];
  let unmatched = 0;
  const licenseId = (raw: unknown): string | undefined => {
    if (typeof raw === "string") return raw.trim() || undefined;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
    const type = (raw as { type?: unknown }).type;
    return typeof type === "string" ? type.trim() || undefined : undefined;
  };
  // The version slot can hold a credentialed source (GitLab #2688), and every reader of a component prints or sends its
  // version, so a component carries the printed text; copies are still told apart by the raw slot (509-R1-1).
  const copies: { component: SbomComponent; installation?: DependencyInstallation; name: string; raw: string; where: string }[] = [];
  const add = (name: string, meta: LockEntry, path: string): void => {
    const license = licenseId(meta.license);
    const raw = meta.version === undefined ? "" : String(meta.version);
    const version = raw === "" ? "" : lockfileVersionForReport(raw);
    const component: SbomComponent = {
      name,
      version,
      ...(meta.dev ? { dev: true } : {}),
      ...(license ? { license } : {}),
      ...(meta.integrity ? { integrity: meta.integrity } : {}),
      ...(typeof meta.hasInstallScript === "boolean" ? { hasInstallScript: meta.hasInstallScript } : {}),
    };
    out.set(`${name}@${raw}`, component);
    licenseOrigins.push({ component, path, explicitName: typeof meta.name === "string" && validPackageName(meta.name) });
    const installation = version ? { path, name, version } : undefined;
    if (installation) installations.set(path, installation);
    copies.push({ component, ...(installation ? { installation } : {}), name, raw, where: path });
  };

  for (const [path, meta] of Object.entries(lock.packages ?? {})) {
    // "" is the root project itself, not a dependency; it is the BOM's subject, not a component.
    // A `link: true` entry is a workspace symlink, not a published artifact — also not a component.
    if (path === "") continue;
    if (!isRecord(meta)) { installations.set(path, { path }); unmatched++; continue; }
    installations.set(path, {
      path,
      ...(meta.link === true && typeof meta.resolved === "string" && !posix.isAbsolute(meta.resolved) && !posix.normalize(meta.resolved).startsWith("../")
        ? { localPath: posix.normalize(meta.resolved).replace(/^\.\//, "") }
        : {}),
    });
    const pathName = path.replace(/^(?:.*\/)?node_modules\//, "");
    if (meta.link) {
      // A link's target is a `packages` entry of its own, and that entry is a component when it records a version
      // under this name (what `npm install ./vendor/jwt` writes), so the copy is judged there and is not left out.
      const target = typeof meta.resolved === "string" ? posix.normalize(meta.resolved) : undefined;
      const targetMeta = target !== undefined && Object.hasOwn(lock.packages ?? {}, target) ? lock.packages![target] : undefined;
      const linkName = packageMetadataName(meta, pathName);
      const judged = isRecord(targetMeta) && typeof targetMeta.version === "string" && isComparableVersion(targetMeta.version)
        && packageMetadataName(targetMeta, target!.replace(/^(?:.*\/)?node_modules\//, "")) === linkName;
      if (!judged) uncomparable.push({ name: linkName, ...(target === undefined ? {} : { source: `link:${meta.resolved as string}` }), why: WHY_LINK });
      continue;
    }
    if (!pathName || !meta.version) {
      unmatched++;
      // A folder outside node_modules (a link's target, a workspace member) is not an installed copy; the link is named instead.
      if (pathName && path.includes("node_modules/")) uncomparable.push({ name: packageMetadataName(meta, pathName), ...(typeof meta.resolved === "string" ? { source: meta.resolved } : {}), why: WHY_NO_VERSION });
      continue;
    }
    if (typeof meta.version === "string" && meta.version.startsWith("npm:")) {
      unresolvedLockAliases.push({ name: pathName, declared: meta.version, path });
      uncomparable.push({ name: npmAliasTarget(meta.version)?.name ?? pathName, source: meta.version, why: WHY_ALIAS });
      unmatched++;
      continue;
    }
    const name = packageMetadataName(meta, pathName);
    add(name, meta, path);
    if (!isComparableVersion(String(meta.version))) uncomparable.push({ name, source: String(meta.version), why: WHY_SOURCE_VERSION });
  }

  const walkV1 = (deps: Record<string, LockEntry>, owner = "."): void => {
    for (const [name, meta] of Object.entries(deps)) {
      const path = `${owner === "." ? "" : `${owner}/`}node_modules/${name}`;
      installations.set(path, { path });
      if (!isRecord(meta)) { unmatched++; continue; }
      if (typeof meta.version === "string" && meta.version.startsWith("npm:")) {
        // A v1 alias descriptor is not a selected package version. Its target and
        // selected release remain unproved even when the string contains a version.
        unresolvedLockAliases.push({ name, declared: meta.version, path });
        uncomparable.push({ name: npmAliasTarget(meta.version)?.name ?? name, source: meta.version, why: WHY_ALIAS });
        unmatched++;
      } else if (meta.version) {
        const copy = packageMetadataName(meta, name);
        add(copy, meta, path);
        if (!isComparableVersion(String(meta.version))) uncomparable.push({ name: copy, source: String(meta.version), why: WHY_SOURCE_VERSION });
      } else {
        unmatched++;
        uncomparable.push({ name: packageMetadataName(meta, name), ...(typeof meta.resolved === "string" ? { source: meta.resolved } : {}), why: WHY_NO_VERSION });
      }
      if (meta.dependencies) walkV1(meta.dependencies as Record<string, LockEntry>, path);
    }
  };
  if (!lock.packages && lock.dependencies) walkV1(lock.dependencies);
  const printed = reportVersions(copies);
  for (const copy of copies) {
    if (copy.raw === "") continue;
    copy.component.version = printed(copy.name, copy.raw);
    if (copy.installation) copy.installation.version = copy.component.version;
  }

  return { components: [...out.values()], installations: [...installations.values()], licenseOrigins, unresolvedLockAliases, unmatched, ranges: packageLockRanges(raw), uncomparable, sourceComponents: 0 };
}

// A registry key: an optional leading `/`, a name of one segment or a `@scope/name` pair, `/` or `@`, then a release
// with, in lockfile 5, an optional peer suffix after `_` (`7.0.2_@types+react@17.0.0` or a hash), and lockfile 6's
// peer groups in brackets. The version carries no `/`, `:`, `?`, `%`, `#` or `=`.
const PNPM_KEY = /^\s{2}'?(\/?)((?:@[^'@\s/]+\/)?[^'@\s/]+)([@/])(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:_[\w.+@-]+)?)'?(?:\([^)]*\))*'?:\s*$/;

/**
 * The leading number of the `lockfileVersion` a pnpm lockfile states (`5.4-inlineSpecifiers`, which pnpm 7 writes with
 * `use-inline-specifiers-lockfile-format=true`, reads as 5.4), or undefined when it states none with a number in it.
 * `parsed` is the lockfile's YAML document, which reads a byte-order mark, a quoted key or value, a comment and CRLF
 * line ends as pnpm does; a line scan is the fallback only when the YAML does not parse.
 */
function pnpmLockfileVersion(parsed: unknown, text: string): number | undefined {
  const stated = parsed === undefined
    ? /^\uFEFF?['"]?lockfileVersion['"]?:\s*['"]?(\d+(?:\.\d+)?)/m.exec(text)?.[1]
    : isRecord(parsed) && (typeof parsed.lockfileVersion === "string" || typeof parsed.lockfileVersion === "number")
      ? /^\s*(\d+(?:\.\d+)?)/.exec(String(parsed.lockfileVersion))?.[1]
      : undefined;
  return stated === undefined ? undefined : Number(stated);
}

/**
 * GitLab #2712: the release a pnpm `packages:` key line names, or undefined when the key is not one pnpm writes for a
 * registry release. pnpm writes those as `/braces/2.3.2` (lockfile 5), `/braces@2.3.2(peer@1.0.0)` (6) and
 * `braces@2.3.2` (9). Lockfiles 5 and 6 key a tarball source as `@<host>[+<port>]/<path>[?<query>]` with no leading
 * slash, the user name and password kept before the host (`@user+password@host:port/…`); MEASURED 2026-12-09 with
 * pnpm 7.33.7 (lockfile 5.4) and 8.15.9 (6.0), and pnpm 6.35.1's tarball resolver builds the same id. A path segment
 * that starts with a digit made the pattern this replaces read `<path>?token=…` as the version. So every key, whatever
 * the lockfile's version, is taken as a registry release only when its name is a package name (validPackageName: one
 * segment or `@scope/name`, no `:`, `?`, `=`, `%` or `+`) and its version a release. On top of that, a key without a
 * leading `/` must be the `name@version` form, and is refused in a lockfile that states a version below 9, where pnpm
 * writes every registry key with a `/`. parsePnpmLock passes the version a lockfile states, read from its YAML (17-R2-1:
 * a byte-order mark or a quoted key keeps a lockfile 9's entries), and for one that states none passes 9 when the
 * document has a top-level `snapshots:`, which pnpm 9 writes and pnpm 7 and 8 do not, else a version below 9 (17-S3-1);
 * undefined here reads each key by its shape. Any other key is a source
 * entry, whose name and version come from the lines under it and are printed only through the strips
 * (lockfileVersionForReport, reportVersions, lockfileSourceForReport).
 */
export function pnpmRegistryKey(line: string, lockfileVersion: number | undefined): { name: string; version: string } | undefined {
  const key = PNPM_KEY.exec(line);
  if (!key) return undefined;
  const [, slash, name, separator, version] = key;
  if (!validPackageName(name!)) return undefined;
  // Lockfile 5's `/name/version` always starts with `/`; without it the `/` before the digits is a URL path's.
  if (slash !== "/" && (separator === "/" || (lockfileVersion !== undefined && lockfileVersion < 9))) return undefined;
  return { name: name!, version: version! };
}

// The importer sections pnpm 11 writes only in its own document (MEASURED 2026-12-23, pnpm 11.1.3 and 11.18.0).
const PNPM_ENV_SECTIONS: ReadonlySet<string> = new Set(["configDependencies", "packageManagerDependencies"]);

function isPnpmEnvDocument(lock: unknown): boolean {
  if (!isRecord(lock) || !isRecord(lock.importers) || Object.keys(lock.importers).join() !== ".") return false;
  const sections = isRecord(lock.importers["."]) ? Object.keys(lock.importers["."]) : [];
  return sections.length > 0 && sections.every((section) => PNPM_ENV_SECTIONS.has(section));
}

/**
 * GitLab#3367: the documents of a pnpm-lock.yaml, `[project, env]`. pnpm 11 writes two when the project has
 * `configDependencies` or a `devEngines.packageManager` pin: `env`, the packages pnpm installs for itself, then
 * `project`, the only one that records what a manifest declares and empty until pnpm has resolved the project. The
 * documents present decide, not the markers between them: a file whose one document is the project's, or whose
 * project document comes first, is returned as given. Anything else is refused: `project` is empty text and there is
 * no `env`, so every reader finds nothing in the file and says so instead of answering from the wrong document.
 * Blank lines stand in for the text before each document, so a line number still names the client's line.
 *
 * GitLab#3986: a file with a `<<` merge key is rewritten with its merges resolved before it is split
 * (resolvePnpmLockfileMerges), and its line numbers are then the rewritten text's.
 */
export function pnpmLockfileDocuments(text: string): [project: string, env?: string] {
  const resolved = resolvePnpmLockfileMerges(text);
  const plain = resolved.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
  if (!/^(?:---|\.\.\.)(?=\s|$)/m.test(plain)) return [resolved];
  const documents = parseAllDocuments(plain);
  const starts = documents.map((document) => document.range[0]);
  const held = documents.flatMap((document, index) => {
    let value: unknown;
    try { value = document.toJS(); } catch { /* A document whose value cannot be built is present and is neither kind. */ }
    const broken = document.errors.length > 0;
    return value === null && !broken ? [] : [{ value, index, broken }];
  });
  const cut = (index: number): string => `${"\n".repeat(plain.slice(0, starts[index]).split("\n").length - 1)}${plain.slice(starts[index], starts[index + 1])}`;
  const [first, second] = held;
  // The parser puts a stray token's error on the document before it, so a broken project document can show up as pnpm's.
  if (!first || !second) return !first || !isPnpmEnvDocument(first.value) ? [resolved] : first.broken ? [""] : ["", cut(first.index)];
  if (held.length > 2 || first.broken || second.broken) return [""];
  const isProject = (value: unknown): boolean => isRecord(value) && isRecord(value.importers) && !isPnpmEnvDocument(value);
  if (isProject(first.value) && isPnpmEnvDocument(second.value)) return [resolved];
  const version = pnpmLockfileVersion(first.value, "") ?? 0;
  return isPnpmEnvDocument(first.value) && isProject(second.value) && version >= 9 && version === pnpmLockfileVersion(second.value, "")
    ? [cut(second.index), cut(first.index)] : [""];
}

/** A two-document lockfile's packages as one document, for a reader that stops at the first; undefined for any other file. */
export function pnpmLockfileAsOneDocument(text: string): [text: string, entries: number] | undefined {
  const [project, env] = pnpmLockfileDocuments(text);
  if (env === undefined || project === "") return undefined;
  const [own, lock] = [parseYaml(env), parseYaml(project)] as Record<string, unknown>[];
  const packages = { ...(isRecord(own!.packages) ? own!.packages : {}), ...(isRecord(lock!.packages) ? lock!.packages : {}) };
  return [stringifyYaml({ ...lock, packages }), Object.keys(packages).length];
}

const componentIdentity = (component: SbomComponent): string => `${component.name}@${component.version}`;

/** The `name@version` of each package only pnpm's own document records: no importer's dependency graph holds it. */
export function pnpmOwnPackages(text: string): Set<string> {
  const [project, env] = pnpmLockfileDocuments(text);
  if (env === undefined) return new Set();
  const held = new Set(parsePnpmLock(project).components.map(componentIdentity));
  return new Set(parsePnpmLock(env).components.map(componentIdentity).filter((identity) => !held.has(identity)));
}

/** The lines under one document's `packages:` key, each with its index in the document. */
function pnpmPackageLines(text: string): [number, string][] {
  const lines = [...text.split("\n").entries()];
  const start = lines.findIndex(([, line]) => /^packages:\s*$/.test(line)) + 1;
  if (start === 0) return [];
  // Any other column-0 key ends the section.
  const end = lines.findIndex(([index, line]) => index >= start && /^\S/.test(line) && !/^packages:\s*$/.test(line));
  return lines.slice(start, end === -1 ? undefined : end);
}

type PnpmUnread = "syntax" | "aliases";

// One sentence for every cause of an "aliases" refusal, some of which a file with no alias can meet.
const PNPM_ALIASES_REFUSED = "its YAML aliases or structure are outside what Harvey reads";

/**
 * One document's YAML value and the line of each `packages:` key, or why it gives no value. The splitter
 * hands a project document over as given, which can have an empty document before it or another after it, so the
 * first one that holds a value is read.
 */
function pnpmYaml(text: string): { value: unknown; keyLines: Map<string, number>; refused?: undefined } | { value?: undefined; refused: PnpmUnread } {
  const counter = new LineCounter();
  try {
    // 563-S2-1: the options the alias walk was written for. With known tags on, the library resolves anchors the walk skips.
    const documents = [...parseAllDocuments(text, { lineCounter: counter, schema: "core", resolveKnownTags: false })];
    if (documents.some((document) => document.errors.length > 0)) return { refused: "syntax" };
    // 563-S1-1: the value shares each aliased string, and every row built from it writes the string out again.
    if (pnpmAliasesPastBounds(documents)) return { refused: "aliases" };
    for (const document of documents) {
      const value: unknown = document.toJS();
      if (value === null) continue;
      const packages = document.get("packages", true);
      const keyLines = new Map<string, number>(isMap(packages)
        ? packages.items.flatMap(({ key }): [string, number][] => isScalar(key) && key.range ? [[String(key.value), counter.linePos(key.range[0]).line]] : [])
        : []);
      return { value, keyLines };
    }
    return { value: null, keyLines: new Map() };
  } catch (error) {
    // The library has its own bound on how often one anchor is used.
    return { refused: error instanceof Error && error.message.startsWith("Excessive alias count") ? "aliases" : "syntax" };
  }
}

// GitLab#4156: read from the YAML value, so an entry written inline, in flow style or at another indent is still an entry.
function pnpmYamlEntries({ value, keyLines }: Extract<ReturnType<typeof pnpmYaml>, { refused?: undefined }>): { key: string; line: number; fields: Record<string, unknown> }[] {
  if (!isRecord(value) || !isRecord(value.packages)) return [];
  return Object.entries(value.packages).map(([key, raw]) => ({ key, line: keyLines.get(key) ?? 1, fields: isRecord(raw) ? raw : {} }));
}

// How many entries that contradict their own key a note names before it counts the rest.
const PNPM_CONFLICTS_NAMED = 10;

// pnpm-lock.yaml, `packages:` section only. Three key shapes across lockfile versions:
//   v5: /braces/2.3.2:      v6: /braces@2.3.2:      v9: 'braces@2.3.2':
// pnpm carries no license field, but every entry's `resolution: {integrity: …}` is the same SRI hash
// package-lock records (#1079).
// pnpm's own packages are listed with the project's; importers, links and ranges come from the project's document alone.
export function parsePnpmLock(text: string): ParsedLock {
  const [project, env = ""] = pnpmLockfileDocuments(text);
  const lineOf = resolvePnpmLockfileMerges(text) === text ? "line" : "merge keys resolved, line";
  const out = new Map<string, SbomComponent>();
  const installations = new Map<string, DependencyInstallation>();
  const selectedPackages = new Map<string, { name: string; selected: string; declaredAliasName?: string; malformedAlias: boolean }>();
  // An importer selection with no string version names no package, so it is counted rather than skipped (#1363).
  let unresolvedSelections = 0;
  const uncomparable: UncomparableCopy[] = [];
  // No value when the YAML does not parse or is refused: pnpmLockfileVersion then scans the lines, and so does the entry reader.
  const yaml = [project, env].map((text) => pnpmYaml(text));
  const document = yaml[0]?.value;
  try {
    const lock = document;
    if (isRecord(lock)) {
      const importers = isRecord(lock.importers) ? lock.importers : { ".": lock };
      for (const [importerPath, rawImporter] of Object.entries(importers)) {
        if (!isRecord(rawImporter)) continue;
        const ownerDir = importerPath === "." ? "" : importerPath.replace(/^\.\//, "");
        for (const section of RANGE_SECTIONS) {
          const dependencies = rawImporter[section];
          if (!isRecord(dependencies)) continue;
          for (const [name, rawDependency] of Object.entries(dependencies)) {
            if (!validPackageName(name)) continue;
            const selected = isRecord(rawDependency) ? rawDependency.version : rawDependency;
            const path = posix.join(ownerDir, "node_modules", name);
            if (typeof selected !== "string") {
              unresolvedSelections++;
              continue;
            }
            if (!selected.startsWith("link:")) {
              installations.delete(path);
              const declared = (isRecord(rawDependency) ? rawDependency.specifier : undefined)
                ?? (isRecord(rawImporter.specifiers) ? rawImporter.specifiers[name] : undefined);
              const declaredAlias = npmAliasTarget(declared);
              selectedPackages.set(path, { name, selected, declaredAliasName: declaredAlias?.name,
                malformedAlias: typeof declared === "string" && declared.startsWith("npm:") && !declaredAlias });
              continue;
            }
            selectedPackages.delete(path);
            uncomparable.push({ name, source: selected, why: WHY_LINK });
            const target = selected.slice("link:".length);
            if (!target || posix.isAbsolute(target)) continue;
            const localPath = posix.normalize(posix.join(ownerDir, target));
            if (localPath.startsWith("../")) continue;
            installations.set(path, { path, localPath });
          }
        }
      }
    }
  } catch {
    // The range parser records malformed YAML in completeness; no link is proved here.
  }
  let unmatched = unresolvedSelections;
  let current: SbomComponent | undefined;
  // A git, tarball or file entry has a key that holds its source (`undici@https://codeload…`) and states its
  // own name, version and resolution on the lines under it. When it records a release version the copy is a
  // component, judged the way package-lock and Yarn judge a source copy that records one (GitLab #2672), and
  // it is counted in `sourceComponents`, not in `unmatched`: nothing is missing from the BOM, but the lockfile
  // still holds a copy osv-scanner is not run on. Otherwise the entry is a missing one and is uncomparable.
  let sourceEntry: { name?: string; spec?: string; key: string; line: number; version?: string; source?: string } | undefined;
  let sourceComponents = 0;
  const sourceComponentKeys = new Set<string>();
  // GitLab #2712: a source entry's `version:` line is its own text, so a hand-made one can hold a credentialed URL
  // (`1.0.0+https://u:<password>@host/x.tgz`). It is matched raw and printed through reportVersions, as package-lock's
  // and Yarn's version slots are; a registry key's version is a release by construction (pnpmRegistryKey).
  const copies: { component: SbomComponent; name: string; raw: string; where: string }[] = [];
  const closeSourceEntry = (): void => {
    const entry = sourceEntry;
    sourceEntry = undefined;
    if (!entry) return;
    if (entry.name && entry.version !== undefined && isComparableVersion(entry.version)) {
      const component = { name: entry.name, version: lockfileVersionForReport(entry.version) };
      out.set(`${entry.name}@${entry.version}`, component);
      copies.push({ component, name: entry.name, raw: entry.version, where: `pnpm-lock.yaml ${lineOf} ${entry.line}` });
      sourceComponents++;
      // Lockfiles 5 and 6 key a git entry `github.com/<owner>/<repo>/<commit>`, with no `name@`, and an importer selects it by that text.
      sourceComponentKeys.add(`${entry.name}@${entry.spec ?? entry.key}`);
      // They key a tarball entry `@<host>/<path>`, which holds an `@` before the host when the URL has a user
      // (`@user+password@host/…`), and an importer selects it by that text without its peer suffix.
      sourceComponentKeys.add(`${entry.name}@${stripTrailingComment(entry.key, "(")}`);
      return;
    }
    unmatched++;
    if (entry.name) uncomparable.push({ name: entry.name, ...((entry.source ?? entry.spec) === undefined ? {} : { source: (entry.source ?? entry.spec)! }), why: WHY_PNPM_KEY });
  };
  // 17-S3-1: with no stated version, the document's shape decides. pnpm 9 always writes `snapshots:` and pnpm 7 and 8
  // never do (MEASURED 2026-12-09 on lockfiles pnpm 7.33.7, 8.15.9 and 9.15.9 wrote); YAML that does not parse has no
  // shape and is read as below 9, so a pnpm 5 or 6 tarball key whose path is one segment is not read as `@scope/name`.
  const lockfileVersion = pnpmLockfileVersion(document, project) ?? pnpmLockfileVersion(undefined, env) ?? (isRecord(document) && Object.hasOwn(document, "snapshots") ? 9 : 0);
  // A document that is YAML is read from its value below (GitLab#4156). This line reader, which takes block style
  // alone, is for one that is not.
  for (const [index, line] of [project, env].flatMap((text, part) => yaml[part]!.refused ? pnpmPackageLines(text) : [])) {
    if (sourceEntry && /^\s{4}\S/.test(line)) {
      sourceEntry.version = /^\s{4}version:\s*['"]?([^'"\s]+)['"]?\s*$/.exec(line)?.[1] ?? sourceEntry.version;
      const named = /^\s{4}name:\s*['"]?([^'"\s]+)['"]?\s*$/.exec(line)?.[1];
      // A name is printed, so only a package name is taken as one.
      if (named !== undefined) sourceEntry.name = validPackageName(named) ? named : undefined;
      sourceEntry.source = /^\s{4}resolution:\s*\{[^}]*?(?:tarball|repo|directory):\s*['"]?([^,}'"\s]+)/.exec(line)?.[1] ?? sourceEntry.source;
      continue;
    }

    const integrity = /^\s{4}resolution:\s*\{\s*integrity:\s*([^,}\s]+)/.exec(line);
    if (current && integrity?.[1]) {
      current.integrity = integrity[1];
      continue;
    }

    // A key line is at exactly two spaces of indent and ends with a colon. One that the version
    // regex cannot resolve is a package this parser did not recover — counted, not ignored.
    if (!/^\s{2}\S.*:\s*$/.test(line)) continue;
    closeSourceEntry();
    const key = pnpmRegistryKey(line, lockfileVersion);
    if (key) {
      current = { name: key.name, version: key.version };
      out.set(`${key.name}@${key.version}`, current);
    } else {
      current = undefined;
      const loose = /^\s{2}'?\/?(@?[^'@\s]+(?:\/[^'@\s]+)?)@(.+?)'?:\s*$/.exec(line);
      // A tarball key's text before its first `@` is a user name or password (`@user+password@host/…`), not a package.
      const looseName = loose?.[1] !== undefined && validPackageName(loose[1]) ? loose[1] : undefined;
      sourceEntry = { name: looseName, spec: loose?.[2] === undefined ? undefined : stripTrailingComment(loose[2], "("), key: line.trim().replace(/:$/, "").replace(/^'|'$/g, "").replace(/^\//, ""), line: index + 1 };
    }
  }
  closeSourceEntry();
  // GitLab#4166: a registry-key entry can state another name or version under its key, which pnpm 8.15.9 installs
  // instead (MEASURED 2026-12-31). The key's coordinate stays listed, so its advisories are still checked, and the
  // entry is counted as unread, because what it states is not.
  const conflicting = new Map<string, number>();
  for (const { key: written, line, fields } of yaml.flatMap((held) => held.refused ? [] : pnpmYamlEntries(held))) {
    const resolution = isRecord(fields.resolution) ? fields.resolution : {};
    const key = pnpmRegistryKey(`  '${written}':`, lockfileVersion);
    if (key) {
      out.set(`${key.name}@${key.version}`, { name: key.name, version: key.version, ...(typeof resolution.integrity === "string" ? { integrity: resolution.integrity } : {}) });
      // Lockfile 5's key can carry a peer suffix after `_`, which a `version:` line does not repeat. A null states nothing.
      if ((fields.name != null && fields.name !== key.name) || (fields.version != null && fields.version !== key.version && fields.version !== key.version.split("_")[0])) {
        conflicting.set(`${key.name}@${lockfileVersionForReport(key.version)}`, line);
      }
      continue;
    }
    const loose = /^\/?(@?[^@\s]+(?:\/[^@\s]+)?)@(.+)$/.exec(written);
    // A tarball key's text before its first `@` is a user name or password (`@user+password@host/…`), not a package.
    const looseName = loose?.[1] !== undefined && validPackageName(loose[1]) ? loose[1] : undefined;
    sourceEntry = { name: looseName, spec: loose?.[2] === undefined ? undefined : stripTrailingComment(loose[2], "("), key: written.replace(/^\//, ""), line };
    // A name is printed, so only a package name is taken as one.
    if (fields.name != null) sourceEntry.name = typeof fields.name === "string" && validPackageName(fields.name) ? fields.name : undefined;
    if (typeof fields.version === "string") sourceEntry.version = fields.version;
    sourceEntry.source = [resolution.tarball, resolution.repo, resolution.directory].find((held) => typeof held === "string");
    closeSourceEntry();
  }
  unmatched += conflicting.size;
  for (const { name, selected, declaredAliasName, malformedAlias } of selectedPackages.values()) {
    const alias = npmAliasTarget(stripTrailingComment(selected, "("));
    const selectedName = alias?.name ?? declaredAliasName ?? name;
    let rawVersion = alias?.range ?? selected;
    if (!alias && declaredAliasName && rawVersion.startsWith(`${declaredAliasName}@`)) {
      rawVersion = rawVersion.slice(declaredAliasName.length + 1);
    }
    const version = /^([0-9][^:(]*)/.exec(rawVersion)?.[1];
    // An importer that selects a source entry already counted as a component is not a second missing entry.
    if (sourceComponentKeys.has(`${selectedName}@${stripTrailingComment(selected, "(")}`)) continue;
    if (malformedAlias || (alias && declaredAliasName && alias.name !== declaredAliasName)
      || !version || !out.has(`${selectedName}@${version}`)) unmatched++;
  }
  const printed = reportVersions(copies);
  for (const copy of copies) copy.component.version = printed(copy.name, copy.raw);
  const refusals = yaml.flatMap((held, part) => held.refused && [project, env][part] !== "" ? [held.refused] : []);
  const notRead = refusals.includes("aliases") ? "aliases" : refusals[0];
  return { components: [...out.values()], installations: [...installations.values()], licenseOrigins: [...out.values()].map((component) => ({ component, explicitName: true })), unresolvedLockAliases: [], unmatched, ranges: pnpmRanges(project), uncomparable, sourceComponents,
    conflicting: [...conflicting].map(([identity, line]) => `${identity} (pnpm-lock.yaml ${lineOf} ${line})`),
    ...(notRead ? { notRead } : {}) };
}

// yarn.lock — both the v1 format (`braces@^2.3.1:` / `  version "2.3.2"`) and Berry's
// (`"braces@npm:^2.3.1":` / `  version: 2.3.2`). v1 records `integrity`, Berry records `checksum`.
export function parseYarnLock(text: string): ParsedLock {
  const out = new Map<string, SbomComponent>();
  const licenseOrigins: LicenseOrigin[] = [];
  const isBerry = /^__metadata:\s*$/m.test(text);
  let name: string | undefined;
  let aliasSpecifier: string | undefined;
  let current: SbomComponent | undefined;
  let currentOrigin: LicenseOrigin | undefined;
  let unmatched = 0;
  const uncomparable: UncomparableCopy[] = [];
  // The entry being read, to say after its last line whether it recorded a version a consumer can compare.
  let entry: { name: string; range: string; resolved?: string; version?: string } | undefined;
  let headerLine = 0;
  const copies: { component: SbomComponent; name: string; raw: string; where: string }[] = [];
  const closeEntry = (): void => {
    if (entry && (entry.version === undefined || !isComparableVersion(entry.version))) {
      uncomparable.push({ name: entry.name, source: entry.resolved ?? entry.range,
        why: entry.version === undefined ? WHY_NO_VERSION : entry.version === BERRY_LOCAL_VERSION ? WHY_BERRY_LOCAL : WHY_SOURCE_VERSION });
    }
    entry = undefined;
  };
  for (const [index, line] of text.split("\n").entries()) {
    if (line.startsWith("__metadata:")) continue;
    const header = /^"?(@?[^@"\s][^@"]*)@/.exec(line);
    if (/^\S/.test(line) && line.trimEnd().endsWith(":")) {
      headerLine = index + 1;
      // A header that never reaches a `version` line yielded no component — count it when the
      // next header arrives, so a truncated or unfamiliar entry cannot pass as a clean parse.
      if (name) unmatched++;
      closeEntry();
      name = header?.[1];
      const selector = line.trim().replace(/:$/, "").split(/,\s*/)[0]!.replace(/^"|"$/g, "");
      const range = name ? selector.slice(name.length + 1) : "";
      if (name) entry = { name, range };
      // Berry uses npm: for ordinary ranges/tags; classic also allows the shorthand npm:name alias.
      aliasSpecifier = range.startsWith("npm:") && (!isBerry || /^npm:(?:@[^/,\s]+\/)?[^@,\s]+@/.test(range)) ? range : undefined;
      current = undefined;
      currentOrigin = undefined;
      if (!name) unmatched++;
      continue;
    }
    const integrity = /^\s+(?:integrity|checksum):?\s+"?([^"\s]+)"?\s*$/.exec(line);
    if (current && integrity?.[1]) {
      current.integrity = integrity[1];
      continue;
    }
    const resolution = /^\s+resol(?:ution|ved):?\s+"?([^"\s]+)"?\s*$/.exec(line);
    // Berry writes a resolution as `name@<locator>::<context>`; the locator is where the copy came from.
    if (entry && resolution?.[1]) entry.resolved = isBerry ? resolution[1].replace(/^@?[^@]+@/, "").split("::")[0] : resolution[1];
    if (current && currentOrigin?.aliasSpecifier && resolution?.[1]) {
      const target = npmAliasTarget(currentOrigin.aliasSpecifier);
      const selected = resolution[1];
      let resolvedName: string | undefined;
      let resolvedVersion: string | undefined;
      const berry = /^(@?[^@\s]+(?:\/[^@\s]+)?)@npm:([^@\s]+)$/.exec(selected);
      if (berry) { resolvedName = berry[1]; resolvedVersion = berry[2]; }
      else {
        try {
          const url = new URL(selected);
          if (url.hostname === "registry.npmjs.org" && url.protocol === "https:") {
            const path = decodeURIComponent(url.pathname);
            const match = /^\/(@[^/]+\/[^/]+|[^/]+)\/-\/([^/]+)-([^/]+)\.tgz$/.exec(path);
            if (match && match[2] === match[1]!.split("/").at(-1)) {
              resolvedName = match[1]; resolvedVersion = match[3];
            }
          }
        } catch { /* A non-registry locator cannot establish published identity. */ }
      }
      if (target && resolvedName === target.name && resolvedVersion === current.version && aliasVersionMatches(current.version, target.range)) {
        out.delete(`${current.name}@${current.version}`);
        current.name = resolvedName;
        out.set(`${current.name}@${current.version}`, current);
        currentOrigin.explicitName = true;
      }
      continue;
    }
    const version = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(line);
    if (entry && entry.version === undefined && version?.[1]) entry.version = version[1];
    if (name && version?.[1]) {
      current = { name, version: lockfileVersionForReport(version[1]) };
      out.set(`${name}@${version[1]}`, current);
      copies.push({ component: current, name, raw: version[1], where: `yarn.lock line ${headerLine}` });
      currentOrigin = { component: current, explicitName: !aliasSpecifier, ...(aliasSpecifier ? { aliasSpecifier } : {}) };
      licenseOrigins.push(currentOrigin);
      name = undefined;
    }
  }
  if (name) unmatched++;
  closeEntry();
  const printed = reportVersions(copies);
  for (const copy of copies) copy.component.version = printed(copy.name, copy.raw);
  return { components: [...out.values()], installations: [], licenseOrigins, unresolvedLockAliases: [], unmatched, ranges: yarnRanges(text), uncomparable, sourceComponents: 0 };
}

const PARSERS: { file: string; parse: (text: string) => ParsedLock }[] = [
  { file: "package-lock.json", parse: parsePackageLock },
  { file: "pnpm-lock.yaml", parse: parsePnpmLock },
  { file: "yarn.lock", parse: parseYarnLock },
];

function unreadRangeSource(source: string, format: DependencyRangeFormat, detail: string): DependencyRangeScope {
  return { ...rangeScope(source, format, "unknown"), status: "unreadable", examined: 1, unread: 1, detail };
}

function unselectedRangeSources(dir: string, selected?: string): DependencyRangeScope[] {
  const scopes: DependencyRangeScope[] = [];
  for (const { file, parse } of [...PARSERS, { file: "npm-shrinkwrap.json", parse: parsePackageLock }]) {
    if (file === selected || !existsSync(join(dir, file))) continue;
    const format: DependencyRangeFormat = file === "npm-shrinkwrap.json" ? "npm-shrinkwrap" : file === "package-lock.json" ? "package-lock" : file === "pnpm-lock.yaml" ? "pnpm" : "yarn";
    try {
      const ranges = parse(readFileInside(dir, join(dir, file))).ranges;
      scopes.push({ ...ranges, source: file, format, status: "present-but-unread", edges: [],
        examined: ranges.examined, unread: ranges.unread + ranges.edges.length, unsupported: 1,
        detail: `${file} version ${ranges.sourceVersion} is present but not selected as the dependency source${selected ? ` (${selected} has precedence)` : " (this filename is not supported)"}; ${ranges.edges.length + ranges.unread} observed declaration value(s) remain unread by these checks. ${ranges.excluded.peer} peer range(s) are intentionally excluded compatibility constraints.` });
    } catch {
      scopes.push(unreadRangeSource(file, format, `${file} is present but unreadable and contributes no declaration edges.`));
    }
  }
  return scopes;
}

// The manifest fallback. Direct dependencies only and the declared RANGE rather than a resolved
// version — a real but plainly-labelled degradation, never presented as the resolved tree.
// A manifest that is present but not valid JSON (a merge conflict, a trailing comma, a template
// placeholder) is a target-input defect to disclose, never a reason to abort the scan (#1681).
function manifestComponents(dir: string): { components: SbomComponent[]; unreadable?: string; declaresNothing?: { notListed: string } } {
  const path = join(dir, "package.json");
  if (!existsSync(path)) return { components: [] };
  let pkg: Record<string, unknown>;
  // The SBOM note is client text. The read and the parse fail apart: a read error names the operator's absolute path
  // and is rebuilt from its fields, while the parser saw only the file's text (GitLab !335 335-S1-1).
  let text: string;
  try {
    text = readFileInside(dir, path);
  } catch (err) {
    if (err instanceof RefusedTargetFileError) return { components: [], unreadable: `package.json was ${err.message} (GitLab #2174)` };
    return { components: [], unreadable: `package.json is not valid JSON (${renderClientText(errorCause(err), reportFrame(dir))})` };
  }
  try {
    const parsed: unknown = JSON.parse(text);
    if (!isRecord(parsed)) return { components: [], unreadable: "package.json is valid JSON but not an object" };
    pkg = parsed;
  } catch {
    return { components: [], unreadable: "package.json is not valid JSON" };
  }
  // A section that is not an object of string ranges contributes nothing rather than a non-string "version".
  const declared = (section: unknown): [string, string][] =>
    isRecord(section) ? Object.entries(section).filter((entry): entry is [string, string] => typeof entry[1] === "string") : [];
  const malformed = ["dependencies", "devDependencies"].filter((section) => pkg[section] !== undefined && !isRecord(pkg[section]));
  // GitLab#3278: a single-package manifest (no `workspaces` key of any value) whose dependency sections are each absent
  // or an object of string ranges, so what it declares is known. Only such a manifest can be read as declaring nothing.
  const sections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
  const singlePackageReadInFull = !Object.hasOwn(pkg, "workspaces") && sections.every((section) => {
    const value = pkg[section];
    return value === undefined || (isRecord(value) && Object.values(value).every((range) => typeof range === "string"));
  });
  const notListed = ["optionalDependencies", "peerDependencies"].flatMap((section) => {
    const count = declared(pkg[section]).length;
    return count ? [`${section} (${count} entr${count === 1 ? "y" : "ies"})`] : [];
  }).join(", ");
  return {
    ...(singlePackageReadInFull ? { declaresNothing: { notListed } } : {}),
    components: [
      ...declared(pkg.dependencies).map(([name, version]) => ({ name, version })),
      ...declared(pkg.devDependencies).map(([name, version]) => ({ name, version, dev: true })),
    ],
    ...(malformed.length ? { unreadable: `package.json ${malformed.join(" and ")} ${malformed.length > 1 ? "are" : "is"} not an object of version ranges and contributed no components` } : {}),
  };
}

/** Every filename a lockfile of a package manager Harvey reads, or knows and does not read (bun), can have at a project root. */
const LOCKFILE_NAMES: readonly string[] = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "npm-shrinkwrap.json", "bun.lockb", "bun.lock"];

/**
 * GitLab#3216 (fail-safe first): "none" only when a finished no-follow walk of `targetDir`, the folder that was delivered and not Harvey's
 * scratch copy of it (which leaves out what the OS refused to let Harvey read and what a Git scope does not track), meets no entry under
 * any lockfile name at the root or in any folder below it, in any letter case. A workspace's or a nested project's lockfile counts: a
 * lockfile that is there and was not read for the manifest being assessed is present but unread. A link counts whether or not it
 * resolves, an unreadable file counts, and a walk that stops early is "present" (unknown). A folder called `node_modules` is not
 * entered: what a package manager installed there carries its own lockfiles, which belong to those packages and not to this project, and
 * every scan of the project skips it.
 */
export function targetLockfileEntries(targetDir: string): "none" | "present" {
  const walk = findEntriesNamed(targetDir, LOCKFILE_NAMES, { skipFolders: ["node_modules"] });
  return walk.complete && walk.found.length === 0 ? "none" : "present";
}

// A written empty lockfile is a few hundred bytes. A larger file keeps the earlier answer before any parse of it here.
const MAX_EMPTY_LOCKFILE_BYTES = 8 * 1024;
// Declarations or installs of another manager, or vendored code, that no dependency reader here lists. GitLab#3302 owns
// the disclosure for them in general; here each one only keeps an empty lockfile from reading as the whole inventory.
// An archive is judged inside node_modules too. `.yarn` covers Yarn's zipped packages under `.yarn/cache`.
const PACKAGE_ARCHIVES = /\.(?:tgz|tar|tar\.gz)$/i;
const UNLISTED_DEPENDENCY_FILES = /^(?:deno\.jsonc?|\.?bower\.json|\.gitmodules|\.pnp\..*)$/i;
const UNLISTED_DEPENDENCY_FOLDERS: ReadonlySet<string> = new Set([".yarn", "bower_components", "jspm_packages", "web_modules"]);
const MAX_TREE_ENTRIES = 500_000;

function smallFileText(root: string, path: string): string | undefined {
  const entry = lstatSync(path);
  return entry.isFile() && entry.size <= MAX_EMPTY_LOCKFILE_BYTES ? readBytesInside(root, path, MAX_EMPTY_LOCKFILE_BYTES).toString("utf8") : undefined;
}

// npm's install record inside node_modules: true when it reads as recording no package.
function installRecordIsEmpty(root: string, path: string): boolean {
  try {
    const text = smallFileText(root, path);
    const record: unknown = text === undefined ? undefined : JSON.parse(text);
    return isRecord(record) && hasOnlyKeys(record, ["name", "version", "lockfileVersion", "requires", "packages"])
      && (record.packages === undefined || isEmptyRecord(record.packages));
  } catch {
    return false;
  }
}

/**
 * GitLab#3288, #3304: a walk of the whole tree, node_modules included, that follows no link. True only when it finishes
 * and meets, inside a node_modules folder, no package.json, no install record that names a package and no link to a
 * folder or to nothing (a node_modules that is itself such a link counts). `refused` adds a caller's own rule for any
 * entry. It reads the folder itself, so what git does not track or ignores counts. A listing
 * that fails answers no.
 */
function holdsNoInstalledPackage(root: string, refused?: (name: string, entry: { folder: boolean; linkedFolder: boolean; installed: boolean }) => boolean): boolean {
  const pending = [{ dir: root, installed: false }];
  let visited = 0;
  try {
    for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
      const entries = readEntriesLstatSafe(next.dir);
      visited += entries.length;
      if (entries.length > DIRECTORY_ENTRY_LIMIT || visited > MAX_TREE_ENTRIES) return false;
      for (const entry of entries) {
        const name = entry.name.toLowerCase();
        const installed = next.installed || name === "node_modules";
        const target = entry.isSymbolicLink ? statSafe(entry.path) : undefined;
        const linkedFolder = entry.isSymbolicLink && (target === undefined || target.isDirectory());
        if (installed && linkedFolder) return false;
        if (next.installed && name === "package.json") return false;
        if (next.installed && name === ".package-lock.json" && !installRecordIsEmpty(root, entry.path)) return false;
        if (refused?.(name, { folder: entry.isDirectory, linkedFolder, installed: next.installed })) return false;
        if (entry.isDirectory) pending.push({ dir: entry.path, installed });
      }
    }
  } catch {
    return false;
  }
  return true;
}

/**
 * GitLab#3278: whether `root` is a lone package: no pnpm-workspace.yaml, no root entry that may be a lockfile (of any
 * package manager, so any non-folder named like one), no package.json below it outside node_modules, and no package
 * inside a node_modules folder (GitLab#3304, holdsNoInstalledPackage). A listing or a walk that does not finish
 * answers no. `lockfile` names the one root entry the caller has judged itself.
 */
export function lonePackageTree(root: string, lockfile?: string): boolean {
  if (existsSync(join(root, "pnpm-workspace.yaml"))) return false;
  try {
    const { entries, dangling } = readEntriesSafe(root);
    const names = [...entries.filter((entry) => !entry.isDirectory).map((entry) => entry.name), ...dangling];
    if (names.some((name) => name !== lockfile && /lock|shrinkwrap/i.test(name))) return false;
  } catch {
    return false;
  }
  const walk = findEntriesNamed(root, ["package.json"], { skipFolders: ["node_modules"] });
  return walk.complete && walk.found.every((path) => path === "package.json") && holdsNoInstalledPackage(root);
}

const isEmptyRecord = (value: unknown): boolean => isRecord(value) && Object.keys(value).length === 0;
const hasOnlyKeys = (value: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(value).every((key) => keys.includes(key));

// GitLab#3288: what each package manager writes for a project with no dependency (MEASURED 2026-12-22 with npm 11.17.0
// at lockfile versions 2 and 3, pnpm 11.18.0 and yarn 1.22.22). Each is a whitelist: the line-based parsers read unrecognised text as zero entries,
// so finding no package is no proof. A key that is not listed here keeps the lockfile unproven.
const EMPTY_LOCKFILE: Record<string, (text: string) => boolean> = {
  "package-lock.json": (text) => {
    let lock: unknown;
    try { lock = JSON.parse(text); } catch { return false; }
    if (!isRecord(lock) || !hasOnlyKeys(lock, ["name", "version", "lockfileVersion", "requires", "packages"])) return false;
    if (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3) return false;
    const packages = lock.packages;
    if (!isRecord(packages) || Object.keys(packages).length !== 1) return false;
    const root = packages[""];
    const sections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta"];
    return isRecord(root) && hasOnlyKeys(root, ["name", "version", "license", "engines", "bin", "funding", "os", "cpu", "hasInstallScript", ...sections])
      && sections.every((section) => root[section] === undefined || isEmptyRecord(root[section]));
  },
  "pnpm-lock.yaml": (text) => {
    const lock: unknown = parseYaml(resolvePnpmLockfileMerges(text));
    return isRecord(lock) && hasOnlyKeys(lock, ["lockfileVersion", "settings", "importers"]) && lock.lockfileVersion === "9.0"
      && (lock.settings === undefined || isRecord(lock.settings))
      && isRecord(lock.importers) && Object.keys(lock.importers).join() === "." && isEmptyRecord(lock.importers["."]);
  },
  // Yarn 1 writes its header and no entry. A file cut off before the header line ends, a zero-byte file included, is
  // refused. A file cut off after it looks the same, so the caller also requires a manifest that declares nothing.
  "yarn.lock": (text) => {
    const lines = text.split(/\r?\n/);
    return text.endsWith("\n") && lines.includes("# yarn lockfile v1") && lines.every((line) => line === "" || line.startsWith("#"));
  },
};

/**
 * GitLab#3288 (fail-safe first): true only when `dir` is a lone package whose manifest was read in full and declares
 * nothing in any of its four dependency sections or as bundled, its one lockfile is a small regular file at the root
 * that records no package, and the tree holds no folder link and nothing the three lists above name. Optional and peer dependencies
 * count: npm and pnpm record the first and by default install the second, so a lockfile without them holds less than
 * the manifest declares; npm records the bundled list too. Anything else, a failed read included, answers no.
 */
export function provenEmptyLockfile(dir: string): boolean {
  try {
    const manifest = manifestComponents(dir);
    if (manifest.declaresNothing?.notListed !== "" || manifest.components.length > 0 || manifest.unreadable) return false;
    const declared: unknown = JSON.parse(readFileInside(dir, join(dir, "package.json")));
    const bundled = isRecord(declared) ? [declared.bundleDependencies, declared.bundledDependencies] : [null];
    if (!bundled.every((value) => value === undefined || value === false || (Array.isArray(value) && value.length === 0))) return false;
    const walk = findEntriesNamed(dir, LOCKFILE_NAMES, { skipFolders: ["node_modules"] });
    const [file, ...others] = walk.found;
    if (!walk.complete || file === undefined || others.length > 0 || !Object.hasOwn(EMPTY_LOCKFILE, file)) return false;
    const text = smallFileText(dir, join(dir, file));
    return text !== undefined && EMPTY_LOCKFILE[file]!(text) && lonePackageTree(dir, file)
      && holdsNoInstalledPackage(dir, (name, { folder, linkedFolder, installed }) => (folder && UNLISTED_DEPENDENCY_FOLDERS.has(name))
        || PACKAGE_ARCHIVES.test(name) || (!installed && (linkedFolder || UNLISTED_DEPENDENCY_FILES.test(name))));
  } catch {
    return false;
  }
}

/** `judgeEmpty`: whether a lockfile proven empty (provenEmptyLockfile) may read as a complete inventory of nothing. */
export function collectDependencies(dir: string, only?: string, judgeEmpty = only === undefined): DependencySource {
  for (const { file, parse } of PARSERS) {
    // `only` names the one lockfile to read (GitLab#2776): a caller that already chose it does not let this ranking choose again.
    if (only !== undefined && file !== only) continue;
    const path = join(dir, file);
    if (!existsSync(path)) continue;
    let components: SbomComponent[] = [];
    let installations: DependencyInstallation[] = [];
    let licenseOrigins: LicenseOrigin[] = [];
    let unresolvedLockAliases: UnresolvedLockAlias[] = [];
    let unmatched = 0;
    let sourceComponents = 0;
    let conflicting: string[] = [];
    let notRead: PnpmUnread | undefined;
    let parseError: string | undefined;
    let ranges = unreadRangeSource(file, file === "package-lock.json" ? "package-lock" : file === "pnpm-lock.yaml" ? "pnpm" : "yarn",
      `${file} is present but could not be parsed; its declaration ranges are not assessed.`);
    let text: string | undefined;
    try {
      text = readFileInside(dir, path);
    } catch (err) {
      parseError = renderClientText(errorCause(err), reportFrame(dir));
    }
    if (text !== undefined) {
      try {
        ({ components, installations, licenseOrigins, unresolvedLockAliases, unmatched, ranges, sourceComponents, conflicting = [], notRead } = parse(text));
        if (notRead === "aliases") parseError = PNPM_ALIASES_REFUSED;
      } catch (err) {
        // Only Harvey's own refusals are plain Errors; a parser's quotes the lockfile (GitLab#3712).
        if ((err as Error).constructor === Error) parseError = renderClientText([(err as Error).message], reportFrame(dir));
      }
    }
    const rangeScopes = [ranges, ...unselectedRangeSources(dir, file)];
    // Listed, not missing: a pnpm entry installed from a git, tarball or file source that records its version.
    const sourceNote = sourceComponents > 0 ? `${sourceComponents} installed from a git, tarball or file source and listed at the version the lockfile records for it.` : "";
    if (components.length > 0 || installations.length > 0) {
      // #1079: a parser that resolved SOME entries and skipped others is exactly the
      // partial-presented-as-whole case. Say how many were missed rather than calling it complete
      // because the array was non-empty.
      if (unmatched > 0 || notRead) {
        const unnamed = conflicting.length - PNPM_CONFLICTS_NAMED;
        const conflictNote = conflicting.length > 0
          ? ` ${conflicting.length} of them state${conflicting.length === 1 ? "s" : ""} a name or version other than ${conflicting.length === 1 ? "its" : "their"} key: ${conflicting.slice(0, PNPM_CONFLICTS_NAMED).join(", ")}${unnamed > 0 ? `, and ${unnamed} more` : ""}. The key's name and version are listed; what the entry states instead, which pnpm 8 installs, is not.`
          : "";
        const gap = [
          ...(unmatched > 0 ? [`${file} was parsed, but ${unmatched} of ${components.length + unmatched - conflicting.length} entries could not be resolved to a name and version and are MISSING from this BOM.${conflictNote}`] : []),
          ...(notRead ? [`${file} was not read as YAML because ${notRead === "aliases" ? PNPM_ALIASES_REFUSED : "it does not parse"}, so its entries were read line by line and some can be MISSING from this BOM.`] : []),
        ].join(" ");
        return {
          components,
          installations,
          licenseOrigins,
          unresolvedLockAliases,
          source: file,
          completeness: "incomplete",
          rangeScopes,
          note:
            `${gap} ${sourceNote ? `${sourceNote} ` : ""}` +
            "Treat the component list as partial: an absent component here means unlisted, not absent from the project.",
        };
      }
      return { components, installations, licenseOrigins, unresolvedLockAliases, source: file, completeness: "complete", note: `Resolved dependency tree parsed from ${file}.${sourceNote ? ` ${sourceNote}` : ""}`, rangeScopes };
    }
    if (judgeEmpty && provenEmptyLockfile(dir)) {
      // The Yarn range reader calls any lockfile with no selector unreadable; this one holds no range to read.
      const read = rangeScopes.map((scope) => ({ ...scope, status: "read" as const, examined: 0, unread: 0, unsupported: 0 }));
      return { components: [], installations: [], licenseOrigins: [], unresolvedLockAliases: [], source: file, completeness: "complete", note: `Resolved dependency tree parsed from ${file}.`, rangeScopes: read };
    }
    // A lockfile that is present but yields nothing is the dangerous case: it looks like a clean
    // parse. Degrade to the manifest and say the lockfile was not understood.
    const { components: fallback, unreadable } = manifestComponents(dir);
    return {
      components: fallback,
      installations: [],
      licenseOrigins: fallback.map((component) => ({ component, explicitName: !component.version.startsWith("npm:") })),
      unresolvedLockAliases,
      source: "package.json",
      completeness: "incomplete",
      rangeScopes,
      note:
        `${file} is present but Harvey could not extract components from it${parseError ? ` (${parseError})` : ""}. ` +
        (unreadable ? `The manifest fallback is also unavailable: ${unreadable}, so NO dependency inventory could be built from this target. ` : "") +
        "This BOM lists the manifest's DIRECT dependencies at their declared version RANGES only — the transitive tree is NOT included and the versions are not resolved. Do not treat it as a complete inventory.",
    };
  }

  const { components: fallback, unreadable, declaresNothing } = manifestComponents(dir);
  const rangeScopes = unselectedRangeSources(dir);
  const unsupportedLockfiles = rangeScopes.length > 0
    ? `Lockfile source(s) ${rangeScopes.map((scope) => scope.source).join(", ")} are present, but no supported resolved-tree parser selected them.`
    : undefined;
  // Only a whole-directory read can say no lockfile exists, and a lockfile of a package manager Harvey has no parser for (bun's) is one.
  const lockfileAbsent = unsupportedLockfiles === undefined && only === undefined && !["bun.lockb", "bun.lock"].some((file) => existsSync(join(dir, file)));
  if (fallback.length === 0) {
    // GitLab#3278: with no lockfile, a lone package whose manifest declares no dependency is missing the same input as
    // one that declares some. GitLab#3304: the note says what package.json holds whether or not the package is alone.
    const notSupplied = lockfileAbsent && !unreadable && declaresNothing !== undefined && lonePackageTree(dir);
    return { components: [], installations: [], licenseOrigins: [], unresolvedLockAliases: [], source: "(none)", completeness: "unknown", note: unreadable
      ? `${unsupportedLockfiles ? `${unsupportedLockfiles} ` : ""}${unreadable}, so no dependency inventory could be built. This is an empty BOM, not a dependency-free project.`
      : unsupportedLockfiles
      ? `${unsupportedLockfiles} No manifest dependency inventory was available. This is an empty BOM, not a dependency-free project.`
      : declaresNothing
      ? `package.json lists nothing under dependencies or devDependencies that this inventory reads, and no supported lockfile was read, so the dependency inventory is empty.${declaresNothing.notListed ? ` Present in package.json and not listed: ${declaresNothing.notListed}.` : ""} This is an empty BOM, not proof of a dependency-free project.`
      : "No lockfile and no package.json were found, so no dependency inventory could be built. This is an empty BOM, not a dependency-free project.", rangeScopes,
      ...(notSupplied ? { lockfileAbsent: true as const } : {}) };
  }
  return {
    components: fallback,
    installations: [],
    licenseOrigins: fallback.map((component) => ({ component, explicitName: !component.version.startsWith("npm:") })),
    unresolvedLockAliases: [],
    source: "package.json",
    completeness: "incomplete",
    ...(lockfileAbsent ? { lockfileAbsent: true as const } : {}),
    note: `${unsupportedLockfiles ?? "No lockfile was found."}${unreadable ? ` ${unreadable}.` : ""} This BOM lists the manifest's DIRECT dependencies at their declared version RANGES only — the transitive tree is NOT included and the versions are not resolved.`,
    rangeScopes,
  };
}

export interface LicenseCandidate {
  name: string;
  version?: string;
  /**
   * 512-R1-1: the manifest section that declares this copy, for a manifest-only inventory, whose versions are declared
   * specifiers (manifestVersionForReport). Absent for a lockfile inventory, whose versions are printed at parse.
   */
  section?: "dependencies" | "devDependencies";
  /** 512-R1-1: another declaration of this package prints alike once stripped, so the printed version names its section. */
  printsAlike?: true;
  // A manifest's npm alias key is not a published-package identity until a matching
  // installation proves the target and selected version. Keep the declaration intact
  // so the license consumer can disclose this gap without querying the alias key.
  unresolvedAlias?: { declared: string; targetName?: string; range?: string; ownerPath?: string };
  // The license the lockfile records, when its format has the field. package-lock.json does;
  // pnpm-lock.yaml and yarn.lock do not, so for those every candidate needs a registry lookup.
  license?: string;
  // Declared in a manifest (any of dependencies/devDependencies/optionalDependencies/
  // peerDependencies) rather than reached only through the resolved tree. Ordering, not
  // filtering: declared packages are processed first in each bounded metadata run.
  direct: boolean;
  // #1351 — carried from SbomComponent so checkDependencyInstallScripts can read the whole
  // resolved tree (npm only; see SbomComponent's comment on the same field).
  hasInstallScript?: boolean;
  /** Metadata read from a package owned by this target. It outranks registry metadata. */
  localMetadata?: {
    manifest: string;
    private: boolean;
    license?: string;
    hasInstallScript: boolean;
  };
}

/**
 * 512-R1-1: a candidate's version as the license coordinate and the SBOM print it. A manifest-only candidate (one
 * carrying its `section`) holds a declared specifier, printed through declaredSpecForReport and followed by its section
 * when another declaration of the package prints alike (`printsAlike`, which licenseScope sets from reportVersions, keyed
 * on the name and the raw spec, as !509 tells lockfile copies apart). A lockfile candidate's version is already printed.
 */
export function manifestVersionForReport(version: string, section?: LicenseCandidate["section"], printsAlike?: true): string {
  if (section === undefined) return version;
  return printsAlike ? `${declaredSpecForReport(version)} (${section})` : declaredSpecForReport(version);
}

/** Stable receipt identity for one metadata candidate, including proved local provenance. */
export function licenseCandidateIdentity(candidate: LicenseCandidate): string {
  if (candidate.localMetadata) return `${candidate.name}@local:${candidate.localMetadata.manifest}`;
  // The declaration is printed (SUP-METADATA-00, SUP-LICENSE-00), so it is shown through aliasForReport (509-R2-1).
  if (candidate.unresolvedAlias) return `${candidate.name}@unresolved:${JSON.stringify([candidate.unresolvedAlias.ownerPath ?? null, aliasForReport(candidate.unresolvedAlias.declared)])}`;
  return `${candidate.name}@${candidate.version ?? "unresolved"}`;
}

export interface LicenseScope {
  candidates: LicenseCandidate[];
  source: string;
  completeness: SbomCompleteness;
  note: string;
  direct: number;
  transitive: number;
  rangeScopes: DependencyRangeScope[];
  /** Measured: the target holds no lockfile at all (GitLab#3216); absent when one is there, whether or not it was read. */
  lockfileAbsent?: true;
  /** #1232 — how the DECLARED half of the scope was resolved, so a monorepo can say so. */
  declaredFrom: { manifests: number; source: string; unresolvedGlobs: string[]; unreadable: string[]; declarationUnread?: true; treeSearch?: true; searchGaps?: SearchGaps };
}

// #1213: the candidate set for checkLicenseCompliance, from the same parse the SBOM uses — so the
// BOM a client receives and the license findings can never disagree. It is the RESOLVED TREE, not
// the manifest: before #1213 the check read `{...dependencies, ...devDependencies}`, so a copyleft
// package reached only transitively (measured on ATC 2026-07-27: `sharp` is declared by no manifest
// in the workspace, yet `@img/sharp-*` appears 82 times in pnpm-lock.yaml, three of them
// LGPL-3.0-or-later) was never submitted to the check at all.
//
// Keyed by name@version, so a tree holding two versions of one package under different licenses
// yields both — the name-keyed map this replaced silently kept whichever entry parsed last.
// A manifest-declared ordinary name the tree never resolved is still a candidate (no lockfile at
// all, or an optionalDependency the lockfile skipped); it carries no version and no license for
// registry lookup. An unresolved npm alias instead retains its declaration for a coverage row.
//
// #1232: the DECLARED half now comes from every workspace member's manifest, not the root's alone.
// That is not a coverage change — the root lockfile already resolves each member's packages, so
// they were candidates either way — but it fixes the two things that follow from the label: the
// registry population is processed declared-first, so a monorepo's own dependencies are recorded
// before the transitive tail, and a copyleft row no longer tells a client a package they
// directly chose was "reached only through the resolved dependency tree".
export function licenseScope(dir: string, judgeEmpty = true): LicenseScope {
  const deps = collectDependencies(dir, undefined, judgeEmpty);
  const workspace = collectWorkspaceManifests(dir);
  const installations = new Map(deps.installations.map((installation) => [installation.path, installation]));
  const componentsByName = new Map<string, SbomComponent[]>();
  for (const component of deps.components) {
    const entries = componentsByName.get(component.name) ?? [];
    entries.push(component);
    componentsByName.set(component.name, entries);
  }
  const npmTree = deps.source === "package-lock.json";
  type LocalPackage = { name: string; dir: string; metadata: NonNullable<LicenseCandidate["localMetadata"]> };
  const localPackagesByName = new Map<string, LocalPackage[]>();
  const localPackagesByDir = new Map<string, LocalPackage>();
  for (const manifest of workspace.manifests) {
    if (!manifest.name) continue;
    try {
      const raw = JSON.parse(readFileInside(dir, join(dir, manifest.label))) as { private?: unknown; license?: unknown; scripts?: unknown };
      const scripts = isRecord(raw.scripts) ? raw.scripts : undefined;
      const local: LocalPackage = { name: manifest.name, dir: posix.dirname(manifest.label), metadata: {
        manifest: manifest.label,
        private: raw.private === true,
        ...(typeof raw.license === "string" ? { license: raw.license } : {}),
        hasInstallScript: scripts !== undefined && ["preinstall", "install", "postinstall"].some((name) => typeof scripts[name] === "string"),
      } };
      localPackagesByDir.set(local.dir, local);
      localPackagesByName.set(local.name, [...(localPackagesByName.get(local.name) ?? []), local]);
    } catch {
      // collectWorkspaceManifests already records unreadable manifests in the scope receipt.
    }
  }
  const unresolved = new Map<string, LicenseCandidate>();
  const directResolved = new Set<string>();
  const ordinaryDeclaredNames = new Set<string>();
  const localWorkspaceNames = new Set<string>();
  const uncertainAliasPaths = new Set<string>();
  const ordinaryProvenPaths = new Set<string>();
  const aliasCandidate = (name: string, declared: string, direct: boolean, ownerPath?: string): LicenseCandidate => {
    const target = npmAliasTarget(declared);
    return { name, direct, unresolvedAlias: { declared, ...(target ? { targetName: target.name, range: target.range } : {}), ...(ownerPath ? { ownerPath } : {}) } };
  };
  const localDeclaration = (manifest: string, name: string, specifier: string, installation?: DependencyInstallation): LocalPackage | undefined => {
    if (specifier.startsWith("workspace:")) {
      const matches = localPackagesByName.get(name) ?? [];
      return matches.length === 1 ? matches[0] : undefined;
    }
    const localPrefix = /^(?:file|link|portal):(.*)$/.exec(specifier);
    if (localPrefix) {
      const target = localPrefix[1]!;
      if (target.length === 0 || posix.isAbsolute(target)) return undefined;
      const targetDir = posix.normalize(posix.join(posix.dirname(manifest), target));
      if (targetDir.startsWith("../")) return undefined;
      const local = localPackagesByDir.get(targetDir);
      return local?.name === name ? local : undefined;
    }
    if (installation?.localPath) {
      const local = localPackagesByDir.get(installation.localPath);
      return local?.name === name ? local : undefined;
    }
    return undefined;
  };
  for (const manifest of workspace.manifests) {
    for (const section of [...RANGE_SECTIONS, "peerDependencies"] as const) {
      for (const [name, specifier] of Object.entries(manifest[section] ?? {})) {
        // npm's optionalDependencies override the same key in dependencies.
        if (section === "dependencies" && Object.hasOwn(manifest.optionalDependencies ?? {}, name)) continue;
        if (typeof specifier === "string" && specifier.startsWith("npm:")) {
          const declarationKey = `alias\u0000${manifest.label}\u0000${name}\u0000${specifier}`;
          const target = npmAliasTarget(specifier);
          const installation = npmTree ? visibleInstallation(installations, manifest.label, name) : undefined;
          const origin = installation && deps.licenseOrigins.find((entry) => entry.path === installation.path);
          if (target && installation?.version && origin?.explicitName && installation.name === target.name && aliasVersionMatches(installation.version, target.range)) {
            directResolved.add(`${installation.name}\u0000${installation.version}`);
          } else {
            // Success in another manifest never erases this declaration's unresolved coverage.
            unresolved.set(declarationKey, aliasCandidate(name, specifier, true, manifest.label));
          }
          if (installation && !origin?.explicitName) uncertainAliasPaths.add(installation.path);
          if (!npmTree && target) {
            const resolved = deps.licenseOrigins.find((entry) => entry.aliasSpecifier === specifier && entry.explicitName &&
              entry.component.name === target.name && aliasVersionMatches(entry.component.version, target.range));
            if (resolved) {
              directResolved.add(`${resolved.component.name}\u0000${resolved.component.version}`);
              unresolved.delete(declarationKey);
            }
          }
        } else {
          // Ordinary declarations retain their existing name-based reach.
          ordinaryDeclaredNames.add(name);
          const matches = componentsByName.get(name) ?? [];
          const selectedInstallation = visibleInstallation(installations, manifest.label, name);
          const installation = npmTree ? selectedInstallation : undefined;
          const local = typeof specifier === "string" ? localDeclaration(manifest.label, name, specifier, selectedInstallation) : undefined;
          if (local) {
            localWorkspaceNames.add(name);
            // A root and one or more workspace consumers can all declare the same owned package.
            // The metadata population is the proved package manifest, not the number of incoming
            // declarations, so bind repeated references to one stable local identity.
            unresolved.set(`local\u0000${local.metadata.manifest}`, { name, direct: true, localMetadata: local.metadata });
            continue;
          }
          if (typeof specifier === "string" && (/^(?:workspace|file|link|portal):/.test(specifier) || selectedInstallation?.localPath)) {
            localWorkspaceNames.add(name);
            unresolved.set(`ordinary\u0000${manifest.label}\u0000${name}`, aliasCandidate(name, specifier, true, manifest.label));
            continue;
          }
          if (matches.length === 0) unresolved.set(`ordinary\u0000${name}`, { name, direct: true });
          for (const component of matches) directResolved.add(`${component.name}\u0000${component.version}`);
          if (npmTree) {
            if (installation?.version && installation.name === name && typeof specifier === "string" && aliasVersionMatches(installation.version, specifier)) ordinaryProvenPaths.add(installation.path);
          }
        }
      }
    }
  }
  if (npmTree) {
    for (const edge of deps.rangeScopes[0]?.edges ?? []) {
      const installation = visibleInstallation(installations, `${edge.ownerPath}/package.json`, edge.name);
      if (!edge.range.startsWith("npm:")) {
        if (installation?.version && installation.name === edge.name && aliasVersionMatches(installation.version, edge.range)) ordinaryProvenPaths.add(installation.path);
        continue;
      }
      const target = npmAliasTarget(edge.range);
      const origin = installation && deps.licenseOrigins.find((entry) => entry.path === installation.path);
      if (target && installation?.version && origin?.explicitName && installation.name === target.name && aliasVersionMatches(installation.version, target.range)) continue;
      unresolved.set(`transitive\u0000${edge.ownerPath}\u0000${edge.name}\u0000${edge.range}`, aliasCandidate(edge.name, edge.range, false, edge.ownerPath));
      if (installation && !origin?.explicitName) uncertainAliasPaths.add(installation.path);
    }
  }
  for (const alias of deps.unresolvedLockAliases) {
    if (alias.path === `node_modules/${alias.name}` && workspace.manifests.some((manifest) =>
      manifest.label === "package.json" && ([...RANGE_SECTIONS, "peerDependencies"] as const).some((section) => {
        // peerDependencies values are not checked when the manifest is read, so this can be any JSON value.
        const declared: unknown = manifest[section]?.[alias.name];
        return typeof declared === "string" && declared.startsWith("npm:");
      }))) continue;
    if (![...unresolved.values()].some((candidate) => candidate.name === alias.name && candidate.unresolvedAlias?.declared === alias.declared)) {
      unresolved.set(`lock\u0000${alias.path}\u0000${alias.declared}`, aliasCandidate(alias.name, alias.declared, false, alias.path));
    }
  }
  const candidates: LicenseCandidate[] = [];
  const accepted = new Map<string, SbomComponent>();
  for (const origin of deps.licenseOrigins) {
    const c = origin.component;
    if (origin.path && localPackagesByDir.has(origin.path)) continue;
    // The manifest-only inventory records declaration specifiers in `version`; an npm:
    // value is not an installed version or a license lookup coordinate.
    if (deps.source === "package.json" && typeof c.version === "string" && c.version.startsWith("npm:")) continue;
    if (deps.source === "package.json" && localWorkspaceNames.has(c.name)) continue;
    if (origin.aliasSpecifier && !origin.explicitName) {
      if (![...unresolved.values()].some((candidate) => candidate.name === c.name && candidate.unresolvedAlias?.declared === origin.aliasSpecifier)) {
        unresolved.set(`yarn\u0000${c.name}\u0000${origin.aliasSpecifier}`, aliasCandidate(c.name, origin.aliasSpecifier, false));
      }
      continue;
    }
    if (origin.path && uncertainAliasPaths.has(origin.path) && !origin.explicitName && !ordinaryProvenPaths.has(origin.path)) continue;
    accepted.set(`${c.name}\u0000${c.version}`, c);
  }
  for (const name of ordinaryDeclaredNames) {
    const key = `ordinary\u0000${name}`;
    if (![...accepted.values()].some((component) => component.name === name) && ![...unresolved.values()].some((candidate) => candidate.name === name)) unresolved.set(key, { name, direct: true });
  }
  // 512-R1-1: which manifest declarations print alike once stripped, told apart by name and raw spec (reportVersions).
  const printed = deps.source === "package.json"
    ? reportVersions([...accepted.values()].map((c) => ({ name: c.name, raw: c.version, where: c.dev ? "devDependencies" : "dependencies" })), declaredSpecForReport)
    : undefined;
  for (const c of accepted.values()) {
    candidates.push({
      name: c.name,
      ...(c.version ? { version: c.version } : {}),
      ...(printed ? { section: c.dev ? "devDependencies" as const : "dependencies" as const } : {}),
      ...(printed && c.version && printed(c.name, c.version) !== declaredSpecForReport(c.version) ? { printsAlike: true as const } : {}),
      ...(c.license ? { license: c.license } : {}),
      ...(c.hasInstallScript !== undefined ? { hasInstallScript: c.hasInstallScript } : {}),
      direct: directResolved.has(`${c.name}\u0000${c.version}`),
    });
  }
  candidates.push(...unresolved.values());
  return {
    candidates,
    source: deps.source,
    completeness: deps.completeness,
    ...(deps.lockfileAbsent ? { lockfileAbsent: true as const } : {}),
    note: deps.note,
    direct: candidates.filter((c) => c.direct).length,
    transitive: candidates.filter((c) => !c.direct).length,
    rangeScopes: deps.rangeScopes,
    declaredFrom: {
      manifests: workspace.manifests.length,
      source: workspace.source,
      unresolvedGlobs: workspace.unresolvedGlobs,
      unreadable: workspace.unreadable,
      declarationUnread: workspace.declarationUnread,
      treeSearch: workspace.treeSearch,
      searchGaps: workspace.searchGaps,
    },
  };
}

// purl (package-URL) for an npm component. The scope's leading "@" is percent-encoded; the "/"
// separating namespace from name is not. Every other character valid in an npm name is URL-safe.
function purl(c: SbomComponent): string {
  return `pkg:npm/${c.name.replace(/^@/, "%40")}@${encodeURIComponent(c.version)}`;
}

// The pinned CycloneDX 1.5 enum owns ID admission. Other lockfile labels stay names;
// whitespace alone establishes neither an SPDX ID nor a valid compound expression.
const CYCLONEDX_SPDX_IDS = new Set<string>((JSON.parse(readFileSync(
  new URL("./__fixtures__/schemas/cyclonedx-1.5/spdx.schema.json", import.meta.url), "utf8",
)) as { enum: string[] }).enum);

function supportedLicenseExpression(value: string): boolean {
  // Keep exceptionally large package metadata as a literal name instead of parsing it.
  if (value.length > 4096) return false;
  try { parseSpdxExpression(value); return true; }
  catch { return false; }
}

function licenses(c: SbomComponent): object[] | undefined {
  if (!c.license) return undefined;
  if (CYCLONEDX_SPDX_IDS.has(c.license)) return [{ license: { id: c.license } }];
  if (supportedLicenseExpression(c.license)) return [{ expression: c.license }];
  return [{ license: { name: c.license } }];
}

// npm records Subresource Integrity (`sha512-<base64>`); CycloneDX wants an algorithm name and a
// hex digest. A hash Harvey cannot convert is omitted rather than emitted in the wrong encoding —
// a consumer verifying against a malformed digest gets a mismatch, which is worse than no hash.
const SRI_ALG: Record<string, string> = { sha1: "SHA-1", sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512" };
const SRI_BYTES: Record<string, number> = { sha1: 20, sha256: 32, sha384: 48, sha512: 64 };

function hashes(c: SbomComponent): object[] | undefined {
  const [, alg, b64] = /^(sha1|sha256|sha384|sha512)-(.+)$/.exec(c.integrity ?? "") ?? [];
  if (!alg || !b64) return undefined;
  // Buffer's base64 decoder is deliberately forgiving: it silently ignores invalid characters
  // and accepts truncated input. An SBOM digest is a verification claim, so require standard,
  // canonical base64 and the exact byte length for the named algorithm before publishing it.
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(b64)) return undefined;
  const digest = Buffer.from(b64, "base64");
  if (digest.length !== SRI_BYTES[alg] || digest.toString("base64") !== b64) return undefined;
  return [{ alg: SRI_ALG[alg], content: digest.toString("hex") }];
}

export function buildSbom(dir: string, opts: { targetName?: string; timestamp?: string } = {}): { bom: object; warning?: string } {
  const deps = collectDependencies(dir);
  // Alias declarations name an install path, not necessarily the package published at that path.
  // licenseScope owns that proof boundary for every supported lockfile format; reuse its accepted
  // coordinates to distinguish the installation path from the published package identity.
  const scope = licenseScope(dir);
  const acceptedCoordinates = new Set(scope.candidates
    .filter((candidate) => candidate.version && !candidate.unresolvedAlias)
    .map((candidate) => `${candidate.name}\u0000${candidate.version}`));
  const components = deps.components.filter((component) => acceptedCoordinates.has(`${component.name}\u0000${component.version}`));
  const aliasGaps = [...new Map(scope.candidates
    .filter((candidate) => candidate.unresolvedAlias)
    .map((candidate) => {
      const alias = candidate.unresolvedAlias!;
      const owner = alias.ownerPath ? ` at ${alias.ownerPath}` : "";
      const reach = candidate.direct ? "direct" : "transitive";
      const value = `${reach} alias ${candidate.name} declares ${aliasForReport(alias.declared)}${owner}; published identity and selected version are unproved`;
      return [`${candidate.name}\u0000${alias.declared}\u0000${alias.ownerPath ?? ""}`, value] as const;
    })).values()];
  const completeness: SbomCompleteness = aliasGaps.length > 0 && deps.completeness === "complete" ? "incomplete" : deps.completeness;
  const note = aliasGaps.length > 0 ? `${deps.note} Unresolved alias identity: ${aliasGaps.join("; ")}.` : deps.note;
  // GitLab #2700, 512-R1-1: a manifest-only inventory's versions are the declared specifiers, matched above raw and
  // printed through manifestVersionForReport, the same text the license coordinate prints.
  const printedVersions = new Map(scope.candidates.flatMap((candidate) => candidate.section === undefined || candidate.version === undefined ? []
    : [[`${candidate.name}\u0000${candidate.version}`, manifestVersionForReport(candidate.version, candidate.section, candidate.printsAlike)] as const]));
  const shown = (c: SbomComponent): SbomComponent => ({ ...c, version: printedVersions.get(`${c.name}\u0000${c.version}`) ?? c.version });
  const ref = (c: SbomComponent): string => `${c.name}@${shown(c).version}`;
  const componentHashes = new Map(components.map((component) => [component, hashes(component)]));

  const bom = {
    $schema: "http://cyclonedx.org/schema/bom-1.5.schema.json",
    bomFormat: "CycloneDX",
    specVersion: SPEC_VERSION,
    version: 1,
    metadata: {
      timestamp: opts.timestamp ?? new Date().toISOString(),
      tools: { components: [{ type: "application", name: "Harvey", publisher: "Harvey" }] },
      component: { type: "application", "bom-ref": "root", name: opts.targetName ?? "target" },
      properties: [
        { name: "harvey:completeness", value: completeness },
        { name: "harvey:source", value: deps.source },
        { name: "harvey:note", value: note },
        ...aliasGaps.map((value) => ({ name: "harvey:unresolved-alias", value })),
        // #1079: licenses and hashes are the two fields a buyer checks, and how many components
        // actually carry them depends on the lockfile format (package-lock records both; pnpm and
        // yarn record only the integrity hash). State the coverage rather than letting a
        { name: "harvey:license-coverage", value: `${components.filter((c) => c.license).length}/${components.length} components carry a license from ${deps.source}` },
        { name: "harvey:hash-coverage", value: `${components.filter((c) => componentHashes.get(c)).length}/${components.length} components carry a valid integrity hash from ${deps.source}` },
      ],
    },
    components: components.map((c) => ({
      type: "library",
      "bom-ref": ref(c),
      name: c.name,
      version: shown(c).version,
      purl: purl(shown(c)),
      // CycloneDX scope: dev-only dependencies are not part of the shipped artifact.
      ...(c.dev ? { scope: "optional" as const } : {}),
      ...(licenses(c) ? { licenses: licenses(c) } : {}),
      ...(componentHashes.get(c) ? { hashes: componentHashes.get(c) } : {}),
    })),
    // CycloneDX's own completeness statement. Kept alongside the properties above because a
    // consumer that ignores compositions must still be told, and vice versa.
    compositions: [{ aggregate: completeness, dependencies: ["root"] }],
  };

  return { bom, ...(completeness === "complete" ? {} : { warning: note }) };
}
