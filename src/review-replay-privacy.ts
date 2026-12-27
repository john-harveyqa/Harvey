// What a review-replay case may not carry into this public repository (GitLab #3410). A case's free text is
// mostly reduced from a private merge request description, and branch commits reach main unchanged.
//
// The rules are shapes, so they hold only what a shape can show. A measurement of an audited tree that names
// no product, a shortened revision and a client's name in a sentence are read by a person or by nobody: the
// authoring rule in the cases file's `about` text is what covers those.
//
// Nothing here returns the matched text: a failure is printed in a public check log.
import { holdsKnownCredential } from "./review-egress-prose.js";

export type PrivacyRule = "private-note" | "digest" | "foreign-revision" | "private-url" | "engagement-name" | "local-path" | "mail-address" | "product-measurement" | "credential";

// The operator's own products, as main's cases already name them.
const PRODUCT = "(?:ATC|AoP|atc-fresh)";
// A count or a timing, shaped like `7013 of 8861`, `7013/8861`, `9,417`, `83.7 s`, `9473 placeholders`, `93 changed`.
const MEASURE = "(?:\\d+\\s?/\\s?\\d+|\\d+\\s+of\\s+\\d+|\\d{1,3}(?:,\\d{3})+|\\d+(?:\\.\\d+)?\\s?(?:ms|s|min)(?![\\w-])|\\d+\\s+(?:changed|(?:[a-z-]+\\s+)?(?:files?|findings?|previews?|rows?|lines?|tables?|routes?|tests?|redactions?|placeholders?)(?![\\w-])))";

// A slash of a local path, with the backslashes quoted JSON may write before it, and the places a path may open,
// both as `localPathRe` in src/review-threads-github.ts reads them (GitLab #3576). src/review-replay-cases-privacy.test.ts
// asks both rules about the same spellings.
const SLASH = String.raw`\\{0,8}\/`;
const PATH_OPENS = String.raw`(?:(?<![\w.~-])|(?<=\\(?:[nrtbfv0]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}))|(?<=(?:\x1b|\\(?:u001[bB]|x1[bB]|033|e))\[[0-9;:?]*[A-Za-z]))`;
// The roots src/review-threads-github.ts replaces in a public post. A root with nothing under it names no one's machine.
// Under a users' root any directory name counts, as there (366-R1-2); under the others it opens with a letter, digit,
// `_` or `-`, after a dot or not.
// The order of `PATH_STOP` there, whitespace last: the spawn guard reads a string that opens with an escape and a
// quote as a piece of a child_process loader.
const PATH_STOPS = "<>()[\\]{},;|`'\"\\s";
const USER_ROOTS = "Users|home|Volumes";
const OTHER_ROOTS = ["root", `private${SLASH}(?:tmp|var)`, `var${SLASH}(?:folders|tmp)`, "tmp"].join("|");
const UNDER_A_ROOT = `(?:${SLASH}(?:${USER_ROOTS})${SLASH}[^/${PATH_STOPS}]|(?:${SLASH}(?:${OTHER_ROOTS})|~)${SLASH}\\.?[\\p{L}\\p{N}_-])`;
const LOCAL_PATH_SHAPE = `${PATH_OPENS}${UNDER_A_ROOT}[^${PATH_STOPS}]*|(?<![\\w])[A-Za-z]:\\\\{1,2}Users\\\\{1,2}[\\w.-]+`;

const PATTERNS: Record<Exclude<PrivacyRule, "foreign-revision" | "credential">, RegExp> = {
  // A GitLab note id has seven digits or more, so `note 8` and `note, 2026-10-01` are not one. Each id in
  // `notes 1234567 and 2345678` counts, and `#note_` covers a note's URL or link.
  "private-note": /#note_\d+|(?<=(?<![A-Za-z])[Nn]otes?[\s`#_:(/]{0,4}(?:\d{7,}`?(?:\s*,\s*|\s+and\s+)`?){0,8})(?<!\d)\d{7,}/g,
  // A 64-hex run, a hex value written after `sha256` (also cut short), or a subresource-integrity value.
  digest: /sha-?256[\s:=`'"(]{0,5}[0-9a-f]{7,}|sha(?:256|384|512)-[A-Za-z0-9+/]{30,}|(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])/gi,
  // Harvey's issue and code host before 2026-12, and still its issue tracker: every project there is private.
  "private-url": /(?:https?:\/\/|git@|ssh:\/\/[\w.-]*@?)(?:[\w.-]+\.)?gitlab\.com[/:][\w.~%-]+/gi,
  // Where engagement output lives and how it is named: `~/harvey-engagements/<slug>/`
  // (docs/runbooks/engagement-access.md, "Where client secrets live"), `audit-runs/` (.gitignore),
  // `engagement-findings.json`, `engagement-meta.json` and `engagement.sarif`
  // (docs/runbooks/full-engagement-run.md, step 7), and `findings.<client>.json` (src/cli/fix-execute.ts).
  // The suffixes let through are CLI output names and the two files tracked under report-template/.
  "engagement-name": /(?<![\w-])(?:harvey-engagements|engagements|audit-runs)\/[\w.-]+|(?<![\w-])engagement(?:-[\w-]+)?\.(?:json|sarif|pdf|html|csv|xlsx)(?![\w-])|(?<![\w-])findings\.(?!(?:atc|aop|quality|lh|perf|annotated)\.json)[\w-]+\.json(?![\w-])/g,
  "local-path": new RegExp(LOCAL_PATH_SHAPE, "gu"),
  // Reserved example domains and an SSH remote's `git@host` are not addresses of a person.
  "mail-address": /(?<![\w.+-])(?!git@(?:github|gitlab)\.com)[\w.+-]+@(?!(?:[\w-]+\.)*(?:example\.(?:com|org|net)|[\w-]+\.(?:test|invalid|example))(?![\w-]))(?:[\w-]+\.)+[A-Za-z]{2,}(?![\w-])/gi,
  // A product name with a count or timing after it in the same sentence or table row, or before it as
  // `N of AoP's M`.
  "product-measurement": new RegExp(`(?<![\\w.-])${PRODUCT}(?![\\w-])(?=(?:[^.\\n|;]|\\.(?=\\w)){0,60}?(?<![\\w#.])${MEASURE}|\\s*\\|\\s*\\d)|\\d+\\s+of\\s+${PRODUCT}['’]s\\s+\\d+`, "g"),
};

const REVISION = /(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])/gi;

/** How often each rule matches one string. `own` is the case's base and head, the two revisions it may cite. */
export function privacyHits(text: string, own: readonly string[] = []): Partial<Record<PrivacyRule, number>> {
  const hits: Partial<Record<PrivacyRule, number>> = {};
  const add = (rule: PrivacyRule, n: number): void => { if (n) hits[rule] = (hits[rule] ?? 0) + n; };
  for (const [rule, re] of Object.entries(PATTERNS)) add(rule as PrivacyRule, [...text.matchAll(re)].length);
  add("foreign-revision", [...text.matchAll(REVISION)].filter((m) => !own.includes(m[0].toLowerCase())).length);
  // The shared check answers yes or no, so it is asked of each word in turn. The spaces inside a PEM marker
  // do not end a word, or the marker would be cut apart.
  add("credential", text.split(/(?<!BEGIN(?: [A-Z0-9]+)*)\s+|[^\w. \s-]+/).filter(holdsKnownCredential).length);
  return hits;
}

/** Case id (or the other entry's name) to the rules it matches and how often. */
export type PrivacyCounts = Record<string, Partial<Record<PrivacyRule, number>>>;

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  return value !== null && typeof value === "object" ? Object.values(value).flatMap(strings) : [];
}

/** Every string of every case except `base` and `head`, and of everything else the cases file holds. */
export function privacyCounts(casesText: string): PrivacyCounts {
  const { cases = [], escapeExclusions = [], notReplayable = [], ...rest } = JSON.parse(casesText) as { cases?: Record<string, unknown>[]; escapeExclusions?: { issue: number }[]; notReplayable?: unknown[] };
  const entries: [string, unknown, string[]][] = [
    ...cases.map(({ base, head, ...c }): [string, unknown, string[]] => [String(c.id), c, [String(base), String(head)]]),
    ...escapeExclusions.map((x): [string, unknown, string[]] => [`escapeExclusions:${x.issue}`, x, []]),
    ...notReplayable.map((x, i): [string, unknown, string[]] => [`notReplayable:${i}`, x, []]),
    ["(file header)", rest, []],
  ];
  const counts: PrivacyCounts = {};
  for (const [name, value, own] of entries) {
    for (const text of strings(value)) {
      for (const [rule, n] of Object.entries(privacyHits(text, own)) as [PrivacyRule, number][]) {
        const found = (counts[name] ??= {});
        found[rule] = (found[rule] ?? 0) + n;
      }
    }
  }
  return counts;
}

/**
 * Where `counts` and the baseline differ. `over` is text to reduce; `under` is a baseline row left above what
 * is there, which would excuse the next addition, so it fails too.
 */
export function privacyDrift(counts: PrivacyCounts, baseline: PrivacyCounts): { over: string[]; under: string[] } {
  const over: string[] = [];
  const under: string[] = [];
  for (const name of new Set([...Object.keys(counts), ...Object.keys(baseline)])) {
    for (const rule of new Set([...Object.keys(counts[name] ?? {}), ...Object.keys(baseline[name] ?? {})]) as Set<PrivacyRule>) {
      const found = counts[name]?.[rule] ?? 0;
      const row: unknown = baseline[name]?.[rule];
      const allowed = row === undefined ? 0 : (row as number);
      // Anything else compares false both ways below, which would excuse the whole row.
      if (!Number.isInteger(allowed) || allowed < 0) over.push(`${name}: rule ${rule} has a baseline count that is not a whole number of 0 or more`);
      else if (found > allowed) over.push(`${name}: rule ${rule} matches ${found}, ${allowed} excused; reduce the text to the code change (the baseline is never raised)`);
      if (found < allowed) under.push(`${name}: rule ${rule} matches ${found}, ${allowed} excused; ${found === 0 ? "remove the row" : `lower it to ${found}`} (--update-baseline does)`);
    }
  }
  return { over, under };
}
