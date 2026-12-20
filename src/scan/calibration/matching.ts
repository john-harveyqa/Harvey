// Matching (GitLab #1120): which findings a corpus entry is scored against, and the checks on the
// `match` keys that decide it. Pure over explicit rows — this module never imports the registry, so
// a scorer or checker can be exercised on any corpus (or on a planted control) without dragging the
// 1,200-row answer key in.

import type { Finding } from "../../findings.js";
import type { CorpusEntry } from "./types.js";

// `location` may be an absolute path rooted in the environment-dependent checkout (e.g. a tool
// invoked against an absolute target dir), so it can carry arbitrary text — like a worktree
// directory name — that has nothing to do with the finding. Strip that prefix before the location
// enters the keyword-matching haystack, so a corpus `match` keyword does not spuriously match the
// checkout path instead of the finding (issue #86).
function normalizeLocation(location: string): string {
  const cwdPrefix = `${process.cwd()}/`;
  if (location.startsWith(cwdPrefix)) return location.slice(cwdPrefix.length);
  const anchorIndex = location.lastIndexOf("targets/");
  const atSegmentStart = anchorIndex === 0 || location[anchorIndex - 1] === "/" || location[anchorIndex - 1] === "\\";
  return anchorIndex !== -1 && atSegmentStart ? location.slice(anchorIndex) : location;
}

function haystack(f: Finding): string {
  return `${f.id} ${f.title} ${f.taxonomy} ${f.evidence} ${normalizeLocation(f.location)}`.toLowerCase();
}

// Dependency findings label their location "<manifestPath> (<pkg>)" — see checkNextVersionCVEs.
// Pull the manifest segment back out so an entry can be pinned to one manifest.
function manifestOf(location: string): string | undefined {
  const m = /^(.*?)\s*\([^()]*\)\s*$/.exec(normalizeLocation(location));
  return m?.[1]?.toLowerCase();
}

// GitLab#3193: a key written as a finding id (DEP-OSV-00, SUP-NO-LOCKFILE) names the row it is about, so
// it is held against the finding's own id and not its prose. As a prose keyword it matched any row that
// merely QUOTED that id: PR 181's wording "(DEP-OSV-00 reports this assessment as its own row)" in
// SUP-SCOPE-00 made that row, which carries no precisionTier, a match of P-DEP-OSV-COVERAGE-NOT-ASSESSED,
// and the scorer refused the run. An id is the whole key, or the key followed by a per-location suffix
// (SUP-NO-LOCKFILE-<manifest>). Advisory numbers (CVE-, CWE-) are prose, not rule ids.
function isFindingIdKey(key: string): boolean {
  return /^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$/.test(key) && !/^(?:CVE|CWE)-/.test(key);
}

function keyMatches(key: string, f: Finding, hay: string): boolean {
  if (!isFindingIdKey(key)) return hay.includes(key.toLowerCase());
  const id = f.id.toLowerCase();
  const k = key.toLowerCase();
  return id === k || id.startsWith(`${k}-`);
}

// A finding is relevant to an entry when its location contains the entry's location substring
// and (if the entry lists keywords) at least one keyword appears anywhere in the finding text.
// An entry that declares a `manifest` additionally requires an EXACT manifest match, so a bare
// package name does not cross-match another fixture's manifest (#253).
export function relevantFindings(entry: CorpusEntry, findings: Finding[]): Finding[] {
  const loc = entry.location.toLowerCase();
  const keys = entry.match;
  const manifest = entry.manifest?.toLowerCase();
  return findings.filter((f) => {
    if (!f.location.toLowerCase().includes(loc)) return false;
    // GitLab #1993: a secret row's location leads with its pass (`[source] app/scripts/helper.ts:6`); the root is what follows it.
    if (entry.rootOnly && !normalizeLocation(f.location).replace(/^\[[\w-]+\]\s+/, "").toLowerCase().startsWith(loc)) return false;
    if (manifest !== undefined && manifestOf(f.location) !== manifest) return false;
    if (!keys) return true;
    const hay = haystack(f);
    return keys.some((k) => keyMatches(k, f, hay));
  });
}

// #1355: a `match` keyword that is a substring of the entry's OWN location is vacuous. Every
// finding that survives the location filter carries that location in the haystack (directly, and
// again inside the path-derived ids the AST detectors mint), so such a key is satisfied by ANY
// finding on the fixture — including one for an entirely different defect. On a POSITIVE that is
// the #1062 masking shape: the detection the row exists to score can go silent while the row stays
// green (MEASURED on P-OWASP-MT-CLIENT-TENANT, whose `["tenant"]` key on client-supplied-tenant.ts
// scored an unrelated XSS finding as a full pass). MEASURED 2026-07-28 over the whole corpus: 59
// such keys on 58 entries, 39 of them positives.
//
// Both shapes are reported: the raw location, and the location with every non-alphanumeric run
// collapsed to "-", which is how a detector-minted id embeds the path (e.g.
// AUTH-client-supplied-tenant-tenantId-src-owasp-mt-client-supplied-tenant-ts-2).
//
// On a NEGATIVE the vacuity runs the safe way — a wider relevant set can only make the row fail —
// but the key is still a lie about what the entry discriminates, and the honest spelling is no
// `match` at all. Both kinds are reported so the corpus stays free of the shape.
//
// #1560 — THE CHECK FOLLOWS THE SHAPE, NOT ONE CORPUS'S TYPE. Until 2026-07-31 this was typed over
// `CorpusEntry`, and CLAUDE.md's "0 vacuous keys" read as repo-wide while `SemanticEntry`
// (semantic-corpus.ts) carried the identical location+keyword pair, an identical matcher, and had
// never been swept — #1185 found 6 live vacuous keys there, one of which scored a plpgsql-SQLi
// finding as a catch for an unrelated entry and inflated a measured recall figure. The rule is a
// property of the SHAPE, so the checker takes the shape: `MatchKeyedRow`. The registry of every
// corpus carrying it is `match-keyed-corpora.ts`, which is discovery-backed — a THIRD declaration of
// the shape that nobody registers fails loud instead of joining SemanticEntry in the dark.
export interface MatchKeyedRow {
  id: string;
  kind: "positive" | "negative";
  /** Any-of, as both consumers use it: a finding is relevant if its location contains one of these. */
  locations: string[];
  match?: string[];
  /** Any-of groups, each all-of, used for order-independent semantic mechanisms. */
  matchAll?: string[][];
}

export interface SelfMatchingKeyRow {
  id: string;
  kind: MatchKeyedRow["kind"];
  location: string;
  keys: string[];
}

export function selfMatchingKeys(rows: readonly MatchKeyedRow[]): SelfMatchingKeyRow[] {
  const out: SelfMatchingKeyRow[] = [];
  for (const e of rows) {
    if (!e.match && !e.matchAll) continue;
    const offending = new Map<string, string[]>(); // location -> keys it swallows
    for (const location of e.locations) {
      const raw = location.toLowerCase();
      const hyphenated = raw.replace(/[^a-z0-9]+/g, "-");
      const direct = (e.match ?? []).filter((k) => raw.includes(k.toLowerCase()) || hyphenated.includes(k.toLowerCase()));
      const grouped = (e.matchAll ?? []).filter((group) =>
        group.length > 0 && group.every((k) => raw.includes(k.toLowerCase()) || hyphenated.includes(k.toLowerCase())),
      ).flat();
      const keys = [...direct, ...grouped];
      if (keys.length) offending.set(location, keys);
    }
    if (offending.size === 0) continue;
    out.push({
      id: e.id,
      kind: e.kind,
      location: [...offending.keys()].join(", "),
      keys: [...new Set([...offending.values()].flat())],
    });
  }
  return out;
}

/** A `CorpusEntry` in the shape the checker takes. One location; `SemanticEntry` supplies several. */
export function corpusMatchKeyedRows(corpus: readonly CorpusEntry[]): MatchKeyedRow[] {
  return corpus.map((e) => ({ id: e.id, kind: e.kind, locations: [e.location], match: e.match }));
}

// #1388 — the OMISSION half of #1355's masking shape, and the reason `match` is effectively
// mandatory on a positive. `relevantFindings` short-circuits `if (!keys) return true`, so a positive
// with NO `match` list accepts EVERY finding at its location, whatever defect that finding is for —
// the same masking a self-matching key produces, reached by leaving the field out, and invisible to
// a check keyed on the presence of `match`.
//
// MEASURED 2026-07-31 over the whole corpus, the predicate being
// `e.kind === "positive" && !e.match?.length`: 37 of 493 positives had no key, and all 37 accepted a
// synthetic control finding planted at their own location. Every one has since been keyed, and the
// worst of them were not theoretical — P-RLS-DISABLED (`audit_logs`) drew FOUR live Splinter lints
// of which only one was the `rls_disabled_in_public` it exists to score, and P-RLS-ENABLED-NO-POLICY
// (`reports`) drew EIGHT including a storage-bucket finding for an entirely different class
// (measured against a live `supabase start` stack the same day).
export function unkeyedPositives(corpus: readonly CorpusEntry[]): CorpusEntry[] {
  return corpus.filter((e) => e.kind === "positive" && !e.match?.length);
}
