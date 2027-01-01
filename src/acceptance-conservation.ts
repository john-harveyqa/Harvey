// Gate 1 + Gate 2 of the prevention program (#1315, #1316) — conservation of ACCEPTANCE CRITERIA.
//
// Harvey already has a conservation gate one layer down: a detector can work while its finding
// never reaches the deliverable, so validate-conservation asserts produced == delivered. The issue
// tracker has the identical defect one layer UP. `Closes #N` fires on merge with nothing verifying
// N's acceptance criteria — a PR can do real work, pass every check, and close an issue whose bar
// it did not meet. Same shape, different layer: **stated is not met**. An audit of 562 closed
// issues on 2026-07-27 found ~60 closed with unmet criteria, and in almost every case the executor
// was HONEST in the PR body and the merge happened anyway (#1206's body was headed
// "## Does NOT close #1206"; #743's contained a section headed "Why this stays open").
//
// The mechanism: a PR carrying a closing keyword must map EVERY acceptance bullet in the issue it
// closes to exactly one of four dispositions, in the PR body:
//
//   ACCEPTANCE #1315.1 met: <evidence — a command, a file path, or a test name>
//   ACCEPTANCE #1315.2 split: #1400
//   ACCEPTANCE #1315.3 relayed: <the operator question, which must also be recorded ON the issue>
//   ACCEPTANCE #1315.4 ruled-unmet: operator @login — <the operator's terminal ruling>
//   ACCEPTANCE #1315 no-stated-criteria: <what the bar was>   ← only when the issue states none
//
// An unmapped bullet fails. A `met` with no evidence shape fails — a bare "done" is an unmapped
// bullet wearing a disposition. `relayed` is first-class because the audits found "supervised path"
// TERMINATING issues rather than producing a question, while no executor had an honest terminal
// form after the operator refused. `ruled-unmet` is that terminal form: accounted for, explicitly
// NOT delivered, and structurally attributed to the operator who made the ruling (#1791).
//
// Gate 2 (#1316) is the `split` disposition's liveness half, and is what makes `split` trustworthy:
// deferring to an issue nobody checked was still open is indistinguishable in outcome from not
// deferring at all. #715 deferred to #161, which had closed NINE MINUTES earlier, and #161's own
// closing comment deferred the same work back to #715 (verified 2026-07-27: #161 closed
// 2026-07-22T01:46:54Z, #715 at 01:55:56Z). Both closed; the work vanished for 16 days. So every
// remainder reference is checked on three separate conditions — exists, OPEN, cross-linked from the
// original — and the report names WHICH failed, never just that one did.
//
// The two bounds that shape the code below: (1) only bullets at the SHALLOWEST indent of the
// acceptance section are criteria — deeper bullets read as elaboration and are counted and
// reported, not silently dropped; (2) the evidence check reaches TRUTH only as far as a lookup can
// carry it — given an EvidenceWorld it stats a cited path, resolves a `pnpm <script>` against
// package.json and holds a quoted test name to the suite, and beyond that (a `node`/`docker`/shell
// command, and any command's OUTPUT) it is still a shape check. It raises the floor; it is not a
// reviewer. The COMPLETE list — including the residual looseness in each evidence shape, what a
// green `cross-linked` row does and does not prove, and which bounds the #1320 audit FALSIFIED on
// 2026-07-27 — is `docs/design/acceptance-conservation.md`, "Deliberate, disclosed bounds", which
// is authoritative. Do not treat this comment as the full set.

// VENUE PARITY (#1562). Both gates read the SAME surface set — this body, every linked PR body, and
// every comment on the issue — and a criterion may be dispositioned exactly ONCE across all of them.
// They did not always agree: the PR-level check read the PR body alone, so a PR whose dispositions
// were ALSO recorded as issue comments passed it, merged, and was then re-opened by the close-time
// gate reading the union. MEASURED 2026-07-30: PRs #1517 and #1519 went green, merged, and the close
// gate re-opened all four issues they closed (#1305, #825, #1469, #1280). A gate that says "safe to
// merge" about a state that is not is a pure false negative, and it surfaces after the merge, where
// it is most expensive. The parity is achieved by TIGHTENING the PR check — never by loosening the
// close check — and both now run the same `checkAcceptance` over the same venues.

type Disposition = "met" | "split" | "relayed" | "ruled-unmet";

interface Criterion {
  /** 1-based, in order of appearance — the index a disposition line names. */
  index: number;
  text: string;
}

/** `url` is the comment permalink, so #1603's flag can name a surface a human can open. */
export interface IssueComment {
  body: string;
  url?: string;
}

export interface IssueRecord {
  number: number;
  state: "OPEN" | "CLOSED";
  body: string;
  /**
   * GitLab #2716: the issue page as GitLab renders `body` (GraphQL `descriptionHtml`, with `data-sourcepos` on
   * every Markdown block). Set by the GitLab reader only; when present the criteria are main's reading of `body`
   * plus every top-level list item the page shows in its Acceptance section (`parseAcceptanceCriteria`).
   */
  bodyHtml?: string;
  comments: IssueComment[];
  /**
   * The PRs GitHub links to this issue as closing it (`closedByPullRequestsReferences`, which the
   * Development sidebar populates too). It lives HERE and not on a caller-supplied input because
   * both gates read their venue set out of the lookup: two lists kept in step is precisely what
   * broke on the comments (#1562) and then again on this field (#1581), where an issue with TWO
   * linked PRs was a venue set the close path read and the PR path did not.
   */
  linkedPrs?: LinkedChange[];
  /** Label names. Absent when the lookup could not read them: the priority check then reports not-assessed, never pass. */
  labelNames?: string[];
}

/**
 * A change linked to an issue: a GitHub closing PR, or a GitLab merged MR that dispositions the issue.
 * The two optional fields are set by the GitLab reader only (GitLab #1385), so a GitHub run is unchanged:
 * `order` is the merge time, which lets a later MR's terminal disposition retire an earlier MR's line
 * (478-R1-1); `dispositionsOnly` limits the venue to its disposition and no-stated-criteria lines for
 * this issue and the remainders of its `split` lines for this issue (478-R1-2, 478-R2-1): its follow-ups and
 * other issues' splits were held when it merged and may since have closed.
 */
export interface LinkedChange {
  ref: string;
  body: string;
  order?: number;
  dispositionsOnly?: boolean;
}

/** The priority labels (GitLab #2592): a follow-up is filed with exactly one of these. */
export const PRIORITY_LABELS: readonly string[] = ["P1", "P2", "P3"];

/**
 * A closing reference as the body wrote it. `repo` is set only when the reference names ANOTHER
 * repository — `owner/repo#7` or an issue URL. Both resolve: `gh issue view 2196 --repo
 * OWASP/CheatSheetSeries` exits 0 (measured 2026-07-27), so the earlier `NOT ASSESSED` row was a
 * property of the lookup this gate chose, not of the reference.
 */
export interface ClosingRef {
  repo?: string;
  number: number;
  /** As written: `#1315`, `owner/repo#7`, or the URL. Used in the report so the reader sees their own text. */
  ref: string;
}

/** A surface disposition lines are read out of, labelled so a DUPLICATE can name where both copies live. */
interface Venue {
  label: string;
  text: string;
  /** See LinkedChange. Absent on every GitHub venue and on issue comments. */
  order?: number;
  /** The issue whose dispositions alone this venue contributes (LinkedChange.dispositionsOnly). */
  onlyIssue?: number;
}

const PR_BODY = "the PR body";

/** `undefined` means the issue DOES NOT EXIST. A fetch that merely failed must never reach here. */
export type IssueLookup = (issue: number, repo?: string) => IssueRecord | undefined;

/**
 * The only `gh` failure a lookup may turn into `undefined`, and therefore into `✗ … does not exist`.
 *
 * A REPOSITORY that fails to resolve is ambiguous: a private repo this token cannot read fails with
 * the same message as one that was never created. Treating that as "does not exist" states as fact
 * something the lookup cannot know — the exact conflation the invariant above forbids — so it is
 * excluded here and the caller stops instead (exit 2, the gate could not RUN). The cross-repo lookup
 * that widened this to `repository` had a live population of 0 of the last 60 merged PRs, which is
 * how a wrong sentinel survives unnoticed.
 */
export function issueDoesNotExist(stderr: string): boolean {
  return /could not resolve to an? (?:issue|pull request)\b/i.test(stderr);
}

interface DispositionLine {
  issue: number;
  index: number;
  disposition: Disposition;
  detail: string;
  line: number;
  /** Which surface it was read from. A line number alone leaves the reader guessing which of two venues holds a duplicate. */
  venue: string;
  /** The merge time of the venue, when the reader supplied one (GitLab only; see LinkedChange). */
  order?: number;
  /**
   * The next line, when it reads as prose continuing this one (#1565). The parser is line-by-line
   * and does NOT join it, so evidence that wraps is judged on its first line alone — the rejection
   * every real executor hit hardest, because it punishes exactly the thorough evidence the gate
   * asks for. Carried here so the failure can SAY that rather than reporting a mystery.
   */
  wrappedInto?: string;
}

interface NoCriteriaLine {
  issue: number;
  bar: string;
  line: number;
  venue: string;
}

/**
 * A `remainder` is work the PR deferred OUT OF an issue it closes; a `follow-up` is work the PR
 * found en route and filed as new (#1048: eight follow-ups were REPORTED to a supervisor and never
 * filed, and nothing read the report). Both are deferrals, both have to point at a live issue, and
 * the kind decides only whether an original exists to cross-link from.
 */
type DeferralKind = "remainder" | "follow-up";

interface RemainderRef {
  kind: DeferralKind;
  remainder: number;
  /** The issue the work was split OUT OF, when the reference is a `split` disposition. */
  original?: number;
  line: number;
  venue: string;
}

interface ParsedBody {
  closes: ClosingRef[];
  /** Closing references whose form resolves to no readable issue — disclosed, never dropped. */
  unresolvedCloses: string[];
  dispositions: DispositionLine[];
  noCriteria: NoCriteriaLine[];
  remainders: RemainderRef[];
  parseErrors: string[];
}

const DECORATION = /^[\s>|*+-]*(?:\[[ xX]\]\s*)?/;
const HEADING = /^(#{1,6})\s+(.*?)\s*$/;
const BOLD_HEADING = /^\*\*(.+?)\*\*:?\s*$/;
const ACCEPTANCE_HEADING = /^\**\s*acceptance\b/i;
const PLAIN_SECTION_LABEL = /^\s*([A-Za-z][A-Za-z0-9 /&()_-]{0,79})\s*:\s*$/;
const BULLET = /^(\s*)(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s*)?(\S.*)$/;
const CHECKLIST = /^\s*[-*+]\s+\[[ xX]\]\s+(\S.*)$/;

// GitHub's closing-keyword parser is NEGATION-BLIND: "does not close #19" closes #19. This regex is
// deliberately just as blind, because the gate has to see exactly what the merge will act on — a
// gate that read the negation would let the exact PR bodies the audits found ("## Does NOT close
// #1206") walk straight through it.
const CLOSING = /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b\s*:?\s+(?<ref>(?:[\w.-]+\/[\w.-]+)?#\d+|https?:\/\/\S+\/issues\/\d+)/gi;

const DISPOSITION_WORDS = "met|split|relayed|ruled-unmet";
const DISPOSITION_LINE = new RegExp(`^ACCEPTANCE\\s+#(\\d+)\\.(\\d+)\\s+(${DISPOSITION_WORDS})\\s*:\\s*(\\S.*)$`, "i");
const NO_CRITERIA_LINE = /^ACCEPTANCE\s+#(\d+)\s+no-stated-criteria\s*:\s*(\S.*)$/i;
const REMAINDER_LINE = /^remainder\s*:\s*#(\d+)\b/i;
// One issue per line, the same shape as `remainder:`. A follow-up reported in prose ("will file a
// follow-up for X") is exactly the unfiled claim #1048 measured, so prose is deliberately not read.
const FOLLOW_UP_LINE = /^follow-up\s*:\s*#(\d+)\b/i;
const RULED_UNMET_DETAIL = /^operator\s+@[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?\s+[—–-]\s+(\S.*)$/i;

const lines = (text: string): string[] => text.replace(/\r\n/g, "\n").split("\n");
const strip = (line: string): string => line.replace(DECORATION, "");

/**
 * #1565 — the near-miss diagnoses. The grammar is exact and the parser is line-by-line, so a line
 * that ALMOST parses fell through to "malformed, expected <grammar>" and the criterion it meant to
 * map was then reported as UNMAPPED somewhere else in the output. Every shape below was hit by a
 * real executor on 2026-07-30 and cost a round trip, because the only way to discover the rule was
 * to trip over it. Each one says what is wrong with THAT LINE.
 */
function malformedDisposition(line: string): string {
  const grammar = "expected `ACCEPTANCE #<issue>.<n> <met|split|relayed|ruled-unmet>: <detail>` or `ACCEPTANCE #<issue> no-stated-criteria: <bar>`";

  const perCriterionNoCriteria = /^ACCEPTANCE\s+#(\d+)\.(\d+)\s+no-stated-criteria\b/i.exec(line);
  if (perCriterionNoCriteria) {
    return `malformed ACCEPTANCE line — \`no-stated-criteria\` is a WHOLE-ISSUE declaration and takes no criterion number, so \`#${perCriterionNoCriteria[1]}.${perCriterionNoCriteria[2]}\` cannot carry it. Write \`ACCEPTANCE #${perCriterionNoCriteria[1]} no-stated-criteria: <what the bar was>\`, and only when the issue states no criteria at all — an issue that DOES state them needs one \`met|split|relayed|ruled-unmet\` line per bullet. Got: ${line}`;
  }

  const verdict = new RegExp(`^ACCEPTANCE\\s+#(\\d+)\\.(\\d+)\\s+(${DISPOSITION_WORDS})\\b\\s*(.*)$`, "i").exec(line);
  if (verdict) {
    const [, issue, index, word, rest = ""] = verdict;
    const head = `ACCEPTANCE #${issue}.${index} ${word!.toLowerCase()}`;
    if (/^[—–-]/.test(rest)) {
      return `malformed ACCEPTANCE line — the verdict is separated from its evidence by a dash (\`${rest.charAt(0)}\`); the grammar needs a COLON and nothing else. Write \`${head}: ${rest.replace(/^[—–-]\s*/, "") || "<detail>"}\`. Got: ${line}`;
    }
    if (rest.startsWith("(")) {
      const paren = /^\(([^)]*)\)\s*:?\s*(.*)$/.exec(rest);
      return `malformed ACCEPTANCE line — a parenthetical sits between the verdict and the colon, and the grammar allows nothing there. Write \`${head}: ${paren?.[2] || "<detail>"}\`${paren?.[1] ? ` and fold "${paren[1]}" into the detail` : ""}. Got: ${line}`;
    }
    if (/^:\s*$/.test(rest) || rest === "") {
      return `malformed ACCEPTANCE line — \`${head}\` carries no detail after the colon, and an empty detail is an unmapped bullet with a label on it. Got: ${line}`;
    }
    return `malformed ACCEPTANCE line — \`${head}\` must be followed by \`: <detail>\` with nothing between the verdict and the colon; ${grammar}. Got: ${line}`;
  }

  const unknownVerdict = /^ACCEPTANCE\s+#(\d+)\.(\d+)\s+([\w-]+)\b/i.exec(line);
  if (unknownVerdict) {
    return `malformed ACCEPTANCE line — \`${unknownVerdict[3]}\` is not a disposition; the four are \`met\`, \`split\`, \`relayed\` and \`ruled-unmet\`. ${grammar}. Got: ${line}`;
  }

  return `malformed ACCEPTANCE line — ${grammar}, got: ${line}`;
}

/**
 * Whether the line after a disposition reads as PROSE CONTINUING it, rather than as the next piece
 * of structure. Deliberately conservative: anything that is itself a disposition, a remainder, a
 * heading, a bullet or a fence is structure, and a blank line ends the paragraph. Used only to
 * DECORATE a failure that has already happened, never to create one — so a false positive costs a
 * misleading hint, never a wrong verdict.
 */
function wrapContinuation(next: string | undefined): string | undefined {
  if (next === undefined || next.trim() === "") return undefined;
  if (BULLET.test(next) || /^\s*(?:#{1,6}\s|```|>|\|)/.test(next)) return undefined;
  const text = next.trim();
  const structure = /^ACCEPTANCE\s+#/i.test(text)
    || REMAINDER_LINE.test(text)
    || FOLLOW_UP_LINE.test(text)
    || /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b\s*:?\s+(?:[\w.-]+\/[\w.-]+)?#\d/i.test(text);
  return structure ? undefined : text;
}

/**
 * A bold pseudo-heading (`**Like this.**`) carries no level, so it ranks BELOW `######` — deliberately.
 * The section then ends only at a heading AT OR ABOVE the acceptance heading's own level, which is
 * what stops `**This one matters.**` or a `###` sub-heading from cutting the section short. It used
 * to: `## Acceptance / - one / **This one matters.** / - two / - three` parsed as ONE criterion and
 * reported nothing, so two bullets vanished from a gate whose entire purpose is that nothing vanishes
 * silently. When the acceptance heading is ITSELF bold, level 7 == level 7, so the next bold line
 * still ends it and that convention keeps working.
 */
function heading(line: string): { level: number; text: string } | undefined {
  const h = HEADING.exec(line);
  if (h) return { level: h[1]!.length, text: h[2]! };
  const b = BOLD_HEADING.exec(line);
  return b ? { level: 7, text: b[1]! } : undefined;
}

/**
 * A plain section label has no Markdown level, so it is deliberately the strongest boundary: a
 * following Markdown heading or another standalone label ends it. Plain labels also end Markdown
 * acceptance sections, keeping `Acceptance:` and `## Acceptance` equivalent when the rest of an
 * issue uses labels such as `Scope:`. Requiring the colon to end the line keeps prose such as
 * `Acceptance: ship when green` out of the structural grammar.
 */
function plainSectionLabel(line: string): string | undefined {
  return PLAIN_SECTION_LABEL.exec(line)?.[1];
}

interface ParsedCriteria {
  criteria: Criterion[];
  /** Bullets nested under a criterion. Elaboration, not separately dispositioned — reported so the choice is visible. */
  nestedFolded: number;
  source: "acceptance-section" | "checklist" | "none";
  /** GitLab #2716: criteria only the rendered page shows, numbered after the body's own (set only when a page was read). */
  pageOnly?: number;
  /** GitLab #2716: of `pageOnly`, the items with no source position, required under their page text (19-R2-1). */
  pageUnplaced?: number;
  /** GitLab #3573: how many of the body's criteria each Acceptance section read holds, in order, 0 for one with no bullet (set only when more than one is read). */
  lists?: number[];
  /** GitLab #3573: Acceptance lists of the body that are not read (`acceptanceSections`), reported so none is passed over in silence. */
  unreadLists?: number;
}

/**
 * GitLab #2654, widened by GitLab #2671. INVARIANT: the criteria reader returns main's result, except that
 * the whole lines `criteriaHiddenLines` proves the rendered page hides are removed before main's raw rules
 * (section start, section end, bullets, the nested-bullet rule) run, so a heading or label the page hides
 * neither ends the Acceptance section nor adds a criterion. Which lines those are, and why the page hides
 * every one of them, is stated on `criteriaHiddenLines`. FAIL SAFE (!514 round 2): when it stops at a hazard
 * anywhere in the body, the lines removed are exactly main's (`mainHiddenLines`) for the WHOLE body, so the
 * reader returns main's exact answer for every body it does not read to the end; it departs from main only on a
 * body whose every line it read.
 * When a removed line is one main's reader would have read as structure (a heading, label, bullet or
 * checkbox), every bullet indented 0-3 spaces counts as a criterion (a visible list
 * item can sit 1-3 spaces in and still be top level), so the least-indented nesting rule is applied
 * only to bodies where nothing was removed.
 */
function withoutHiddenLines(body: string): { all: string[]; removed: boolean; at: number[] } {
  const raw = lines(body);
  // A hazard anywhere: main's reading (GitLab #2654, `mainHiddenLines`) for the whole body, not from the hazard on.
  const { drop, stop } = criteriaHiddenLines(raw);
  const dropped = stop < raw.length ? mainHiddenLines(raw, body) : drop;
  // Only a removed line main's reader would have read as structure can change its result.
  const changes = raw.some((l, k) => dropped[k] && (heading(l) !== undefined || plainSectionLabel(l) !== undefined || BULLET.test(l) || CHECKLIST.test(l)));
  return { all: raw.filter((_, k) => !dropped[k]), removed: changes, at: raw.flatMap((_, k) => (dropped[k] ? [] : [k])) };
}

/**
 * Main's reading before GitLab #2671 (GitLab #2654): whole lines inside an HTML comment `visibleView` reads as exact,
 * and nothing at all when the body names a raw-text element anywhere or opens like front matter. It is what the
 * reader removes from a body where `criteriaHiddenLines` stops at a hazard, so such a body reads exactly as on main.
 */
const RAW_TEXT_TAG = /<(?:title|textarea|style|script|xmp|iframe|noembed|noframes|plaintext|noscript)\b/i;
function mainHiddenLines(raw: string[], body: string): boolean[] {
  const firstTwo = raw.map((l) => l.replace(/^\uFEFF/, "").trimStart()).filter((l) => l !== "").slice(0, 2);
  if (raw.some((l) => RAW_TEXT_TAG.test(l)) || firstTwo.some((l) => /^(?:---|\+\+\+|;;;)/.test(l))) return raw.map(() => false);
  const view = visibleView(body);
  const hidden = new Set(view.hidden.map((h) => h.line));
  return raw.map((_, k) => hidden.has(k + 1) && (view.unterminatedCommentAt === undefined || k + 1 < view.unterminatedCommentAt));
}

interface Section {
  /** Index of the first line after the Acceptance heading or label. */
  start: number;
  /** Index of the line that ends the section (exclusive), or the end of the body. */
  end: number;
}

/**
 * The first Acceptance section that starts at or after line `from`. GitLab #2680: a section whose heading
 * line is outside every code block ends at the first structural line OUTSIDE one, so a `#` comment or a
 * `Label:` line in a flush-left code block no longer cuts the later criteria off. A `Label:` line indented
 * 4 or more spaces is no boundary either: it is the text of a code block nested in a list item (a fence
 * indented 4-6 spaces under `1.`), which `fencedLineFlags` does not model, or plain continuation text.
 * A section that starts INSIDE a code block (the original text a migrated issue keeps in a block) is
 * bounded as main always bounded it, on every line, fenced or not. Without flags (`fenced` undefined) every
 * section is bounded that way: chosenSection decides with it which section is read, and reads it with flags.
 */
function acceptanceSectionFrom(all: string[], from: number, fenced: boolean[] | undefined): Section | undefined {
  let start = -1;
  let startLevel = 0;
  let plainStart = false;
  let startFenced = false;
  let end = all.length;
  for (let i = from; i < all.length; i++) {
    const h = heading(all[i]!);
    const label = plainSectionLabel(all[i]!);
    if (start === -1) {
      const text = h?.text ?? label;
      if (text !== undefined && ACCEPTANCE_HEADING.test(text)) {
        start = i + 1;
        startLevel = h?.level ?? 0;
        plainStart = label !== undefined && h === undefined;
        startFenced = fenced === undefined || fenced[i]!;
      }
    } else if (
      (startFenced || !fenced?.[i])
      && ((label !== undefined && (startFenced || leadingWidth(all[i]!) <= 3)) || (h !== undefined && (plainStart || h.level <= startLevel)))
    ) {
      end = i;
      break;
    }
  }
  return start === -1 ? undefined : { start, end };
}

/**
 * Which lines sit inside a fenced code block, fence lines included. Same opener and closer rules as
 * visibleView. A fence-like line inside an HTML comment the view leaves unread is flagged as a fence
 * (GitLab #2680): over-reading a section only adds criteria, whereas treating text as a comment would
 * skip a real fence, flip the pairing of the fences after it and change which section is graded.
 */
function fencedLineFlags(all: string[]): boolean[] {
  let fence: { char: string; length: number } | undefined;
  return all.map((raw) => {
    const f = FENCE_LINE.exec(raw);
    const fenceOk = f !== null && leadingWidth(raw) <= 3;
    if (fence === undefined) {
      if (!fenceOk || (f![1]![0] === "`" && f![2]!.includes("`"))) return false;
      fence = { char: f![1]![0]!, length: f![1]!.length };
      return true;
    }
    if (fenceOk && f![1]![0] === fence.char && f![1]!.length >= fence.length && f![2]!.trim() === "") fence = undefined;
    return true;
  });
}

const bulletsIn = (all: string[], s: Section): { indent: number; text: string; k: number }[] =>
  all.slice(s.start, s.end).flatMap((l, j) => {
    const m = BULLET.exec(l);
    return m ? [{ indent: m[1]!.length, text: m[2]!, k: s.start + j }] : [];
  });

/**
 * GitLab #2669. A body that SHOWS an Acceptance example in a code block before its real section used to
 * list the example, because main's reader starts at the first heading it meets. INVARIANT: the reader
 * returns main's section, except when that section STARTS inside a code block and a later Acceptance
 * heading or label outside every code block has at least one bullet under it: then the later one is read
 * (the nearest such section; whether it has a bullet is decided with main's bounds, GitLab #2680 round 3,
 * and the section is then read with the widened ones). A later unfenced section with
 * no bullet (the table under `### Acceptance evidence map` of an execution contract that follows a fenced
 * original) changes nothing: replacing real criteria with an empty list would let an issue close under
 * `no-stated-criteria`. MEASURED 2026-12-07 over the issue archive and the live issues: bodies whose
 * first Acceptance heading is in a code block exist, and none has an unfenced Acceptance heading after it,
 * so the bullet condition is the safe direction for a shape the corpus has not produced yet.
 */
function chosenSection(all: string[]): Section | undefined {
  const fenced = fencedLineFlags(all);
  const first = acceptanceSectionFrom(all, 0, fenced);
  if (first === undefined) return undefined;
  if (!fenced[first.start - 1]) return first;
  for (let from = first.start; from < all.length; from++) {
    const later = acceptanceSectionFrom(all, from, fenced);
    if (later === undefined) break;
    // The DECISION uses main's bounds, the reading the real flags: a later section whose only bullets sit
    // past a code block, a phantom fence or an indented label has none under main's bounds, and must not
    // replace the original's criteria with fewer (GitLab #2680, 503-R3-1).
    if (!fenced[later.start - 1] && bulletsIn(all, acceptanceSectionFrom(all, from, undefined)!).length > 0) return later;
    from = later.start - 1;
  }
  return first;
}

/**
 * GitLab #3573. RULE: every Acceptance list an issue states is read, and the criteria are numbered on through the lists
 * in body order, so a second list of three after a first of three is `.4` to `.6`. The lists are the section
 * `chosenSection` picks, then each later one on the same side of the code-block line: outside every code block when the
 * chosen one is (a list shown in a block is then a quotation or an example, GitLab #2669), inside one when the chosen
 * one is (a migrated original kept in a block). The chosen list keeps the numbers it had when it alone was read. A later
 * list that restates or replaces an earlier one is asked for as well: a heading alone does not say which it is, and asking
 * once too often fails loud where reading too little closes an issue. Take a replaced list out of the body.
 * Any other list with a bullet is counted in `unread` and named in the report. MEASURED 2026-12-25 over the 3,673 live
 * issues: 6 state more than one list (2 in a code block, 3 outside one, 1 both), all closed.
 */
function acceptanceSections(all: string[]): { read: Section[]; unread: number } {
  const chosen = chosenSection(all);
  if (chosen === undefined) return { read: [], unread: 0 };
  const fenced = fencedLineFlags(all);
  const read: Section[] = [];
  let unread = 0;
  for (let s = acceptanceSectionFrom(all, 0, fenced); s !== undefined;) {
    const reads = s.start === chosen.start || (s.start > chosen.start && fenced[s.start - 1] === fenced[chosen.start - 1]);
    if (reads) read.push(s);
    else if (bulletsIn(all, s).length > 0) unread++;
    // A list not read is stepped into, not over: its raw bounds can run past its code block and over a list that is read.
    s = acceptanceSectionFrom(all, reads ? s.end : s.start, fenced);
  }
  return { read, unread };
}

/**
 * The criteria an issue states. Without `html`, the reading of `body` alone (main's, GitLab #2654 to #2680).
 * With `html`, GitLab's rendered page of that body (GitLab #2716): main's criteria at main's numbers, then every
 * top-level list item the page shows in its Acceptance section that main's reading does not list, numbered after
 * main's last. A criterion is never removed or renumbered, so the reader lists at least what main lists, under the
 * numbers the body alone gives, and at least what the page shows: where the body hides a heading in raw HTML, a link
 * title, a code span or anything else the hand-written reader does not model, the page decides, and nothing it reads
 * wrong can take a criterion away or move one. A bullet main lists and the page hides stays listed (asked for, never
 * waved through).
 */
export function parseAcceptanceCriteria(body: string, html?: string): ParsedCriteria {
  const main = sourceCriteria(body);
  if (html === undefined) return main.parsed;
  return withPageCriteria(body, main, pageAcceptanceItems(html));
}

function sourceCriteria(body: string): { parsed: ParsedCriteria; lines: number[] } {
  const { all, removed, at } = withoutHiddenLines(body);
  const { read, unread } = acceptanceSections(all);

  if (read.length === 0) {
    // No Acceptance section. A checklist anywhere in the body is the other convention this repo
    // uses; an issue with neither has NO stated criteria, which is where this failure is easiest,
    // so it is reported as such rather than passing on an empty set.
    const items = all.flatMap((l, k) => {
      const text = CHECKLIST.exec(l)?.[1];
      return text === undefined ? [] : [{ text, line: at[k]! + 1 }];
    });
    return {
      parsed: { criteria: items.map((c, i) => ({ index: i + 1, text: c.text })), nestedFolded: 0, source: items.length > 0 ? "checklist" : "none" },
      lines: items.map((c) => c.line),
    };
  }

  const unreadLists = unread > 0 ? { unreadLists: unread } : {};
  const lists = read.map((section) => bulletsIn(all, section));
  if (lists.every((bullets) => bullets.length === 0)) return { parsed: { criteria: [], nestedFolded: 0, source: "none", ...unreadLists }, lines: [] };
  // A bullet is nested only under an EARLIER, less-indented one of its own list. Taking the least indent of the whole
  // section let a bullet further down (GitLab #2680: one the section now reaches past a code block)
  // fold every earlier criterion indented 1-3 spaces, and CommonMark lists those as top-level items.
  const keptLists = lists.map((bullets) => {
    let least = Infinity;
    return bullets.filter((b) => {
      const nested = removed ? b.indent > 3 : b.indent > least;
      least = Math.min(least, b.indent);
      return !nested;
    });
  });
  const kept = keptLists.flat();
  return {
    parsed: {
      criteria: kept.map((b, i) => ({ index: i + 1, text: b.text })),
      nestedFolded: lists.flat().length - kept.length,
      source: "acceptance-section",
      ...(keptLists.length > 1 ? { lists: keptLists.map((l) => l.length) } : {}),
      ...unreadLists,
    },
    lines: kept.map((b) => at[b.k]! + 1),
  };
}

/**
 * Main's criteria, then the page's items main does not list (GitLab #2716, 19-R1-3, 19-R2-1). GitLab numbers lines as
 * `lines` does: it drops a lone CR and ends a line at LF or CRLF (MEASURED 2026-12-10 through the Markdown API), so a
 * page item on the line of a main criterion is that criterion. Main's criteria keep main's numbers, so a disposition
 * `#N.k` written against the body alone points at the same criterion however GitLab renders it; the page's other items
 * follow, in page order, each named by its source bullet text where its line holds one (as main names it), else by the
 * text the page shows. An item with no source position (a raw HTML `<li>`, or every item if GitLab stopped writing
 * `data-sourcepos`) stands for a main criterion only when its text is that of one no other item stood for; every other
 * one is required too, appended under its page text, and counted in `pageUnplaced` for the report. Where the reader is
 * in doubt it asks for one disposition more, never one fewer.
 */
function withPageCriteria(body: string, main: { parsed: ParsedCriteria; lines: number[] }, page: PageAcceptance): ParsedCriteria {
  const taken = new Set(main.lines);
  const src = lines(body);
  const plain = (s: string): string => s.replace(/[`*_~\\]/g, "").replace(/\s+/g, " ").trim();
  // Main criteria no positioned page item stood for, by plain text: what a positionless item may stand for, once each.
  const positioned = new Set(page.items.flatMap((i) => (i.line !== undefined && taken.has(i.line) ? [i.line] : [])));
  const open = main.parsed.criteria.filter((_, k) => !positioned.has(main.lines[k]!)).map((c) => plain(c.text));
  const added: string[] = [];
  let unplaced = 0;
  for (const item of page.items) {
    if (item.line === undefined) {
      const k = open.indexOf(plain(item.text));
      if (k !== -1) {
        open.splice(k, 1);
        continue;
      }
      unplaced++;
      added.push(item.text);
      continue;
    }
    if (taken.has(item.line)) continue;
    taken.add(item.line);
    added.push(BULLET.exec(src[item.line - 1] ?? "")?.[2] ?? item.text);
  }
  if (added.length === 0) return main.parsed;
  const first = main.parsed.criteria.length;
  const source = main.parsed.source !== "none" ? main.parsed.source : page.section ? "acceptance-section" : "checklist";
  return {
    ...main.parsed,
    criteria: [...main.parsed.criteria, ...added.map((text, i) => ({ index: first + i + 1, text }))],
    source,
    pageOnly: added.length,
    pageUnplaced: unplaced,
  };
}

interface PageItem {
  /** The 1-based source line of the item's `data-sourcepos`, or undefined for an element with none. */
  line: number | undefined;
  text: string;
}

interface PageAcceptance {
  items: PageItem[];
  /** Whether the items are an Acceptance section's, rather than the checklist read when the page has none. */
  section: boolean;
}

// `nest`: how many quoting containers (QUOTING) are open around the block; `layout`: how many layout containers
// (LAYOUT). A heading or paragraph at nest 0 is one main's reader reads in the source; an item at nest 1 sits in a list
// that is not itself quoted.
type PageBlock =
  | { kind: "heading"; level: number; nest: number; layout: number; text: string }
  | { kind: "paragraph"; nest: number; layout: number; text: string }
  | { kind: "item"; nest: number; layout: number; line: number | undefined; task: boolean; text: string; open: boolean };

// 19-R1-2, 19-R2-2: a heading in a quote, a list item or code is quotation (its source line starts with `>`, a list
// marker or an indent, so main's reader does not read it as a heading): it neither starts nor ends the page's section,
// and a list in it is not this issue's. A details block, a table cell or a definition list is the author's own layout:
// an Acceptance heading or label inside one starts the section as main's reader starts it there, and its items count.
// Other raw HTML wrappers (`<div>`) are transparent.
const QUOTING = /^(?:blockquote|ul|ol|li|pre|code)$/;
const LAYOUT = /^(?:details|summary|table|caption|thead|tbody|tfoot|tr|td|th|dl|dt|dd)$/;

const HTML_TOKEN = /<!--[\s\S]*?(?:-->|$)|<(\/?)([A-Za-z][A-Za-z0-9-]*)((?:\s+[^\s"'>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)*)\s*\/?>/g;
const VOID_ELEMENT = /^(?:area|base|br|col|embed|hr|img|input|link|meta|param|source|track|wbr)$/i;
const HIDDEN_ELEMENT = /^(?:script|style|template)$/i;
// Bold markers (private-use characters) inside a paragraph's text: a line that is one <strong> element is main's
// bold pseudo-heading.
const BOLD_OPEN = "";
const BOLD_CLOSE = "";
const PAGE_BOLD_LINE = /^\s*([^]+)\s*:?\s*$/;

const decodeEntities = (s: string): string =>
  s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(lt|gt|quot|apos|amp|nbsp|#39));/gi, (whole, hex: string | undefined, dec: string | undefined, name: string | undefined) => {
    const code = hex !== undefined ? parseInt(hex, 16) : dec !== undefined ? Number(dec) : undefined;
    if (code !== undefined) return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    return ({ lt: "<", gt: ">", quot: '"', apos: "'", amp: "&", nbsp: " ", "#39": "'" } as Record<string, string>)[name!.toLowerCase()] ?? whole;
  });

/**
 * The blocks of a page GitLab rendered, in document order: headings, paragraphs and list items, each with the number
 * of quoting and layout containers around it. Comments, scripts and styles show nothing. Inside code and math a line
 * break shows as a space, so a `Label:` there is not a line of its own. Text is decoded before any rule reads it: the issue page
 * (GraphQL `descriptionHtml`) writes every line break as `&#x000A;`, the Markdown API as a raw LF (19-R1-1). GitLab's
 * HTML is well formed (its sanitizer serialises it), so an element stack is enough; an unmatched close tag is ignored.
 */
function pageBlocks(html: string): { blocks: PageBlock[]; text: string } {
  const blocks: PageBlock[] = [];
  const stack: { name: string; block?: PageBlock; inline?: boolean }[] = [];
  let nest = 0;
  let layout = 0;
  let inline = 0;
  let all = "";
  const write = (raw: string): void => {
    const decoded = decodeEntities(raw);
    const shown = inline > 0 ? decoded.replace(/\n/g, " ") : decoded;
    all += shown;
    for (const s of stack) {
      if (s.block === undefined) continue;
      if (s.block.kind === "item" && !s.block.open) continue;
      s.block.text += shown;
    }
  };
  let at = 0;
  HTML_TOKEN.lastIndex = 0;
  for (let m = HTML_TOKEN.exec(html); m !== null; m = HTML_TOKEN.exec(html)) {
    write(html.slice(at, m.index));
    at = m.index + m[0].length;
    if (m[2] === undefined) continue;
    const [, close, rawName, attrs = ""] = m;
    const name = rawName!.toLowerCase();
    if (!close && HIDDEN_ELEMENT.test(name)) {
      const end = html.toLowerCase().indexOf(`</${name}`, at);
      at = end === -1 ? html.length : html.indexOf(">", end) + 1 || html.length;
      HTML_TOKEN.lastIndex = at;
      continue;
    }
    if (close) {
      const k = stack.map((s) => s.name).lastIndexOf(name);
      if (k === -1) continue;
      for (const s of stack.splice(k)) {
        if (s.inline) inline--;
        if (QUOTING.test(s.name)) nest--;
        if (LAYOUT.test(s.name)) layout--;
        if (s.block?.kind === "item") s.block.open = false;
      }
      if (name === "strong") write(BOLD_CLOSE);
      continue;
    }
    const pos = /\sdata-sourcepos\s*=\s*"(\d+):\d+-\d+:\d+"/.exec(attrs);
    const line = pos === null ? undefined : Number(pos[1]);
    if (VOID_ELEMENT.test(name) || m[0].endsWith("/>")) {
      if (name === "br") write("\n");
      continue;
    }
    const entry: { name: string; block?: PageBlock; inline?: boolean } = { name };
    // A nested list ends the text of every item around it: an item is named by its own first line.
    if (name === "ul" || name === "ol") for (const s of stack) if (s.block?.kind === "item") s.block.open = false;
    if (/^h[1-6]$/.test(name)) entry.block = { kind: "heading", level: Number(name[1]), nest, layout, text: "" };
    else if (name === "p") entry.block = { kind: "paragraph", nest, layout, text: "" };
    else if (name === "li") entry.block = { kind: "item", nest, layout, line, task: /\bclass\s*=\s*"[^"]*\btask-list-item\b/.test(attrs), text: "", open: true };
    if (name === "code" || name === "pre" || (name === "span" && /\sdata-math-style\s*=/.test(attrs))) {
      entry.inline = true;
      inline++;
    }
    if (QUOTING.test(name)) nest++;
    if (LAYOUT.test(name)) layout++;
    if (entry.block !== undefined) blocks.push(entry.block);
    stack.push(entry);
    if (name === "strong") write(BOLD_OPEN);
  }
  write(html.slice(at));
  return { blocks, text: all };
}

const shownText = (text: string): string => text.replace(/[]/g, "");
const firstLine = (text: string): string => shownText(text).trim().split("\n")[0]!.trim();

/**
 * The criteria the rendered page shows (GitLab #2716), by the rules `src/acceptance-conservation-rendered.test.ts`
 * reads the page with, which are main's boundary rules applied to what the page shows, outside quotation only (no
 * quote, list item or code around it, 19-R1-2; a details block, table cell or definition list is layout, 19-R2-2): the
 * section starts at the first such heading reading `Acceptance...`, or such a paragraph line that is an
 * `Acceptance...:` label or a bold `Acceptance...` line; it ends at the next such heading at or above its level (any
 * heading after a label), or such a paragraph line that is a `Label:` (a bold line too, after a label or bold start),
 * in the start's layout container or outside it: a heading in a details block or table opened inside the section is
 * not taken to end it, so in doubt an item is asked for. Every later section that starts the same way is read too
 * (GitLab #3573, `acceptanceSections`), one that starts while another is open (a heading in a details block under a
 * label) included: each ends by its own rule, so an earlier start never cuts a later one short (354-S1-1). Its criteria are the non-empty items of the lists in it that
 * are not quoted. With no section and no "acceptance" anywhere on the page, the checklist items at any depth, as main
 * reads a checklist.
 */
function pageAcceptanceItems(html: string): PageAcceptance {
  const { blocks, text } = pageBlocks(html);
  const lineOf = (b: PageBlock): string[] => shownText(b.text).split("\n");
  /** The section `b` starts, if any: a heading's level, 7 for a bold line, 0 for a plain label. */
  const startOf = (b: PageBlock): { level: number; layout: number } | undefined => {
    if (b.nest !== 0 || b.kind === "item") return undefined;
    if (b.kind === "heading") return ACCEPTANCE_HEADING.test(shownText(b.text).trim()) ? { level: b.level, layout: b.layout } : undefined;
    if (b.text.split("\n").some((l) => ACCEPTANCE_HEADING.test(PAGE_BOLD_LINE.exec(l)?.[1] ?? ""))) return { level: 7, layout: b.layout };
    return lineOf(b).some((l) => ACCEPTANCE_HEADING.test(plainSectionLabel(l) ?? "")) ? { level: 0, layout: b.layout } : undefined;
  };
  const ends = (b: PageBlock, s: { level: number; layout: number }): boolean => {
    if (b.nest !== 0 || b.layout > s.layout || b.kind === "item") return false;
    if (b.kind === "heading") return s.level === 0 || b.level <= s.level;
    return lineOf(b).some((l) => plainSectionLabel(l) !== undefined)
      || ((s.level === 0 || s.level === 7) && b.text.split("\n").some((l) => PAGE_BOLD_LINE.test(l)));
  };
  const items: PageItem[] = [];
  let found = false;
  let open: { level: number; layout: number }[] = [];
  for (const b of blocks) {
    open = open.filter((s) => !ends(b, s));
    const start = startOf(b);
    if (start !== undefined) {
      found = true;
      if (!open.some((s) => s.level === start.level && s.layout === start.layout)) open.push(start);
    }
    if (open.length > 0 && b.kind === "item" && b.nest === 1 && firstLine(b.text) !== "") items.push({ line: b.line, text: firstLine(b.text) });
  }
  if (found) return { items, section: true };
  if (/acceptance/i.test(text)) return { items: [], section: false };
  const tasks = blocks.flatMap((b) => (b.kind === "item" && b.task && firstLine(b.text) !== "" ? [{ line: b.line, text: firstLine(b.text) }] : []));
  return { items: tasks, section: false };
}

/**
 * #1603 — the bar a comment MOVED. Every criterion this gate grades comes out of the issue BODY, and
 * a later comment that replaces the bar is invisible to it: #1595's body carried 3 bullets, a comment
 * carried 4 that said "Supersedes the acceptance in the body above", the operator directed the work
 * against the revised list, and the gate logged `✓ #1595: 3/3 criteria dispositioned` — three for
 * three against a bar that no longer applied (run 30598147578).
 *
 * The gate does NOT grade against the comment; see SUPERSEDING_CONVENTION for why that decision went
 * the way it did. It reports the comment so a human reads it.
 *
 * Two shapes fire, drawn from the whole population rather than from intuition (see the census in
 * `src/cli/superseded-acceptance-census.ts`): a heading that ANNOUNCES an acceptance list followed by
 * bullets — `## Acceptance`, `## Acceptance criteria (revised)`, `## Revised acceptance — collapse on
 * EVIDENCE, not position` — or an unchecked `- [ ]` checklist, which is the other convention this
 * repo writes criteria in and is what #1595's own comment used under a heading no bare-word pattern
 * would have matched.
 *
 * REPORTING against a bar looks identical to SETTING one until you read the bullets, and the repo
 * writes far more of the former. Three exclusions guard against that: a comment carrying
 * `ACCEPTANCE #n.m <verdict>:` lines (every executor's disposition record); the close gate's own
 * banner, which is posted under a HUMAN token on this repo — measured on #1384 — so an author check
 * does not see it; and a bullet list whose own items already carry verdicts (`[x]`, ✅/❌,
 * "**done**", "— MET"), which is a status report wearing an `## Acceptance` heading. MEASURED
 * 2026-07-31 against the whole population (893 closed issues, 707 comments): with none of the three
 * applied the flag count is 66; the committed state (all three) is 12. Only two of the three are
 * earned by a census false positive — the banner exclusion alone takes 12 back up to 63 if dropped,
 * the verdict-ratio exclusion alone to 15. The disposition-record exclusion has a MEASURED
 * population of zero in this census (dropping it alone leaves the count at 12) — it is defensible
 * defensive code, not something this census demonstrates a need for.
 */
const ACCEPTANCE_ANNOUNCE = /^\**\s*(?:revised|updated|corrected|amended|new|replacement|final|restated)?\s*acceptance\b/i;
const UNCHECKED_BOX = /^\s*[-*+]\s+\[ \]\s+\S/;
const CLOSE_GATE_BANNER = /^(?:\*+\s*|[^\S\n\r\u2028\u2029]*)Acceptance conservation \(#\d+\)/im;
const BULLET_VERDICT = /\[[xX]\]|✅|❌|\*\*\s*(?:done|met|not met|shipped|held)\b|\b(?:MET|DONE)\b/;

/**
 * #1603's third and fourth criteria: the DECISION, and the convention that follows from it, recorded
 * where an executor reads — this gate's own output, which every executor runs pre-flight.
 *
 * FLAGGED, NOT AUTHORITATIVE. The gate keeps grading the body. Grading the comment instead would
 * mean swapping the bar on a heuristic read of prose, and the census that sized this measured 1
 * false positive in 12 (#1435's status report). In that direction the gate would grade against a
 * COMPLETION REPORT — every bullet already "met" — which is strictly worse than grading a stale bar,
 * and it is the self-serving narrowing the whole mechanism exists to catch. A warning costs one
 * human read when it misfires.
 */
const SUPERSEDING_CONVENTION =
  "The convention (#1603): a revision belongs in the issue BODY, which is the graded surface — edit it there. "
  + "If you cannot, disposition against the revised list and say in the PR body which list you graded. "
  + "Falsifier for the convention: `tools/harvey-tsx src/cli/superseded-acceptance-census.ts` — any NEW flagged comment on an issue closed after 2026-07-31 is the convention not being followed.";

interface SupersedingComment {
  url: string;
  /** The heading that announced the list, or `a checklist` when the checkbox shape fired. */
  heading: string;
  bullets: number;
}

export function supersedingAcceptanceComments(comments: readonly { body: string; url?: string }[]): SupersedingComment[] {
  const found: SupersedingComment[] = [];
  for (const [i, c] of comments.entries()) {
    const all = visibleView(c.body).lines;
    if (all.some((l) => DISPOSITION_LINE.test(strip(l)) || NO_CRITERIA_LINE.test(strip(l)))) continue;
    if (CLOSE_GATE_BANNER.test(c.body)) continue;
    const url = c.url ?? `comment ${i + 1}`;
    const boxes = all.filter((l) => UNCHECKED_BOX.test(l)).length;
    let hit: SupersedingComment | undefined;
    for (let j = 0; j < all.length && hit === undefined; j++) {
      const h = heading(all[j]!);
      if (h === undefined || !ACCEPTANCE_ANNOUNCE.test(h.text)) continue;
      // Bounded at the next heading AT OR ABOVE this one's level, exactly as parseAcceptanceCriteria
      // bounds the body's section. Counting to the end of the comment instead let a LATER section's
      // bullets dilute the verdict ratio below, which is how #1174's `- [x]`-only acceptance report
      // survived the filter on the strength of three unrelated bullets under a different heading.
      let close = all.length;
      for (let k = j + 1; k < all.length; k++) {
        const next = heading(all[k]!);
        if (next !== undefined && next.level <= h.level) { close = k; break; }
      }
      const bullets = all.slice(j + 1, close).filter((l) => BULLET.test(l));
      const verdicts = bullets.filter((l) => BULLET_VERDICT.test(l)).length;
      // Two, not one: a single bullet under an "Acceptance…" heading is prose about the existing
      // bar far more often than it is a new one, and the whole-population census says so.
      if (bullets.length >= 2 && verdicts * 2 < bullets.length) hit = { url, heading: h.text, bullets: bullets.length };
    }
    if (hit === undefined && boxes >= 2) hit = { url, heading: "a checklist (no acceptance heading)", bullets: boxes };
    if (hit !== undefined) found.push(hit);
  }
  return found;
}

/**
 * `#7`, `owner/repo#7` and `https://github.com/owner/repo/issues/7` are the three forms GitHub's own
 * closing parser accepts, so all three have to resolve here or the gate is silent on a real close.
 * A cross-repo form naming THIS repo is normalised to a bare one — same issue, so it must not be
 * fetched down a second path and reported twice. **Normalisation needs `repo`**: with none supplied
 * there is nothing to compare an owner against, so a body citing both `#7` and `owner/repo#7` is
 * fetched and reported twice. The CLI resolves the current repo when `--repo` is not passed; a
 * library caller that omits it gets the un-normalised behaviour.
 *
 * `undefined` means the reference resolves to no readable issue. `Closes
 * https://github.com/orgs/acme/projects/1/issues/5` has more than two path segments before
 * `/issues/`, matches neither branch, and used to THROW — killing the CLI with a Node stack trace at
 * exit 1 ("the gate failed") instead of its documented exit 2, and replacing a disclosed row with a
 * crash. It is disclosed as NOT ASSESSED instead: GitHub's own closing parser does not act on that
 * shape either, so nothing closes, but the gate says what it could not read rather than going quiet.
 */
function closingRef(ref: string, repo?: string): ClosingRef | undefined {
  const bare = /^#(\d+)$/.exec(ref);
  if (bare) return { number: Number(bare[1]), ref };
  const scoped = /^([\w.-]+\/[\w.-]+)#(\d+)$/.exec(ref) ?? /^https?:\/\/[^/]+\/([\w.-]+\/[\w.-]+)\/issues\/(\d+)/.exec(ref);
  if (!scoped) return undefined;
  const owner = scoped[1]!;
  const number = Number(scoped[2]);
  return owner.toLowerCase() === repo?.toLowerCase() ? { number, ref } : { repo: owner, number, ref };
}

interface VisibleView {
  /** One entry per source line, numbering preserved. Hidden, fenced and doubtful-zone text is blanked. */
  lines: string[];
  /** Text of a comment the view models exactly, with the 1-based line it sits on. */
  hidden: { line: number; text: string }[];
  /** The lines after the first `<!--` the view has no proof GitLab shows as text, outside fences. */
  doubtful: { line: number; text: string }[];
  /** 1-based line of that `<!--`. */
  doubtfulOpener?: number;
  /** 1-based line of an exact `<!--` that never closes: the rest of the text is hidden. */
  unterminatedCommentAt?: number;
}

const LIST_ITEM = /^[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]+\S/;
const FENCE_LINE = /^[ \t]*(`{3,}|~{3,})(.*)$/;
const leadingWidth = (raw: string): number => {
  let w = 0;
  for (const ch of raw) {
    if (ch === " ") w += 1;
    else if (ch === "\t") w += 4 - (w % 4);
    else break;
  }
  return w;
};

/** Where the first `-->` or `--!>` at or after `from` ends, or -1. */
function closerEnd(raw: string, from: number): number {
  const plain = raw.indexOf("-->", from);
  const bang = raw.indexOf("--!>", from);
  if (plain < 0 && bang < 0) return -1;
  return bang < 0 || (plain >= 0 && plain < bang) ? plain + 3 : bang + 4;
}

/** Where the comment opened by the `<!--` at `open` ends on this line, or -1. `<!-->` and `<!--->` are complete comments. */
function commentEnd(raw: string, open: number): number {
  const from = open + 4;
  if (raw[from] === ">") return from + 1;
  if (raw.startsWith("->", from)) return from + 2;
  return closerEnd(raw, from);
}

// A line that starts raw HTML, after any quote or list markers. Once one has started above a line, a
// backtick on it may not be code, so a `<!--` between backticks can be a real comment opener.
const HTML_START = /^(?:[ \t]*(?:>|(?:[-*+]|\d{1,9}[.)])[ \t]))*[ \t]*<[A-Za-z/!?]/;

/**
 * Whether every `<` on the line sits inside a code span of SINGLE backticks that closes on the same
 * line, and the line has no backslash and no run of two backticks. Those are the shapes in which a
 * `<!--` between backticks is code in any reading: an escaped backtick, a double-backtick span or a
 * backtick inside an autolink or tag all break one of the conditions.
 */
function anglesOnlyInSingleSpans(raw: string): boolean {
  if (raw.includes("\\") || raw.includes("``")) return false;
  const ticks: number[] = [];
  for (let k = raw.indexOf("`"); k >= 0; k = raw.indexOf("`", k + 1)) ticks.push(k);
  let pair = 0;
  for (let k = raw.indexOf("<"); k >= 0; k = raw.indexOf("<", k + 1)) {
    while (pair * 2 + 1 < ticks.length && ticks[pair * 2 + 1]! < k) pair++;
    if (pair * 2 + 1 >= ticks.length || ticks[pair * 2]! > k) return false;
  }
  return true;
}

/** Whether the line's backticks pair off inside the line, so no code span crosses into the next one. */
function ticksSelfContained(raw: string): boolean {
  const first = raw.indexOf("`");
  if (first < 0) return true;
  let count = 0;
  for (let k = first; k >= 0; k = raw.indexOf("`", k + 1)) count++;
  return count % 2 === 0 && anglesOnlyInSingleSpans(raw);
}

/** Whether the line opens nothing that could swallow a backtick or a comment marker: every `<` and `[` sits inside a closed single-backtick span. */
function opensNothing(raw: string): boolean {
  if (raw.indexOf("`") < 0) return !raw.includes("<") && !raw.includes("[");
  if (!anglesOnlyInSingleSpans(raw)) return false;
  return anglesOnlyInSingleSpans(raw.replace(/\[/g, "<"));
}

/**
 * What a reader of the rendered issue or merge request sees, in three outcomes (GitLab #2629). The
 * grammar is read from raw Markdown, and raw Markdown holds text the page may not show. Hand-modelling
 * GitLab's Markdown-plus-HTML pipeline produced a new shape every round, so the view is EXACT or
 * DOUBTFUL, never a guess, in one linear pass:
 *   - fenced code (0-3 spaces of indent, closed by its own marker): quotation, not counted, not reported (#1696).
 *   - CERTAINLY HIDDEN: a comment that opens with `<!--` at the start of a top-level line (0-3 spaces; not
 *     after a list item) and whose first `-->` or `--!>` ENDS a line. Grammar lines inside are not counted
 *     and are reported hidden; lines after it are read normally. Such an opener that never closes hides the
 *     rest of the text, and is reported where it opened.
 *   - DOUBTFUL: every other `<!--` outside a fence (mid-line, in a quote, list, table, code or beside raw
 *     HTML, a second opener after a closer, a closer followed by text). From it to the end of the body,
 *     grammar lines are not counted and fail with a message that claims nothing about the renderer.
 *     Deliberately stricter than the renderer: prose that mentions `<!--` needs the dispositions above it,
 *     or the mention in a fence, or in a single-backtick code span under the exemption below.
 *   - EXEMPT (fail-safe, every condition must hold, else it stays doubtful): a `<!--` whose line has every
 *     `<` inside single-backtick spans closed on that line, no backslash and no run of two backticks;
 *     every earlier line of the same paragraph pairs its own backticks (so no code span crosses into this line); no line above (outside a fence, not counting a
 *     comment the view read exactly) starts raw HTML; the line is not indented code. It is then visible text.
 *   - everything else, including block quotes and `<details>`, is counted.
 */
function visibleView(text: string): VisibleView {
  const src = lines(text);
  const out: string[] = src.map(() => "");
  const hidden: VisibleView["hidden"] = [];
  const doubtful: VisibleView["doubtful"] = [];
  let doubtfulOpener: number | undefined;
  let unterminatedCommentAt: number | undefined;
  let fence: { char: string; length: number; shield: boolean } | undefined;
  let inList = false;
  let prevBlank = true;
  let paragraphTick = false;
  let htmlAbove = false;

  const hide = (line: number, seg: string): void => {
    hidden.push({ line, text: seg.replace(/^\s*<!--(?:-?>)?/, "").replace(/(?:--!?>|-->)\s*$/, "").trim() });
  };

  for (let i = 0; i < src.length; i++) {
    const raw = src[i]!;
    const blank = raw.trim() === "";
    const w = leadingWidth(raw);
    const f = FENCE_LINE.exec(raw);
    const fenceOk = f !== null && w <= 3;
    if (fence === undefined) {
      if (fenceOk && !(f![1]![0] === "`" && f![2]!.includes("`"))) {
        fence = { char: f![1]![0]!, length: f![1]!.length, shield: !inList && !htmlAbove };
        prevBlank = false;
        paragraphTick = true;
        continue;
      }
    } else {
      if (!fence.shield && doubtfulOpener === undefined && raw.includes("<!--")) doubtfulOpener = i + 1;
      if (fenceOk && f![1]![0] === fence.char && f![1]!.length >= fence.length && f![2]!.trim() === "") fence = undefined;
      prevBlank = false;
      paragraphTick = true;
      continue;
    }
    if (LIST_ITEM.test(raw)) inList = true;
    else if (!blank && w === 0 && prevBlank) inList = false;
    prevBlank = blank;

    if (doubtfulOpener !== undefined) {
      doubtful.push({ line: i + 1, text: raw });
      continue;
    }
    const exactOpener = !inList && !htmlAbove && /^ {0,3}<!--/.test(raw);
    const tickAbove = paragraphTick;
    const htmlBefore = htmlAbove;
    paragraphTick = blank ? false : paragraphTick || !ticksSelfContained(raw) || !opensNothing(raw);
    if (!exactOpener && HTML_START.test(raw)) htmlAbove = true;
    const at = raw.indexOf("<!--");
    if (at < 0) {
      out[i] = raw;
      continue;
    }
    if (exactOpener) {
      let j = i;
      let end = commentEnd(raw, at);
      while (end < 0 && j + 1 < src.length) end = closerEnd(src[++j]!, 0);
      if (end < 0) {
        hide(i + 1, raw.slice(at));
        for (let m = i + 1; m < src.length; m++) hide(m + 1, src[m]!);
        unterminatedCommentAt = i + 1;
        break;
      }
      if (src[j]!.slice(end).trim() === "" && !src[j]!.slice(0, end).endsWith("--!>")) {
        if (j === i) hide(i + 1, raw.slice(at, end));
        else {
          hide(i + 1, raw.slice(at));
          for (let m = i + 1; m < j; m++) hide(m + 1, src[m]!);
          hide(j + 1, src[j]!.slice(0, end));
        }
        out[i] = raw.slice(0, at);
        i = j;
        prevBlank = false;
        paragraphTick = false;
        continue;
      }
    }
    if (!exactOpener && w < 4 && !tickAbove && !htmlBefore && opensNothing(raw)) {
      out[i] = raw;
      continue;
    }
    out[i] = raw.slice(0, at);
    doubtfulOpener = i + 1;
  }
  return { lines: out, hidden, doubtful, ...(doubtfulOpener === undefined ? {} : { doubtfulOpener }), ...(unterminatedCommentAt === undefined ? {} : { unterminatedCommentAt }) };
}

const RAW_TEXT_ELEMENT = /<(title|textarea|style|xmp|iframe|noembed|noframes|plaintext|noscript|script)\b/gi;
const RAW_TEXT_OPEN = /^<(?:title|textarea|style|xmp|iframe|noembed|noframes|plaintext|noscript|script)\b/i;
const SCRIPT_BLOCK = /^ {0,3}<script(?=[\s>]|$)/i;
const TYPE1_START = /^(?:[ \t]*(?:>|(?:[-*+]|\d{1,9}[.)])[ \t]))*[ \t]*<(?:pre|style|textarea|script)(?=[\s>]|$)/i;
const TYPE1_END = /<\/(?:script|pre|style|textarea)>/i;
const UNMODELLED_HTML_BLOCK = /^(?:[ \t]*(?:>|(?:[-*+]|\d{1,9}[.)])[ \t]))*[ \t]*<(?:\?|![A-Za-z[])/;
const OPEN_TAG = /<[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z_:][\w.:-]*(?:\s*=\s*(?:[^\s"'=<>`]+|'[^']*'|"[^"]*"))?)*\s*\/?>/y;
const CLOSE_TAG = /<\/[A-Za-z][A-Za-z0-9-]*\s*>/y;
const AUTOLINK = /<(?:[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*|[\w.!#$%&'*+/=?^`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)>/y;
const LINE_COMMENT = /^ {0,3}<!--/;
const ATX_LINE = /^ {0,3}#{1,6}(?:[ \t]|$)/;
// !514 round 2: the only text an inline comment may run over. A plain line is 0-3 spaces in, starts
// with a letter, a digit, a quote or `(`, is no list item, and holds only characters that open no inline construct,
// block or container in any Markdown flavour GitLab may run (no `<`, `>`, `[`, backtick, backslash, `$`, `|`, `&`,
// `*`, `_`, `~`, `!`). So it continues the paragraph and is nothing else. Anything else stops the scan, and the line
// stays (fail safe: a footnote definition, display math or a GitLab block this reader does not know ends a paragraph
// in some flavour, and a scan that ran over it dropped a visible label).
const PLAIN_TEXT = /^[A-Za-z0-9 ,.;:'"?()/+=%#@-]*$/;
const plainContinuation = (l: string | undefined): boolean =>
  l !== undefined && /^ {0,3}[A-Za-z0-9"'(]/.test(l) && PLAIN_TEXT.test(l) && !ITEM_MARKER.test(l.trimStart());
// The line holding an inline comment's closer, which ends at column `end`: plain text before the closer, or the closer
// first, so the line continues the paragraph; no table pipe on it.
const closerLine = (l: string, end: number): boolean =>
  /^ {0,3}(?:[A-Za-z0-9"'(]|-->)/.test(l) && PLAIN_TEXT.test(l.slice(0, Math.max(0, end - 3))) && !ITEM_MARKER.test(l.trimStart()) && !l.includes("|");
// A fence opened after list, quote or footnote markers (`- ```, `2. ~~~`, `> ```, `[^1]: ```): code this reader
// does not track.
const MARKER_FENCE = /^(?:[ \t]*(?:>|(?:[-*+]|\d{1,9}[.)])(?:[ \t]|$)|\[\^[^\]]+\]:))+[ \t]*(?:`{3,}|~{3,})/;
// gems/gitlab-banzai/lib/gitlab/front_matter.rb (PATTERN_UNTRUSTED), with RE2's \s spelled out. Its optional
// encoding line (any first line holding `coding:`) is tried separately in frontMatterEnd: inside the pattern, a
// first line with many `coding:` made the match quadratic.
const FRONT_MATTER = /(?<![\s\S])(?:[\t\f\r ]*\n)*(?:---|\+\+\+|;;;)[ \t]*[^\t\n\f\r ]*\n[\s\S]*?^(?:---|\+\+\+|;;;|\.{3})[\t\f ]*$/m;
// !514 round 4: the label of every link-reference definition (and footnote definition) ends in `]:`, at the margin, in a
// list item or quote, or on the second line of a label that runs over two. The reader hides no definition: a body
// holding `]:` on any line reads as on main.
const DEFINITION_LABEL_END = "]:";
// CommonMark's blank line: spaces and tabs only (JavaScript's `trim` and `\s` also clear U+00A0, U+3000, form feed...).
const BLANK = /^[ \t]*$/;
// A character outside the alphabet the reader's rules were measured on: a C0 or C1 control other than tab (a lone CR
// among them; `lines` has folded CR LF), DEL, form feed, vertical tab, and every character JavaScript reads as
// whitespace and CommonMark does not (U+00A0, U+1680, U+2000-U+200A, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF).
// A byte-order mark at the very start is one too: GitLab drops it, while main's raw rules read `## Acceptance` after it
// as text, so a label the reader drops could be the only thing that started main's section.
// eslint-disable-next-line no-control-regex -- the control characters are what this pattern finds
const OUTSIDE_ALPHABET = /[\x00-\x08\x0B-\x1F\x7F-\x9F\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF]/;

/**
 * Whether `text`, the characters between an inline `<!--` and the `-->` after it, makes them one HTML comment under
 * both CommonMark rules GitLab's renderers have followed: 0.31 (any text without `-->`) and 0.30 (text that does not
 * start with `>` or `->`, does not end with `-` and holds no `--`). The stricter reading rules out `<!--->`
 * swallowing a closer and `<!-- a -- b -->`, whose readings differ between the two.
 */
const commentUnderBothRules = (text: string): boolean => !/^-?>/.test(text) && !text.endsWith("-") && !text.includes("--");

/** The last line of GitLab front matter, -1 when there is none, or "hazard" when a line in it would close the fence GitLab substitutes for it. */
function frontMatterEnd(src: string[]): number | "hazard" {
  const text = src.join("\n").replace(/^\uFEFF/, "");
  const firstEnd = text.indexOf("\n");
  // GitLab's optional group prefers to consume an encoding line, so that reading is tried first.
  const encoded = firstEnd >= 0 && text.slice(0, firstEnd).includes("coding:") ? FRONT_MATTER.exec(text.slice(firstEnd + 1)) : null;
  const m = encoded ?? FRONT_MATTER.exec(text);
  if (m === null) return -1;
  const last = m[0].split("\n").length - 1 + (encoded ? 1 : 0);
  return src.slice(0, last).some((l) => /^ {0,3}`{3,}[ \t]*$/.test(l)) ? "hazard" : last;
}

/** Raw HTML from column `from`: "ok", "hazard" (a tag, `<!` or `<?` that does not close on the line, or a raw-text element), or the column of a `<!--` that does not close on the line. */
function rawHtmlLine(l: string, from: number): "ok" | "hazard" | number {
  for (let k = l.indexOf("<", from); k >= 0; k = l.indexOf("<", k + 1)) {
    if (l.startsWith("<!--", k)) {
      const e = commentEnd(l, k);
      if (e < 0) return k;
      k = e - 1;
      continue;
    }
    AUTOLINK.lastIndex = k;
    if (AUTOLINK.test(l)) {
      k = AUTOLINK.lastIndex - 1;
      continue;
    }
    const next = l[k + 1] ?? "";
    if (next === "!" || next === "?") return "hazard";
    const tag = next === "/" ? CLOSE_TAG : /[A-Za-z]/.test(next) ? OPEN_TAG : undefined;
    if (tag === undefined) continue;
    tag.lastIndex = k;
    if (!tag.test(l) || (tag === OPEN_TAG && RAW_TEXT_OPEN.test(l.slice(k)))) return "hazard";
    k = tag.lastIndex - 1;
  }
  return "ok";
}

/**
 * Whether a Markdown (not raw HTML) line names a raw-text element GitLab may read as a real tag. Not when the
 * line is certainly code (visibleView's exemption: every `<` in a single-backtick span closed on the line, no
 * backslash, no double backtick, and no code span open from an earlier line of the paragraph), and not when
 * every such element closes on the same line in a line with no backtick or backslash (`<plaintext>` never closes).
 */
function namesRawTextElement(l: string, tickAbove: boolean): boolean {
  const found = [...l.matchAll(RAW_TEXT_ELEMENT)];
  if (found.length === 0) return false;
  if (!tickAbove && leadingWidth(l) < 4 && anglesOnlyInSingleSpans(l)) return false;
  if (/[`\\]/.test(l)) return true;
  return found.some((m) => m[1]!.toLowerCase() === "plaintext" || !l.slice(m.index! + m[0].length).toLowerCase().includes(`</${m[1]!.toLowerCase()}`));
}

/**
 * Where a browser ends a script element whose text starts at `from`: the index of the closing `</script`, or -1.
 * The HTML tokenizer's script states: `<!--` enters the escaped state, where `<script` enters the double-escaped
 * one; `-->` returns to plain script text; `</script` ends the element except when double-escaped, where it
 * returns to escaped.
 */
function scriptCloseAt(text: string, from: number): number {
  let state: "data" | "escaped" | "double" = "data";
  for (let k = from; k < text.length; k++) {
    if (text[k] !== "<" && text[k] !== "-") continue;
    const ahead = text.slice(k, k + 9).toLowerCase();
    if (state === "data" && ahead.startsWith("<!--")) {
      k += 4;
      while (text[k] === "-") k++;
      if (text[k] !== ">") {
        state = "escaped";
        k--;
      }
    } else if (state !== "data" && ahead.startsWith("-->")) {
      state = "data";
      k += 2;
    } else if (/^<\/script[\s/>]/.test(ahead)) {
      if (state !== "double") return k;
      state = "escaped";
    } else if (state === "escaped" && /^<script[\s/>]/.test(ahead)) state = "double";
  }
  return -1;
}

/**
 * A `<!--` left open in the raw text after a comment's closer (`<!-- a --> <!--`) opens a browser comment that
 * ends at the next RAW closer, so every line up to the next closer in the source is hidden, whatever that closer
 * is. When the stretch holds no `<` at all and the text after the first comment is Markdown, that closer is
 * escaped text and the comment runs on to the next one. Returns the last line it hides, and `stop` when nothing
 * after it may be dropped: no closer follows (the rest is hidden), or the stretch held a fence or an HTML line,
 * whose effect on the Markdown after it this reader does not follow. The stretch itself is hidden either way.
 */
function chainedComment(src: string[], from: number, markdown: boolean): { to: number; stop: boolean } {
  for (let k = from; ; ) {
    let m = k + 1;
    while (m < src.length && closerEnd(src[m]!, 0) < 0) m++;
    // No closer follows at all: no raw one either, so the comment runs to the end of the page.
    if (m >= src.length) return { to: src.length - 1, stop: true };
    const stretch = src.slice(k + 1, m + 1);
    if (stretch.some((x) => FENCE_LINE.test(x) || MARKER_FENCE.test(x) || HTML_START.test(x))) return { to: m, stop: true };
    if (!markdown || stretch.some((x) => x.includes("<"))) return { to: m, stop: false };
    k = m;
  }
}

const ITEM_MARKER = /^(?:[-*+]|\d{1,9}[.)])(?:[ \t]|$)/;
const SIMPLE_ITEM = /^(?:[-*+]|\d{1,9}[.)]) (?![ \t])/;
// Item content that opens a container or a block this reader does not follow inside an item.
const ITEM_CONTENT_OPENS = /^(?:>|(?:[-*+]|\d{1,9}[.)])(?:[ \t]|$)|`{3,}|~{3,}|<|\[\^)/;

/**
 * GitLab #2671, !514 round 2. The positive test of block structure: a non-blank line, outside every block the reader
 * follows (a fence, an HTML block, front matter, a dropped stretch), is STRUCTURALLY PLAIN when its leading whitespace
 * holds no tab, it does not start a blockquote (`>`) or a footnote definition (`[^x]:`), and either
 *   - it is a list item at most 3 columns from the margin, outside any open item, whose marker (`-`, `*`, `+`, `1.`,
 *     `1)`) is followed by exactly one space and then content that opens no container or block (`>`, another marker,
 *     a fence, `<`, `[^`); that item's content column is then `item`;
 *   - or it is any other line at most 3 columns from its container's content column (the open item's, when the line
 *     is indented that far, else the margin), and, if it is a fence, it sits at the margin.
 * Everything else (a marker alone on its line, a marker followed by 2+ spaces or a tab, a nested item, indented code
 * in any container or at the margin, a quote, a footnote, a fence indented at all) is "hazard". A line indented less
 * than the open item's content column ends the item here; whether GitLab keeps it as a lazy continuation does not
 * matter, because what follows then needs the same test against the margin.
 */
function structure(l: string, item: number | undefined): { item: number | undefined } | "hazard" {
  if (/^[ ]*\t/.test(l)) return "hazard";
  const w = leadingWidth(l);
  const inItem = item !== undefined && w >= item;
  if ((inItem ? w - item : w) > 3) return "hazard";
  const c = l.slice(w);
  if (c.startsWith(">") || /^\[\^[^\]]+\]:/.test(c)) return "hazard";
  if (ITEM_MARKER.test(c)) {
    if (inItem || !SIMPLE_ITEM.test(c)) return "hazard";
    const marker = /^(?:[-*+]|\d{1,9}[.)]) /.exec(c)![0];
    return ITEM_CONTENT_OPENS.test(c.slice(marker.length)) ? "hazard" : { item: w + marker.length };
  }
  if (/^(?:`{3,}|~{3,})/.test(c) && w > 0) return "hazard";
  return { item: inItem ? item : undefined };
}

/**
 * GitLab #2671. The whole lines of a body that GitLab's rendered page certainly hides, for the criteria reader
 * only: the disposition reader keeps `visibleView`, whose doubtful zone is deliberately stricter than the page.
 * Every rule below was measured against GitLab's Markdown API (`POST /markdown`, gfm, in the project's context);
 * the rendered test bodies are in src/__fixtures__/acceptance-rendered.json.
 *
 * WHY A DROPPED LINE IS ALWAYS HIDDEN. Each dropped stretch starts at a real opener and ends no later than the
 * first closer after it in the source:
 *   - a comment `<!--` at the start of a line (0-3 spaces, so never indented code; GitLab starts an HTML block
 *     there in a list too, directly under an item), through the first line holding `-->` or `--!>`, or to the end
 *     of the body when none follows. A browser ends a comment only at a raw closer, the renderer escapes every
 *     closer that is not raw HTML, and raw HTML is the source's own text, so the page hides at least that much.
 *     Text after the closer on its line is raw HTML, never Markdown structure, so that line goes too, and a
 *     `<!--` in it opens another comment (`chainedComment`).
 *   - a `<!--` in the middle of a line at the margin, in a paragraph that holds only plain text before it, whose
 *     lines up to the `-->` are all plain (`plainContinuation`: letters, digits, spaces and punctuation that opens nothing,
 *     so each one continues the paragraph in any flavour), and whose text makes it one comment under both CommonMark
 *     0.30 and 0.31 (`commentUnderBothRules`), in a paragraph that ends as one (`endsPlainly`). The lines after
 *     the opener go. Anything less certain drops nothing: the scan never runs over a list item, footnote, quote,
 *     tag, code span, math or a `<!--->` that may or may not close the comment, nor starts after one.
 *   - a `<script>` block at the start of a line, through where a browser ends it (`scriptCloseAt`, followed over
 *     GitLab's HTML block, which is all raw): GitLab's sanitizer removes the element with its text. Only outside any
 *     other HTML block, in a list item whose lines all stay inside it, with a complete start tag. When the block ends with
 *     the script still open, the rest of the body is hidden if no later line holds `</script`; if one does, that is
 *     a hazard (the body reads as on main).
 * HAZARDS: what could make an opener text or code, or anything the reader does not follow, stops it at that line and
 * returns the line; the caller then removes exactly what main's #2654 reader removes (`mainHiddenLines`) for the
 * whole body, so every body with a hazard reads exactly as on main. Whether an opener is real, and whether its
 * stretch is raw, is checked before any of it is dropped (!514 round 1):
 *   - FAIL SAFE ON THE ALPHABET (!514 round 3): a body holding a character outside the alphabet these rules were
 *     measured on (`OUTSIDE_ALPHABET`: controls, and whitespace JavaScript and CommonMark read differently) stops
 *     at its first line; a blank line is spaces and tabs only (`BLANK`);
 *   - LINK DEFINITIONS READ AS MAIN (!514 round 4): a body holding `]:` on any line (`DEFINITION_LABEL_END`, the end of
 *     every definition's label) stops at its first line, so the reader never hides a definition on its own judgement;
 *   - FAIL SAFE ON STRUCTURE (!514 round 2): every line the reader steps through must pass `structure`, the positive
 *     test of block structure; the first line that does not (a quote, a footnote, a nested or non-simple list item,
 *     indented code, a fence anywhere but the margin, a tab in the indent) is a hazard. An HTML block is followed
 *     only from the margin;
 *   - fenced code (visibleView's opener and closer rules) and GitLab front matter (FRONT_MATTER, GitLab's own
 *     pattern) are code, never openers;
 *   - a raw-text element (`namesRawTextElement`), or raw HTML that does not close on its line (`rawHtmlLine`),
 *     can make what follows text or an attribute;
 *   - a fence-like line in raw HTML, and a comment or script indented `w` columns whose stretch holds a line indented
 *     less: the container may have ended early, and the fence pairing that decides what is code is no longer known;
 *   - a chained comment that closes, or a script that ends past its HTML block: the stretch is Markdown stepped over
 *     unread, so the reader stops there;
 *   - a comment closed by `--!>` (the page shows the rest of that HTML block as text), a `<?`, `<!X` or CDATA
 *     block, and front matter holding a line that would close GitLab's substituted fence early.
 */
function criteriaHiddenLines(src: string[]): { drop: boolean[]; stop: number } {
  const drop = src.map(() => false);
  if (src.some((l) => OUTSIDE_ALPHABET.test(l) || l.includes(DEFINITION_LABEL_END))) return { drop, stop: 0 };
  const fm = frontMatterEnd(src);
  if (fm === "hazard") return { drop, stop: 0 };
  const hide = (a: number, b: number): void => {
    for (let m = a; m <= b; m++) drop[m] = true;
  };
  let fence: { char: string; length: number } | undefined;
  let html: "blank" | "type1" | undefined;
  let item: number | undefined;
  let tickAbove = false;
  // A stretch whose opener sits `w` columns in and that holds a line indented less: the container the opener is in,
  // and with it the HTML block, may have ended inside the stretch, so what follows may be Markdown.
  const leftItem = (a: number, b: number, w: number): boolean => w > 0 && src.slice(a + 1, b + 1).some((x) => !BLANK.test(x) && leadingWidth(x) < w);
  // Whether every earlier line of line i's paragraph is plain, back to a blank line, an ATX heading or the start.
  const plainSince = (i: number): boolean => {
    for (let k = i - 1; k > fm; k--) {
      if (BLANK.test(src[k]!) || ATX_LINE.test(src[k]!)) return true;
      if (!plainContinuation(src[k])) return false;
    }
    return true;
  };
  // Whether the paragraph holding line k ends as a paragraph: plain lines after it, then a blank line, the end, an ATX
  // heading or a list item that interrupts a paragraph. A setext underline would make it a heading and a table row a
  // table header, and any other line might be either.
  const endsPlainly = (k: number): boolean => {
    for (let m = k + 1; m < src.length; m++) {
      const x = src[m]!;
      if (BLANK.test(x) || ATX_LINE.test(x) || /^ {0,3}(?:[-*+]|1[.)]) +\S/.test(x)) return true;
      if (!plainContinuation(x)) return false;
    }
    return true;
  };

  for (let i = fm + 1; i < src.length; i++) {
    const l = src[i]!;
    const blank = BLANK.test(l);
    const w = leadingWidth(l);
    const f = FENCE_LINE.exec(l);
    const fenceOk = f !== null && w <= 3;
    if (fence !== undefined) {
      if (fenceOk && f![1]![0] === fence.char && f![1]!.length >= fence.length && BLANK.test(f![2]!)) fence = undefined;
      tickAbove = false;
      continue;
    }
    if (blank) {
      if (html === "blank") html = undefined;
      tickAbove = false;
      continue;
    }
    if (html === undefined) {
      // Dropping goes on only while every line's block structure is accounted for (`structure`).
      const s = structure(l, item);
      if (s === "hazard") return { drop, stop: i };
      item = s.item;
    }

    if (fenceOk && !(f![1]![0] === "`" && f![2]!.includes("`"))) {
      if (html !== undefined) return { drop, stop: i };
      fence = { char: f![1]![0]!, length: f![1]!.length };
      continue;
    }

    // What decides whether the opener is real (a fence, front matter, a raw-text element or raw HTML above) is a
    // hazard before this line is reached. Whether the stretch is raw HTML (a list item or HTML block that may end
    // inside it) is checked before any of it is dropped, so a stretch in doubt drops nothing. A hazard in the raw
    // text after the closer, or in a chained comment, concerns only what follows a stretch the page hides.
    if (LINE_COMMENT.test(l)) {
      const at = l.indexOf("<!--");
      let j = i;
      let end = commentEnd(l, at);
      while (end < 0 && j + 1 < src.length) end = closerEnd(src[++j]!, 0);
      if (end < 0) {
        hide(i, src.length - 1);
        return { drop, stop: src.length };
      }
      const region = src.slice(i, j + 1);
      if (src[j]!.slice(0, end).endsWith("--!>") || leftItem(i, j, w) || (html === "type1" && region.some((x) => TYPE1_END.test(x)))) return { drop, stop: i };
      if (html !== undefined && region.some((x) => BLANK.test(x)) && region.some((x) => FENCE_LINE.test(x) || MARKER_FENCE.test(x))) return { drop, stop: i };
      hide(i, j);
      const tail = rawHtmlLine(src[j]!, end);
      if (tail === "hazard") return { drop, stop: j + 1 };
      if (typeof tail === "number") {
        // The chained stretch is Markdown this reader stepped over unread: unless it runs to the end, a hazard.
        const to = chainedComment(src, j, html === undefined).to;
        hide(j + 1, to);
        return { drop, stop: to + 1 };
      }
      tickAbove = false;
      i = j;
      continue;
    }

    if (SCRIPT_BLOCK.test(l)) {
      // Followed only where the whole stretch is certainly raw script text: outside any other HTML block (inside
      // one, a blank line returns to Markdown), not in a list item that may end early, with a complete start tag.
      // GitLab's HTML block then runs to the first line holding `</script>`, `</pre>`, `</style>` or `</textarea>`,
      // all of it raw, so a browser's script states can be followed exactly up to there.
      let blockEnd = i;
      while (blockEnd + 1 < src.length && !TYPE1_END.test(src[blockEnd]!)) blockEnd++;
      const start = l.search(/<script/i);
      OPEN_TAG.lastIndex = start;
      if (html !== undefined || leftItem(i, blockEnd, w) || !OPEN_TAG.test(l)) return { drop, stop: i };
      const tagEnd = OPEN_TAG.lastIndex;
      const text = [l.slice(tagEnd), ...src.slice(i + 1, blockEnd + 1)].join("\n");
      const close = scriptCloseAt(text, 0);
      if (close < 0) {
        // Still a script where the block ends: the element ends no earlier than the next `</script` in the source.
        let n = blockEnd + 1;
        while (n < src.length && !/<\/script/i.test(src[n]!)) n++;
        hide(i, Math.min(n, src.length - 1));
        return { drop, stop: Math.min(n, src.length - 1) + 1 };
      }
      const j = i + text.slice(0, close).split("\n").length - 1;
      const closeCol = (j === i ? tagEnd : 0) + close - (text.lastIndexOf("\n", close) + 1) + "</script".length;
      if (j !== blockEnd || rawHtmlLine(src[j]!, src[j]!.indexOf(">", closeCol) + 1) !== "ok") return { drop, stop: i };
      hide(i, j);
      tickAbove = false;
      i = j;
      continue;
    }

    if (html === undefined && HTML_START.test(l)) {
      // An HTML block is followed only from the margin: one in an item ends with the item.
      if (w > 0 || UNMODELLED_HTML_BLOCK.test(l)) return { drop, stop: i };
      html = TYPE1_START.test(l) && !TYPE1_END.test(l) ? "type1" : "blank";
      if (rawHtmlLine(l, 0) !== "ok") return { drop, stop: i };
      continue;
    }
    if (html !== undefined) {
      if (rawHtmlLine(l, 0) !== "ok") return { drop, stop: i };
      if (html === "type1" && TYPE1_END.test(l)) html = undefined;
      continue;
    }

    if (namesRawTextElement(l, tickAbove)) return { drop, stop: i };
    const heading = ATX_LINE.test(l);
    const at = l.indexOf("<!--");
    // An inline comment only where it certainly is one: on a line at the margin whose paragraph holds only plain text
    // before it, over plain lines only, to a `-->` that ends one comment under both CommonMark rules, in a paragraph
    // that ends as a paragraph (`endsPlainly`: no setext underline or table row after it), and not where the text the
    // page shows on that line (before the opener and after the closer) is itself a `Label:` line.
    if (at > 0 && w === 0 && plainContinuation(l.slice(0, at)) && plainSince(i)) {
      let k = i;
      let end = commentEnd(l, at);
      while (end < 0 && k + 1 < src.length) {
        const next = src[k + 1]!;
        const e = closerEnd(next, 0);
        if (e < 0 ? !plainContinuation(next) : !closerLine(next, e)) break;
        k++;
        end = e;
      }
      const text = [l.slice(at + 4), ...src.slice(i + 1, k), src[k]!.slice(0, Math.max(0, end - 3))].join("\n");
      if (end >= 0 && k > i && src[k]!.slice(0, end).endsWith("-->") && commentUnderBothRules(text) && endsPlainly(k) && plainSectionLabel(l.slice(0, at) + src[k]!.slice(end)) === undefined) {
        hide(i + 1, k);
        tickAbove = !ticksSelfContained(src[k]!.slice(end)) || !opensNothing(src[k]!.slice(end));
        i = k;
        continue;
      }
    }
    tickAbove = heading ? false : tickAbove || !ticksSelfContained(l) || !opensNothing(l);
  }
  return { drop, stop: src.length };
}

const GRAMMAR_ATTEMPT = /^ACCEPTANCE\s+#\d/i;

export function parseBody(prBody: string, repo?: string, venue: string = PR_BODY): ParsedBody {
  const closes: ClosingRef[] = [];
  const unresolvedCloses: string[] = [];
  for (const m of prBody.matchAll(CLOSING)) {
    const ref = m.groups!.ref!;
    const parsed = closingRef(ref, repo);
    if (parsed) closes.push(parsed);
    else if (!unresolvedCloses.includes(ref)) unresolvedCloses.push(ref);
  }

  const dispositions: DispositionLine[] = [];
  const noCriteria: NoCriteriaLine[] = [];
  const remainders: RemainderRef[] = [];
  const parseErrors: string[] = [];

  // Fenced code and HTML comments are not read as assertion; see visibleView. Fence
  // state is local to each venue: parseBody runs once per body/comment, so a fence left open in one
  // venue has no effect on the next. A fenced line is quotation (#1696: the comment that
  // REPORTS a malformed disposition quotes it verbatim, and read live that quote would poison its
  // venue for good). A line hidden by an HTML comment is different: it is not quotation, it is text
  // the author wrote and no reader sees, so it is reported (GitLab #2629) as well as not counted.
  const view = visibleView(prBody);
  const all = view.lines;
  const grammarShaped = (t: string): boolean => GRAMMAR_ATTEMPT.test(t) || REMAINDER_LINE.test(t) || FOLLOW_UP_LINE.test(t);
  for (const h of view.hidden) {
    const t = strip(h.text).trim();
    if (grammarShaped(t)) {
      parseErrors.push(`${venue}, line ${h.line}: hidden by an HTML comment — GitLab does not render it, so it is NOT counted: ${t}. Move it out of the \`<!-- -->\` or delete it`);
    }
  }
  if (view.unterminatedCommentAt !== undefined) {
    parseErrors.push(`${venue}, line ${view.unterminatedCommentAt}: a comment opened with \`<!--\` at the start of a line is never closed, so everything after it is hidden and none of it is counted. Close it with \`-->\` or remove it`);
  }
  // The doubtful zone (see visibleView): the gate has no proof the renderer shows a `<!--` as text, so
  // a grammar line after it is not counted and fails with what is actually known. It says nothing
  // about what GitLab does, and it is deliberately stricter than the renderer.
  for (const d of view.doubtful) {
    const t = strip(d.text).trim();
    if (grammarShaped(t)) {
      parseErrors.push(`${venue}, line ${d.line}: follows a \`<!--\` at line ${view.doubtfulOpener} that this gate cannot prove GitLab renders as text, so the line is NOT counted: ${t}. Move it above that \`<!--\`, or put the comment on its own lines (\`<!--\` alone at the start of a line, \`-->\` ending a line)`);
    }
  }
  all.forEach((raw, i) => {
    const line = strip(raw).trim();
    const d = DISPOSITION_LINE.exec(line);
    if (d) {
      const wrappedInto = wrapContinuation(all[i + 1]);
      dispositions.push({
        issue: Number(d[1]),
        index: Number(d[2]),
        disposition: d[3]!.toLowerCase() as Disposition,
        detail: d[4]!.trim(),
        line: i + 1,
        venue,
        ...(wrappedInto === undefined ? {} : { wrappedInto }),
      });
      return;
    }
    const n = NO_CRITERIA_LINE.exec(line);
    if (n) {
      noCriteria.push({ issue: Number(n[1]), bar: n[2]!.trim(), line: i + 1, venue });
      return;
    }
    // A line that names an issue NUMBER and parses as neither is MALFORMED, not absent. Dropping it
    // silently is how a typo'd disposition becomes an unmapped bullet nobody sees. The `#\d` is what
    // separates a real attempt from the `#<issue>` placeholders in .github/pull_request_template.md,
    // which survive in the raw body GitHub hands back even though the reader never sees them.
    if (/^ACCEPTANCE\s+#\d/i.test(line)) {
      parseErrors.push(`${venue}, line ${i + 1}: ${malformedDisposition(line)}`);
      return;
    }
    const r = REMAINDER_LINE.exec(line);
    if (r) {
      remainders.push({ kind: "remainder", remainder: Number(r[1]), line: i + 1, venue });
      return;
    }
    const f = FOLLOW_UP_LINE.exec(line);
    if (f) remainders.push({ kind: "follow-up", remainder: Number(f[1]), line: i + 1, venue });
  });

  for (const d of dispositions.filter((x) => x.disposition === "split")) {
    for (const target of splitRemainders(d.detail, d.issue).numbers) remainders.push({ kind: "remainder", remainder: target, original: d.issue, line: d.line, venue });
  }

  const byRef = new Map(closes.map((c) => [`${c.repo?.toLowerCase() ?? ""}#${c.number}`, c]));
  return { closes: [...byRef.values()], unresolvedCloses, dispositions, noCriteria, remainders, parseErrors };
}

// GitLab #1772: a `split` detail names the original criterion too ("(#1156.3) carried verbatim to #1659"),
// so its first `#N` is not the remainder. The remainder is read by these rules, and a detail they leave
// open is refused rather than guessed:
//   - `#N.m` is a criterion reference, and `from #N` names a source, so neither is a remainder; nor is
//     the split's own issue (a split to itself defers nothing: that is `relayed`).
//   - A `#N` right after `to`, `into`, `as`, `in` or `remainder` (optionally `GitLab`/`GitHub`/`issue`/`refs`
//     between) is a MARKED remainder. When any is marked, every marked number is a remainder (a split into
//     several issues names each) and unmarked ones are mentions.
//   - With none marked, a single remaining number is the remainder; two or more are ambiguous and refused.
const REMAINDER_MARKER = /\b(?:to|into|as|in|remainders?(?:\s+(?:is|are|issue))?)\s*:?\s*(?:(?:GitLab|GitHub|issue|refs?)\s+)*$/i;
const SOURCE_MARKER = /\bfrom\s*(?:(?:GitLab|GitHub|issue)\s+)*$/i;

function splitRemainders(detail: string, own: number): { numbers: number[]; problem?: string } {
  // Inline code is quotation just as a fenced block is. In particular, a quoted gate receipt such
  // as `RELAY COMPLETED (#1753)` describes an old rule; it does not name the split target. Complete
  // backtick spans are removed; an unmatched backtick removes nothing rather than hiding the rest
  // of the disposition from the gate.
  const assertion = detail.replace(/(`+)([\s\S]*?)\1/g, "");
  const candidates = new Map<number, boolean>();
  for (const m of assertion.matchAll(/#(\d+)(?!\d|\.\d)/g)) {
    const number = Number(m[1]);
    const before = assertion.slice(0, m.index);
    if (number === own || SOURCE_MARKER.test(before)) continue;
    candidates.set(number, (candidates.get(number) ?? false) || REMAINDER_MARKER.test(before));
  }
  if (!/#\d/.test(assertion)) return { numbers: [], problem: "`split` names no remainder issue — a split with no live remainder is a deletion (#1316)" };
  if (candidates.size === 0) return { numbers: [], problem: "`split` names no remainder issue: the only issue numbers in it are criterion references (`#N.m`), the original itself or a source (`from #N`). Name the remainder as `to #N` or `remainder #N` — a split with no live remainder is a deletion (#1316)" };
  const marked = [...candidates].filter(([, isMarked]) => isMarked).map(([number]) => number);
  if (marked.length > 0) return { numbers: marked };
  if (candidates.size === 1) return { numbers: [...candidates.keys()] };
  return { numbers: [], problem: `\`split\` names ${[...candidates.keys()].map((n) => `#${n}`).join(", ")} and none follows \`to\`, \`into\`, \`as\`, \`in\` or \`remainder\`, so the gate cannot tell the remainder from a mention. Write \`to #N\` or \`remainder #N\` for the live one (GitLab #1772)` };
}

/**
 * The facts about this checkout that let evidence be checked for TRUTH and not only for SHAPE.
 *
 * Three of the five evidence shapes name something whose existence is a lookup, not a judgement,
 * and the gate shipped checking none of them (#1320 bounds audit, 2026-07-27). Measured over the
 * `met` lines of the last 60 merged PRs (11 lines across 2 PRs — every other merged body predates
 * the convention) by replaying this module's own parser and filters: **11** cited repo-relative
 * paths, all of which exist (17 raw `FILE_PATH` matches before the "contains a `/` and its first
 * segment is a top-level entry" filter — quote the filtered number, since the raw one counts foreign
 * trees and bare filenames the gate deliberately leaves alone); **3/3** `pnpm <script>` references
 * name a real `package.json` script; **8/9** quoted spans name a real test, 6 quoting the title
 * exactly and 2 quoting a real title truncated at its em-dash, which is why a prefix counts (see
 * `namesATest`). The ninth is the bare word `"cross-linked"` — correctly not a test name, as is the
 * doc's own counterexample `"it all looks great"`. So an invented path, an invented script and a
 * quoted sentence are all mechanically separable from the real thing, and "it cannot tell a real
 * command from an invented one" was true only of the unchecked ones.
 *
 * Supplied by the caller so the module stays pure and the hermetic self-test stays hermetic. When
 * it is absent the gate falls back to the shape-only floor and SAYS SO, rather than reporting a
 * truth check it did not run.
 */
export interface EvidenceWorld {
  /** Top-level entries of the repo root. A cited path whose first segment is not one of these is about some other tree and is left alone. */
  topLevelEntries: ReadonlySet<string>;
  /** Whether a repo-relative path resolves in this checkout. */
  pathExists: (path: string) => boolean;
  /** Where `pathExists` looks, as the failure names it; "in this checkout" when absent (GitLab #2724: a GitHub pull request is checked at its head). */
  pathsAt?: string;
  /** The names in `package.json`'s `scripts`. */
  scripts: ReadonlySet<string>;
  /** Every `it`/`test`/`describe` title in the suite, or those read so far where `moreTests` is set. */
  testNames: ReadonlySet<string>;
  /** Set where titles are read on demand: throws to have the caller add some and score again, returns when none are left. */
  moreTests?: () => void;
}

// JS regex alternation is first-match, not longest-match, so an extension that is a PREFIX of
// another (js/json, ts/tsx, js/jsx, md/mdx) gets TRUNCATED — a real citation of an existing file is
// then reported as pointing at a nonexistent one, on the acceptance gate's OWN evidence path.
// #1266 fixed that by ORDERING, which fixes one pair at a time and left two live: MEASURED
// 2026-07-31 against the real checkout, `targets/calibration/components/AdminPanel.jsx` (one of 26
// tracked `.jsx` files) extracted as `AdminPanel.js`, and `docs/a.mdx` as `docs/a.md` (0 tracked
// `.mdx` today — latent, not live). The `(?!\w)` boundary fixes the CLASS: a prefix match is
// refused outright, so a future extension added in the wrong place stops being able to reintroduce
// this. Order is kept longest-first anyway so the two mechanisms agree rather than one masking
// the other.
const FILE_PATH_SOURCE = String.raw`[\w./-]+\.(?:tsx|ts|jsx|js|mjs|cjs|json|mdx|md|ya?ml|sql|sh|py|toml)(?!\w)(?::\d+)?`;
const FILE_PATH = new RegExp(FILE_PATH_SOURCE, "g");
const BACKTICKED = /`([^`]+)`/g;
const QUOTED_SPAN = /"([^"]{8,})"/g;

/** pnpm's own subcommands: their argument is a binary, a package or a directory, never a `scripts` key. */
const PNPM_PASSTHROUGH = new Set([
  "exec", "dlx", "install", "i", "add", "remove", "rm", "uninstall", "un", "update", "up", "why",
  "list", "ls", "link", "unlink", "audit", "outdated", "init", "create", "store", "config", "patch",
  "dedupe", "rebuild", "prune", "fetch",
]);

// `-r`/`--filter <pkg>`/`-C <dir>` run the script out of ANOTHER package's manifest, which this
// checkout's root `scripts` set cannot answer, so the reference is left unchecked rather than
// reported as invented — `pnpm --filter site build` is a correct workspace command.
const SELECTS_ANOTHER_PACKAGE = new Set(["-r", "--recursive", "-F", "--filter", "--filter-prod", "-C", "--dir"]);

/** Pnpm options whose separated argument is metadata, never a root script name. */
const PNPM_OPTIONS_WITH_VALUES = new Set(["--reporter"]);

/**
 * The `scripts` keys a `met` line names — read inside a backticked span, and never from a token
 * that is a flag. Outside backticks we accept only syntax that is still unambiguously a command:
 * `pnpm run <script>` or a script name containing `:` or `-`. A bare English word after `pnpm`
 * remains prose unless it is backticked, so this narrow extraction does not treat "ran pnpm and it
 * worked" as a script citation.
 *
 * The old shape was `/\bpnpm\s+(?:run\s+)?([\w:-]+)/g`, which read the token after `pnpm` as a script
 * name whatever it was. It therefore told the author of `` `pnpm --filter site build` `` that
 * `pnpm --filter` "is not a script in package.json", and read the prose *"ran pnpm and it worked"*
 * as an invented `pnpm and`. A false REJECT that denies a TRUE statement is the one failure this
 * check must not produce: the truth pass only claims to check evidence that its parser can
 * distinguish from prose without rejecting a correct command.
 *
 * The backtick boundary kills the prose case while the narrow outside form covers real acceptance
 * evidence such as `pnpm verify:changed`. Plain unbackticked `pnpm verify` remains shape-checked
 * only; its next word is indistinguishable from ordinary prose without a false-reject heuristic.
 */
function citedScripts(text: string): string[] {
  const names: string[] = [];
  for (const span of text.matchAll(BACKTICKED)) {
    const tokens = span[1]!.trim().split(/\s+/);
    for (let t = 0; t < tokens.length; t++) {
      if (tokens[t] !== "pnpm") continue;
      const parsed = pnpmScriptReference(tokens, t, false);
      if (parsed) names.push(parsed.name);
    }
  }
  for (const name of unbacktickedPnpmScriptNames(text)) names.push(name);
  return names;
}

/**
 * Script-like `pnpm` references outside code spans that are precise enough to truth-check. This is
 * exported for the recorded-reason measurement so it can separate handled syntax from the bounded
 * bare-word residual. It deliberately does not guess at bare words such as `pnpm verify`.
 */
export function unbacktickedPnpmScriptNames(text: string): string[] {
  return unbacktickedPnpmReferences(text)
    .filter(({ name, explicitRun }) => explicitRun || /[:-]/.test(name))
    .map(({ name }) => name);
}

/** All immediate `pnpm` script-like tokens outside code spans, including ambiguous bare words. */
export function unbacktickedPnpmReferences(text: string): { name: string; explicitRun: boolean }[] {
  const references: { name: string; explicitRun: boolean }[] = [];
  const prose = text.replace(BACKTICKED, " ");
  for (const match of prose.matchAll(/\bpnpm\b/g)) {
    const tokens = prose.slice(match.index).split(/\s+/);
    const parsed = pnpmScriptReference(tokens, 0, true);
    if (parsed) references.push(parsed);
  }
  return references;
}

/** Parse one `pnpm` invocation without treating workspace selectors or flags as script names. */
function pnpmScriptReference(tokens: readonly string[], start: number, allowSentencePunctuation: boolean): { name: string; explicitRun: boolean } | undefined {
  let i = start + 1;
  let explicitRun = false;
  while (i < tokens.length) {
    const token = tokens[i]!;
    const option = token.split("=", 1)[0]!;
    if (SELECTS_ANOTHER_PACKAGE.has(option)) return undefined;
    if (token.startsWith("-")) {
      i += PNPM_OPTIONS_WITH_VALUES.has(option) && !token.includes("=") ? 2 : 1;
      continue;
    }
    if (token === "run" && !explicitRun) {
      explicitRun = true;
      i++;
      continue;
    }
    const name = pnpmScriptToken(token, allowSentencePunctuation);
    if (name === undefined) return undefined;
    if (!explicitRun && PNPM_PASSTHROUGH.has(name)) return undefined;
    return { name, explicitRun };
  }
  return undefined;
}

/** Strip sentence punctuation outside code spans only; malformed command tokens stay invalid. */
function pnpmScriptToken(token: string, allowSentencePunctuation: boolean): string | undefined {
  if (/^[\w:-]+$/.test(token)) return token;
  return allowSentencePunctuation ? /^([\w:-]+)[.,;!?]+$/.exec(token)?.[1] : undefined;
}

/**
 * A quoted span names a test when the suite holds that title, OR when a title STARTS with it at a
 * word boundary. The prefix half is not a loosening for its own sake: 2 of the 9 quoted spans
 * measured over the last 60 merged PRs are correct citations of real titles truncated at the title's
 * em-dash (`"NEGATIVE CONTROL: a remainder pointing at a CLOSED issue fails"`, whose title continues
 * `— the #715 → #161 shape`). Exact set membership scored both as misses, and a check that refuses a
 * correct citation of a real test is the same false-REJECT defect as the `pnpm` one above.
 */
function namesATest(span: string, world: EvidenceWorld): boolean {
  if (world.testNames.has(span)) return true;
  return [...world.testNames].some((t) => t.startsWith(span) && /\s/.test(t.charAt(span.length)));
}

// A bare "done" is an unmapped bullet wearing a disposition (#1315). These are the shapes that
// carry something a reader can go and check; without an EvidenceWorld the list is a floor, not a
// judgement of truth — WITH one, the three checkable shapes are also checked.
const EVIDENCE_SHAPES: { name: string; re: RegExp }[] = [
  // A backticked run of plain English words is not a command: `` `all good` `` passed the old
  // /`[^`]{4,}`/ and pointed at nothing. So the span must either be a single token (a path, a flag,
  // an identifier) or contain a character English prose does not use. `pnpm verify` is two plain
  // words and no longer matches HERE — it matches the command shape below, which is what it is.
  { name: "a backticked command, path or identifier", re: /`(?=[^`]{4,}`)(?:[^`\s]+|[^`]*[^`A-Za-z\s][^`]*)`/ },
  // `glab` since GitLab #1385 (478-R1-3): the gate scores GitLab records, where the tracker command is glab.
  { name: "a command", re: /\b(?:pnpm|npm|npx|node|tsx|vitest|git|gh|glab|semgrep|docker|make|curl|psql)\s+\S/ },
  // Same source as FILE_PATH, so the shape check and the truth check can never disagree about what
  // a path is — this line carried its OWN hand-copied alternation, still in the pre-#1266 order.
  { name: "a file path", re: new RegExp(FILE_PATH_SOURCE) },
  { name: "a quoted test name", re: /"[^"]{8,}"/ },
  // The old /\b[0-9a-f]{7,40}\b/ matched ordinary English — "defaced", "accede", "facade" are all
  // 6-7 letters drawn from [a-f] — and any 7-digit number, so "run 90131391124 was green" read as a
  // commit reference. A sha MIXES digits and hex letters; a run of only one or only the other is
  // prose or a number. Cost of the narrowing: an all-digit or all-[a-f] short sha prefix is no
  // longer recognised AS a sha (disclosed in docs/design/acceptance-conservation.md) — cite it
  // inside backticks, or name the command, instead.
  { name: "a commit sha", re: /\b(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]+\b/ },
];

const BARE_ASSERTION = /^(?:done|yes|ok|okay|completed?|verified|works?|fixed|met|n\/a|na|as stated|as described|implemented|shipped|true)\b[.!]*$/i;

/** Paths the evidence cites that are ABOUT this repo — the only ones whose absence is a defect. */
function citedRepoPaths(text: string, world: EvidenceWorld): string[] {
  return [...text.matchAll(FILE_PATH)]
    .map((m) => m[0].replace(/:\d+$/, ""))
    .filter((p) => p.includes("/") && world.topLevelEntries.has(p.split("/")[0]!));
}

export function evidenceProblems(detail: string, world?: EvidenceWorld): string[] {
  const text = detail.trim();
  if (BARE_ASSERTION.test(text)) return [`\`met\` carries a bare assertion ("${text}"), which is an unmapped bullet with a label on it — name the command run and its output, the test, or the file:line`];
  if (text.length < 12) return [`\`met\` evidence is ${text.length} characters — too short to point at anything`];

  const problems: string[] = [];
  if (world) {
    for (const p of citedRepoPaths(text, world)) {
      if (!world.pathExists(p)) problems.push(`\`met\` cites \`${p}\`, which does not exist ${world.pathsAt ?? "in this checkout"} — evidence that points at nothing is an assertion with a file extension`);
    }
    for (const name of citedScripts(text)) {
      if (!world.scripts.has(name)) {
        problems.push(`\`met\` cites \`pnpm ${name}\`, which is not a script in package.json — name the command that was actually run`);
      }
    }
  }
  if (problems.length > 0) return problems;

  // The quoted shape is the loosest: any 8+ characters between quotes. With a world it is held to
  // its own claim — a quoted TEST NAME is one the suite actually contains. Without one it stays a
  // shape. A quote that is not a test title does not fail the line by itself; the line simply has
  // to carry one of the other shapes, which every real `met` line measured already did. Titles are
  // looked up only when no other shape holds, since reading them can cost requests (GitLab #3963).
  let held = EVIDENCE_SHAPES.some((s) => (s.name !== "a quoted test name" || !world) && s.re.test(text));
  if (!held && world) {
    const quoted = [...text.matchAll(QUOTED_SPAN)].map((m) => m[1]!);
    held = quoted.some((span) => namesATest(span, world));
    if (!held && quoted.length > 0) world.moreTests?.();
  }
  if (!held) {
    // The shape NAMES alone left the author guessing what a passing line looks like (#1565, mode 6),
    // so one is shown. `pnpm verify` unbackticked matches the command shape but is not truth-checked;
    // the example backticks it, which is the form the measured population already uses.
    return [`\`met\` evidence names none of: ${EVIDENCE_SHAPES.map((s) => s.name).join(", ")}${world ? " (a quoted span counts only when the suite contains that test title)" : ""}. An assertion is not evidence — a line that passes looks like \`ACCEPTANCE #<issue>.<n> met: \`pnpm verify\` green; src/foo.ts:42 now throws\``];
  }
  return [];
}

interface CriterionVerdict {
  index: number;
  text: string;
  disposition?: Disposition;
  detail?: string;
  /** #1753/#1791 — the `relayed` line a terminal disposition retired. Reported, so the retirement is visible rather than silent. */
  superseded?: {
    /** The retired `relayed` line. Kept at top level for existing report consumers. */
    venue: string;
    line: number;
    detail: string;
    /** The terminal disposition that retired it. */
    by: { venue: string; line: number; disposition: Exclude<Disposition, "relayed">; detail: string };
  };
  /** GitLab #1385 (478-R1-1): the earlier merged MRs' lines a later merged MR's terminal disposition retired, oldest first. */
  retiredByLaterMr?: { venue: string; line: number; disposition: Disposition; detail: string }[];
  problems: string[];
}

interface IssueVerdict {
  issue: number;
  /** The reference as the body wrote it — `#1315` or `owner/repo#7`. */
  ref: string;
  exists: boolean;
  criteria: CriterionVerdict[];
  nestedFolded: number;
  source: ParsedCriteria["source"];
  /** GitLab #2716: see ParsedCriteria. Reported, so a criterion numbered after the body's own, or one left ungraded, is visible. */
  pageOnly?: number;
  pageUnplaced?: number;
  /** GitLab #3573: see ParsedCriteria. */
  lists?: number[];
  unreadLists?: number;
  noStatedCriteria?: string;
  problems: string[];
  /**
   * #1603 — comments on this issue that carry their own acceptance list. NOT graded (see
   * SUPERSEDING_CONVENTION); reported so the reader knows the bar may have moved. Deliberately not
   * folded into `problems`: `ok` must not turn on a heuristic read of prose.
   */
  supersedingComments: SupersedingComment[];
  ok: boolean;
}

type ConditionStatus = "pass" | "fail" | "not-assessed";

interface Condition {
  name: "exists" | "open" | "cross-linked" | "priority";
  status: ConditionStatus;
  detail: string;
}

interface RemainderVerdict {
  kind: DeferralKind;
  remainder: number;
  original?: number;
  conditions: Condition[];
  ok: boolean;
}

interface AcceptanceReport {
  closes: ClosingRef[];
  /** Closing references this gate could not resolve to an issue. Reported, and not counted as a close. */
  unresolvedCloses: string[];
  /** Present only with AcceptanceExtras.localOnly: closes naming another project, not read and not counted as a close. */
  foreignCloses?: string[];
  /** False when no EvidenceWorld was supplied — the run checked shape only, and says so. */
  evidenceVerified: boolean;
  /** The venues that supplied at least one disposition line, in the order they were read. */
  venuesContributing: string[];
  issues: IssueVerdict[];
  remainders: RemainderVerdict[];
  parseErrors: string[];
  /** `split` dispositions, read from every venue, that yield no remainder issue: none names one, or the rule refuses the row. */
  splitsWithoutRemainder: number;
  /** GitLab only, and only when non-zero: `split` lines a later MR retired, whose remainders were therefore not held live. */
  retiredSplits?: number;
  /** True when the PR carries no closing keyword, no remainder and no follow-up — the gate's green no-op. */
  noop: boolean;
  ok: boolean;
}

function checkRemainder(ref: RemainderRef, lookup: IssueLookup, closes: ClosingRef[]): RemainderVerdict {
  const record = lookup(ref.remainder);
  const conditions: Condition[] = [];

  conditions.push(record
    ? { name: "exists", status: "pass", detail: `#${ref.remainder} exists` }
    : { name: "exists", status: "fail", detail: `#${ref.remainder} does not exist — the deferral points at nothing` });

  if (!record) {
    conditions.push({ name: "open", status: "not-assessed", detail: "cannot read the state of an issue that does not exist" });
    conditions.push({ name: "cross-linked", status: "not-assessed", detail: "cannot cross-link to an issue that does not exist" });
    if (ref.kind === "follow-up") conditions.push({ name: "priority", status: "not-assessed", detail: "cannot read the labels of an issue that does not exist" });
    return { kind: ref.kind, remainder: ref.remainder, original: ref.original, conditions, ok: false };
  }

  conditions.push(record.state === "OPEN"
    ? { name: "open", status: "pass", detail: `#${ref.remainder} is OPEN` }
    : { name: "open", status: "fail", detail: `#${ref.remainder} is CLOSED — deferring to a closed issue is indistinguishable in outcome from not deferring at all (#715 → #161, which had closed nine minutes earlier)` });

  // For a `split` the original is known. A bare `remainder: #X` line names none, so every issue this
  // PR closes is a candidate — and a PR that closes nothing has no original to check against, which
  // is reported as not-assessed rather than passed. A follow-up is NEW work found en route, not work
  // split out of an issue, so there is no original it has to be discoverable from; what #1048
  // measured was follow-ups that were never FILED, and exists + open is the whole of that check.
  const originals: ClosingRef[] = ref.original !== undefined ? [{ number: ref.original, ref: `#${ref.original}` }] : closes;
  if (ref.kind === "follow-up") {
    conditions.push({ name: "cross-linked", status: "not-assessed", detail: "a follow-up is new work found en route, not split out of an issue this PR closes, so there is no original it must be discoverable from" });
    // GitLab #2592: a follow-up is filed with exactly one priority label, so a P1 is never left unrated.
    const rated = record.labelNames?.filter((l) => PRIORITY_LABELS.includes(l));
    conditions.push(rated === undefined
      ? { name: "priority", status: "not-assessed", detail: `the lookup returned no labels for #${ref.remainder}, so its priority was not read` }
      : rated.length === 1
        ? { name: "priority", status: "pass", detail: `#${ref.remainder} carries ${rated[0]}` }
        : { name: "priority", status: "fail", detail: `#${ref.remainder} carries ${rated.length === 0 ? "no priority label" : `${rated.length} priority labels (${rated.join(", ")})`} — a follow-up is filed with exactly one of ${PRIORITY_LABELS.join("/")} and a one-line harm (rubric: .claude/issue-priority-rubric.md)` });
  } else if (originals.length === 0) {
    conditions.push({ name: "cross-linked", status: "not-assessed", detail: "this PR closes no issue, so there is no original to cross-link from" });
  } else {
    // ANY mention of the remainder number anywhere in the original's body or comments satisfies
    // this — the check is that the number is DISCOVERABLE from the issue, not that the sentence
    // around it describes the deferral. Disclosed in docs/design/acceptance-conservation.md.
    //
    // REASON: the cross-linked condition accepts any mention of the remainder number in the original, including a historical aside describing no deferral, and the obvious tightening (require a deferral word near the mention) is measured right on only 3 of 5 real pairs — it wrongly refuses #1317 -> #1342, whose cross-link reads "Gate 4a residual filed as #1342"
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-07-27 — the deferral-vocabulary rule scored against five real pairs (#1316 -> #1260, #1317 -> #1330, #1307 -> #1328, #1317 -> #1342, #1315 -> #1341); it correctly refuses the recorded false accept and correctly passes two, and wrongly refuses one, which is the same vocabulary defect #1342 records against Gate 4's own BOUND_MARKERS.
    // FALSIFIER: pnpm exec vitest run src/acceptance-conservation.test.ts -t "a historical aside satisfies cross-linked" > /tmp/harvey-xlink.log 2>&1; grep -q "1 passed" /tmp/harvey-xlink.log && exit 1 || { grep -q "1 failed" /tmp/harvey-xlink.log && exit 0 || exit 127; }
    // TOUCHES: src/acceptance-conservation.ts
    const linked = originals.filter((o) => {
      const orig = lookup(o.number, o.repo);
      return orig !== undefined && new RegExp(`#${ref.remainder}\\b`).test([orig.body, ...orig.comments.map((c) => c.body)].join("\n"));
    });
    conditions.push(linked.length > 0
      ? { name: "cross-linked", status: "pass", detail: `${linked.map((o) => o.ref).join(", ")} references #${ref.remainder}` }
      : { name: "cross-linked", status: "fail", detail: `none of ${originals.map((o) => o.ref).join(", ")} references #${ref.remainder} in its body or comments — comment the cross-link on the original so the deferral is discoverable from the issue, not only from this PR` });
  }

  return { kind: ref.kind, remainder: ref.remainder, original: ref.original, conditions, ok: conditions.every((c) => c.status !== "fail") };
}

function checkIssue(target: ClosingRef, parsed: ParsedBody, lookup: IssueLookup, world?: EvidenceWorld): IssueVerdict {
  const issue = target.number;
  const record = lookup(issue, target.repo);
  if (!record) {
    return { issue, ref: target.ref, exists: false, criteria: [], nestedFolded: 0, source: "none", problems: [`${target.ref} does not exist — a closing keyword pointing at nothing`], supersedingComments: [], ok: false };
  }

  const { criteria, nestedFolded, source, pageOnly, pageUnplaced, lists, unreadLists } = parseAcceptanceCriteria(record.body, record.bodyHtml);
  const page = { ...(pageOnly ? { pageOnly } : {}), ...(pageUnplaced ? { pageUnplaced } : {}), ...(lists ? { lists } : {}), ...(unreadLists ? { unreadLists } : {}) };
  const declaredNone = parsed.noCriteria.find((n) => n.issue === issue);
  const problems: string[] = [];
  const supersedingComments = supersedingAcceptanceComments(record.comments);

  if (criteria.length === 0) {
    if (!declaredNone) {
      problems.push(`#${issue} states no acceptance criteria (no Markdown Acceptance heading, standalone \`Acceptance:\` label or checklist) and this PR body declares no bar. An issue with no criteria is where closing-with-unmet-criteria is EASIEST, so it is not a silent pass — add \`ACCEPTANCE #${issue} no-stated-criteria: <what the bar was>\``);
    } else if (declaredNone.bar.trim().length < 12) {
      problems.push(`#${issue} no-stated-criteria names a bar of ${declaredNone.bar.trim().length} characters — say what the bar actually was`);
    }
    return { issue, ref: target.ref, exists: true, criteria: [], nestedFolded, source, ...page, noStatedCriteria: declaredNone?.bar, problems, supersedingComments, ok: problems.length === 0 };
  }

  if (declaredNone) {
    problems.push(`#${issue} declares \`no-stated-criteria\` but the issue states ${criteria.length} — the escape hatch is for issues that have none`);
  }

  const mine = parsed.dispositions.filter((d) => d.issue === issue);
  // #1565: print the criteria the gate PARSED, not just how many there are. Numbering is positional
  // over the issue's own bullets, and an author renumbering against the RENDERED issue is reading a
  // different list from the gate's — the two differ exactly when the parse is the defect.
  const parsedList = criteria.map((c) => `${c.index}. ${c.text.slice(0, 90)}`).join("  |  ");
  for (const d of mine.filter((d) => d.index < 1 || d.index > criteria.length)) {
    problems.push(`${d.venue}, line ${d.line}: disposition names criterion #${issue}.${d.index}, but #${issue} states ${criteria.length}. Numbering is POSITIONAL over the bullets this gate parsed from the ${source} — renumber against these: ${parsedList}`);
  }

  const verdicts = criteria.map((c): CriterionVerdict => {
    const matched = mine.filter((d) => d.index === c.index);
    if (matched.length === 0) {
      return { ...c, problems: [`UNMAPPED — no disposition. Add \`ACCEPTANCE #${issue}.${c.index} <met|split|relayed|ruled-unmet>: <detail>\``] };
    }
    // #1753/#1791 — completing or terminally ruling a relay SUPERSEDES the `relayed` line instead
    // of duplicating it. The
    // designed relay flow (executor records `relayed`, the operator rules, the completing party
    // records `met`/`split`/`ruled-unmet`) leaves TWO live lines for one criterion, and the duplicate rule used
    // to fail exactly that state until the older line was neutralised by hand — three round trips
    // on PR #1700, and a recurrence every time the flow works as designed. So one lone terminal disposition
    // over one lone `relayed` resolves to the completing line, with the retired `relayed` named in
    // the report. Direction is fixed by TYPE, not by time: the venues carry no comparable
    // timestamps (a PR body is edited at any point after a comment), so a `relayed` never wins over
    // a terminal disposition whichever was written first — the resolved state stands, and a reader who
    // believes the relay should govern neutralises the completing line instead, which the ℹ row
    // makes findable. Everything else — same-verdict copies, met+split, three or more lines — is
    // still a duplicate, and two `relayed` copies stay one because a repeat paste is not a
    // completion.
    const relays = matched.filter((m) => m.disposition === "relayed");
    const superseding = matched.length === 2 && relays.length === 1 ? matched.find((m) => m.disposition !== "relayed") : undefined;
    // GitLab #1385 (478-R1-1): GitLab gives merged MRs a merge time, so the comparable timestamps the
    // type-only rule above lacked exist there. When EVERY line sits in a venue with a merge time and no two
    // share one (two lines in one venue share it), the latest MR's terminal disposition is the record and
    // the earlier MRs' lines are retired: a slice MR records `split`/`met` and the completing MR records
    // `met`. A line in an issue comment carries no order, so any set that includes one is judged as before.
    const laterMr = matched.length > 1 && superseding === undefined && matched.every((m) => m.order !== undefined)
      && new Set(matched.map((m) => m.order)).size === matched.length
      ? [...matched].sort((a, b) => a.order! - b.order!)
      : undefined;
    const latest = laterMr?.[laterMr.length - 1];
    const byLaterMr = latest !== undefined && latest.disposition !== "relayed" ? latest : undefined;
    if (matched.length > 1 && superseding === undefined && byLaterMr === undefined) {
      const where = matched.map((m) => `${m.venue}, line ${m.line}`).join("; ");
      return { ...c, problems: [`#${issue}.${c.index} is mapped ${matched.length} times — ${where} — and a criterion takes exactly one disposition. Every venue is read CUMULATIVELY (this body, every linked PR body, and every comment on #${issue}), so keep ONE copy and neutralise the other before merging. (The one exception: a COMPLETED RELAY or terminally ruled relay — one \`met\`/\`split\`/\`ruled-unmet\` recorded over one \`relayed\` — supersedes that relay automatically, #1753/#1791. This set is not that pair)`] };
    }
    const d = byLaterMr ?? superseding ?? matched[0]!;
    const verdict: CriterionVerdict = { ...c, disposition: d.disposition, detail: d.detail, problems: [] };
    if (byLaterMr !== undefined) {
      verdict.retiredByLaterMr = laterMr!.slice(0, -1).map((m) => ({ venue: m.venue, line: m.line, disposition: m.disposition, detail: m.detail }));
    }
    if (superseding !== undefined) {
      const r = relays[0]!;
      verdict.superseded = {
        venue: r.venue,
        line: r.line,
        detail: r.detail,
        by: {
          venue: superseding.venue,
          line: superseding.line,
          disposition: superseding.disposition as Exclude<Disposition, "relayed">,
          detail: superseding.detail,
        },
      };
    }
    if (d.disposition === "met") {
      const evidence = evidenceProblems(d.detail, world);
      verdict.problems.push(...evidence);
      // #1565: the wrap. The parser reads line by line, so a long correct `met` whose evidence runs
      // onto the next line is judged on its first line alone and fails for a reason the message
      // never stated. Attached ONLY to an evidence failure, so it explains a rejection rather than
      // creating one.
      if (evidence.length > 0 && d.wrappedInto !== undefined) {
        verdict.problems.push(`the evidence was TRUNCATED AT A LINE BREAK — ${d.venue}, line ${d.line} is read to its end and line ${d.line + 1} ("${d.wrappedInto.slice(0, 70)}") is NOT joined to it. Put the whole disposition on one line`);
      }
    }
    if (d.disposition === "split") {
      const { problem } = splitRemainders(d.detail, issue);
      if (problem) verdict.problems.push(problem);
    }
    if (d.disposition === "relayed") {
      // The question has to be ON THE ISSUE, not in the PR body: a PR body is archived at merge and
      // the operator does not read it, so a question recorded only there is a question nobody was
      // asked. Mechanically this proves a question was recorded, not that it is the RIGHT one.
      // Only a question a reader can see counts (GitLab #2629): not one inside an HTML comment, a fenced block or inline code.
      const asked = record.comments.some((c) => visibleView(c.body).lines.some((l) => l.replace(/(`+)[\s\S]*?\1/g, "").includes("?")));
      if (!asked) verdict.problems.push(`\`relayed\` but #${issue} carries no comment containing a question — record the question ON THE ISSUE, where the operator reads it, not in this PR body`);
    }
    if (d.disposition === "ruled-unmet") {
      const attributed = RULED_UNMET_DETAIL.exec(d.detail);
      if (!attributed) {
        verdict.problems.push("`ruled-unmet` needs a machine-checkable operator attribution and ruling — write `ruled-unmet: operator @<login> — <the terminal ruling>`; naming an operator in free prose is not attribution the gate can verify structurally");
      } else if (attributed[1]!.trim().length < 12) {
        verdict.problems.push(`\`ruled-unmet\` carries a ruling of ${attributed[1]!.trim().length} characters — state what the operator declined or retired, not only who ruled`);
      }
    }
    return verdict;
  });

  const ok = problems.length === 0 && verdicts.every((v) => v.problems.length === 0);
  return { issue, ref: target.ref, exists: true, criteria: verdicts, nestedFolded, source, ...page, problems, supersedingComments, ok };
}

interface AcceptanceExtras {
  /**
   * The PR whose body was passed as `prBody`, as GitHub refs it. It is EXCLUDED from the linked-PR
   * venues so the PR under test is not read twice: an open PR carrying a closing keyword already
   * appears in its issue's `closedByPullRequestsReferences`, and reading it as both `the PR body`
   * and `linked PR #N` would report every criterion as mapped twice.
   */
  selfPr?: string;
  /**
   * Closing references GitHub itself records that no body regex can see: `closingIssuesReferences`,
   * which the Development sidebar populates with no keyword in the body at all. Without them the PR
   * check green-no-ops on a PR that WILL close an issue on merge — the same false negative as the
   * venue gap, reached by a different route.
   */
  linkedCloses?: ClosingRef[];
  /** GitLab #1385 (478-R1-1): the merge time of the body under test (now, for an unmerged MR), ordered against LinkedChange.order. */
  bodyOrder?: number;
  /** GitLab #1385 (478-S1-1): read only the tracker's own project; an `owner/repo#N` close is disclosed, never looked up. */
  localOnly?: boolean;
}

/**
 * Every surface OTHER than the body under test that disposition lines are read out of, for one
 * closing reference. Both gates call this and nothing else, so the venue sets stay identical.
 */
function venuesOf(c: ClosingRef, lookup: IssueLookup, selfPr?: string): Venue[] {
  const record = lookup(c.number, c.repo);
  if (!record) return [];
  return [
    ...(record.linkedPrs ?? [])
      .filter((pr) => pr.ref !== selfPr)
      .map((pr): Venue => ({
        label: `linked PR ${pr.ref}`, text: pr.body,
        ...(pr.order !== undefined ? { order: pr.order } : {}),
        ...(pr.dispositionsOnly === true ? { onlyIssue: c.number } : {}),
      })),
    ...record.comments.map((cm, i) => ({ label: `${c.ref} comment ${i + 1}`, text: cm.body })),
  ];
}

export function checkAcceptance(prBody: string, lookup: IssueLookup, repo?: string, world?: EvidenceWorld, extras?: AcceptanceExtras): AcceptanceReport {
  const parsed = parseBody(prBody, repo);
  const bodyOrder = extras?.bodyOrder;
  if (bodyOrder !== undefined) for (const d of parsed.dispositions) d.order = bodyOrder;
  const byRef = new Map([...parsed.closes, ...(extras?.linkedCloses ?? [])].map((c) => [`${c.repo?.toLowerCase() ?? ""}#${c.number}`, c]));
  // GitLab #1385 (478-S1-1): with `localOnly`, a reference into another project is never looked up (the
  // body's author would choose what the operator's token reads); it is disclosed as not assessed instead.
  const foreignCloses = extras?.localOnly === true ? [...byRef.values()].filter((c) => c.repo !== undefined).map((c) => c.ref) : [];
  const closes = [...byRef.values()].filter((c) => !(extras?.localOnly === true && c.repo !== undefined));

  const absorb = (v: Venue): void => {
    const p = parseBody(v.text, repo, v.label);
    const ordered = (d: DispositionLine): DispositionLine => (v.order === undefined ? d : { ...d, order: v.order });
    // GitLab #1385 (478-R1-2): an earlier merged MR is a venue for its dispositions of THIS issue only. Its
    // follow-ups and its splits of other issues were held when it merged; re-checking them fails a later,
    // unrelated close. Its splits of THIS issue stay (478-R2-1): while one is the disposition of record, its
    // remainder is held live below, and a split a later MR retired is dropped there.
    if (v.onlyIssue !== undefined) {
      parsed.dispositions.push(...p.dispositions.filter((d) => d.issue === v.onlyIssue).map(ordered));
      parsed.noCriteria.push(...p.noCriteria.filter((n) => n.issue === v.onlyIssue));
      parsed.remainders.push(...p.remainders.filter((r) => r.kind === "remainder" && r.original === v.onlyIssue));
      return;
    }
    parsed.dispositions.push(...p.dispositions.map(ordered));
    parsed.noCriteria.push(...p.noCriteria);
    parsed.remainders.push(...p.remainders);
    parsed.parseErrors.push(...p.parseErrors);
  };
  // THE PARITY STEP. Every venue the close path reads is collected HERE, for both paths: the linked
  // PR bodies and the issue's own comments, out of the one lookup. #1562 did this for comments;
  // #1581 found the same divergence one field over, on an issue closed by TWO linked PRs.
  for (const c of closes) {
    for (const v of venuesOf(c, lookup, extras?.selfPr)) absorb(v);
  }

  // Two venues repeating one deferral is one deferral, not two — the duplicate DISPOSITION is what
  // fails, and a second identical remainder row underneath it just says the same thing twice.
  const dedupe = (refs: RemainderRef[]): RemainderRef[] => {
    const seen = new Set<string>();
    return refs.filter((r) => {
      const key = `${r.kind}:${r.original ?? ""}#${r.remainder}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  };
  const allRemainders = parsed.remainders;
  parsed.remainders = dedupe(allRemainders);

  const venuesContributing = [...new Set([...parsed.dispositions, ...parsed.noCriteria, ...parsed.remainders].map((x) => x.venue))];
  // An unresolvable closing reference keeps the run OUT of the green no-op: a body carrying one is
  // not a body carrying nothing, and the no-op's early return would swallow its disclosure row.
  // GitLab #1772, 254-R1-2: a refused `split` row is reported wherever it is read. checkIssue words it for an
  // issue the body closes; GitLab bodies carry no closing keyword, so every other row gets the same message as
  // a parse error, and a body that carries one is not a no-op.
  const closedHere = new Set(closes.filter((c) => c.repo === undefined).map((c) => c.number));
  let splitsWithoutRemainder = 0;
  for (const d of parsed.dispositions) {
    if (d.disposition !== "split") continue;
    const { numbers, problem } = splitRemainders(d.detail, d.issue);
    if (numbers.length === 0) splitsWithoutRemainder++;
    if (problem && !closedHere.has(d.issue)) parsed.parseErrors.push(`${d.venue}, line ${d.line}: ACCEPTANCE #${d.issue}.${d.index} ${problem}`);
  }
  const noop = closes.length === 0 && parsed.remainders.length === 0 && parsed.unresolvedCloses.length === 0 && foreignCloses.length === 0 && parsed.parseErrors.length === 0;
  const issues = closes.map((c) => checkIssue(c, parsed, lookup, world));
  // GitLab #1385 (478-R2-1): a `split` a later MR's terminal disposition retired is no longer the record, so its
  // remainder is not held live. Only the GitLab reader orders venues, so on GitHub nothing is retired here.
  const retired = new Set(issues.flatMap((i) => i.criteria.flatMap((c) => (c.retiredByLaterMr ?? [])
    .filter((r) => r.disposition === "split").map((r) => `${i.issue}\u0000${r.venue}\u0000${r.line}`))));
  const held = retired.size === 0
    ? parsed.remainders
    : dedupe(allRemainders.filter((r) => r.original === undefined || !retired.has(`${r.original}\u0000${r.venue}\u0000${r.line}`)));
  const remainders = held.map((r) => checkRemainder(r, lookup, closes));
  const ok = parsed.parseErrors.length === 0 && issues.every((i) => i.ok) && remainders.every((r) => r.ok);
  return {
    closes, unresolvedCloses: parsed.unresolvedCloses, ...(extras?.localOnly === true ? { foreignCloses } : {}),
    evidenceVerified: world !== undefined, venuesContributing, issues, remainders, parseErrors: parsed.parseErrors, splitsWithoutRemainder,
    ...(retired.size > 0 ? { retiredSplits: retired.size } : {}), noop, ok,
  };
}

/**
 * GitLab #3573: which Acceptance lists the body's criteria came from, and how many were not read. GitLab #2716: what the
 * rendered page added to the body's criteria, and what it showed that is not graded. Numbers
 * only, never page text, so the public pull-request report prints the same lines.
 */
export function pageNotes(issue: { issue: number; criteria: readonly unknown[]; pageOnly?: number; pageUnplaced?: number; lists?: number[]; unreadLists?: number }): string[] {
  const out: string[] = [];
  const lists = (issue.lists ?? []).filter((n) => n > 0);
  if (lists.length > 1) {
    let last = 0;
    const ranges = lists.map((n) => `${issue.issue}.${last + 1} to ${issue.issue}.${(last += n)}`);
    out.push(`ℹ ${lists.length} Acceptance lists in the issue body, numbered on in order: ${ranges.join(", ")}`);
  }
  if (issue.unreadLists) {
    out.push(`ℹ ${issue.unreadLists} other Acceptance list(s) in the issue body not read as criteria (GitLab #3573): a list in a code block beside one outside it is taken as a quotation. If it states criteria, move it out of the block`);
  }
  if (issue.pageOnly) {
    const from = issue.criteria.length - issue.pageOnly + 1;
    out.push(`ℹ ${issue.pageOnly} criterion/criteria (${issue.issue}.${from} to ${issue.issue}.${issue.criteria.length}) shown only on GitLab's rendered page, numbered after the body's own`);
  }
  if (issue.pageUnplaced) {
    out.push(`ℹ ${issue.pageUnplaced} of them carry no source position on the page (raw HTML list items), so each is graded by the text the page shows; disposition it by its number like any other criterion`);
  }
  return out;
}

export function formatAcceptance(report: AcceptanceReport): string {
  // The two gates share one job and one check context, so each states its own relevance verdict
  // FIRST. GitHub's required-checks list is branch-level — there is no per-PR-type requirement — so
  // the scoping has to live here, and a green no-op has to say WHY it was a no-op. An unexplained
  // green is indistinguishable from a check that did nothing because it was broken.
  const gate1Refs = report.closes.map((c) => c.ref);
  // A `split` that yields no remainder REFERENCE (it names no issue number, or the rule refuses its numbers)
  // must not be reported as "no split disposition" — that reads as nothing deferred when something was. Counted
  // from the parsed dispositions of every venue, not from the closed issues' criteria alone.
  const numberlessSplits = report.splitsWithoutRemainder;
  const gate2Noop = numberlessSplits > 0
    ? `○ Gate 2 (remainder liveness, #1316): NO-OP — ${numberlessSplits} \`split\` disposition(s) yield no remainder issue (none names one, or the rule in the error below refuses the row), so there is no remainder whose liveness could be checked. The error below fails them.`
    : (report.retiredSplits ?? 0) > 0
      ? `○ Gate 2 (remainder liveness, #1316): NO-OP — ${report.retiredSplits} \`split\` line(s) were retired by a later MR's disposition (LATER MR SUPERSEDES below), so their remainders are not held live, and no other \`remainder:\`, \`follow-up:\` or \`split\` line defers work to another issue.`
      : "○ Gate 2 (remainder liveness, #1316): NO-OP — no `remainder:` line, no `follow-up:` line and no `split` disposition, so nothing is deferred to another issue.";
  // GitLab #1385 (478-R2-1): a header that lists the held remainders also says which splits were not held.
  const retiredNote = (report.retiredSplits ?? 0) > 0 ? ` ${report.retiredSplits} retired \`split\` line(s) are not held live (LATER MR SUPERSEDES below).` : "";
  // "no closing keyword" would be FALSE when one was found and could not be read. A green with the
  // wrong reason attached is the unexplained green wearing a sentence.
  const gate1Head = gate1Refs.length > 0
    ? `● Gate 1 (acceptance criteria, #1315): ${gate1Refs.length} closing reference(s) — ${gate1Refs.join(", ")}.`
    : report.unresolvedCloses.length + (report.foreignCloses?.length ?? 0) > 0
      ? `● Gate 1 (acceptance criteria, #1315): ${report.unresolvedCloses.length + (report.foreignCloses?.length ?? 0)} closing reference(s), none of which resolve to an issue this gate can read — see the NOT ASSESSED row(s) below.`
      : "○ Gate 1 (acceptance criteria, #1315): NO-OP — this PR body carries no closing keyword, so no issue closes on merge and there are no criteria to conserve.";
  const out: string[] = [
    gate1Head,
    report.remainders.length === 0
      ? gate2Noop
      : `● Gate 2 (remainder liveness, #1316): ${report.remainders.length} deferral reference(s) — ${report.remainders.map((r) => `${r.kind} #${r.remainder}`).join(", ")}.${retiredNote}`,
    "",
  ];
  if (report.noop) return `${out.join("\n")}✓ nothing for either gate to assert on this PR.`;

  // Which surfaces were actually read, whenever more than one contributed. A duplicate disposition
  // is invisible until the reader knows the gate read BOTH places, and the failure message below
  // names venues that would otherwise appear from nowhere.
  if (report.venuesContributing.length > 1) {
    out.push(`ℹ ${report.venuesContributing.length} venues supplied disposition lines and are read CUMULATIVELY — ${report.venuesContributing.join(", ")}. A criterion may be dispositioned exactly once ACROSS ALL of them.`);
  }

  for (const e of report.parseErrors) out.push(`✗ ${e}`);

  // Shape-only is a WEAKER run than the default, so it is disclosed rather than left to look
  // identical to a verified one — an unstated limitation reads as a clean bill of health.
  if (!report.evidenceVerified) {
    out.push("ℹ NOT ASSESSED  no checkout supplied, so `met` evidence was checked for SHAPE only — a cited path, `pnpm` script or test title was not confirmed to exist.");
  }

  for (const ref of report.unresolvedCloses) {
    out.push(`ℹ NOT ASSESSED  closing reference \`${ref}\` resolves to neither \`#N\`, \`owner/repo#N\` nor \`https://<host>/<owner>/<repo>/issues/N\`, so this gate could not read the issue it names and its acceptance criteria were NOT checked. GitHub's own closing parser does not act on this shape either, so nothing closes on merge — but that is a claim about GitHub, not a check this gate ran.`);
  }
  for (const ref of report.foreignCloses ?? []) {
    out.push(`ℹ NOT ASSESSED  closing reference \`${ref}\` names an issue in another project. This gate reads only the project it was pinned to (GitLab #1385), so it did NOT read that issue and its acceptance criteria were NOT checked. A reference in the text under test does not choose what the operator's token reads.`);
  }

  for (const issue of report.issues) {
    const head = issue.ok ? "✓" : "✗";
    if (!issue.exists) {
      out.push(`${head} ${issue.ref}: ${issue.problems.join("; ")}`);
      continue;
    }
    const dispositioned = issue.criteria.filter((c) => c.disposition).length;
    out.push(`${head} ${issue.ref}: ${dispositioned}/${issue.criteria.length} criteria dispositioned (from the ${issue.source === "none" ? "issue's absent criteria" : issue.source})`);
    if (issue.nestedFolded > 0) {
      out.push(`    ℹ ${issue.nestedFolded} nested bullet(s) folded into their parent criterion — read as elaboration, not separately dispositioned`);
    }
    for (const line of pageNotes(issue)) out.push(`    ${line}`);
    if (issue.noStatedCriteria) out.push(`    no-stated-criteria: ${issue.noStatedCriteria}`);
    for (const s of issue.supersedingComments) {
      out.push(`    ⚠ THE BAR MAY HAVE MOVED (#1603): ${issue.ref} carries a comment with its own acceptance list — ${s.bullets} bullet(s) under "${s.heading}" — at ${s.url}`);
      out.push(`        The ${issue.criteria.length} criteria graded above come from the issue BODY and nothing else. ${SUPERSEDING_CONVENTION}`);
    }
    for (const p of issue.problems) out.push(`    ✗ ${p}`);
    for (const c of issue.criteria) {
      const label = c.disposition ? `${c.disposition}` : "—";
      out.push(`    ${c.problems.length === 0 ? "✓" : "✗"} ${issue.issue}.${c.index} [${label}] ${c.text.slice(0, 110)}`);
      if (c.superseded) {
        out.push(c.disposition === "ruled-unmet"
          ? `        ℹ RELAY TERMINATED AS RULED-UNMET (#1791): this operator ruling supersedes the \`relayed\` line at ${c.superseded.venue}, line ${c.superseded.line} ("${c.superseded.detail.slice(0, 70)}") — the older line is retired, this criterion remains NOT DELIVERED, and \`ruled-unmet\` is the disposition of record`
          : `        ℹ RELAY COMPLETED (#1753): this \`${c.disposition}\` supersedes the \`relayed\` line at ${c.superseded.venue}, line ${c.superseded.line} ("${c.superseded.detail.slice(0, 70)}") — the older line is retired, not a duplicate, and this is the disposition of record`);
      } else if (c.disposition === "ruled-unmet") {
        out.push("        ℹ OPERATOR-RULED UNMET (#1791): dispositioned for conservation, explicitly NOT DELIVERED and never counted as `met`");
      }
      for (const r of c.retiredByLaterMr ?? []) {
        out.push(`        ℹ LATER MR SUPERSEDES (GitLab #1385): this \`${c.disposition}\`, from the latest MR (an unmerged MR under test counts as latest), retires the \`${r.disposition}\` line at ${r.venue}, line ${r.line} ("${r.detail.slice(0, 70)}") — an earlier merged MR's line, not a duplicate; the latest MR's line is the disposition of record`);
      }
      for (const p of c.problems) out.push(`        ✗ ${p}`);
    }
  }

  for (const r of report.remainders) {
    const origin = r.original !== undefined ? ` (split out of #${r.original})` : "";
    out.push(`${r.ok ? "✓" : "✗"} ${r.kind} #${r.remainder}${origin}`);
    for (const c of r.conditions) {
      const mark = c.status === "pass" ? "✓" : c.status === "fail" ? "✗" : "ℹ";
      out.push(`    ${mark} ${c.name}: ${c.detail}`);
    }
  }

  // The verdict names WHICH gate failed. A dead remainder reported as "a criterion this PR did not
  // account for" sends the reader to the wrong half of the gate.
  // 254-R2-1: Gate 1's cause is read from what failed, not from how many closes there are. A parse error names a
  // malformed or refused line, and says "closes no issue by keyword" only when no closing reference was found
  // OR unreadable (gate1Head above); an unaccounted criterion is claimed only when an issue verdict failed.
  const gate1Causes = [
    report.parseErrors.length > 0 ? `a disposition line is malformed or refused${report.closes.length === 0 && report.unresolvedCloses.length === 0 ? ", and this PR closes no issue by keyword" : ""}` : "",
    report.issues.some((i) => !i.ok) ? "an issue would close with a criterion this PR did not account for" : "",
  ];
  const gate2Failed = report.remainders.some((r) => !r.ok);
  out.push("");
  out.push(report.ok
    ? "✓ every acceptance bullet of every issue this PR closes is mapped, and every remainder is live."
    : `✗ acceptance conservation FAILED — ${[
        ...gate1Causes,
        gate2Failed ? "a deferral points at an issue that is closed or does not exist, which is indistinguishable in outcome from not deferring at all" : "",
      ].filter(Boolean).join("; and ")}.`);
  return out.join("\n");
}

// ---------------------------------------------------------------------------------------------
// #1341 — the residual Gate 1 leaves open: it reads PR BODIES, and an issue can close with no PR
// body to read. Two paths, both live in this repo. A BARE CLICK in the UI touches no PR and no
// merge, so nothing runs at all (11 of the last 120 closed issues closed this way, measured
// 2026-07-28; 4 of them opened by a human, #1130 and #1155 with stated criteria and no disposition
// anywhere). The DEVELOPMENT SIDEBAR links a PR to an issue without a closing keyword in the body,
// so the issue closes on merge and the body-reading gate sees nothing to check — the worse of the
// two, because it looks like a normal PR-driven close.
//
// WHERE THE DISPOSITION LIVES FOR A NON-PR CLOSE (the decision #1341 asks to be recorded): an issue
// COMMENT in the same `ACCEPTANCE #<issue>.<n> <disposition>: <detail>` format. It is the only
// venue that exists on every close path — there is no PR on a bare click — it is where the operator
// already reads, and it survives the close, which a PR body archived at merge does not. So this
// check reads ONE surface set: every linked PR's body plus every comment on the issue, and holds
// the union to exactly the rules a PR body is held to. A PR that already carries its dispositions
// therefore passes here unchanged; nothing has to be written twice.

interface ClosedIssueInput {
  issue: number;
  /**
   * Bot-opened issues are the one exemption, and it is disclosed rather than silent: the alert-path
   * drills (#1287) open, comment on and close a tracking issue under the job token, and 7 of the 11
   * bare-click closes measured on 2026-07-28 were exactly that. They are not work items and state no
   * criteria, so holding them to this gate would produce a standing false alarm on machinery whose
   * whole purpose is alarms.
   */
  authorIsBot: boolean;
}

interface ClosedIssueReport {
  issue: number;
  /** Which surfaces supplied a disposition line — named, so a pass says where its evidence came from. */
  contributed: string[];
  surfacesRead: string[];
  /** Set when the gate deliberately did not assess this close. */
  notAssessed?: string;
  report?: AcceptanceReport;
  ok: boolean;
}

export function checkClosedIssue(input: ClosedIssueInput, lookup: IssueLookup, repo?: string, world?: EvidenceWorld): ClosedIssueReport {
  // Both the linked PR bodies and the comments come from the LOOKUP, not from a second field on the
  // input — one collection point is what makes this gate and the PR gate agree BY CONSTRUCTION
  // rather than by two lists being kept in step. Keeping them in step is exactly what failed on
  // 2026-07-30 for the comments (#1562) and again for the linked PRs (#1581).
  const ref: ClosingRef = { number: input.issue, ref: `#${input.issue}` };
  const surfacesRead = venuesOf(ref, lookup).map((v) => v.label);

  if (input.authorIsBot) {
    return { issue: input.issue, contributed: [], surfacesRead, notAssessed: "opened by a bot — a tracking or drill issue, not a work item with acceptance criteria", ok: true };
  }

  const report = checkAcceptance(`Closes #${input.issue}`, lookup, repo, world);
  return { issue: input.issue, contributed: report.venuesContributing, surfacesRead, report, ok: report.ok };
}

export function formatClosedIssue(r: ClosedIssueReport): string {
  const head = `Acceptance conservation on close (#1341) — #${r.issue}`;
  if (r.notAssessed) return `${head}\n\nℹ NOT ASSESSED  ${r.notAssessed}`;
  const where = r.contributed.length > 0
    ? `● Surfaces read: ${r.surfacesRead.join(", ")}.`
    : `○ No disposition record on any of the ${r.surfacesRead.length} surface(s) read${r.surfacesRead.length > 0 ? ` (${r.surfacesRead.join(", ")})` : " — this issue closed with no linked PR and no comments, i.e. a bare click"}.`;
  return `${head}\n\n${where}\n\n${formatAcceptance(r.report!)}`;
}

/**
 * ONE terminal state for a failed close (#1696), decided here so the rule has a failing direction
 * in the suite instead of living as an `if` in the CLI. The gate used to re-open only ONCE — "the
 * label is the memory" — so the terminal state of a failed close depended on whether the label was
 * already present: first failure re-opened (back in the queue), repeat failure stood CLOSED with
 * only the label as a trace, which reads as completed to `gh issue list` and every reader who is
 * not on the issue page. MEASURED 2026-07-31: all 10 issues then carrying `acceptance-unaccounted`
 * closed were in exactly that state, every one still failing the gate when re-run read-only — the
 * standing record had reached nobody, ten out of ten times. The deliberate-human-override concern
 * the once-rule served is priced at one comment line per criterion, so re-opening every time is a
 * fight only with bookkeeping that stays defective.
 */
export function closeActions(ok: boolean, alreadyLabelled: boolean): { comment: boolean; addLabel: boolean; reopen: boolean; removeLabel: boolean } {
  if (!ok) return { comment: true, addLabel: true, reopen: true, removeLabel: false };
  return { comment: false, addLabel: false, reopen: false, removeLabel: alreadyLabelled };
}

/**
 * What the workflow posts on the issue when the check fails. A gate whose failure is a red tick on a
 * branch nobody watches is the alert path #1287 found four of — this one lands where the person who
 * closed the issue will see it, and says the two ways out.
 */
export function closeFailureComment(r: ClosedIssueReport): string {
  return [
    "**Acceptance conservation (#1341): this issue closed with criteria nothing accounted for.**",
    "",
    "```",
    formatClosedIssue(r),
    "```",
    "",
    "Two ways to clear it, both one edit:",
    "",
    `- Comment on this issue with one \`ACCEPTANCE #${r.issue}.<n> <met|split|relayed|ruled-unmet>: <detail>\` line per criterion, then close it again.`,
    "  For an operator-declined criterion, the exact terminal form is `ACCEPTANCE #<issue>.<n> ruled-unmet: operator @<login> — <the ruling>`; it is accounted for but remains explicitly not delivered.",
    "- Or close it through a PR whose body carries those lines, which Gate 1 already checks.",
    "",
    "Neither is a formality: an issue closed with an unmet criterion is the defect epic #1320 exists to close, and ~60 of 562 closed issues were found in exactly that state on 2026-07-27.",
  ].join("\n");
}

// ---------------------------------------------------------------------------------------------
// Negative controls (#1315/#1316 both require one). A gate that has only ever been seen passing is
// indistinguishable from one that cannot fail — this repo has shipped exactly that twice. Each
// seeder THROWS when it cannot plant its violation, because a seed that silently plants nothing
// followed by a green run is the failure mode the control exists to rule out.

export function seedDropDisposition(body: string): { body: string; dropped: string } {
  const all = lines(body);
  const i = all.map((l) => DISPOSITION_LINE.test(strip(l).trim())).lastIndexOf(true);
  if (i === -1) throw new Error("cannot seed: this body carries no `ACCEPTANCE #<issue>.<n>` disposition line to drop");
  return { body: [...all.slice(0, i), ...all.slice(i + 1)].join("\n"), dropped: all[i]!.trim() };
}

export function seedBareEvidence(body: string): { body: string; replaced: string } {
  const all = lines(body);
  const i = all.findIndex((l) => DISPOSITION_LINE.exec(strip(l).trim())?.[3]?.toLowerCase() === "met");
  if (i === -1) throw new Error("cannot seed: this body carries no `met` disposition whose evidence could be hollowed out");
  const m = DISPOSITION_LINE.exec(strip(all[i]!).trim())!;
  const seeded = [...all];
  seeded[i] = `ACCEPTANCE #${m[1]}.${m[2]} met: done`;
  return { body: seeded.join("\n"), replaced: all[i]!.trim() };
}

export function seedRemainder(body: string, issue: number): string {
  return `${body}\n\nremainder: #${issue}\n`;
}

export function seedFollowUp(body: string, issue: number): string {
  return `${body}\n\nfollow-up: #${issue}\n`;
}

/**
 * A hermetic scenario for the CI negative control: no network, no live issue state, so the proof
 * that the gate can fail does not depend on the PR that happens to be under test. The vitest suite
 * scores the same scenario, so there is one fixture rather than two that can drift apart.
 */
const said = (...bodies: string[]): IssueComment[] => bodies.map((body, i) => ({ body, url: `https://example.invalid/selftest#comment-${i + 1}` }));

const SELFTEST_ISSUES: IssueRecord[] = [
  {
    number: 9001,
    state: "OPEN",
    body: [
      "A synthetic issue used only by the acceptance gate's own negative control.",
      "",
      "## Acceptance",
      "- The parser reads criteria out of an `## Acceptance` section.",
      "  - a nested bullet, which is elaboration and not its own criterion",
      "- A remainder reference is checked on all three conditions.",
      "- The operator is asked rather than the issue being closed on a blocker.",
    ].join("\n"),
    comments: said("Split the second criterion out to #9002.", "Operator: should the gate read commit messages as well as the PR body?"),
  },
  { number: 9002, state: "OPEN", body: "Remainder of #9001.", comments: [], labelNames: ["P2", "sonnet"] },
  { number: 9090, state: "OPEN", body: "A follow-up filed with no priority label (GitLab #2592).", comments: [], labelNames: ["sonnet"] },
  { number: 9003, state: "CLOSED", body: "A closed issue, for the Gate 2 control.", comments: [] },
  {
    // The section-truncation control. A standalone bold line used to END the acceptance section, so
    // this issue parsed as ONE criterion and the last two vanished with nothing reported — silent
    // omission inside the gate whose whole subject is silent omission.
    number: 9004,
    state: "OPEN",
    body: ["## Acceptance", "- one", "", "**This one matters.**", "", "- two", "- three"].join("\n"),
    comments: [],
  },
  {
    // The VENUE-PARITY control (#1562): an issue whose dispositions are ALSO recorded as comments.
    // A PR body repeating them maps every criterion twice, which is the #1517/#1519 shape — and the
    // PR-level check used to pass it because it read one venue.
    number: 9005,
    state: "OPEN",
    body: ["## Acceptance", "- the gate reads the same venues on both paths", "- a duplicate disposition names both venues"].join("\n"),
    comments: said(
      "ACCEPTANCE #9005.1 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
      "ACCEPTANCE #9005.2 met: src/acceptance-conservation.ts now names both venues",
    ),
  },
  {
    // The COMPLETED-RELAY control (#1753): an executor records `relayed` in a comment, the operator
    // rules, and the completing `met` lands in the closing PR body. Two live lines for one
    // criterion is the relay flow WORKING, not a duplicate — while two `relayed` copies, and the
    // met-over-met twin (#9005), stay duplicates, which is the other direction of the same control.
    number: 9007,
    state: "OPEN",
    body: ["## Acceptance", "- the supervised edit lands", "- the gate stays green"].join("\n"),
    comments: said(
      "Operator: may I apply the supervised edit? The proposed wording is quoted below.",
      "ACCEPTANCE #9007.1 relayed: supervised path — the operator question is recorded in the comment above with the proposed wording",
    ),
  },
  {
    // The TWO-LINKED-PR control (#1581): the same venue divergence one field over. The close path
    // read every linked PR body and the PR path read none of them, so an issue closed by two PRs
    // that both disposition it passed at merge time and failed at close time.
    number: 9006,
    state: "OPEN",
    body: ["## Acceptance", "- both gates read every linked PR body", "- neither reads the PR under test twice"].join("\n"),
    comments: [],
    linkedPrs: [
      { ref: "#9200", body: "refs #9006\n\nACCEPTANCE #9006.1 met: src/acceptance-conservation.ts collects venues in one place\nACCEPTANCE #9006.2 met: src/acceptance-conservation.test.ts covers the two-PR arrangement" },
      { ref: "#9201", body: "refs #9006\n\nACCEPTANCE #9006.1 met: src/acceptance-conservation.ts collects venues in one place\nACCEPTANCE #9006.2 met: src/acceptance-conservation.test.ts covers the two-PR arrangement" },
    ],
  },
];

export const SELFTEST_BODY = [
  "Closes #9001",
  "",
  "ACCEPTANCE #9001.1 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
  "ACCEPTANCE #9001.2 split: #9002",
  "ACCEPTANCE #9001.3 relayed: asked on the issue — should the gate read commit messages too?",
].join("\n");

// Hand-written violating bodies, one per rule, kept literal rather than derived: a seeder that
// mutates SELFTEST_BODY can only plant what SELFTEST_BODY already contains, and these two rules are
// about text the healthy body deliberately does not contain.
const SELFTEST_HEX_PROSE_BODY = [
  "Closes #9001",
  "",
  // "defaced" is seven letters drawn from [a-f]; the sha shape used to read it as a commit.
  "ACCEPTANCE #9001.1 met: defaced accede facade nonsense words",
  "ACCEPTANCE #9001.2 split: #9002",
  "ACCEPTANCE #9001.3 relayed: asked on the issue — should the gate read commit messages too?",
].join("\n");

const SELFTEST_TRUNCATED_SECTION_BODY = [
  "Closes #9004",
  "",
  "ACCEPTANCE #9004.1 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
].join("\n");

export const SELFTEST_LOOKUP: IssueLookup = (n, repo) => (repo ? undefined : SELFTEST_ISSUES.find((i) => i.number === n));

/**
 * A STUB checkout, so the two truth checks are exercised by CI's hermetic control without the
 * scenario depending on the working tree. A world built from the real repo would make the control's
 * verdict move whenever a file or a script was renamed.
 */
export const SELFTEST_WORLD: EvidenceWorld = {
  topLevelEntries: new Set(["src"]),
  pathExists: (p) => p === "src/acceptance-conservation.ts" || p === "src/acceptance-conservation.test.ts",
  scripts: new Set(["verify"]),
  testNames: new Set(["a dropped disposition leaves an UNMAPPED bullet"]),
};

const SELFTEST_INVENTED_PATH_BODY = [
  "Closes #9001",
  "",
  "ACCEPTANCE #9001.1 met: src/definitely-not-here.ts:40 now throws",
  "ACCEPTANCE #9001.2 split: #9002",
  "ACCEPTANCE #9001.3 relayed: asked on the issue — should the gate read commit messages too?",
].join("\n");

const SELFTEST_INVENTED_SCRIPT_BODY = [
  "Closes #9001",
  "",
  "ACCEPTANCE #9001.1 met: `pnpm validate-everything` — 25 files, 0 failures",
  "ACCEPTANCE #9001.2 split: #9002",
  "ACCEPTANCE #9001.3 relayed: asked on the issue — should the gate read commit messages too?",
].join("\n");

const SELFTEST_DOUBLE_VENUE_BODY = [
  "Closes #9005",
  "",
  "ACCEPTANCE #9005.1 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
  "ACCEPTANCE #9005.2 met: src/acceptance-conservation.ts now names both venues",
].join("\n");

// The Development sidebar: GitHub records the close, the body says nothing, and a body-only gate
// green-no-ops on a PR that WILL close #9001 on merge.
const SELFTEST_SIDEBAR_BODY = "Refactors the seeder. refs #9001\n";

// #1753 both directions. The completing `met` in this body plus the `relayed` in #9007's comment 2
// is a completed relay and must PASS; the second body repeats the `relayed` instead of completing
// it, which is a duplicate and must FAIL.
const SELFTEST_RELAY_COMPLETED_BODY = [
  "Closes #9007",
  "",
  "ACCEPTANCE #9007.1 met: the ruled edit landed in src/acceptance-conservation.ts — supersedes the `relayed` in comment 2",
  "ACCEPTANCE #9007.2 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
].join("\n");

const SELFTEST_RELAY_REPEATED_BODY = [
  "Closes #9007",
  "",
  "ACCEPTANCE #9007.1 relayed: the same relay recorded a second time — a repeat paste, not a completion",
  "ACCEPTANCE #9007.2 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
].join("\n");

const SELFTEST_RELAY_RULED_UNMET_BODY = [
  "Closes #9007",
  "",
  "ACCEPTANCE #9007.1 ruled-unmet: operator @jharvieux — the supervised edit was declined and the criterion is retired",
  "ACCEPTANCE #9007.2 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
].join("\n");

const SELFTEST_RULED_UNMET_UNATTRIBUTED_BODY = [
  "Closes #9007",
  "",
  "ACCEPTANCE #9007.1 ruled-unmet: the supervised edit was declined and the criterion is retired",
  "ACCEPTANCE #9007.2 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
].join("\n");

interface SelftestCase {
  name: string;
  body: string;
  extras?: AcceptanceExtras;
  expect: "pass" | "fail";
}

interface CloseSelftestCase {
  name: string;
  input: ClosedIssueInput;
  /** Per-case, because the issue's COMMENTS are one of the venues under test. */
  lookup: IssueLookup;
  expect: "pass" | "fail";
}

/**
 * #1341's negative control, one case per close path in both directions. Hermetic, like the PR-body
 * one above: it needs no network and no live issue state, so a green CI run means "this gate passed
 * AND it can still fail" on a workflow run that had no failing close to look at.
 */
export function closeSelftestCases(): CloseSelftestCase[] {
  const dispositions = [
    "ACCEPTANCE #9001.1 met: `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
    "ACCEPTANCE #9001.2 split: #9002",
    "ACCEPTANCE #9001.3 relayed: asked on the issue — should the gate read commit messages too?",
  ];
  const base = { issue: 9001, authorIsBot: false };
  // Appends to #9001's own prose comments, which is how a real issue looks — and keeps the `relayed`
  // criterion's question comment in place, so this fixture does not pass for the wrong reason. The
  // linked PRs go on the LOOKUP too (#1581): the input carries the issue, never the venue set.
  const venues = (extra: string[], linkedPrs?: { ref: string; body: string }[]): IssueLookup => (n, repo) => {
    const record = SELFTEST_LOOKUP(n, repo);
    return record !== undefined && n === 9001 ? { ...record, comments: [...record.comments, ...said(...extra)], linkedPrs } : record;
  };
  const commented = (extra: string[]): IssueLookup => venues(extra);
  return [
    { name: "BARE CLICK, no disposition anywhere — the #743 shape", input: { ...base }, lookup: SELFTEST_LOOKUP, expect: "fail" },
    { name: "BARE CLICK with the dispositions recorded as issue comments", input: { ...base }, lookup: commented(dispositions), expect: "pass" },
    {
      name: "DEVELOPMENT SIDEBAR — a linked PR whose body carries no closing keyword and no dispositions",
      input: { ...base },
      lookup: venues([], [{ ref: "#9100", body: "Refactors the seeder. refs #9001" }]),
      expect: "fail",
    },
    {
      name: "DEVELOPMENT SIDEBAR with the dispositions in the linked PR's body",
      input: { ...base },
      lookup: venues([], [{ ref: "#9100", body: `Refactors the seeder. refs #9001\n\n${dispositions.join("\n")}` }]),
      expect: "pass",
    },
    {
      name: "a partial record — one criterion mapped, two left unaccounted",
      input: { ...base },
      lookup: commented([dispositions[0]!]),
      expect: "fail",
    },
    {
      name: "a `met` hollowed out to a bare assertion in an issue comment",
      input: { ...base },
      lookup: commented(["ACCEPTANCE #9001.1 met: done", ...dispositions.slice(1)]),
      expect: "fail",
    },
    {
      // VENUE PARITY, close side (#1562): the same lines in the linked PR AND in a comment. It has
      // always failed here — the PR-level twin below is the case that used to pass.
      name: "the same dispositions in BOTH the linked PR body and an issue comment",
      input: { ...base },
      lookup: venues(dispositions, [{ ref: "#9100", body: `refs #9001\n\n${dispositions.join("\n")}` }]),
      expect: "fail",
    },
    {
      // #1696's likely input: `met —` instead of `met:`. #1645 gave it a distinct malformed-line
      // diagnostic naming the exact line; this case keeps the CLOSE path FAILING on it, so a later
      // decision to normalise the separator is a deliberate fixture edit, never a silent pass.
      name: "a near-miss separator — `met —` instead of `met:` in an issue comment",
      input: { ...base },
      lookup: commented([
        "ACCEPTANCE #9001.1 met — `pnpm exec vitest run src/acceptance-conservation.test.ts` — all green",
        ...dispositions.slice(1),
      ]),
      expect: "fail",
    },
    {
      // #1753, the shape #1696's second comment reported live: the executor relays 9001.3, the
      // supervisor completes it with a `met` in a later comment. Two live lines for one criterion
      // is the relay flow working — the completing line wins and the close passes without anyone
      // hand-neutralising the older one. The met-over-met case above stays a failure.
      name: "a relay completed by a later `met` comment — supersession, not a duplicate (#1753)",
      input: { ...base },
      lookup: commented([
        ...dispositions,
        "ACCEPTANCE #9001.3 met: the operator ruled and the edit landed in src/acceptance-conservation.ts — supersedes the `relayed` above",
      ]),
      expect: "pass",
    },
    {
      name: "a relay terminated by an attributed `ruled-unmet` comment — dispositioned but not delivered (#1791)",
      input: { ...base },
      lookup: commented([
        ...dispositions,
        "ACCEPTANCE #9001.3 ruled-unmet: operator @jharvieux — the requested edit was declined and the criterion is retired",
      ]),
      expect: "pass",
    },
    {
      name: "an unattributed `ruled-unmet` comment — an author cannot retire their own criterion (#1791)",
      input: { ...base },
      lookup: commented([
        ...dispositions,
        "ACCEPTANCE #9001.3 ruled-unmet: the requested edit was declined and the criterion is retired",
      ]),
      expect: "fail",
    },
    { name: "a bot-opened tracking issue is not assessed", input: { ...base, authorIsBot: true }, lookup: SELFTEST_LOOKUP, expect: "pass" },
  ];
}

export function selftestCases(): SelftestCase[] {
  return [
    { name: "the healthy body passes", body: SELFTEST_BODY, expect: "pass" },
    { name: "the same dispositions in the PR body AND an issue comment — the #1517/#1519 shape", body: SELFTEST_DOUBLE_VENUE_BODY, expect: "fail" },
    { name: "a Development-sidebar close GitHub records and the body does not mention", body: SELFTEST_SIDEBAR_BODY, extras: { linkedCloses: [{ number: 9001, ref: "#9001" }] }, expect: "fail" },
    { name: "an issue closed by TWO linked PRs that both disposition it — the #1581 shape", body: "Closes #9006\n", expect: "fail" },
    { name: "a dropped disposition leaves a bullet unmapped", body: seedDropDisposition(SELFTEST_BODY).body, expect: "fail" },
    { name: "a `met` hollowed out to a bare assertion", body: seedBareEvidence(SELFTEST_BODY).body, expect: "fail" },
    { name: "a remainder pointing at a CLOSED issue", body: seedRemainder(SELFTEST_BODY, 9003), expect: "fail" },
    { name: "a remainder pointing at an issue that does not exist", body: seedRemainder(SELFTEST_BODY, 9999), expect: "fail" },
    // #1048: a declared follow-up is held to the same liveness as a remainder, in both directions.
    { name: "a follow-up pointing at a live issue", body: seedFollowUp(SELFTEST_BODY, 9002), expect: "pass" },
    { name: "a follow-up pointing at an open issue with no priority label (#2592)", body: seedFollowUp(SELFTEST_BODY, 9090), expect: "fail" },
    { name: "a follow-up pointing at a CLOSED issue", body: seedFollowUp(SELFTEST_BODY, 9003), expect: "fail" },
    { name: "a follow-up pointing at an issue that does not exist", body: seedFollowUp(SELFTEST_BODY, 9999), expect: "fail" },
    { name: "a `met` whose only sha-shaped evidence is English words spelt in hex letters", body: SELFTEST_HEX_PROSE_BODY, expect: "fail" },
    { name: "an acceptance section whose bullets sit below a standalone bold line", body: SELFTEST_TRUNCATED_SECTION_BODY, expect: "fail" },
    { name: "a `met` citing a repo path that does not exist", body: SELFTEST_INVENTED_PATH_BODY, expect: "fail" },
    { name: "a `met` citing a `pnpm` script that is not in package.json", body: SELFTEST_INVENTED_SCRIPT_BODY, expect: "fail" },
    { name: "a `met` over an earlier `relayed` — completing a relay supersedes it (#1753)", body: SELFTEST_RELAY_COMPLETED_BODY, expect: "pass" },
    { name: "a `relayed` repeated instead of completed — still a duplicate (#1753)", body: SELFTEST_RELAY_REPEATED_BODY, expect: "fail" },
    { name: "an attributed `ruled-unmet` over an earlier `relayed` — terminal but not delivered (#1791)", body: SELFTEST_RELAY_RULED_UNMET_BODY, expect: "pass" },
    { name: "an unattributed `ruled-unmet` over an earlier `relayed` — structurally invalid (#1791)", body: SELFTEST_RULED_UNMET_UNATTRIBUTED_BODY, expect: "fail" },
  ];
}
