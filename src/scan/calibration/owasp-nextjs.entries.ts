// OWASP Next.js Security Cheat Sheet as a coverage corpus (GitLab #1519, #1893). PROVENANCE, DISCLOSED: the
// sheet was drafted by the operator, then reviewed and merged by OWASP maintainers (and later edited by
// them). OPERATOR RULING 2026-11-10 (GitLab #1893, recorded by the sweep supervisor; operator verbatim:
// "3"): the corpus counts as an INDEPENDENT answer key, like the other OWASP corpora, with the authorship
// disclosed. Every row therefore still carries `operatorAuthored: true`, but as provenance only: the flag
// is a true statement about who drafted the checklist, `independentAnswerKeyRows` (registry.ts) no longer
// excludes it, and validate-calibration prints the rows as independent with authorship disclosed. This
// supersedes the earlier #1519 ruling (option 2: keep these rows out of independence figures). The three
// sibling OWASP corpora (owasp-multitenant, owasp-nodejs, owasp-react) exist because each is a checklist
// outside our control, which makes a miss evidence rather than an oversight (owasp-multitenant.entries.ts,
// "WHY THIS CORPUS EXISTS"); the ruling is that review and merge by OWASP maintainers gives this one the
// same standing, and the authorship fact below stays on the record beside it.
//
// WHO WROTE THE SHEET. MEASURED 2026-11-10 with the GitHub commits API: OWASP/CheatSheetSeries commit
// 057627b3df718979f972bf7491a772f422229a37 ("Add Next.js Security Cheat Sheet (#2348)", 2026-08-31) has
// author login `jharvieux` (the operator) and adds only cheatsheets/Nextjs_Security_Cheat_Sheet.md.
// OWASP maintainers reviewed and merged it, and a later maintainer commit (995524d4, the repository-wide
// References Audit, #2517) edited it, so it is a reviewed and merged OWASP document, but its recommendations
// were chosen by the operator before review. That is the disclosed authorship; the 2026-11-10 ruling above
// is the decision that it does not disqualify the corpus.
//
// HISTORY, kept because it is why the flag exists. The first #1519 ruling (operator verbatim: "1860 yes,
// 1715 both low, 1549 draft for me, 1676 approved, I accept your recommendations on the others") chose
// option 2, "Build it, but label it operator-authored and keep it out of any 'independent coverage' figure
// or client-facing independence claim." The #1893 ruling replaced that: no figure is excluded now, and any
// consumer that counts independent rows through independentAnswerKeyRows counts these. Today the only
// mechanical consumer is validate-calibration's provenance line; no report text or MODULES.md claim quotes
// a count of OWASP-corpus rows (searched with the tracked-tree grep, 2026-11-10).
//
// PINNED SOURCE: cheatsheets/Nextjs_Security_Cheat_Sheet.md at OWASP/CheatSheetSeries commit
// 995524d4a18e64672c80c8e13869d29ef850bd43 (2026-10-03). 137 lines, sha256
// f69020ede46658477769b75a3c184b565ec80fd55ae4b3b9c0f8a50d91f63150. Reproduce with:
//   curl -sf https://raw.githubusercontent.com/OWASP/CheatSheetSeries/995524d4a18e64672c80c8e13869d29ef850bd43/cheatsheets/Nextjs_Security_Cheat_Sheet.md | shasum -a 256
// MEASURED 2026-11-10: that file is byte-identical (`cmp`) to the same path on master, so the pin is the
// current text. Only two commits touch the file: the add (057627b3) and the pin. The pin differs from the
// add only in references (two links moved into the Introduction, the Server Actions guide link dropped);
// no recommendation changed. Re-pin deliberately, never track HEAD.
//
// THE __NEXT_DATA__ / INITIAL-STATE ITEM IS NOT PLANTED HERE. #1519 asked that it be scored once. The pinned
// file has no `__NEXT_DATA__` and no `JSON.stringify` text (grep count 0, MEASURED 2026-11-10), so the sheet
// asks for nothing about it. It is scored once, in the React corpus: P-OWASP-REACT-JSON-STATE-JSX and
// P-OWASP-REACT-JSON-STATE-TEMPLATE. This file plants no copy.
//
// HOW THE BUCKETS WERE ASSIGNED, MEASURED NOT INSPECTED (2026-11-10): every fixture was planted first and
// the scanner run second. `tools/harvey-tsx src/cli/quick-scan.ts --dir targets/calibration` (the same
// mechanical scan validate-calibration scores; semgrep 1.173.0) over the tracked tree, with no SEM-00 row
// in the output, so a zero is a measured silence and not a Semgrep layer that never ran. The M9 App Router
// pass (detectAppRouterFindings) was run over the same directory separately, because it is not part of
// runMechanicalScan; it reported nothing on any fixture here, so no row was M9-tagged on that date. The six
// rows GitLab #1883 to #1888 closed are M9-tagged now and scored by scoreM9Corpus (src/scan/m9-corpus.ts),
// not by the mechanical matrix, together with the benign twins that guard them. The two
// measurement traps the React corpus recorded apply here unchanged: the scan reads a git-tracked copy (an
// unstaged fixture reads as a silent one, which is why scope-control-innerhtml.tsx is scored as a positive
// below), and a loaded host can lose the Semgrep layer.
//
// ALREADY COVERED, accounted for and deliberately NOT re-planted (a copy would inflate an apparent number
// without testing anything). Each is a named row elsewhere in the corpus; none was re-measured by building
// a second fixture, and each is scored by validate-calibration or the M9 corpus on its own row.
//   Proxy or middleware as the only authorization layer -> b15 P-MW-SOLE-AUTHZ and its negatives, with
//     P-MW-SOLE-AUTHZ-CVE-2025-29927-DISCLOSED and P-NEXT-CVE-29927 for the CVE the sheet cites.
//   Server Action input validation, authentication and authorization -> m9-checks M9C-ACTION-VAL-POS and
//     M9C-ACTION-AUTH-POS (negatives M9C-ACTION-VAL-NEG, M9C-ACTION-AUTH-NEG), b7 P-SERVER-ACTION-NOAUTH.
//   "Treat a user or tenant identifier submitted by the client as a selector, not authorization proof" ->
//     m9-authz P-AUTHN-CLIENT-OWNER, P-AUTHN-CLIENT-OWNER-DELETE, with N-AUTHN-SESSION-OWNER as the
//     session-derived negative. A Server Action copy of that shape would be the same row.
//   serverActions.allowedOrigins kept narrow -> b12 P-SERVERACTIONS-ORIGIN-WILD / N-SERVERACTIONS-ORIGIN-OK.
//   Trustworthy Host or X-Forwarded-Host -> b15 P-HOST-HEADER-URL / N-HOST-HEADER-FIXED-ORIGIN.
//   Route Handlers and Pages API routes protected as endpoints -> b7 P-ROUTE-NOAUTH (and its verb
//     variants), P-SENSITIVE-ROUTE-NOAUTH, P-IDOR-APPROUTER, b15 P-BOLA-BODY-OWNER, b14 P-WEBHOOK-NO-SIG.
//   Data crossing into the browser from a Server Component, secrets in Client Components, NEXT_PUBLIC_ and
//     server-only -> m9-checks M9C-LEAK-POS and M9C-SERVERONLY-POS, b7 P-SERVER-CLIENT-LEAK and
//     P-MISSING-SERVER-ONLY, owasp-react P-OWASP-REACT-RSC-BOUNDARY, base P-NEXTPUBLIC-SECRET.
//   Audience in a cache key, and no per-user data in a cached function -> owasp-multitenant
//     P-OWASP-MT-CACHE-KEY, m9-checks M9C-CACHE-BLEED-UNSTABLE-POS and M9C-CACHE-BLEED-USECACHE-POS.
//   Shared Cache-Control on a personalized response -> m9-checks M9C-CACHE-BLEED-CACHECONTROL-POS (Route
//     Handler form) and owasp-nodejs P-OWASP-NODE-SENSITIVE-CACHE (Express form). The Pages Router
//     getServerSideProps form is P-OWASP-NEXTJS-GSSP-SHARED-CACHE-CONTROL below (GitLab #1886).
//   On-demand revalidation without a secret, Pages Router form -> b12 P-ISR-REVALIDATE-NOSECRET. The App
//     Router Server Action form is P-OWASP-NEXTJS-REVALIDATE-ACTION-OPEN below (GitLab #1883); the Route
//     Handler form is a gap below.
//   Draft Mode enabled with no secret, synchronous spelling -> b15 P-DRAFTMODE-NO-SECRET. The awaited
//     spelling the sheet uses is a gap below.
//   images.remotePatterns hostname wildcard -> b12 P-IMG-REMOTEPATTERNS-WILD / N-IMG-REMOTEPATTERNS-OK.
//   productionBrowserSourceMaps -> b12 P-PROD-SOURCEMAPS / N-PROD-SOURCEMAPS-OFF.
//   Server-side fetch destinations -> base P-SSRF-APPROUTER / N-SSRF-APPROUTER-FIXED.
//   Keep Next.js on a patched release -> b2 P-NEXT-CVE-CACHE (GHSA-wfc6-r584-vfw7 and
//     GHSA-vfv6-92ff-j949 on next@14.2.35) and base P-NEXT-CVE-29927. The sheet's own example,
//     CVE-2024-46982 (GHSA-gp8f-8m3g-qvj9), is reported on fixtures/b25-next-declared-range and
//     fixtures/b25-next-pinned-vuln but no row scores it (GitLab #1894).
//   CSP with 'unsafe-inline' -> b5 P-CSP-UNSAFE-INLINE, N-CSP-PRESENT. The 'unsafe-eval' half of that rule
//     was never planted; it is the P-OWASP-NEXTJS-CSP-UNSAFE-EVAL pair below.
//
// ONE FACET LEFT UNSCORED ON PURPOSE, BY OPERATOR RULING. The sheet says to "define every
// images.remotePatterns restriction the application can enforce" because omitted fields imply broad
// wildcards. A pattern with a hostname and no pathname or port is exactly what b12's
// N-IMG-REMOTEPATTERNS-OK scores as CLEAN, so a positive here would contradict a committed negative on the
// same shape. OPERATOR RULING 2026-11-10 (GitLab #1893, question 2; operator verbatim: "1 and 2 your recs
// are accepted"): the facet stays unscored, a hostname-only pattern is the documented Next.js default and
// not a defect, and N-IMG-REMOTEPATTERNS-OK stays. This is a decision, not a gap: no row, no falsifier.
//
// THE TWO FIXTURE PAIRS THAT WERE CAUGHT AND CLEARED, and what they were scored against:
//   draft/route.ts (secret checked, then redirects to the raw `slug` query parameter) is reported by
//     harvey-open-redirect; draft-safe/route.ts (slug looked up, redirect built from a fixed prefix and the
//     stored slug) is silent on it. csp-unsafe-eval-production.config.js is reported by
//     harvey-csp-unsafe-inline; the development-gated twin written with push and join is silent.
//   A THIRD SPELLING IS A FALSE POSITIVE AND HAS NO ROW. The Next.js CSP guide writes the development gate
//     as a ternary inside the template literal. MEASURED 2026-11-10: harvey-csp-unsafe-inline reports it
//     (the rule's regex reads the literal's text and does not see the branch). A negative row for it would
//     have to expect a finding, which hides the defect, so none is committed; GitLab #1890 tracks the false
//     positive, the way GitLab #1518 did for the React corpus's alias spelling.
//
// WHAT THE GAPS ARE, AND HOW EACH IS TRACKED. Every gap row below is a planted positive that was scanned and
// drew nothing, with a benign twin where one is meaningful, and carries the GitLab issue that tracks it and
// a falsifier that exits 0 once the scan reports the fixture. All of them are outstanding work. A gap that
// an M9 check closes leaves this list: its row is re-tiered to review, tagged M9, and its note records the
// measurement that closed it.
//
// THE ARITHMETIC, so nothing hides in it. This is this corpus's own numbering of the sheet's
// recommendations, subdivided by hand (a different subdivision gives different totals); the test-advice
// bullets under "Verify the Boundaries" are counted as one item. 42 items: 16 already covered by rows
// elsewhere (listed above), 4 caught by new rows here, 6 planted as gaps and since caught by the M9 pass
// (GitLab #1883 to #1888, each a scored review-tier row below), 6 planted and still measured as gaps, 0
// by-design, 10 out-of-universe. 16 + 4 + 6 + 6 + 0 + 10 = 42, and every item is in exactly one bucket.
// (The third caught item, the env-derived origin allow-list, was the by-design row until the #1893 ruling;
// the fourth, `next dev` as the production service, was a gap row until the Semgrep rules of
// GitLab #1889.)
//   OUT-OF-UNIVERSE (recorded, not dropped; no static source signal, or advice about process rather than
//   a defect in code): Server Action rate limits for "expensive" operations (there is no source-level
//   definition of expensive; P-NO-RATE-LIMIT scores login endpoints only); "do not infer that a handler is
//   private because only a Server Component calls it" (intent about an audience); the Draft Mode test that
//   an unauthenticated caller gets no cookie; React taint APIs (defense in depth, not a defect); keeping
//   caches correct after authorization changes (a design property); `use cache: private` (a factual
//   description); the cross-identity cache test; a rewrite's protected destination being directly
//   reachable (deployment topology, not source); nonce HTML caching and the PPR / static-rendering
//   trade-off (architecture); and the test, inventory and "fail when a new entry point is unclassified"
//   advice under "Verify the Boundaries".
//
// RULED BY THE OPERATOR 2026-11-10 (GitLab #1893), nothing left relayed. (1) An origin allow-list assembled
// from an environment variable with no validation is REPORTED at review tier, reason "allow-list members
// come from the environment and are not validated": P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV, caught by
// harvey-serveractions-origin-env, with a validated and a literal twin silent. (2) The hostname-only
// remotePatterns facet stays unscored (above). (3) This corpus counts as an independent answer key, with
// authorship disclosed (top of file).

import type { CorpusEntry } from "./types.js";

const PROBE = "targets/calibration/src/owasp-nextjs";

// The falsifier every gap row carries. Exits 0 once a scan of the fixture directory reports ANY finding
// located at the fixture, 1 while it stays silent, 127 when the scan does not run (no jq, no scan output).
function falsifier(fixture: string): string {
  return (
    "command -v jq >/dev/null || exit 127; T=$(mktemp -d) || exit 127; " +
    `tools/harvey-tsx src/cli/quick-scan.ts --dir ${PROBE} --findings-out "$T/f.json" >/dev/null 2>&1 || exit 127; ` +
    `jq -e --arg p '${fixture}' '[.[] | select(.location | contains($p))] | length > 0' "$T/f.json" >/dev/null; ` +
    'rc=$?; rm -rf "$T"; [ "$rc" -le 1 ] && exit "$rc"; exit 127'
  );
}

function gapNote(sheet: string, planted: string, issue: number, fixture: string): string {
  return (
    `${sheet} ${planted} MEASURED 2026-11-10 (quick-scan over targets/calibration, semgrep 1.173.0, no SEM-00 row in the run; the M9 pass over the same directory is silent too): nothing located at the fixture. GitLab #${issue} tracks the gap. ` +
    `Falsifier (POSIX sh from the repo root; exits 0 once the scan reports the fixture, 1 while the gap holds, 127 when the scan cannot run): \`${falsifier(fixture)}\`. MEASURED 2026-11-10: exits 1 on this fixture and 0 on app/api/draft/route.ts, which the scan does report.`
  );
}

// The note a row carries once an M9 check closes its gap (GitLab #1883 to #1888). The row is scored by
// scoreM9Corpus, because the M9 pass is not part of quick-scan: the mechanical falsifier above stays at
// exit 1 on these fixtures and is no longer the one that matters. The engagement entry point that runs the
// M9 pass over a directory is src/cli/static-detect.ts, so the check is falsified through that seam.
function closedNote(sheet: string, planted: string, issue: number, fixture: string, closedBy: string): string {
  return (
    `${sheet} ${planted} MEASURED 2026-11-18 at origin/main 86e865690 (before GitLab #${issue}): quick-scan over targets/calibration/src/owasp-nextjs and detectAppRouterFindings over the same directory both reported nothing located at the fixture. ` +
    `CLOSED by GitLab #${issue}: ${closedBy} Falsifier through the engagement entry point (POSIX sh from the repo root; exits 0 once static-detect reports the fixture, 1 while it is silent, 127 when the scan cannot run): ` +
    `\`command -v jq >/dev/null || exit 127; T=$(mktemp -d) || exit 127; tools/harvey-tsx src/cli/static-detect.ts ${PROBE} --out "$T/f.json" >/dev/null 2>&1 || exit 127; ` +
    `jq -e --arg p '${fixture}' '[.[] | select(.location | contains($p))] | length > 0' "$T/f.json" >/dev/null; rc=$?; rm -rf "$T"; [ "$rc" -le 1 ] && exit "$rc"; exit 127\`. ` +
    `MEASURED 2026-11-18: exits 1 on origin/main 86e865690 and 0 on this change.`
  );
}

export const owaspNextjsEntries: CorpusEntry[] = [
  // ---------------------------------------------------------------------------------------------
  // SCOPE CONTROL — the row that makes every silence below falsifiable.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-NEXTJS-SCOPE-CONTROL",
    operatorAuthored: true,
    kind: "positive",
    cls: "Known-caught DOM XSS planted in the Next.js corpus directory, to prove the directory is scanned",
    location: "src/owasp-nextjs/scope-control-innerhtml.tsx",
    match: ["dom-innerhtml"],
    expectedTier: "high",
    note: "NOT a sheet recommendation: this corpus's own instrument check, the sibling of P-OWASP-REACT-SCOPE-CONTROL. It plants a class Harvey already catches (router.query.q into ref.current.innerHTML) inside src/owasp-nextjs/ so that 'a gap' and 'the directory was never read' cannot produce the same output. MEASURED 2026-11-10: harvey-dom-innerhtml fires here at high tier. If this row goes quiet, every gap row below is unproven and must be re-measured before it is believed.",
  },

  // ---------------------------------------------------------------------------------------------
  // CAUGHT — planted, scanned, a rule fired on the class under test.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-NEXTJS-DRAFT-REDIRECT",
    operatorAuthored: true,
    kind: "positive",
    cls: "Draft Mode handler redirects to an untrusted query parameter after the secret check",
    location: "src/owasp-nextjs/app/api/draft/route.ts",
    match: ["harvey-open-redirect"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Protect Draft Mode as a privileged state change': 'Redirect to a server-established path returned by that source, not directly to an untrusted query parameter.' The shared secret IS checked here, so the missing-secret rule has nothing to say and the row is scoped by match to harvey-open-redirect, the rule that reads `redirect(searchParams.get(\"slug\"))`. This scores the draft-mode facet of a rule that already existed; it is not a new detector. MEASURED 2026-11-10: caught at review tier, Medium. N-OWASP-NEXTJS-DRAFT-SAFE is the twin.",
  },
  {
    id: "N-OWASP-NEXTJS-DRAFT-SAFE",
    operatorAuthored: true,
    kind: "negative",
    cls: "Draft Mode handler that checks the secret, looks the slug up, and redirects to a fixed-prefix path",
    location: "src/owasp-nextjs/app/api/draft-safe/route.ts",
    note: "Sheet, 'Protect Draft Mode as a privileged state change': the Draft Mode guide's own recipe, the secret checked first, the slug validated against the content source, and the redirect built from the stored record. The redirect is `/posts/${post.slug}`, a fixed leading path segment, which harvey-open-redirect's sanitizer clears (GitLab #1588); written as `redirect(post.path)` it drew the same finding as the positive, MEASURED 2026-11-10, because the rule follows taint through the lookup and does not read that the returned path is trusted. The secret check goes through an imported helper on purpose: comparing `process.env.DRAFT_SECRET` inline drew a Low server-only note and the rotation-pair note (the two N-ISR-REVALIDATE-SECRET records), and the rotation-pair finding made fix-verify's producer replay report that row's class as moved to this file (src/cli/fix-verify-producers-cli.test.ts, MEASURED 2026-11-10). MEASURED 2026-11-10: silent.",
  },
  {
    id: "P-OWASP-NEXTJS-CSP-UNSAFE-EVAL",
    operatorAuthored: true,
    kind: "positive",
    cls: "Production Content-Security-Policy that includes 'unsafe-eval' in script-src",
    location: "src/owasp-nextjs/config/csp-unsafe-eval-production.config.js",
    match: ["csp-unsafe-inline"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Choose a CSP compatible with the rendering model': 'Do not weaken a production policy with development-only directives such as 'unsafe-eval' merely to make the development server work.' The directive is unconditional and the other security headers are set, so the file's one defect is the CSP. This scores the 'unsafe-eval' half of harvey-csp-unsafe-inline, whose only existing positive (P-CSP-UNSAFE-INLINE) plants 'unsafe-inline'. MEASURED 2026-11-10: caught at review tier, Medium. N-OWASP-NEXTJS-CSP-UNSAFE-EVAL-DEV-ONLY is the twin.",
  },
  {
    id: "N-OWASP-NEXTJS-CSP-UNSAFE-EVAL-DEV-ONLY",
    operatorAuthored: true,
    kind: "negative",
    cls: "Content-Security-Policy that adds 'unsafe-eval' only when NODE_ENV is development",
    location: "src/owasp-nextjs/config/csp-unsafe-eval-dev-only.config.js",
    note: "Sheet, 'Choose a CSP compatible with the rendering model': the development gate the sheet asks for. The directive is pushed onto a `scriptSrc` array only under NODE_ENV === 'development' and joined into the policy, so the production value has none. MEASURED 2026-11-10: silent. The ternary-inside-a-template-literal spelling of the same gate (the Next.js CSP guide's own) was reported by harvey-csp-unsafe-inline, a false positive fixed in GitLab #1890 and pinned by the b5 row N-CSP-UNSAFE-EVAL-DEV-TERNARY.",
  },

  // ---------------------------------------------------------------------------------------------
  // PLANTED, SCANNED, NOTHING FIRED. Each names its tracking issue and carries a falsifier.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-NEXTJS-DRAFT-ASYNC-ENABLE",
    operatorAuthored: true,
    kind: "positive",
    cls: "Draft Mode enabled with no secret, written in the awaited spelling the sheet uses",
    location: "src/owasp-nextjs/app/api/draft-open/route.ts",
    match: ["draftmode-no-secret"],
    expectedTier: "none",
    gapKind: "measured-gap",
    note: gapNote(
      "Sheet, 'Protect Draft Mode as a privileged state change': 'Calling `enable()` on the value returned by `await draftMode()` sets the `__prerender_bypass` cookie; it does not authenticate the caller or validate a secret by itself.'",
      "`const draft = await draftMode(); draft.enable()` with no secret, session or content check. The cause is in src/scan/leftover-auth.ts: DRAFTMODE_ENABLE matches only the literal text `draftMode().enable(`, so the async API (Next.js 15 and later) is not read; b15's P-DRAFTMODE-NO-SECRET scores the synchronous spelling.",
      1877,
      "app/api/draft-open/route.ts",
    ),
  },
  {
    id: "P-OWASP-NEXTJS-REWRITE-CAPTURED-UPSTREAM",
    operatorAuthored: true,
    kind: "positive",
    cls: "rewrites() destination whose host is a capture taken from the request",
    location: "src/owasp-nextjs/config/rewrite-captured-upstream.config.js",
    match: ["rewrite destination", "rewrites() destination"],
    expectedTier: "none",
    gapKind: "measured-gap",
    note: gapNote(
      "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not let an untrusted header, host, cookie, or query capture select an upstream scheme, authority, or port.'",
      "A `has` query capture becomes the host of an external rewrite (`https://:upstream/api/:path*`), so the caller chooses which server the Next.js process proxies to. No rule reads rewrites(). rewrite-fixed-upstream.config.js is the twin (fixed authority).",
      1878,
      "config/rewrite-captured-upstream.config.js",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-REWRITE-FIXED-UPSTREAM",
    operatorAuthored: true,
    kind: "negative",
    cls: "rewrites() destination with a fixed external authority and a capture only in the path",
    location: "src/owasp-nextjs/config/rewrite-fixed-upstream.config.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': the safe form of P-OWASP-NEXTJS-REWRITE-CAPTURED-UPSTREAM. MEASURED 2026-11-10: silent. It matters once GitLab #1878 lands: it is the shape a rule that reads any `:capture` in destination would wrongly report.",
  },
  {
    id: "P-OWASP-NEXTJS-REDIRECT-CAPTURED-AUTHORITY",
    operatorAuthored: true,
    kind: "positive",
    cls: "redirects() destination whose authority is a capture taken from a request header",
    location: "src/owasp-nextjs/config/redirect-captured-authority.config.js",
    match: ["redirect destination", "redirects() destination"],
    expectedTier: "none",
    gapKind: "measured-gap",
    note: gapNote(
      "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not let untrusted captures select the scheme or authority of an external redirect.'",
      "A `has` header capture (x-forwarded-host) is the host of the redirect destination, so a forged header sends the visitor anywhere. harvey-open-redirect follows request values into redirect calls in handler code and does not read next.config redirects(). redirect-fixed-authority.config.js is the twin.",
      1879,
      "config/redirect-captured-authority.config.js",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-REDIRECT-FIXED-AUTHORITY",
    operatorAuthored: true,
    kind: "negative",
    cls: "redirects() destination with a fixed external authority and a capture only in the path",
    location: "src/owasp-nextjs/config/redirect-fixed-authority.config.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': the safe form of P-OWASP-NEXTJS-REDIRECT-CAPTURED-AUTHORITY. MEASURED 2026-11-10: silent. It is the shape a rule that reads any `:capture` in destination would wrongly report once GitLab #1879 lands.",
  },
  {
    id: "P-OWASP-NEXTJS-IMAGES-LOCAL-IP",
    operatorAuthored: true,
    kind: "positive",
    cls: "images.dangerouslyAllowLocalIP enabled, so the optimizer fetches private addresses",
    location: "src/owasp-nextjs/config/images-local-ip.config.js",
    match: ["dangerouslyallowlocalip"],
    expectedTier: "none",
    gapKind: "measured-gap",
    note: gapNote(
      "Sheet, 'Treat Next.js Configuration as Security Code': 'Keep `images.dangerouslyAllowLocalIP` disabled unless a reviewed private-network use case requires it.'",
      "`dangerouslyAllowLocalIP: true` beside a single public remotePatterns host. harvey-img-remotepatterns-wild reads the hostname only. The literal-true shape is the same kind of syntactic fact harvey-prod-sourcemaps reads. images-local-ip-off.config.js is the twin.",
      1880,
      "config/images-local-ip.config.js",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-IMAGES-LOCAL-IP-OFF",
    operatorAuthored: true,
    kind: "negative",
    cls: "images.dangerouslyAllowLocalIP explicitly disabled",
    location: "src/owasp-nextjs/config/images-local-ip-off.config.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': the safe form of P-OWASP-NEXTJS-IMAGES-LOCAL-IP (`false`, which is also the default). MEASURED 2026-11-10: silent.",
  },
  {
    id: "P-OWASP-NEXTJS-CSP-NONCE-CONSTANT",
    operatorAuthored: true,
    kind: "positive",
    cls: "Content-Security-Policy whose nonce is a module-level constant, identical on every response",
    location: "src/owasp-nextjs/csp/nonce-constant.ts",
    match: ["harvey-csp-nonce-constant"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Choose a CSP compatible with the rendering model': 'A nonce must be unpredictable and unique for each response.' `const nonce = \"...\"` at module scope, interpolated into `'nonce-${nonce}'`, so one read defeats the policy. MEASURED 2026-11-10 before the rule existed (quick-scan over targets/calibration, semgrep 1.173.0, no SEM-00 row): nothing located at the fixture. CLOSED by GitLab #1881: harvey-csp-nonce-constant (headers.yml) reports a `const` bound to a string literal that the same file later interpolates (`nonce-${NAME}`) or concatenates (`\"nonce-\" + NAME`) as a CSP nonce, located at the constant, at review tier because the literal may be a placeholder the build replaces. It reads the same file only, within 1,200 characters, and no second `const` of the name between: a constant imported from another module, a header or environment value, an object field and a cached generated nonce are not seen. nonce-constant-safe.ts is the twin (a fresh value from randomUUID per call). Falsifier (POSIX sh from the repo root; exits 0 once the scan reports the fixture, 1 while it is silent, 127 when the scan cannot run): `command -v jq >/dev/null || exit 127; T=$(mktemp -d) || exit 127; tools/harvey-tsx src/cli/quick-scan.ts --dir targets/calibration/src/owasp-nextjs --findings-out \"$T/f.json\" >/dev/null 2>&1 || exit 127; jq -e --arg p 'csp/nonce-constant.ts' '[.[] | select(.location | contains($p))] | length > 0' \"$T/f.json\" >/dev/null; rc=$?; rm -rf \"$T\"; [ \"$rc\" -le 1 ] && exit \"$rc\"; exit 127`.",
  },
  {
    id: "N-OWASP-NEXTJS-CSP-NONCE-PER-RESPONSE",
    operatorAuthored: true,
    kind: "negative",
    cls: "Content-Security-Policy whose nonce is generated fresh for each response",
    location: "src/owasp-nextjs/csp/nonce-constant-safe.ts",
    note: "Sheet, 'Choose a CSP compatible with the rendering model': the Next.js CSP guide's per-request nonce. MEASURED 2026-11-10: silent. Still silent with harvey-csp-nonce-constant in place (GitLab #1881): a nonce bound by a call is not a constant.",
  },
  {
    id: "P-OWASP-NEXTJS-REVALIDATE-ROUTE-OPEN",
    operatorAuthored: true,
    kind: "positive",
    cls: "App Router Route Handler that purges any path or tag the caller names, with no authentication",
    location: "src/owasp-nextjs/app/api/revalidate-open/route.ts",
    match: ["harvey-route-revalidate-no-caller-check"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Scope Caches to Their Audiences': 'Treat cache invalidation as a mutation capability ... Authenticate and authorize callers, derive the invalidation target from an authorized object or validate it against constrained application-owned path and tag patterns.' `revalidatePath(searchParams.get(\"path\"))` and `revalidateTag(searchParams.get(\"tag\"))` in a POST handler with no secret, session or pattern check. MEASURED 2026-11-10 before the rule existed (quick-scan over targets/calibration, semgrep 1.173.0, no SEM-00 row; detectAppRouterFindings over the same directory silent too): nothing located at the fixture. CLOSED by GitLab #1882: harvey-route-revalidate-no-caller-check (headers.yml, a taint rule over route.* files) reports a request query parameter (`searchParams.get`) or a JSON or form body reaching `revalidatePath` or `revalidateTag`, located at the call argument, at review tier. It stays silent when the enclosing function calls an authentication, token, secret or validation helper, reads a request header or a cookie, tests the value against a pattern, or reads process.env; a check in middleware or a wrapping function is not seen. b12's harvey-isr-revalidate-nosecret reads the Pages Router `res.revalidate` form only. revalidate-open-guarded/route.ts is the twin (secret header compared, path matched against an application-owned pattern). Falsifier (POSIX sh from the repo root; exits 0 once the scan reports the fixture, 1 while it is silent, 127 when the scan cannot run): `command -v jq >/dev/null || exit 127; T=$(mktemp -d) || exit 127; tools/harvey-tsx src/cli/quick-scan.ts --dir targets/calibration/src/owasp-nextjs --findings-out \"$T/f.json\" >/dev/null 2>&1 || exit 127; jq -e --arg p 'app/api/revalidate-open/route.ts' '[.[] | select(.location | contains($p))] | length > 0' \"$T/f.json\" >/dev/null; rc=$?; rm -rf \"$T\"; [ \"$rc\" -le 1 ] && exit \"$rc\"; exit 127`.",
  },
  {
    id: "N-OWASP-NEXTJS-REVALIDATE-ROUTE-GUARDED",
    operatorAuthored: true,
    kind: "negative",
    cls: "Route Handler that checks a shared secret and an application-owned path pattern before revalidating",
    location: "src/owasp-nextjs/app/api/revalidate-open-guarded/route.ts",
    note: "Sheet, 'Scope Caches to Their Audiences': the guarded form of P-OWASP-NEXTJS-REVALIDATE-ROUTE-OPEN. The secret check goes through an imported helper for the reason given on N-OWASP-NEXTJS-DRAFT-SAFE (an inline `process.env` comparison drew the rotation-pair finding that fix-verify's producer replay reads as a moved class). MEASURED 2026-11-10: silent.",
  },
  {
    id: "P-OWASP-NEXTJS-REVALIDATE-ACTION-OPEN",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action that purges any cache tag the client names, with no authentication",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-open.ts",
    match: ["purges a cache"],
    expectedTier: "review",
    note: closedNote(
      "Sheet, 'Scope Caches to Their Audiences': '`revalidatePath` and `revalidateTag` can be called from server entry points, while `updateTag` is limited to Server Actions. Authenticate and authorize callers.'",
      "A `\"use server\"` function calling `updateTag(tag)` and `revalidateTag(tag)` with a client-supplied tag. The M9 Server Action authorization check fires on actions that mutate through a recognized write call, and a cache-invalidation call was not in its vocabulary.",
      1883,
      "actions/revalidate-action-open.ts",
      "detectCachePurgeWithoutAuth (src/detectors/app-router.ts) reports a Server Action that passes `revalidatePath`, `revalidateTag` or `updateTag` (bound from `next/cache`) an argument derived from its own parameters, with no AUTH_PATTERN gate in the action or a helper it resolves, as `M1 — Server Action missing authorization check` at review tier. A fixed target (`revalidatePath(\"/dashboard\")`) and an action that already draws the generic missing-authorization finding for a data write are not reported. N-OWASP-NEXTJS-REVALIDATE-ACTION-GUARDED is the twin.",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-REVALIDATE-ACTION-GUARDED",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action that authenticates the caller and constrains the tag before purging it",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-guarded.ts",
    note: "Sheet, 'Scope Caches to Their Audiences': the guarded form of P-OWASP-NEXTJS-REVALIDATE-ACTION-OPEN, written for GitLab #1883 because the corpus had a guarded Route Handler twin (N-OWASP-NEXTJS-REVALIDATE-ROUTE-GUARDED) and none for the action form. It still takes `tag` from its parameters; what clears it is `requireUser()` running first (AUTH_PATTERN), then a prefix check tying the tag to the caller's own id. MEASURED 2026-11-18: silent in the M9 pass.",
  },
  {
    id: "P-OWASP-NEXTJS-REVALIDATE-ACTION-CHECK-AFTER",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action that purges a client-named cache tag before its caller check runs",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-late.ts",
    match: ["before its caller check runs"],
    expectedTier: "review",
    note: "Sheet, 'Scope Caches to Their Audiences' (GitLab #1964): `revalidateTag(tag); await requireUser();`. The purge has already run for an anonymous caller when the check throws. detectCachePurgeWithoutAuth (src/detectors/app-router.ts) cleared the action on an AUTH_PATTERN call anywhere in it (MEASURED 2026-11-23 at origin/main 441a922b6: silent); it now counts a check only where runsBefore shows it runs before the purge on every path, and reports this one at review tier saying the check runs after the purge. Twin: N-OWASP-NEXTJS-REVALIDATE-ACTION-CHECK-DOMINATES.",
  },
  {
    id: "N-OWASP-NEXTJS-REVALIDATE-ACTION-CHECK-DOMINATES",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action whose caller check runs first inside a try/finally, before the purge",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-late-safe.ts",
    note: "Sheet, 'Scope Caches to Their Audiences' (GitLab #1964): the benign twin of P-OWASP-NEXTJS-REVALIDATE-ACTION-CHECK-AFTER. `try { const user = await requireUser(); …; revalidateTag(tag); } finally { … }`: the check runs before the purge in the same block, so a caller it rejects never reaches it; the tag must also sit under the caller's own prefix. (A first version used `try { … } catch { return; }`, which drew the M5 'Catch converts a failure into ambiguous success' row on this file; the try-carry shape is pinned in src/detectors/app-router-owasp-nextjs.test.ts instead.) Must stay silent.",
  },
  {
    id: "P-OWASP-NEXTJS-REVALIDATE-ACTION-READ-LATE",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action that reads the session first but denies on it only after purging a client-named cache tag",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-read-late.ts",
    match: ["before its caller check runs"],
    expectedTier: "review",
    note: "Sheet, 'Scope Caches to Their Audiences' (GitLab #2210): `const session = await getServerSession(); revalidateTag(tag); if (!session) redirect(\"/login\");`. getServerSession() only reads the session, so the purge has run for an anonymous caller before the redirect. detectCachePurgeWithoutAuth (src/detectors/app-router.ts) credited the read CALL, which runs first (silent at origin/main f1ded855); it now places a read at the first denial that acts on its result (checkGuards) and reports this one at review tier, saying the read denies nothing before the purge. Twin: N-OWASP-NEXTJS-REVALIDATE-ACTION-READ-DENIED.",
  },
  {
    id: "N-OWASP-NEXTJS-REVALIDATE-ACTION-READ-DENIED",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action whose denial on the session read runs before the purge",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-read-denied.ts",
    note: "Sheet, 'Scope Caches to Their Audiences' (GitLab #2210): the benign twin of P-OWASP-NEXTJS-REVALIDATE-ACTION-READ-LATE. `if (!session) redirect(\"/login\")` runs before the purge, and the tag must sit under the caller's own prefix. Must stay silent.",
  },
  {
    id: "N-OWASP-NEXTJS-REVALIDATE-ACTION-AND-CHAIN",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action whose caller check is the second operand of the && that guards the purge",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-and-chain.ts",
    note: "Sheet, 'Scope Caches to Their Audiences' (GitLab #2212): `if (tag.startsWith(\"orders-\") && (await canRefresh(tag, \"orders-\"))) revalidateTag(tag);`, and the same for a path with `revalidatePath`, where canRefresh() calls requireUser() and ties the target to the caller's prefix (two callers, so the M5 single-use-helper check stays silent on this negative). The purge runs only after the check passed. detectCachePurgeWithoutAuth read a check on the right of `&&` as conditional and reported the purge as running before it (reported at origin/main f1ded855); runsBefore now counts it where the && chain is the purge's own condition. Must stay silent.",
  },
  {
    id: "P-OWASP-NEXTJS-ACTION-WRITE-BEFORE-CHECK",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action that deletes a row before it checks the caller",
    module: "M9",
    location: "src/owasp-nextjs/actions/write-before-check.ts",
    match: ["writes data before its caller check runs"],
    expectedTier: "review",
    note: "Sheet, 'Classify and Protect Server Entry Points': 'Validate input, then apply authentication and resource authorization when the operation is protected.' (GitLab #2201): `await db.order.delete({ where: { id } }); await requireUser();`. The row is gone before the check can deny. detectServerActionAuthAndValidation (src/detectors/app-router.ts) cleared the action on an AUTH_PATTERN call anywhere in it (silent at origin/main f1ded855); it now reports the first write that no check call runs before, on every path, at review tier and High, saying the check runs after the write. Twin: N-OWASP-NEXTJS-ACTION-WRITE-AFTER-CHECK.",
  },
  {
    id: "N-OWASP-NEXTJS-ACTION-WRITE-AFTER-CHECK",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action that checks the caller before a delete scoped to the caller's rows",
    module: "M9",
    location: "src/owasp-nextjs/actions/write-after-check.ts",
    note: "Sheet, 'Classify and Protect Server Entry Points' (GitLab #2201): the benign twin of P-OWASP-NEXTJS-ACTION-WRITE-BEFORE-CHECK. `const user = await requireUser();` runs first and the delete is scoped to `ownerId: user.id`. The plants use the Prisma-style `db.order.delete(...)` of the other owasp-nextjs plants: a Supabase `db.from(...).delete()` here also draws the three Supabase-shaped Semgrep rules (harvey-csrf-missing, harvey-server-action-noauth, harvey-unchecked-mutation; MEASURED in this branch's first dry-run), which this twin is not about. Must stay silent.",
  },
  {
    id: "P-OWASP-NEXTJS-REVALIDATE-ACTION-COMPARE-CLIENT",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action that guards a purge by comparing the session's user id with an id the client sends",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-compare-client.ts",
    match: ["without denying a caller who has no session"],
    expectedTier: "review",
    note: "Sheet, 'Scope Caches to Their Audiences' (MR !356, 356-S1-1): `if ((await getServerSession())?.user?.id === ownerId) revalidateTag(tag)` with `ownerId` a parameter. An anonymous caller who omits it gets undefined === undefined and the purge runs. Reported at origin/main f1ded855 and silent at the !356 round-1 head a3bb93e2, whose comparison rule accepted any non-nullish operand; the purge check now counts a comparison as proof of a caller only against a literal (presence in src/detectors/app-router.ts). GitLab #2281 (369-S1-3): nothing in the action denies on the read, so no caller check runs later either; the finding is titled 'purges a cache tag the client supplies without denying a caller who has no session' instead of 'before its caller check runs', and this row's match key moved with it.",
  },
  {
    id: "P-OWASP-NEXTJS-REVALIDATE-ACTION-SUPABASE-ENVELOPE",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action that guards a purge on the truthiness of supabase getUser()'s data envelope",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-supabase-envelope.ts",
    match: ["without denying a caller who has no session"],
    expectedTier: "review",
    note: "Sheet, 'Scope Caches to Their Audiences' (MR !356, 356-S1-1): `const { data } = await supabase.auth.getUser(); if (data) revalidateTag(tag)`. Per the documented supabase-js API (read, not run live), getUser() resolves to `{ data: { user }, error }` for a signed-out caller, so `data` is always truthy. Silent at origin/main f1ded855 and at the round-1 head a3bb93e2; the purge check now reads supabase getUser()/getSession() and Clerk auth() as envelope readers whose caller is `data.user` / `data.session` / `userId` (envelopeOf). GitLab #2281 (369-S1-3): nothing in the action denies on the read, so no caller check runs later either; the finding is titled 'purges a cache tag the client supplies without denying a caller who has no session' instead of 'before its caller check runs', and this row's match key moved with it.",
  },
  {
    id: "P-OWASP-NEXTJS-REVALIDATE-ACTION-WRONG-POLARITY",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action whose session denial throws only for a signed-in non-admin, so an anonymous caller reaches the purge",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-wrong-polarity.ts",
    match: ["without denying a caller who has no session"],
    expectedTier: "review",
    note: "Sheet, 'Scope Caches to Their Audiences' (MR !356, 356-S1-2): `if (session && session.user.role !== \"admin\") throw …; revalidateTag(tag)`. A null session skips the throw. Silent at origin/main f1ded855 and at the round-1 head a3bb93e2, which credited any branch on the session that could throw; the purge check now credits a stopping branch only when an absent caller takes it (absence/presence in src/detectors/app-router.ts). GitLab #2281 (369-S1-3): nothing in the action denies on the read, so no caller check runs later either; the finding is titled 'purges a cache tag the client supplies without denying a caller who has no session' instead of 'before its caller check runs', and this row's match key moved with it.",
  },
  {
    id: "N-OWASP-NEXTJS-ACTION-WRITE-IN-AUTH-WRAPPER",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Actions whose writes sit in callbacks handed to an auth wrapper",
    module: "M9",
    location: "src/owasp-nextjs/actions/write-in-auth-wrapper.ts",
    note: "Sheet, 'Classify and Protect Server Entry Points' (MR !356, 356-R1-1): `return withAuth(async (user) => db.post.delete({ where: { id, authorId: user.id } }))`, and an update the same way. The write runs only after the wrapper checked the caller. Silent at origin/main f1ded855; the round-1 head a3bb93e2 reported it High as a write before its check. Two actions share the wrapper so the M5 single-use-helper check stays silent too. Must stay silent.",
  },
  {
    id: "N-OWASP-NEXTJS-ACTION-COOKIE-CLEAR-BEFORE-CHECK",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action that clears a cookie before its caller check and writes the database after it",
    module: "M9",
    location: "src/owasp-nextjs/actions/write-after-cookie-clear.ts",
    note: "Sheet, 'Classify and Protect Server Entry Points' (MR !356, 356-R1-2): `(await cookies()).delete(\"active-org\"); const user = await requireUser(); await db.member.update(…)`. A cookie deletion is not a data write. Silent at origin/main f1ded855; the round-1 head a3bb93e2 read the `.delete` as a write before the check. Must stay silent.",
  },
  {
    id: "N-OWASP-NEXTJS-REVALIDATE-ACTION-CAST-SESSION",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action that casts the session read, redirects an anonymous caller, writes, then purges",
    module: "M9",
    location: "src/owasp-nextjs/actions/revalidate-action-cast-session.ts",
    note: "Sheet, 'Scope Caches to Their Audiences' (MR !356, 356-R1-3): `const session = (await getServerSession()) as AppSession | null; if (!session) redirect(\"/login\"); await db.post.update(…); revalidatePath(…)`. Silent at origin/main f1ded855; the round-1 head a3bb93e2 lost the session through the cast and reported the purge. Must stay silent.",
  },
  {
    id: "P-OWASP-NEXTJS-CACHE-KEY-RAW-TOKEN",
    operatorAuthored: true,
    kind: "positive",
    cls: "unstable_cache keyed on the raw session cookie value",
    module: "M9",
    location: "src/owasp-nextjs/cache/token-as-cache-key.ts",
    match: ["raw session credential"],
    expectedTier: "review",
    note: closedNote(
      "Sheet, 'Scope Caches to Their Audiences': 'Include only verified dimensions that change the cached value ... Do not use a raw cookie or bearer token as a cache key.'",
      "`unstable_cache(fn, [\"orders\", token], ...)` with `token` read from `cookies().get(\"session\")`. The M9 cross-user-bleed check asks whether the key carries any per-user component, and a raw token is one, so it was satisfied and silent. verified-id-cache-key.ts is the twin (verified user id and a permission version, tag derived from the id).",
      1884,
      "cache/token-as-cache-key.ts",
      "detectCrossUserCacheBleed (src/detectors/app-router.ts) reports an `unstable_cache` key part, or an argument to a same-file `\"use cache\"` function, that IS a raw credential read (a credential-named cookie, or an Authorization/API-key header) or a name bound from one, as `M9 — Cross-user cache bleed` at review tier. A call over the credential (`verifySession(token)`) is a derived dimension and is not reported, and a non-credential cookie such as `locale` stays a legitimate dimension.",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-CACHE-KEY-VERIFIED-ID",
    operatorAuthored: true,
    kind: "negative",
    cls: "unstable_cache keyed on the verified user id and a permission version",
    module: "M9",
    location: "src/owasp-nextjs/cache/verified-id-cache-key.ts",
    note: "Sheet, 'Scope Caches to Their Audiences': the verified-dimension key the sheet asks for. MEASURED 2026-11-10: silent in the mechanical scan and in the M9 pass (M9C-CACHE-BLEED-UNSTABLE-NEG records the same clearance on its own fixture). Tagged M9 and scored by scoreM9Corpus since GitLab #1884, so the raw-credential check has a twin that must stay silent; MEASURED 2026-11-18: silent.",
  },
  {
    id: "P-OWASP-NEXTJS-GSSP-WHOLE-RECORD",
    operatorAuthored: true,
    kind: "positive",
    cls: "getServerSideProps returns a whole ORM record as page props",
    module: "M9",
    location: "src/owasp-nextjs/pages/account-record.tsx",
    match: ["returns a whole database row as page props"],
    expectedTier: "review",
    note: closedNote(
      "Sheet, 'Control Data Crossing into the Browser': 'Treat values returned in the `props` from `getStaticProps`, `getServerSideProps`, and `getInitialProps` as visible to that page's browser', and 'Do not pass ORM records ... merely because they are available.'",
      "`return { props: { user } }` with `user` a whole row, password hash included. The query is tenant-scoped on purpose: unscoped it draws a prisma-tenant-scope finding for a DIFFERENT defect, which would mask this one (MEASURED 2026-11-10). The M9 leak check reads Server Component props, not getServerSideProps returns. account-dto.tsx is the twin (an explicit DTO).",
      1885,
      "pages/account-record.tsx",
      "detectNextReturnLeaks (src/detectors/app-router.ts) reads the `props` returned by an exported `getServerSideProps` or `getStaticProps` and reports a variable bound from a whole-row ORM read (the row-read shapes detectServerClientLeak recognizes, plus a Prisma read narrowed by `select` or `omit` now counts as narrowed) as `M9 — Server→client data leak` at review tier. A `getStaticProps` return of a whole row from a sensitive-named model draws the GitLab #1887 finding instead, so one return is one finding.",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-GSSP-DTO",
    operatorAuthored: true,
    kind: "negative",
    cls: "getServerSideProps returns an explicit DTO",
    module: "M9",
    location: "src/owasp-nextjs/pages/account-dto.tsx",
    note: "Sheet, 'Control Data Crossing into the Browser': 'Construct an explicit DTO containing only fields the browser is authorized to receive.' MEASURED 2026-11-10: silent. It is the shape a rule that reads any row-derived prop would wrongly report once GitLab #1885 landed; tagged M9 and scored by scoreM9Corpus since then. MEASURED 2026-11-18: silent in the M9 pass.",
  },
  {
    id: "P-OWASP-NEXTJS-GSSP-SHARED-CACHE-CONTROL",
    operatorAuthored: true,
    kind: "positive",
    cls: "Personalized getServerSideProps response sent with a shared Cache-Control",
    module: "M9",
    location: "src/owasp-nextjs/pages/billing-shared-cache.tsx",
    match: ["shared `cache-control`"],
    expectedTier: "review",
    note: closedNote(
      "Sheet, 'Scope Caches to Their Audiences': 'Do not add shared `Cache-Control` directives to personalized `getServerSideProps` responses.'",
      "`res.setHeader(\"Cache-Control\", \"public, s-maxage=600\")` inside a getServerSideProps that reads the caller's session. The M9 Cache-Control check (M9C-CACHE-BLEED-CACHECONTROL-POS) reads Route Handler and middleware responses, not this Pages Router spelling. billing-private-cache.tsx is the twin (`private, no-store`). Both fixtures read their invoices through a column-narrowed `select` so the whole-row check (GitLab #1885) has nothing to say about either, and this row scores the header alone.",
      1886,
      "pages/billing-shared-cache.tsx",
      "the Cache-Control branch of detectCrossUserCacheBleed (src/detectors/app-router.ts) now also reads Pages API modules and Pages Router pages that export `getServerSideProps`, and treats `getSession`/`getServerSession`/`getToken`/`getIronSession`/`req.session` as resolving the caller there (AUTH_PATTERN names none of them). The same header regex already read `res.setHeader(\"Cache-Control\", ...)` in either case. It reports a shared directive with no private/no-store/no-cache, as `M9 — Cross-user cache bleed` at review tier. The path scope class M1-PATHSCOPE-APP-CACHE-BLEED-RESPONSE-00 selects the same widened population.",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-GSSP-PRIVATE-CACHE",
    operatorAuthored: true,
    kind: "negative",
    cls: "Personalized getServerSideProps response marked private, no-store",
    module: "M9",
    location: "src/owasp-nextjs/pages/billing-private-cache.tsx",
    note: "Sheet, 'Scope Caches to Their Audiences': the safe form of P-OWASP-NEXTJS-GSSP-SHARED-CACHE-CONTROL. MEASURED 2026-11-10: silent. N-NO-STORE-TWIN records the same clearance for the Express form. Tagged M9 and scored by scoreM9Corpus since GitLab #1886; its `select` narrowing was added then (see the positive's note). MEASURED 2026-11-18: silent in the M9 pass.",
  },
  {
    id: "P-OWASP-NEXTJS-STATIC-PROPS-PRIVATE-DATA",
    operatorAuthored: true,
    kind: "positive",
    cls: "getStaticProps with revalidate publishing every customer's invoices as page props",
    module: "M9",
    location: "src/owasp-nextjs/pages/static-private-data.tsx",
    match: ["publishes whole"],
    expectedTier: "review",
    note: closedNote(
      "Sheet, 'Scope Caches to Their Audiences': 'Use caches that can serve a response before per-request application authorization, such as ISR, `getStaticProps`, or shared CDN caching, only for data the full cache audience may read.'",
      "`db.invoice.findMany({ include: { customer: true } })` returned as props with `revalidate: 60`. static-public-data.tsx is the twin (a published plan list with a narrowed select). The issue left open whether a sound discriminator exists, to be measured before ruling the row by design; the React corpus's PROP-OVERSHARE row stood for four days on 'needs per-app knowledge' and that was half a claim.",
      1887,
      "pages/static-private-data.tsx",
      "a discriminator exists and was measured. detectNextReturnLeaks (src/detectors/app-router.ts) reports a `getStaticProps` return of a whole-row read of a model whose NAME is in a fixed vocabulary (invoice, payment, payout, billing, subscription, order, customer, transaction, credential, secret, apikey, token, patient; singular or plural) as `M9 — Cross-user cache bleed` at review tier. The name is the signal and the evidence says so; a narrowed read of such a model is not judged, and a model outside the vocabulary draws the ordinary whole-row finding (GitLab #1885). MEASURED 2026-11-18 over the 15 mirrored real targets in ~/.cache/harvey-corpus-mirror: zero findings from this check across the 30 `getStaticProps`/`getServerSideProps` modules they hold (all in boxyhq__saas-starter-kit), so the vocabulary draws no false positive there; no pin holds a real positive, so recall on real code is not measured. The other candidate the issue named, a route the middleware matcher gates, needs a cross-file matcher read and was not built.",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-STATIC-PROPS-PUBLIC-DATA",
    operatorAuthored: true,
    kind: "negative",
    cls: "getStaticProps serving a published, narrowed plan list",
    module: "M9",
    location: "src/owasp-nextjs/pages/static-public-data.tsx",
    note: "Sheet, 'Scope Caches to Their Audiences': data the full cache audience may read. MEASURED 2026-11-10: silent. It is the shape a rule that reads any database read in getStaticProps would wrongly report once GitLab #1887 landed; tagged M9 and scored by scoreM9Corpus since then. MEASURED 2026-11-18: silent in the M9 pass (a narrowed read of a model outside the vocabulary).",
  },
  {
    id: "P-OWASP-NEXTJS-ACTION-RETURNS-RECORD",
    operatorAuthored: true,
    kind: "positive",
    cls: "Server Action that returns a whole ORM record to the client",
    module: "M9",
    location: "src/owasp-nextjs/actions/returns-record.ts",
    match: ["returns a whole database row to the client"],
    expectedTier: "review",
    note: closedNote(
      "Sheet, 'Secure Server Actions as endpoints': 'Return only authorized result fields because Server Action return values are serialized to the client.'",
      "`return account` with `account` a whole row, password hash included, from an authenticated action. The M9 leak check reads Server Component props, not Server Action returns. returns-dto.ts is the twin (an explicit DTO).",
      1888,
      "actions/returns-record.ts",
      "detectNextReturnLeaks (src/detectors/app-router.ts) reads the returns of every Server Action (collectServerActions) and reports a returned variable bound from a whole-row ORM read, bare, spread, or carried as a property (the shapes the Remix loader check reads, `returnedRawRow` in src/detectors/boundary-leak.ts), as `M9 — Server→client data leak` at review tier. It runs outside the data-layer gate that turns the Component-prop leak check into a not-assessed row on a Prisma/Drizzle target, because it reads exactly those row shapes.",
    ),
  },
  {
    id: "N-OWASP-NEXTJS-ACTION-RETURNS-DTO",
    operatorAuthored: true,
    kind: "negative",
    cls: "Server Action that returns an explicit DTO",
    module: "M9",
    location: "src/owasp-nextjs/actions/returns-dto.ts",
    note: "Sheet, 'Secure Server Actions as endpoints': the safe form of P-OWASP-NEXTJS-ACTION-RETURNS-RECORD. MEASURED 2026-11-10: silent. It is the shape a rule that reads any row-derived return would wrongly report once GitLab #1888 landed; tagged M9 and scored by scoreM9Corpus since then. MEASURED 2026-11-18: silent in the M9 pass.",
  },
  {
    id: "P-OWASP-NEXTJS-NEXT-DEV-PRODUCTION",
    operatorAuthored: true,
    kind: "positive",
    cls: "Process manager config that runs the Next.js development server as the production service",
    location: "src/owasp-nextjs/deploy-dev-server/ecosystem.config.js",
    match: ["harvey-next-dev-pm2-production"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not expose `next dev` ... as the production service.' A PM2 ecosystem.config.js whose app runs `next dev`. MEASURED 2026-11-10 before the rules existed (quick-scan over targets/calibration, semgrep 1.173.0, no SEM-00 row): nothing located at the fixture. CLOSED by GitLab #1889: harvey-next-dev-pm2-production (headers.yml) reports an object that names Next as `script` with `dev` as its `args` (string or array), `npx next dev`, or a `script` that already reads `next dev`, located at the script value, at review tier because a process file can be development-only without being named so. Its sibling harvey-next-dev-production-command (a regex rule) reads the text spellings of the same defect: a Dockerfile CMD or ENTRYPOINT, a Procfile line, the package.json start, start:prod, start:production, prod, production and serve scripts, and a compose command or entrypoint. Both are covered by src/scan/next-dev-production-rules.test.ts, which runs the real rules over each spelling and its `next start` twin. The calibration target plants the PM2, Procfile and compose spellings (rows below); the Dockerfile and package.json spellings are covered by that test only, on purpose. MEASURED 2026-11-21 (quick-scan over targets/calibration/src/owasp-nextjs, semgrep 1.173.0): a Dockerfile planted here is reported by the rule at review tier, but it also draws RUNTIME-NODE-CVE at High/Confirmed on its pinned node:24.22.1-slim base and two unrelated High/Review registry-rule rows (one per Dockerfile), so planting one would move the committed dry-run's free count for reasons that are not this rule's. Files named for development (Dockerfile.dev, *.dev.yml, compose override files) are skipped by design, and a command that reaches `next dev` through an npm script or a shell script is not seen. deploy-prod-server/ecosystem.config.js is the twin (`next start`).",
  },
  {
    id: "N-OWASP-NEXTJS-NEXT-START-PRODUCTION",
    operatorAuthored: true,
    kind: "negative",
    cls: "Process manager config that runs the Next.js production server",
    location: "src/owasp-nextjs/deploy-prod-server/ecosystem.config.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': the optimized production server the sheet asks for (`next start`). MEASURED 2026-11-10: silent; still silent with harvey-next-dev-pm2-production in place (GitLab #1889).",
  },

  {
    id: "P-OWASP-NEXTJS-NEXT-DEV-PROCFILE",
    operatorAuthored: true,
    kind: "positive",
    cls: "Procfile process that runs the Next.js development server as the production service",
    location: "src/owasp-nextjs/deploy-dev-procfile/Procfile",
    match: ["harvey-next-dev-production-command"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not expose `next dev` ... as the production service.' A Procfile `web:` line that runs `npx next dev`. MEASURED 2026-11-21 (quick-scan over targets/calibration/src/owasp-nextjs, semgrep 1.173.0) with origin/main's headers.yml: nothing located at the fixture. harvey-next-dev-production-command (headers.yml, a regex rule) now reports it at the line, at review tier. The twin is silent.",
  },
  {
    id: "N-OWASP-NEXTJS-NEXT-START-PROCFILE",
    operatorAuthored: true,
    kind: "negative",
    cls: "Procfile process that runs the Next.js production server",
    location: "src/owasp-nextjs/deploy-prod-procfile/Procfile",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not expose `next dev` ... as the production service.' The benign twin of P-OWASP-NEXTJS-NEXT-DEV-PROCFILE: `npx next start`. MEASURED 2026-11-21 (quick-scan, semgrep 1.173.0): silent with harvey-next-dev-production-command in place (GitLab #1889).",
  },
  {
    id: "P-OWASP-NEXTJS-NEXT-DEV-COMPOSE",
    operatorAuthored: true,
    kind: "positive",
    cls: "Compose service whose command runs the Next.js development server as the production service",
    location: "src/owasp-nextjs/deploy-dev-compose/docker-compose.yml",
    match: ["harvey-next-dev-production-command"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not expose `next dev` ... as the production service.' A compose service with `command: npx next dev`. A compose file in this target adds the repo-wide INFRA-SCOPE-00 disclosure row (`Infrastructure code found and NOT assessed`, Info/N/A, naming this file as its example) to the dry-run family; that row is accepted deliberately for this fixture (GitLab #1889), the way GitLab #1889 asked. MEASURED 2026-11-21 (quick-scan over targets/calibration/src/owasp-nextjs, semgrep 1.173.0) with origin/main's headers.yml: nothing located at the fixture. harvey-next-dev-production-command (headers.yml, a regex rule) now reports it at the line, at review tier. The twin is silent.",
  },
  {
    id: "N-OWASP-NEXTJS-NEXT-START-COMPOSE",
    operatorAuthored: true,
    kind: "negative",
    cls: "Compose service whose command runs the Next.js production server",
    location: "src/owasp-nextjs/deploy-dev-compose/docker-compose-start.yml",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not expose `next dev` ... as the production service.' The benign twin of P-OWASP-NEXTJS-NEXT-DEV-COMPOSE: `command: npx next start`. MEASURED 2026-11-21 (quick-scan, semgrep 1.173.0): silent with harvey-next-dev-production-command in place (GitLab #1889).",
  },
  {
    id: "N-OWASP-NEXTJS-NEXT-START-PM2-TWIN",
    operatorAuthored: true,
    kind: "negative",
    cls: "Process manager config that runs the Next.js production server (same directory as the positive)",
    location: "src/owasp-nextjs/deploy-dev-server/ecosystem.config-start.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': 'Do not expose `next dev` ... as the production service.' A second benign twin of P-OWASP-NEXTJS-NEXT-DEV-PRODUCTION, named so the corpus pairing reads it as the positive's own sibling (`ecosystem.config-start.js` beside `ecosystem.config.js`). MEASURED 2026-11-21 (quick-scan, semgrep 1.173.0): silent with harvey-next-dev-production-command in place (GitLab #1889).",
  },

  // ---------------------------------------------------------------------------------------------
  // CAUGHT BY A RULE ADDED FOR THE #1893 RULING — an origin allow-list assembled from the environment.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV",
    operatorAuthored: true,
    kind: "positive",
    cls: "serverActions.allowedOrigins assembled straight from an environment variable with no validation",
    location: "src/owasp-nextjs/config/allowed-origins-env.config.js",
    match: ["harvey-serveractions-origin-env"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': 'Validate hosts and origins against an allowlist at startup and fail closed when a required value is missing or invalid.' `allowedOrigins: process.env.SERVER_ACTION_ORIGINS.split(\",\")` throws a TypeError at build when the variable is unset instead of failing closed on purpose, and silently becomes the wildcard when it is set to `*`. MEASURED 2026-11-10 before the rule existed (quick-scan over targets/calibration, semgrep 1.173.0, no SEM-00 row): nothing located at the fixture; it was recorded by-design pending a ruling. OPERATOR RULING 2026-11-10 (GitLab #1893): report it at review tier, reason 'allow-list members come from the environment and are not validated'. harvey-serveractions-origin-env (headers.yml) now reports it, located at the environment read. The rule is syntactic and scoped to serverActions: it reports a process.env read (also with `!` or a `??`/`||` fallback) used directly as the allowedOrigins value, split, split and mapped with a trim-only or identity callback, split and filtered with Boolean, spread into an array, or held in an array. SILENT BY DESIGN, because the value may be validated: a map callback that is a named function or does more than trim, a wrapper call around the read, and a value assigned to a variable first. Those are the twins' shapes and also the rule's recorded limits: a list validated in a way the rule cannot see is still reported when it matches the reported shapes, and a validating callback is never inspected. The first version of the rule reported ANY map callback, which was a false positive on the validated twins (found by the MR !235 verifier, MEASURED with semgrep 1.173.0 on `.map(assertOrigin)` and an inline throwing callback); the map arm now keeps only trim-only or identity callbacks.",
  },
  {
    id: "N-OWASP-NEXTJS-ALLOWED-ORIGINS-VALIDATED",
    operatorAuthored: true,
    kind: "negative",
    cls: "serverActions.allowedOrigins built from an environment variable through a validating function",
    location: "src/owasp-nextjs/config/allowed-origins-env.config-validated.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': the benign twin of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV. The variable is read but every member is checked against a pattern and the build fails on purpose when it is missing or malformed, so the list is validated before it reaches the config (the #1893 ruling's 'a benign twin with a validated list stays silent'). MEASURED 2026-11-10: harvey-serveractions-origin-env is silent because the value is a call to parseOrigins, not a bare environment read.",
  },
  {
    id: "N-OWASP-NEXTJS-ALLOWED-ORIGINS-LITERAL",
    operatorAuthored: true,
    kind: "negative",
    cls: "serverActions.allowedOrigins as a reviewed literal list",
    location: "src/owasp-nextjs/config/allowed-origins-env.config-literal.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': a literal, reviewed allow-list that nothing from the environment can widen (the executor's own design, not a ruling sentence: the ruling names only a validated twin; a literal list is the other obvious benign shape). MEASURED 2026-11-10: harvey-serveractions-origin-env is silent.",
  },
  {
    id: "P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-NONNULL",
    operatorAuthored: true,
    kind: "positive",
    cls: "serverActions.allowedOrigins from a non-null-asserted environment read split with no validation (next.config.ts spelling)",
    location: "src/owasp-nextjs/config/allowed-origins-nonnull.config.ts",
    match: ["harvey-serveractions-origin-env"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code' (validate origins against an allowlist). A planted variant of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV added in the fix round of MR !235 (GitLab #1893) after the verifier measured this shape silent: `process.env.SERVER_ACTION_ORIGINS!.split(\",\")` in a TypeScript config. Same rule, same ruling: report at review tier, reason 'allow-list members come from the environment and are not validated'. MEASURED 2026-11-10: harvey-serveractions-origin-env reports it (semgrep 1.173.0).",
  },
  {
    id: "P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-OPTIONAL-MAP",
    operatorAuthored: true,
    kind: "positive",
    cls: "serverActions.allowedOrigins from an optional-chain environment split mapped with trim only",
    location: "src/owasp-nextjs/config/allowed-origins-optional-map.config.js",
    match: ["harvey-serveractions-origin-env"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code' (validate origins against an allowlist). A planted variant of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV added in the fix round of MR !235 (GitLab #1893) after the verifier measured this shape silent: `process.env.SERVER_ACTION_ORIGINS?.split(\",\").map((origin) => origin.trim())`. Same rule, same ruling: report at review tier, reason 'allow-list members come from the environment and are not validated'. MEASURED 2026-11-10: harvey-serveractions-origin-env reports it (semgrep 1.173.0).",
  },
  {
    id: "P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-FILTER",
    operatorAuthored: true,
    kind: "positive",
    cls: "serverActions.allowedOrigins from an environment split filtered with Boolean only",
    location: "src/owasp-nextjs/config/allowed-origins-filter.config.js",
    match: ["harvey-serveractions-origin-env"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code' (validate origins against an allowlist). A planted variant of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV added in the fix round of MR !235 (GitLab #1893) after the verifier measured this shape silent: `process.env.SERVER_ACTION_ORIGINS.split(\",\").filter(Boolean)`. Same rule, same ruling: report at review tier, reason 'allow-list members come from the environment and are not validated'. MEASURED 2026-11-10: harvey-serveractions-origin-env reports it (semgrep 1.173.0).",
  },
  {
    id: "P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-DEFAULT",
    operatorAuthored: true,
    kind: "positive",
    cls: "serverActions.allowedOrigins from an environment read with an empty-string fallback, split",
    location: "src/owasp-nextjs/config/allowed-origins-default.config.js",
    match: ["harvey-serveractions-origin-env"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code' (validate origins against an allowlist). A planted variant of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV added in the fix round of MR !235 (GitLab #1893) after the verifier measured this shape silent: `(process.env.SERVER_ACTION_ORIGINS ?? \"\").split(\",\")`. Same rule, same ruling: report at review tier, reason 'allow-list members come from the environment and are not validated'. MEASURED 2026-11-10: harvey-serveractions-origin-env reports it (semgrep 1.173.0).",
  },
  {
    id: "P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-SPREAD",
    operatorAuthored: true,
    kind: "positive",
    cls: "serverActions.allowedOrigins spreading a raw environment split beside a literal member",
    location: "src/owasp-nextjs/config/allowed-origins-spread.config.js",
    match: ["harvey-serveractions-origin-env"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, 'Treat Next.js Configuration as Security Code' (validate origins against an allowlist). A planted variant of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV added in the fix round of MR !235 (GitLab #1893) after the verifier measured this shape silent: `[\"app.example.com\", ...process.env.SERVER_ACTION_ORIGINS.split(\",\")]`. Same rule, same ruling: report at review tier, reason 'allow-list members come from the environment and are not validated'. MEASURED 2026-11-10: harvey-serveractions-origin-env reports it (semgrep 1.173.0).",
  },
  {
    id: "N-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-MAP-VALIDATED",
    operatorAuthored: true,
    kind: "negative",
    cls: "serverActions.allowedOrigins from an environment split mapped through a named validating function",
    location: "src/owasp-nextjs/config/allowed-origins-env.config-map-validated.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': a benign twin of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV, `.split(\",\").map(assertOrigin)` where assertOrigin throws on a malformed origin. The #1893 ruling says a validated list stays silent. The first version of harvey-serveractions-origin-env REPORTED this shape (any map callback matched; MEASURED by the MR !235 verifier, semgrep 1.173.0); the map arm now keeps only trim-only or identity callbacks, and this row is the regression guard. MEASURED 2026-11-10: silent.",
  },
  {
    id: "N-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-MAP-INLINE-VALIDATED",
    operatorAuthored: true,
    kind: "negative",
    cls: "serverActions.allowedOrigins from an environment split mapped through an inline validating callback",
    location: "src/owasp-nextjs/config/allowed-origins-env.config-map-inline-validated.js",
    note: "Sheet, 'Treat Next.js Configuration as Security Code': a benign twin of P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV, `.split(\",\").map((origin) => { ...throw... })`. The #1893 ruling says a validated list stays silent. The first version of harvey-serveractions-origin-env REPORTED this shape (any map callback matched; MEASURED by the MR !235 verifier, semgrep 1.173.0); the map arm now keeps only trim-only or identity callbacks, and this row is the regression guard. MEASURED 2026-11-10: silent.",
  },
];
