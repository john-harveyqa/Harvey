// OWASP React Security Cheat Sheet as an INDEPENDENT coverage corpus (GitLab #1192's GitHub-era number;
// reconciled against the merged sheet in GitLab #707). Third of three; the rationale for scoring
// against a checklist we did not author is in owasp-multitenant.entries.ts and is not repeated here.
//
// PINNED SOURCE: cheatsheets_draft/React_Security_Cheat_Sheet.md at commit
// 0c4931d2d305a6eeb872c063ebddd55a02f8975b — the merge commit of OWASP/CheatSheetSeries PR #2196,
// merged into master 2026-10-01T01:13:24Z. The file at that commit is byte-identical to the PR's
// final head (ba4811b978d2c1fa01ac031b9b5065495b9582e9), MEASURED 2026-10-22 with `cmp`, and it is
// still under cheatsheets_draft/ (the cheatsheets/ path returns 404 on master). Reproduce with:
//   curl -sf https://raw.githubusercontent.com/OWASP/CheatSheetSeries/0c4931d2d305a6eeb872c063ebddd55a02f8975b/cheatsheets_draft/React_Security_Cheat_Sheet.md
// The commit is on master itself, so the pin does not depend on a fork. master has since appended a
// six-line References list to the same file; that postdates the pin and changes no recommendation.
// Do NOT re-point this at the branch; re-pin deliberately.
//
// THE PREVIOUS PIN, kept so the diff is reproducible: 4332c39c799d5d0ac835082ebf88c4a0a2e31cb3, the
// head of PR #2196 as it stood on 2026-07-27 (350 lines). It resolves against OWASP/CheatSheetSeries
// itself because GitHub keeps a PR's head commit reachable from the base repository. Every entry
// below was written against that revision; the merged sheet is 166 lines.
//
// WHAT MOVED between the two revisions (MEASURED 2026-10-22, `diff` of the two files and a
// heading-by-heading read of both):
//   CUT: "Sanitize User Input Used in HTTP Response Headers"; "Do Not Rely on Middleware as the Sole
//     Authorization Boundary"; the "Dependency and Supply Chain Security" section as a section (its
//     topic survives only as links, see RE-HOMED); the confirmation prompt before an external URL;
//     the Backend-for-Frontend paragraph; the Shadow DOM caveat; the advice to hold sensitive
//     values in state only briefly (its Fiber-tree rationale survives reworded, see REWORDED); every
//     code block except the ones kept in the URL, spread and boundary subsections.
//   RE-HOMED: supply chain. The merged sheet has no supply-chain prose; the topic is now three
//     bullets under "Related Cheat Sheets" (NPM Security, Vulnerable Dependency Management and
//     Node.js Security), so nothing in the sheet itself asks for a dependency check any more.
//   REWORDED, not cut: "Store Authentication Tokens in HttpOnly Cookies" no longer names
//     localStorage or sessionStorage or shows a storage example; it says a server-side layer must
//     set the HttpOnly session cookie (a React client does not) and defers token storage to OWASP's Session Management and CSRF sheets. The
//     Fiber-tree idea (session-recording tools and extensions read React's internals) is now the
//     intro of "Sensitive Data Exposure": component internals reachable through DOM node properties,
//     so omitting a value from rendered HTML does not make it private from scripts in the page.
//   MERGED: "Do Not Rely on UI-Only Route Protection" and "Do Not Enforce Authorization Through UI
//     Role Checks" are now ONE paragraph in "Authentication and Authorization".
//   MOVED OUT: the server-only package and the NEXT_PUBLIC_ prefix now point at OWASP's Next.js
//     Security Cheat Sheet, which exists upstream (cheatsheets/Nextjs_Security_Cheat_Sheet.md on
//     master, HTTP 200) and has taken the middleware item ("Do not rely on Proxy or middleware alone").
//   RENAMED: Spread Operator -> Spread Syntax; httpOnly -> HttpOnly; SSR Security -> Server-Side
//     Rendering Security; Server Actions -> Server Functions. Older row notes quote the heading as it
//     stood when they were written; this list is the map from that wording to the merged one.
//   REVERSED: the sanitizer subsection said DOMPurify does not run in Node and to use sanitize-html;
//     the merged text says to use DOMPurify with a supported DOM implementation such as jsdom.
//   NEW OR SUBSTANTIVELY EXTENDED: DOMPurify's SANITIZE_NAMED_PROPS option for DOM Clobbering; React
//     19's URL sanitizer and an origin allow-list for props that load or submit to a resource
//     (script src, iframe src, object data, form action); explicit destructuring as the first-choice
//     prop-spread remedy and a warning against `type` in input allow-lists; router location state
//     as a place a secret persists; Vite envPrefix and define; "validating a path segment alone does
//     not prevent SSRF"; and JSON State Serialization, which was a dangling cross-reference in the
//     pinned file and is a real recommendation now (serialize-javascript with HTML escaping).
//
// WHAT HAPPENED TO THE ENTRIES BUILT ON THAT CONTENT. Each is keep-with-reason, never silent; the
// reason is in the entry's `note`:
//   The three subsections the merge cut (response headers, middleware, supply chain) have no row in
//   THIS file. Their rows live in b12 (CRLF header injection), b15 (middleware) and b2/b10 (deps),
//   and their notes do not cite the React sheet (`git grep` over src/scan/calibration, 2026-10-22), so
//   they stand on their own: the defect is real whether or not OWASP keeps the paragraph describing it.
//   P-OWASP-REACT-SSR-SANITIZER: KEPT. The reversal changes the remedy, not the defect. A bare
//     DOMPurify call in a server-rendered module with no DOM behind it is still the defect; the
//     jsdom recipe the merged sheet now recommends was already a silent boundary of the detector
//     and is pinned by N-OWASP-REACT-SSR-DOMPURIFY-JSDOM.
//   P-OWASP-REACT-RSC-SSRF and its validated twin: KEPT. The merged sheet dropped the regex-on-the-id
//     example the twin was modelled on and warns that path validation alone is not enough when the
//     destination varies. A fixed host with a validated path stays sound; the varying-host shape is
//     P-OWASP-REACT-RSC-SSRF-VARYING-HOST.
//   N-OWASP-REACT-PROP-ALLOWLIST: KEPT. Its allow-list names `type`, which the merged sheet now
//     calls out for native inputs; the spread lands on a custom component, so the row stands, and the
//     native-input form is P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE.
//   P-OWASP-REACT-PROP-OVERSHARE, -SPREAD and the boundary rows: KEPT, wording only. The merged sheet
//     keeps the subsection and moves the Fiber-tree sentence into the section intro, reworded (see
//     REWORDED), so the notes no longer lean on the old sentence.
//
// THE ALARM ON THIS RECONCILIATION FIRED LATE, AND WHY. The reconciliation was guarded by a recorded
// reason asserting PR #2196 was still open, with a falsifier that read the PR through `gh api`. That
// call has answered HTTP 403 since the GitHub account was suspended, so after the merge it exited
// 127 (UNVERIFIABLE) instead of 0 (STALE) on every run (GitLab #1421). It was ported to an
// unauthenticated read of the same public API and exited 0, so the reason was retired. This
// reconciliation is that work. The falsifier's one lasting design point: a failed lookup must exit
// 127, not a bare non-zero, or a dead lookup reads as the blocker still holding.
//
// HOW THE BUCKETS WERE ASSIGNED — MEASURED, NOT INSPECTED (first pass 2026-07-27, second pass
// 2026-10-22, both with a live Semgrep run over targets/calibration): every fixture was planted
// first and the scanner run second.
//
// TWO MEASUREMENT TRAPS THIS CORPUS FELL INTO, recorded because each silently manufactures a result.
// First, the scan reads a GIT-TRACKED SCRATCH COPY of the target, not the working tree. An unstaged
// fixture is therefore invisible to the scanner and reports ZERO findings — indistinguishable, in the
// output, from a fixture that was scanned and missed. The first run here recorded six gaps that way.
// That is why scope-control-innerhtml.tsx exists and is scored as a POSITIVE below: it plants a class
// Harvey is already known to catch, in this same directory, so a run in which the gaps are real is
// distinguishable from a run in which the directory was never read. `git add` the fixtures before
// believing a zero.
// Second, a scan run on a loaded host can lose its whole Semgrep layer (the SEM-00 row, GitLab
// #1394) and still exit 0: the second pass here first returned 394 findings and not one
// Semgrep rule on any fixture, and the same fixtures returned 879 once Semgrep ran. Every zero on a
// fixture reached by a Semgrep rule is unproven until SEM-00 is absent from the run.
//
// ALREADY COVERED — accounted for, deliberately NOT re-planted (duplicating them would inflate an
// apparent coverage number without testing anything). Cross-referenced rather than copied:
//   "Avoid Unsafe HTML Injection with dangerouslySetInnerHTML" -> b4-xss (P-XSS-STORED-DSIH,
//     P-DSIH-PROP, and P-XSS-LOCAL-SANITIZE for the no-op-sanitizer bypass). The merged sheet's own
//     example, with SANITIZE_NAMED_PROPS, is N-OWASP-REACT-DSIH-NAMED-PROPS below.
//   "Validate URLs Before Rendering" (the javascript: scheme JSX escaping does not cover)
//     -> b4-xss (P-XSS-HREF-JS, P-XSS-SETATTR, P-XSS-DANGEROUS-URL). React 19 now neutralizes
//     `javascript:` in several URL props; the defect stays real on earlier majors, so the rows stay.
//     The merged sheet's own safe example is N-OWASP-REACT-URL-SAFE-HREF below.
//   "Avoid Direct DOM Manipulation" (.innerHTML/.insertAdjacentHTML on a ref) -> b4-xss
//     (P-DOM-XSS-INNERHTML) — and re-proved in this directory by the scope control below.
//   "Avoid Dynamic Code Execution" (eval/new Function) -> b3-injection.
//   "Store Authentication Tokens in HttpOnly Cookies" -> b12 (P-TOKEN-IN-WEBSTORAGE).
//   "Do Not Expose Secrets Through Environment Variables" (VITE_ prefix) -> base
//     (P-NEXTPUBLIC-SECRET) + b13-supa (P-VITE-SERVICE-ROLE-CLIENT, with N-VITE-ANON-CLIENT proving
//     an intentionally-public key is not flagged). The envPrefix/define facet is its own row below.
//   The Authentication and Authorization paragraph (client route guards, hidden buttons and role
//     checks are not authorization) -> b15 (P-CLIENT-RENDER-AUTHZ) + b14 (P-CLIENT-AUTHZ-STORAGE).
//   "Authorize Inside Server Functions" -> b7 (P-SERVER-ACTION-NOAUTH) + m9-checks (Server Action
//     missing authorization) + m9-authz (the client-supplied owner id / IDOR half).
//   "Other Considerations": the Content Security Policy item -> b5-headers (P-NO-CSP,
//     P-CSP-UNSAFE-INLINE, with N-CSP-PRESENT as the negative).
// NINE of the merged sheet's sixteen items land here. The three the merge cut keep their rows in
// b12, b15 and b2/b10 as described above.
//
// WHAT THE SIX GAPS BECAME (2026-07-27, GitLab #1237-#1240 in their GitHub-era numbering; then #1252
// on 2026-07-31). All six have a detector and are scored as ordinary positives. The sixth is the one
// worth reading twice: PROP-OVERSHARE was RECORDED rather than filed, with the reason that scoring it
// "needs per-app knowledge of which fields are sensitive". That reason survived four days and one whole
// sweep unchallenged, and it was half a claim wearing a whole one — the naming half is a heuristic
// (hence review tier), but the "was the whole object passed" half is pure syntax, and pairing them is
// what makes the rule shippable. The other five are worth reading as a group, because only ONE was the
// thing the corpus appeared to say it was:
//   SSR-SANITIZER  — a genuine new class. Silent BECAUSE of a correct suppression: every
//                    dangerouslySetInnerHTML rule excludes an import-bound sanitize() wrap, so
//                    DOMPurify in a Server Component read as protection. New AST pass (#1239).
//   RSC-SSRF       — a FACET of a covered class. The fix belonged in the shared request-source
//                    block, not in the SSRF rule: all 21 server-side taint rules were blind to the
//                    Server Component's `{ params }` props, not just this one (#1240).
//   URL-SECRET     — the SAME facet shape again. harvey-secret-in-url-param already scored the
//                    class and was anchored on outbound HTTP; #1237 added the navigation sinks.
//   RSC-BOUNDARY   — the issue's premise was FALSE. detectServerClientLeak has scored this class
//                    since #848; what was missing is that it recognised a raw row only through a
//                    Supabase/Drizzle `.from().select()` chain (#1238). Now scored under M9.
//   PROP-SPREAD    — a genuine new rule (harvey-jsx-prop-spread-injection, #1237).
// Three of five were FACETS of things Harvey already did, and no capability claim we could have
// written would have exposed them — "we detect SSRF" was true and missed the RSC page. That is the
// argument for a third-party answer key stated as a result rather than as a hope.
//
// THE SECOND PASS (2026-10-22) FOUND THE SAME SHAPE AGAIN, which is why it is recorded here. Seven
// candidate plants were made for what the merged sheet added. ONE was already caught — the varying-
// host SSRF, because the validator-guard sanitizer clears a checked id and not the unchecked host —
// and it is an ordinary positive. The other six were planted as gaps, each tracked in the issue its
// note names; four have since been closed (#1513, #1514, #1515, #1517) and #1516 stays open. Four were
// FACETS of items the sheet already had and Harvey already scored: the origin allow-list for
// resource-loading props (GitLab #1514), router location state (#1515), Vite's envPrefix and define
// (#1516), and `type` in an input allow-list (#1517, closed first: the operator ruled it reported
// at review tier, so P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE is now an ordinary positive). Two are
// one whole class, JSON State Serialization, in two spellings (#1513). Five more plants are the
// merged sheet's own safe forms, scored as negatives; each is silent at high tier.
//
// ONE FALSE POSITIVE THE SECOND PASS FOUND AND DID NOT COMMIT A ROW FOR. The merged sheet's
// recommended jsdom recipe, written with the instance named `purify` instead of `DOMPurify`, draws a
// high-tier harvey-dangerously-set-inner-html finding (and the review-tier -prop rule beside it)
// because the sanitizer exclusions match the literal identifier `DOMPurify` and an import-bound
// `sanitize`, not an instance made by createDOMPurify. MEASURED 2026-10-22 against a locally defined
// pass-through `fakePurify.sanitize` at the same position, which must keep firing: both spellings
// drew the identical pair, so the rule does not distinguish the recipe from the fake. The committed row
// uses the documented spelling, which is silent, and the alias form is tracked in GitLab #1518; a
// negative row for it would fail the free-count gate until that rule is fixed.
//
// THE ARITHMETIC, so nothing hides in it. The merged sheet has 16 actionable items (14 `###`
// subsections, the Authentication and Authorization paragraph, and the Content Security Policy
// paragraph). 9 are covered above, 6 were the earlier gaps — all six now closed — and 1, JSON State
// Serialization, was a new gap, now closed by GitLab #1513: 9 + 6 + 1 = 16, and every item is in exactly one bucket. The four
// facet rows are extra rows inside items already counted, not further items.
//
// JSON STATE SERIALIZATION IS THE __NEXT_DATA__ / INITIAL-STATE ITEM. #1192 flagged it as overlapping
// our own Next.js sheet proposal (OWASP/CheatSheetSeries#2308 item 4), to be scored once and
// cross-referenced. It is now the React sheet's own subsection, so its rows live HERE, once. The
// upstream Next.js sheet has since merged without that item (no __NEXT_DATA__ or JSON.stringify
// text in it, MEASURED 2026-10-22), and #2308 returns 404 from the issues API of that repository,
// so the proposal reference could not be resolved. Any future Next.js corpus must point at
// P-OWASP-REACT-JSON-STATE-JSX and P-OWASP-REACT-JSON-STATE-TEMPLATE rather than plant a second copy.
//
// OUT-OF-UNIVERSE (recorded, not dropped — no static source signal, or not a distinct defect):
//   "Do not treat component state or props as a confidentiality boundary within the page" — a factual
//     caveat; the subsection that turns it into advice is P-OWASP-REACT-PROP-OVERSHARE.
//   "Avoid blocklists" — guidance on how to write the allow-list in the prop-spread item, not an
//     independently detectable shape.
//   DOM Clobbering and SANITIZE_NAMED_PROPS — a hardening option on a sanitizer that is already
//     called. MEASURED 2026-10-22: the sheet's own example draws only the review-tier -prop row whose
//     emitted text discloses that it does not see the sanitizer (N-OWASP-REACT-DSIH-NAMED-PROPS), and
//     the same component with the default configuration drew the identical row, so the scanner reads
//     the sanitizer call and never its options. GitLab #1518 (2026-10-30) cleared that -prop row for a
//     const holding a sanitizer's result, so both forms are now silent; the options are still unread.
//   The unsafe `<a href={untrustedUrl}>` twin in the merged sheet's example — MEASURED silent; the URL
//     arrives as a prop and nothing at the call site says it is untrusted.
//   React 19's sanitizeURL behaviour and the data-access-layer / taint-API paragraph — factual
//     description and architecture guidance, the remedy for the boundary item.
//   No longer in the sheet, so no longer a recorded boundary: the confirmation prompt, the
//     Backend-for-Frontend pattern, the value-lifetime advice and the Shadow DOM caveat. The
//     server-only package moved to the Next.js sheet.

import type { CorpusEntry } from "./types.js";

export const owaspReactEntries: CorpusEntry[] = [
  // ---------------------------------------------------------------------------------------------
  // SCOPE CONTROL — the row that makes the six gaps below falsifiable.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-REACT-SCOPE-CONTROL",
    kind: "positive",
    cls: "Known-caught DOM XSS planted in the React corpus directory, to prove the directory is scanned",
    location: "src/owasp-react/scope-control-innerhtml.tsx",
    match: ["dom-innerhtml"],
    expectedTier: "high",
    note: "NOT a sheet recommendation — it is this corpus's own instrument check, and it exists because the first measurement run here produced zero findings for a directory the scanner had never read (unstaged fixtures are absent from the git-tracked scratch copy the scan actually walks). Duplicates P-DOM-XSS-INNERHTML's shape (router.query.q into ref.current.innerHTML) inside src/owasp-react/ so that 'six gaps' and 'the directory was skipped' cannot produce the same output. MEASURED 2026-07-27: harvey-dom-innerhtml fires here at high tier. If this row ever goes quiet, every gap row below is unproven and must be re-measured before it is believed.",
  },

  // ---------------------------------------------------------------------------------------------
  // MEASURED GAPS — planted, scanned, nothing fired. Each names its tracking issue.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-REACT-PROP-SPREAD",
    kind: "positive",
    cls: "Untrusted object spread into a component, letting the caller inject arbitrary props",
    location: "src/owasp-react/prop-spread-injection.tsx",
    match: ["jsx-prop-spread"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "Sheet, XSS Prevention: 'Avoid Prop Injection via the Spread Operator'. `<Field {...userInput} />` where userInput is parsed from a query parameter lets the attacker supply dangerouslySetInnerHTML itself — an XSS sink reached without the source ever naming one, which is why every dangerouslySetInnerHTML rule stayed dark on it. CLOSED by #1237 (harvey-jsx-prop-spread-injection, xss.yml); MEASURED 2026-07-27, caught at review tier. Review and not free-count on purpose: the rule is only shippable because of its sanitizer, and a heuristic sanitizer is not a ~100%-precision boundary. The match keyword is the RULE id fragment, not the file's — `prop-spread-injection` appears in the fixture's own path and would self-match. N-OWASP-REACT-PROP-ALLOWLIST in the same file is the negative and stays silent.",
  },
  {
    id: "P-OWASP-REACT-RSC-BOUNDARY",
    kind: "positive",
    cls: "Server Component passes a whole database row as a prop to a Client Component",
    module: "M9",
    location: "src/owasp-react/rsc-boundary-full-object.tsx",
    match: ["Server→client data leak"],
    expectedTier: "review",
    note: "Sheet, SSR Security: 'Shape Data Explicitly at the Server/Client Boundary' — the sheet calls this the most critical architectural concern in SSR. CORRECTION TO THE RECORD (#1238, 2026-07-27): #1238 was filed saying 'nothing scores the server-to-client component boundary'. That was FALSE — detectServerClientLeak has scored exactly this class since #848 (M9C-LEAK-POS, live in validate-source-recall). What was real is narrower and was still worth closing: the check recognised a raw row ONLY through a Supabase/Drizzle `.from().select()` chain, so the repo/DAO and Prisma model reads every non-Supabase app uses were invisible, and the fixture ALSO had no Client Component to import (the boundary was not expressible). #1238 widened the row-read shape and planted client-profile.tsx. MEASURED 2026-07-27: caught at review tier. Scored under M9, where the detector lives — calibration.test.ts's '#1238 OWASP React RSC boundary' block, since runMechanicalScan is not that detector's pipeline.",
  },
  {
    id: "P-OWASP-REACT-SSR-SANITIZER", producerIds: ["mechanical:structural-ast:ssr-sanitizer"],
    kind: "positive",
    cls: "Browser-only sanitizer (DOMPurify) called in a server-rendered component",
    location: "src/owasp-react/ssr-browser-sanitizer.tsx",
    match: ["browser-only sanitizer"],
    expectedTier: "high",
    expectedSeverity: "High",
    note: "Sheet, SSR Security: 'Use a Server-Compatible Sanitization Library for SSR HTML' — DOMPurify needs a browser DOM and cannot sanitize in Node. KEPT AFTER THE MERGE (GitLab #707, 2026-10-22): that sentence and the 'use sanitize-html instead' remedy are the pinned revision's wording; the merged sheet says to use DOMPurify on the server with a supported DOM implementation such as jsdom. The defect this row scores is unchanged — a bare DOMPurify call in a server-rendered module with no DOM behind it either throws or hands the input back — and only its remedy moved. The detector already treated the jsdom recipe as a silent boundary (the SERVER_DOM_PACKAGE clear in src/scan/ssr-sanitizer.ts), which N-OWASP-REACT-SSR-DOMPURIFY-JSDOM now pins as the merged sheet's own form; the sanitize-html twin in this fixture stays silent too, though the merged sheet no longer names that library. CLOSED by #1239 (src/scan/ssr-sanitizer.ts); MEASURED 2026-07-27, caught at high tier. The gap's cause is recorded because it recurs: every dangerouslySetInnerHTML rule EXCLUDES an import-bound sanitize() wrap (N-XSS-IMPORT-SANITIZE pins that exclusion deliberately), so a DOMPurify call in a Server Component was read as protection by exactly the rules that would otherwise fire — the semgrep layer is structurally blind to it, which is why the check is its own AST pass rather than another sanitizer exclusion. #1066's no-op-sanitizer lesson through a different mechanism: there the sanitizer was locally defined and fake, here it is a genuine library running where it cannot work. The sanitize-html form in the same fixture is the negative and stays silent.",
  },
  {
    id: "P-OWASP-REACT-SSR-SANITIZER-INSTANCE", producerIds: ["mechanical:structural-ast:ssr-sanitizer"],
    kind: "positive",
    cls: "Browser-only sanitizer called through a DOMPurify instance (createDOMPurify(window)) in a server-rendered component",
    location: "src/owasp-react/ssr-browser-sanitizer-instance.tsx",
    match: ["browser-only sanitizer"],
    expectedTier: "high",
    expectedSeverity: "High",
    note: "GitLab #1766: P-OWASP-REACT-SSR-SANITIZER's defect written through the instance form DOMPurify's own setup uses and the detector's fix text recommends: `const purify = createDOMPurify(globalThis.window); purify.sanitize(article.body)` in an async Server Component with no jsdom, happy-dom or linkedom import. MEASURED 2026-11-18: silent before GitLab #1766 (detectSsrSanitizerFindings followed only DOMPurify.sanitize and the named sanitize import), caught at high once the const instance initialised by calling the dompurify default export is followed. The Semgrep XSS rules clear purify.sanitize as a declared sanitizer (GitLab #1518), so this detector is the only producer that can report it. Twin: N-SSR-SANITIZER-INSTANCE-JSDOM-TWIN.",
  },
  {
    id: "P-OWASP-REACT-SSR-SANITIZER-DROPPED-DOM", producerIds: ["mechanical:structural-ast:ssr-sanitizer"],
    kind: "positive",
    cls: "Browser-only sanitizer in a server-only module whose server-DOM import the build drops (binding never used)",
    location: "src/owasp-react/ssr-browser-sanitizer-dropped-dom.ts",
    match: ["browser-only sanitizer"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "GitLab #2038: `import registerDom from \"global-jsdom/register\"` with `registerDom` never used, beside `DOMPurify.sanitize` in a `server-only` module. MEASURED 2026-11-23 (Next.js 16.4.6's SWC through getLoaderSWCOptions on the server layer; TypeScript 5.9.3 transpileModule): both drop an import whose bindings are never used as a value, so the registrar never runs. Silent before #2038, which counted any import with a binding as loading the DOM. Review tier, not high: a tsc or esbuild build under verbatimModuleSyntax keeps the import, and the check does not read the build configuration (the evidence says so). Twin: N-SSR-SANITIZER-DROPPED-DOM-TWIN.",
  },
  {
    id: "P-OWASP-REACT-SSR-SANITIZER-IMPORT-EQUALS", producerIds: ["mechanical:structural-ast:ssr-sanitizer"],
    kind: "positive",
    cls: "Browser-only sanitizer loaded with import DOMPurify = require(\"dompurify\") in a server-only module",
    location: "src/owasp-react/ssr-browser-sanitizer-import-equals.ts",
    match: ["browser-only sanitizer"],
    expectedTier: "high",
    expectedSeverity: "High",
    note: "GitLab #2040: TypeScript's import-equals form binds dompurify's CommonJS export, which is the default instance, so `DOMPurify.sanitize` is the same call as through the default import. MEASURED 2026-11-23: silent before #2040 (detectSsrSanitizerFindings read only import declarations for dompurify), caught at high once the import-equals binding is followed. Twin: N-SSR-SANITIZER-IMPORT-EQUALS-TWIN.",
  },
  {
    id: "P-OWASP-REACT-RSC-SSRF",
    kind: "positive",
    cls: "Route param interpolated into a server-side fetch URL inside a Server Component page",
    location: "src/owasp-react/rsc-fetch-unvalidated.tsx",
    match: ["ssrf"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, SSR Security: 'Validate User Input Before Server-Side Fetch Calls'. A FACET GAP, not a class gap, and that is what made it worth chasing: Harvey already caught this class — P-SSRF-APPROUTER scores App Router searchParams reaching a cross-file fetch wrapper — but every rule was anchored on request ACCESSORS (`req.query`, `searchParams.get`), and the sheet's own example is an async Server Component page taking `{ params }` as a destructured prop. CLOSED by #1240, which fixed it where it actually lived: the canonical `x-request-source` block (base/injection/headers .yml), so ALL 21 server-side taint rules gained the shape, not just SSRF. MEASURED 2026-07-27, caught at review tier. ProductPageValidated in the same fixture stays silent — #1240 also gave harvey-ssrf-fetch a validator-guard sanitizer, since without it the rule fired on the remedy the pinned revision recommended. KEPT AFTER THE MERGE (GitLab #707, 2026-10-22): the merged sheet dropped that regex-on-the-id example and says to prefer a server-controlled destination, adding that validating a path segment alone does not prevent SSRF when the destination varies. A FIXED host with a validated path is still sound, so the validated twin stays a correct negative; the shape the new warning is about, a varying host beside a validated id, is P-OWASP-REACT-RSC-SSRF-VARYING-HOST. The two ARROW spellings of this same sheet item are P-RSC-ARROW-TYPED-BINDING and P-RSC-ARROW-UNTYPED-BINDING; this row alone cannot see a regression that costs only the arrow form, which is precisely what #1544's first cut did.",
  },
  {
    // #1544 remainder. The two rows below exist because the first cut of #1544 shipped the
    // destructuring requirement in a spelling that matched EXPRESSION-bodied arrows only, and no
    // gate could see it: `validate-calibration` had no arrow fixture at all, and
    // shared-sources.test.ts asserted that the pattern STRINGS were present, never that they
    // matched anything. MEASURED 2026-07-31 (semgrep 1.164.0): `(..., { ..., $B, ... }, ...) => ...`
    // returns 0 matches on a block-bodied arrow and `=> { ... }` returns 1, so the whole real-world
    // population of the shape was silent — 40 occurrences in 33 files across the pinned corpus,
    // against ZERO occurrences of the expression-bodied form the shipped patterns could match.
    // `mustCatch` because a review-tier miss was otherwise non-fatal when this landed: without it,
    // deleting the arm these rows guard flipped them to FAIL, added them to the tracked review-gap
    // list, and the gate still printed GATE PASS and exited 0 — the #1248 shape. #1628 made every
    // review-tier miss fatal on 2026-07-31; the flag now only marks these as soundness rows.
    id: "P-RSC-ARROW-TYPED-BINDING",
    kind: "positive",
    cls: "Route param interpolated into a server-side fetch URL inside a TYPED destructured arrow with a block body",
    location: "src/owasp-react/rsc-arrow-fetch-unvalidated.tsx",
    match: ["ssrf"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "#1544: guards the `(..., { ..., $RSCBIND, ... }: $T, ...) => { ... }` arm of the shared `x-request-source` block. Same sheet item as P-OWASP-REACT-RSC-SSRF ('Validate User Input Before Server-Side Fetch Calls'), same defect, different binding spelling — `const Page = async ({ params }: Props) => { … }` instead of `function Page({ params }: Props) { … }`. MEASURED 2026-07-31 (semgrep 1.164.0, `-j 1 --timeout 0`, 3 identical repeats per arm) against the real rule files: silent under the as-shipped #1544 block, harvey-ssrf-fetch under the block with the `=> { ... }` arms, and the benign twins in the same probe set (a plain-parameter arrow, and a plain-parameter arrow nested inside a real RSC page) stay silent in both. Delete that arm and this row fails.",
  },
  {
    id: "P-RSC-ARROW-UNTYPED-BINDING",
    kind: "positive",
    cls: "Route param interpolated into a server-side fetch URL inside an UNTYPED destructured arrow with a block body",
    location: "src/owasp-react/rsc-arrow-untyped-loader.ts",
    match: ["ssrf"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "#1544: guards the `(..., { ..., $RSCBIND, ... }, ...) => { ... }` arm, the untyped twin of P-RSC-ARROW-TYPED-BINDING. This is the spelling the corpus actually contains — `export const loader = async ({ params }) => { … }`, MEASURED 2026-07-31 over all 17 pinned repos at their pins (semgrep 1.164.0, `-j 1 --timeout 0`, 3 repeats, byte-identical each time): 40 occurrences in 33 files (carbon 12, documenso 10, inbox-zero 18), against ZERO occurrences of the expression-bodied form. None of the 40 reaches a sink at those pins, so the regression cost exactly 0 corpus findings — a capability loss with no finding cost, which is the kind a differential over a real corpus cannot detect and only a planted fixture can.",
  },
  {
    id: "P-OWASP-REACT-URL-SECRET",
    kind: "positive",
    cls: "Password-reset token placed in a client-side navigation URL",
    location: "src/owasp-react/sensitive-data-in-url.tsx",
    match: ["secret-in-url-param"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, Sensitive Data Exposure: 'Keep Sensitive Data Out of URLs'. `navigate(`/reset?token=${passwordResetToken}`)` writes the token to browser history, to the Referer header of every subsequent third-party request, and to any proxy or analytics log on the path. CLOSED by #1237, and NOT with a new rule: harvey-secret-in-url-param already scored this class and was simply anchored on OUTBOUND HTTP sinks (fetch/axios), so #1237 added the client-side navigation sinks to it — the second facet gap of the same shape as #1240's, found in the same corpus. MEASURED 2026-07-27, caught at review tier, which is where this honestly belongs: deciding a query-parameter NAME carries a secret is a naming heuristic. The allowlist stays narrow and deliberately omits `session` and `code` — a conference `?session=` and an OAuth `?code=` are routine. The useResetRedirectSafe form in the same fixture stays silent. The merged sheet (GitLab #707) extends the subsection to router location state, which this row does not reach: P-OWASP-REACT-ROUTER-STATE-SECRET.",
  },
  {
    id: "P-OWASP-REACT-PROP-OVERSHARE", producerIds: ["mechanical:structural-ast:prop-overshare"],
    kind: "positive",
    cls: "Whole account object passed as a prop to a component that needs two fields of it",
    location: "src/owasp-react/oversharing-props.tsx",
    match: ["sensitive fields in props"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet, Sensitive Data Exposure: 'Minimize Sensitive Data in Component State and Props'. The SSN and session token reach React's Fiber tree, which session-recording scripts and browser extensions read, even though neither is rendered. KEPT AFTER THE MERGE (GitLab #707, 2026-10-22): the subsection survives verbatim, but the merged sheet dropped the Fiber-tree sentence and instead says component internals have been exposed through DOM node properties and that omitting a value from rendered HTML does not make it private from scripts in the same page — the same exposure, described by a different mechanism, so the row stands and no longer leans on the Fiber wording. CLOSED by #1252 (src/scan/prop-overshare.ts); MEASURED 2026-07-31, caught at review tier. CORRECTION TO THE RECORD: this row was left as a measured gap on 2026-07-27 with the reason 'scoring it needs to know which fields of an app's own types are sensitive, which is a per-app judgment rather than a syntactic shape'. Half of that is true and it is not the half that blocks a rule — WHICH names are sensitive is a naming heuristic, which is why this is review tier and not free-count, but WHETHER the whole object was passed is purely syntactic, and it is that conjunct that makes the heuristic usable. Its own bounds are stated in the finding's impact text: the type must be declared in the same file, only declared types are read, and the vocabulary is a fixed list.",
  },
  {
    id: "P-OWASP-REACT-PROP-OVERSHARE-SPREAD", producerIds: ["mechanical:structural-ast:prop-overshare"],
    kind: "positive",
    cls: "Whole object with a sensitive field spread into a component's props",
    location: "src/owasp-react/oversharing-props-spread.tsx",
    match: ["sensitive fields in props"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "#1252: the same overshare spelled `<Avatar {...account} />`. Strictly worse than the named form — every field lands as its own prop — and invisible to a rule that reads only `prop={obj}`. Its own file so it cannot satisfy the named row's relevance check, and vice versa.",
  },

  // ---------------------------------------------------------------------------------------------
  // MERGED-SHEET ADDITIONS (GitLab #707, 2026-10-22) — recommendations the merged sheet added or
  // extended, each planted first and scanned second. One was already caught; six are open gaps,
  // each naming its tracking issue. Their negatives are in the negatives section below.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-REACT-RSC-SSRF-VARYING-HOST",
    kind: "positive",
    cls: "Server Component validates the numeric id of a fetch URL but takes the HOST from the route as well",
    location: "src/owasp-react/rsc-fetch-varying-destination.tsx",
    match: ["ssrf"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Merged sheet, Server-Side Rendering Security: 'Validate User Input Before Server-Side Fetch Calls' — 'If destinations must vary, apply the sheet's destination validation and redirect controls; validating a path segment alone does not prevent SSRF.' The pinned revision's safe example validated the id with an anchored regex; here the id IS validated and `params.region` becomes the hostname. The risk was that harvey-ssrf-fetch's validator-guard sanitizer (#989/#1240), which clears a value gated by an anchored allow-list and an early throw, would also clear the unchecked host beside it. MEASURED 2026-10-22 (live Semgrep run, no SEM-00): harvey-ssrf-fetch fires at review tier on the fetch line, so the guard clears only the variable it tested. It was caught before this row existed, which is the point of planting it rather than assuming: a regression that made the guard clear the whole call would otherwise go unseen.",
  },
  {
    id: "P-OWASP-REACT-JSON-STATE-JSX",
    kind: "positive",
    cls: "Server-side state embedded in an inline script with JSON.stringify and no HTML escaping, in JSX",
    location: "src/owasp-react/ssr-json-state-unescaped.tsx",
    match: ["json-state-injection"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Merged sheet, Server-Side Rendering Security: 'JSON State Serialization' — `JSON.stringify` does not escape `<`, so a state string containing `</script>` closes the element and injects markup; use serialize-javascript with HTML escaping. In the PINNED revision this subsection was only a dangling cross-reference to a section cut in review, which is why it sat in the out-of-universe list; the merge turned it into a real recommendation, and it is the __NEXT_DATA__ / `window.__INITIAL_STATE__` item #1192 flagged, scored here ONCE (a Next.js corpus must cross-reference this row). MEASURED 2026-10-22 (live Semgrep run, no SEM-00): the only finding on the fixture is the review-tier harvey-dangerously-set-inner-html-prop, which fires on any non-literal reaching __html and is therefore NOT this class — it is declared a neighbour so a real graduation still fails loud. The proof it is not this class: the safe twin ssr-json-state-serialized.tsx, the same payload through serialize-javascript, draws the identical finding. A rule that cannot tell a defect from its remedy has not detected the defect. GRADUATED by GitLab #1513 to harvey-json-state-injection (xss.yml), which keys on the serializer rather than the sink: it fires here and stays silent on the serialize-javascript twin. Review tier, because whether any field of the state is attacker-controlled is not something the rule reads.",
  },
  {
    id: "P-OWASP-REACT-JSON-STATE-TEMPLATE",
    kind: "positive",
    cls: "Server-side state embedded in an inline script with JSON.stringify and no HTML escaping, in a template literal",
    location: "src/owasp-react/ssr-json-state-template.ts",
    match: ["json-state-injection"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "The string-built spelling of P-OWASP-REACT-JSON-STATE-JSX: a hand-rolled SSR shell returning `<script>window.__STATE__ = ${JSON.stringify(state)}</script>` from a template literal. MEASURED 2026-10-22 (live Semgrep run, no SEM-00): ZERO findings on the file, so unlike the JSX spelling nothing even adjacent fires. Its own file so the two spellings cannot satisfy each other's relevance check. GRADUATED by GitLab #1513: harvey-json-state-injection's template-literal arm, which requires the string to open <script> and interpolate the serializer before any </script> closes it.",
  },
  {
    id: "P-OWASP-REACT-JSON-STATE-PASSTHROUGH",
    kind: "positive",
    cls: "Hydration state embedded through a locally defined pass-through named serialize",
    location: "src/owasp-react/ssr-json-state-passthrough.tsx",
    match: ["json-state-injection"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "GitLab #1513, the #1066 shape: `const serialize = (v) => JSON.stringify(v)` in the same file, then `${serialize(state)}` inside the inline script. The name is the remedy's and the behaviour is the defect's. harvey-json-state-injection clears `serialize(...)` only when it is the serialize-javascript import, so this must be reported; a rule that cleared the name would turn this row red.",
  },
  {
    id: "P-OWASP-REACT-JSON-STATE-REPLACE-PASSTHROUGH",
    kind: "positive",
    cls: "JSON-LD payload passed through a .replace() that escapes the wrong character",
    location: "src/owasp-react/ssr-json-state-replace-passthrough.tsx",
    match: ["json-state-injection"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "GitLab #1513: `JSON.stringify(product).replace(/\"/g, ...)` inside a JSON-LD <script>. It has the shape of the Next.js escape remedy and none of its effect, because `<` survives. harvey-json-state-injection clears only an escape of `<` itself (`.replace(/</g, ...)` / `.replaceAll(\"<\", ...)`), so this must fire; an exclusion of any `.replace` chain would turn this row red.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-ORIGIN",
    kind: "positive",
    cls: "URL-derived value that passes a scheme check reaches iframe src / form action with no origin allow-list",
    location: "src/owasp-react/resource-url-untrusted-origin.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Merged sheet, XSS Prevention: 'Validate URLs Before Rendering' — scheme validation 'is not enough for props that load or submit to a resource, such as `script src`, `iframe src`, `object data`, and `form action`: an arbitrary `https:` URL can still load attacker-controlled code or content, or send form data to an attacker, so those props need an allow-list of expected origins.' A FACET of an item Harvey already scores (P-XSS-HREF-JS covers the navigation half). MEASURED 2026-10-22 (live Semgrep run, no SEM-00): ZERO findings on the fixture, which reads ?widget= and ?submitTo= from the query string and renders them into an iframe and a form after the sheet's own scheme-only check. N-OWASP-REACT-RESOURCE-URL-ORIGIN-ALLOWLIST is the remedy. GRADUATED by GitLab #1514 to harvey-unvalidated-resource-origin (xss.yml): a page-address source (*dom_source until GitLab #1595 bound it to the location, useSearchParams and router.query) into iframe/script/embed src, object data and form action/formAction, cleared only by a same-file function whose return is gated on an origin/host membership test, so the scheme-only check here does not clear either prop. Review tier: an allow-list in another module or a CSP directive is not read.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-PASSTHROUGH",
    kind: "positive",
    cls: "An origin allow-list that is a pass-through: the membership test does not gate the returned URL",
    location: "src/owasp-react/resource-url-origin-passthrough.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "GitLab #1514: `allowedOrigin()` parses the URL and calls `ALLOWED_ORIGINS.has(url.origin)`, then returns `url.href` regardless. The remedy's look with none of its effect. harvey-unvalidated-resource-origin clears only a function whose RETURN is gated on the test (a ternary on it, or an early return when it fails), so this must fire; a sanitizer keyed on the function containing the test at all would turn this row red.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-HREF-PARAM",
    kind: "positive",
    cls: "Query parameter read through new URL(window.location.href).searchParams reaches iframe src",
    location: "src/owasp-react/resource-url-href-param.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595: the rule's sources are now bound to the page address, and this spelling does not pass through location.search, so the `new URL(<location>).searchParams` arm is its only route. MEASURED 2026-11-05: silent with that arm deleted, firing with it. -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-LOCATION-ALIAS",
    kind: "positive",
    cls: "window.location copied to a local, then its search parsed into an iframe src",
    location: "src/owasp-react/resource-url-location-alias.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595 repair (MR !161 verifier): the page-address source reached through a local binding, bound by what was assigned rather than by name. MEASURED 2026-11-05 (semgrep 1.173.0): firing with the repaired list, silent with the first cut of #1595's list, and silent again with only its own arm deleted (mut-nolocalias). -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-HREF-ALIAS",
    kind: "positive",
    cls: "window.location.href copied to a local, parsed with new URL, a parameter into an iframe src",
    location: "src/owasp-react/resource-url-href-alias.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595 repair (MR !161 verifier): the page-address source reached through a local binding, bound by what was assigned rather than by name. MEASURED 2026-11-05 (semgrep 1.173.0): firing with the repaired list, silent with the first cut of #1595's list, and silent again with only its own arm deleted (mut-nohrefalias). -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-DESTRUCTURED-SEARCH",
    kind: "positive",
    cls: "`search` destructured from window.location beside another field, into a script src",
    location: "src/owasp-react/resource-url-destructured-search.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595 repair (MR !161 verifier): the page-address source reached through a local binding, bound by what was assigned rather than by name. MEASURED 2026-11-05 (semgrep 1.173.0): firing with the repaired list, silent with the first cut of #1595's list, and silent again with only its own arm deleted (mut-nodestructured). -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-DESTRUCTURED-HREF",
    kind: "positive",
    cls: "`href` destructured from window.location beside another field, parsed, into an object data",
    location: "src/owasp-react/resource-url-destructured-href.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595 repair (MR !161 verifier): the page-address source reached through a local binding, bound by what was assigned rather than by name. MEASURED 2026-11-05 (semgrep 1.173.0): firing with the repaired list, silent with the first cut of #1595's list, and silent again with only its own arm deleted (mut-nodestructuredhref). -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-LOCATION-PARAM",
    kind: "positive",
    cls: "a parameter typed Location, its search parsed into an iframe src",
    location: "src/owasp-react/resource-url-location-param.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595 repair (MR !161 verifier): the page-address source reached through a local binding, bound by what was assigned rather than by name. MEASURED 2026-11-05 (semgrep 1.173.0): firing with the repaired list, silent with the first cut of #1595's list, and silent again with only its own arm deleted (mut-nolocationparam). -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-ROUTER-ALIAS",
    kind: "positive",
    cls: "a useRouter() result bound to a short name, its query into an iframe src",
    location: "src/owasp-react/resource-url-router-alias.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595 repair (MR !161 verifier): the page-address source reached through a local binding, bound by what was assigned rather than by name. MEASURED 2026-11-05 (semgrep 1.173.0): firing with the repaired list, silent with the first cut of #1595's list, and silent again with only its own arm deleted (mut-norouteralias). -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-ROUTER-QUERY-DESTRUCTURED",
    kind: "positive",
    cls: "`query` destructured from useRouter(), a field into an iframe src",
    location: "src/owasp-react/resource-url-router-query-destructured.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1595 repair (MR !161 verifier): the page-address source reached through a local binding, bound by what was assigned rather than by name. MEASURED 2026-11-05 (semgrep 1.173.0): firing with the repaired list, silent with the first cut of #1595's list, and silent again with only its own arm deleted (mut-noquerydestructured). -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-ROUTER-TWO-STEP",
    kind: "positive",
    cls: "`query` destructured from a variable assigned useRouter(), a field into an iframe src",
    location: "src/owasp-react/resource-url-router-two-step.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1755, spelling 1 of the #1595 remainder: `const nav = useRouter(); const { query } = nav;`, the router bound by what was assigned and not by its name. MEASURED 2026-11-09 (semgrep 1.173.0): silent with the main rule, one finding with the new arm, silent again with only that arm deleted. The negative twin (a `nav` from a widget store) is in N-OWASP-REACT-RESOURCE-URL-BINDING-CROSS-NAMED. -> review.",
  },
  {
    id: "P-OWASP-REACT-RESOURCE-URL-LOCATION-PROPS",
    kind: "positive",
    cls: "A `Location` received inside a destructured props object, its search and hash into an iframe src",
    location: "src/owasp-react/resource-url-location-props.tsx",
    match: ["unvalidated-resource-origin"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1755, spelling 2 of the #1595 remainder: `({ loc }: { loc: Location })`, and a `Location` key beside a store key. The key is bound by the `Location` annotation on the same key in the props type, by metavariable unification (the earlier TRIED metavariable-comparison form matched nothing). MEASURED 2026-11-09 (semgrep 1.173.0): silent with the main rule, two findings with the new arm, silent again with only that arm deleted. A props type declared elsewhere (`{ loc }: Props`) is not followed and is disclosed in the rule message. -> review.",
  },
  {
    id: "P-OWASP-REACT-ROUTER-STATE-SECRET",
    kind: "positive",
    cls: "Password-reset token passed in router location state",
    location: "src/owasp-react/router-state-secret.tsx",
    match: ["secret-in-router-state"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Merged sheet, Sensitive Data Exposure: 'Keep Sensitive Data Out of URLs' — 'Router location state is not a hiding place either: React Router documents the `state` option as `history.state`, so it persists in session history across reloads and is readable by any script on the page.' The pinned revision warned only about the query string, which P-OWASP-REACT-URL-SECRET scores. `navigate(\"/verify\", { state: { passwordResetToken } })` is the same exposure through the other door. MEASURED 2026-10-22 (live Semgrep run, no SEM-00): ZERO findings on the fixture. GRADUATED by GitLab #1515 to harvey-secret-in-router-state (secrets.yml), a sibling of harvey-secret-in-url-param at the same review tier and with the same vocabulary, read as a word of the state object's key. The query-string row's silent twin, useResetRedirectSafe in sensitive-data-in-url.tsx, stays silent.",
  },
  {
    id: "P-OWASP-REACT-VITE-ENV-EXPOSURE",
    kind: "positive",
    cls: "vite.config sets an empty envPrefix and defines the whole process.env into the client bundle",
    location: "src/owasp-react/vite-env-exposure/vite.config.ts",
    match: ["vite-config-env-exposure"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "Merged sheet, Sensitive Data Exposure: 'Do Not Expose Secrets Through Environment Variables' — 'Review Vite's `envPrefix` and `define` options because they can change which values reach the bundle.' An empty envPrefix exposes every environment variable and `define: { \"process.env\": process.env }` inlines the server environment. A FACET: P-VITE-SERVICE-ROLE-CLIENT scores a secret in a VITE_-prefixed variable, and nothing read the config that decides which names are exposed. MEASURED 2026-10-22 (live Semgrep run, no SEM-00): ZERO findings on the fixture. In its own subdirectory so the file is named vite.config.ts as a real project's would be. GRADUATED by GitLab #1516 to harvey-vite-config-env-exposure (secrets.yml), review tier: a vite.config can build a server-side bundle, and Vite 3+ refuses an empty envPrefix at build time, so the value may never reach a browser. It reports both lines here (the empty envPrefix and the process.env define). Its benign twin, the default-plus-public-constants config, is N-OWASP-REACT-VITE-ENV-PUBLIC.",
  },
  {
    id: "N-OWASP-REACT-VITE-ENV-PUBLIC",
    kind: "negative",
    cls: "vite.config keeps public-only envPrefix markers and defines individual public constants",
    location: "src/owasp-react/vite-env-exposure/vite.config-public.ts",
    note: "GitLab #1516, the benign twin of P-OWASP-REACT-VITE-ENV-EXPOSURE. `envPrefix: [\"VITE_\", \"PUBLIC_\"]` and a `define` of `__APP_VERSION__`, `process.env.NODE_ENV` and `import.meta.env.APP_URL`, each built from ONE named value. Proves harvey-vite-config-env-exposure reads the whole-environment shapes and not every `define` that mentions process.env. Named vite.config-public.ts beside the positive, as a config passed with `vite --config` would be, so the rule-corpus pairing gate (#1676) resolves it as the positive's benign twin. MEASURED 2026-10-30 (semgrep 1.173.0, secrets.yml): silent.",
  },
  {
    id: "N-OWASP-REACT-VITE-ENV-TEST-ENV",
    kind: "negative",
    cls: "vite.config defines one public constant and passes process.env only outside define (Vitest test.env, a plugin option)",
    location: "src/owasp-react/vite-env-exposure/vite.config-test-env.ts",
    note: "GitLab #1516 criterion 2, the over-match the MR !107 verifier found: with the define arms scoped to any object inside a config that HAS a define key, `test: { env: process.env }` and a plugin's `{ env: process.env }` option beside a benign `define: { __APP__: JSON.stringify(\"x\") }` drew harvey-vite-config-env-exposure twice (MEASURED 2026-10-30, semgrep 1.173.0, lines 15 and 17). The arms are now anchored inside the define value itself. MEASURED the same day: silent.",
  },
  {
    id: "P-OWASP-REACT-VITE-ENV-EXPOSURE-MTS",
    kind: "positive",
    cls: "vite.config.mts sets an empty envPrefix and defines the whole process.env into the client bundle",
    location: "src/owasp-react/vite-env-exposure/vite.config-esm.mts",
    match: ["vite-config-env-exposure"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "GitLab #1628, the .mts half of #1516 criterion 1. MEASURED 2026-11-09 (semgrep 1.173.0): a directory scan reads nothing from a .mts file (it is absent from paths.scanned) while the same file passed as an explicit target with --scan-unknown-extensions draws lines 9 and 11. GRADUATED by runViteConfigExplicitPass (src/scan/semgrep.ts), which reads each vite.config*.mts/.cts that way and folds the result into the probe's intake and its SEM-SCOPE-00 accounting. Benign twin: N-OWASP-REACT-VITE-ENV-PUBLIC-MTS.",
  },
  {
    id: "P-OWASP-REACT-VITE-ENV-EXPOSURE-CTS",
    kind: "positive",
    cls: "vite.config.cts sets an empty envPrefix and defines the whole process.env into the client bundle",
    location: "src/owasp-react/vite-env-exposure/vite.config-cjs.cts",
    match: ["vite-config-env-exposure"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "GitLab #1628, the .cts spelling. Same explicit-target pass as P-OWASP-REACT-VITE-ENV-EXPOSURE-MTS.",
  },
  {
    id: "N-OWASP-REACT-VITE-ENV-PUBLIC-MTS",
    kind: "negative",
    cls: "vite.config.mts keeps public-only envPrefix markers and defines individual public constants",
    location: "src/owasp-react/vite-env-exposure/vite.config-esm-public.mts",
    note: "GitLab #1628, the benign twin of P-OWASP-REACT-VITE-ENV-EXPOSURE-MTS: the same .mts spelling with a public-only envPrefix and named public constants. Proves the explicit-target pass applies the rule rather than flagging every .mts Vite config.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE",
    kind: "positive",
    cls: "Prop allow-list that admits `type`, spread onto a native input",
    location: "src/owasp-react/prop-spread-allowlist-input-type.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Merged sheet, XSS Prevention: 'Avoid Prop Injection via Spread Syntax' — 'Avoid `type` in allow-lists for inputs unless the permitted values are also constrained, because `type=\"image\"` inputs accept `src` and `formAction`.' The list is the pinned revision's own example (placeholder, disabled, type, aria-label), now flagged by the sheet that supplied it; the spread lands on a native <input>, which is what separates it from N-OWASP-REACT-PROP-ALLOWLIST. MEASURED 2026-10-22 (live Semgrep run, no SEM-00): ZERO findings, because harvey-jsx-prop-spread-injection treats the allow-list filter as a sanitizer regardless of what the list names. CLOSED by GitLab #1517 on the operator's ruling of 2026-10-22 ('report in paid report'): reported at review tier, never free-count, by harvey-jsx-prop-allowlist-admits-type (xss.yml). It is a second rule and not a narrower sanitizer on the first because a taint sanitizer clears the value before the sink is read and so cannot tell an <input> from the custom component N-OWASP-REACT-PROP-ALLOWLIST spreads onto; labelled taint can. The adversarial controls are N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-OVERRIDDEN, P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-BEFORE-SPREAD, N-OWASP-REACT-PROP-ALLOWLIST-INPUT-NO-TYPE, N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARDED, P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARD-NOT-EXITING and P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-TEXT-DECOYS, and one-finding-per-location is P-OWASP-REACT-PROP-SPREAD-INPUT-MERGED; the spellings are P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-SPELLINGS.",
  },
  {
    id: "P-OWASP-REACT-PROP-SPREAD-REST",
    kind: "positive",
    cls: "Unfiltered untrusted object reaching a component through object-rest destructuring",
    location: "src/owasp-react/prop-spread-rest-unfiltered.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    mustCatch: true,
    note: "GitLab #1547. `const { ...rest } = raw` and `const { dangerouslySetInnerHTML, ...rest } = raw`, each spread onto a component. Taking named keys out is a blocklist, so the rest object still hands the caller the component's props. MEASURED 2026-10-30 (semgrep 1.173.0 and 1.164.0): both silent before #1547, because Semgrep's IL leaves a rest binding unassigned (a FixmeExp) and, when the rest is the only member, drops the right-hand side too. harvey-jsx-prop-spread-injection now carries two object-rest propagators (xss.yml) and reports both. The quick-scan test counts them.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-REST",
    kind: "positive",
    cls: "`type`-admitting allow-list reaching a native input through object-rest destructuring that keeps `type`",
    location: "src/owasp-react/prop-spread-allowlist-input-type-rest.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "GitLab #1547. `const { ...rest } = safeProps` and `const { placeholder, ...rest } = safeProps` onto an <input>: neither takes `type` out, so the caller still chooses the input's type. MEASURED 2026-10-30 (semgrep 1.173.0): both silent before #1547, both reported by harvey-jsx-prop-allowlist-admits-type after. The adversarial control is N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-REST-BOUND.",
  },
  {
    id: "P-OWASP-REACT-PROP-SPREAD-REST-SHADOW-BLOCK-SCOPED",
    kind: "positive",
    cls: "Object-rest copy declared in a block that shadows a parameter of the same name, spread onto a component",
    location: "src/owasp-react/prop-spread-rest-shadow-block-scoped.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    mustCatch: true,
    note: "GitLab #1648, the MR !107 verifier's probe s2. `function B(rest, search) { if (rest) { const { id, ...rest } = raw; return <Field {...rest} /> } }` and an arrow that declares its own `const { dangerouslySetInnerHTML, ...rest } = raw`: the spread reads the rest COPY of request input, not the parameter. #1547's shadow exclusion matched any function with a parameter of that name and hid both. MEASURED 2026-11-09 (semgrep 1.173.0): 0 hits with the pre-#1648 xss.yml, 2 with the exclusion narrowed to functions that do not declare the rest themselves. The counterpart that must stay silent is N-OWASP-REACT-PROP-SPREAD-REST-SHADOWED (a callback parameter over a static list).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-REST-SHADOW-BLOCK-SCOPED",
    kind: "positive",
    cls: "`type`-admitting allow-list object-rest copied in a block that shadows a parameter, spread onto a native input",
    location: "src/owasp-react/prop-spread-allowlist-input-type-rest-shadow-block-scoped.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "GitLab #1648, the MR !107 verifier's probe s8 (the type-rule twin of P-OWASP-REACT-PROP-SPREAD-REST-SHADOW-BLOCK-SCOPED). `const { placeholder, ...rest } = safeProps` inside a block of a function whose parameter is also named `rest`, spread onto an <input>: the rest copy keeps `type`. MEASURED 2026-11-09 (semgrep 1.173.0): 0 hits with the pre-#1648 xss.yml, 1 with the narrowed exclusion.",
  },
  {
    id: "P-OWASP-REACT-PROP-SPREAD-SWITCH-DEFAULT-NOT-LAST",
    kind: "positive",
    cls: "Unfiltered spread onto a native input inside a switch whose default clause is not last",
    location: "src/owasp-react/prop-spread-switch-default-not-last.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "none",
    gapKind: "measured-gap",
    note: "GitLab #1549, MEASURED GAP. Three placements of `<input {...raw} />` in a switch whose `default:` is not its last clause: after the default, in it, and before it. The cause is Semgrep's: MEASURED 2026-10-30, `semgrep-core -dump_il` (1.164.0) translates such a switch as one `FixmeStmt (IL.Impossible, ...)`, so no clause reaches taint analysis, and the rule-level silence is identical on the CI-pinned 1.173.0. The same three sinks with `default:` last are all reported. Both prop-spread rules' messages disclose the gap. Falsifier (POSIX sh from the repo root; exits 0 once Semgrep reports all three sinks, 1 while the gap holds, 127 when Semgrep cannot run): `command -v semgrep >/dev/null || exit 127; out=$(semgrep scan --metrics=off --config src/scan/rules/semgrep/xss.yml --json targets/calibration/src/owasp-react/prop-spread-switch-default-not-last.tsx 2>/dev/null) || exit 127; printf %s \"$out\" | jq -e --arg r harvey-jsx-prop-spread-injection '[.results[] | select(.check_id | endswith($r))] | length == 3' >/dev/null`. MEASURED 2026-10-30: exits 1 on this fixture and 0 on the default-last control.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-SWITCH-DEFAULT-NOT-LAST",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input inside a switch whose default clause is not last",
    location: "src/owasp-react/prop-spread-allowlist-input-type-switch-default-not-last.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "none",
    gapKind: "measured-gap",
    note: "GitLab #1549, MEASURED GAP, the allow-list twin of P-OWASP-REACT-PROP-SPREAD-SWITCH-DEFAULT-NOT-LAST, switching on a key that is not `type` so no guard sanitizer is involved. Same Semgrep cause (the whole switch is one FixmeStmt in the IL). Falsifier (POSIX sh from the repo root; exits 0 once Semgrep reports the sink, 1 while the gap holds, 127 when Semgrep cannot run): `command -v semgrep >/dev/null || exit 127; out=$(semgrep scan --metrics=off --config src/scan/rules/semgrep/xss.yml --json targets/calibration/src/owasp-react/prop-spread-allowlist-input-type-switch-default-not-last.tsx 2>/dev/null) || exit 127; printf %s \"$out\" | jq -e --arg r harvey-jsx-prop-allowlist-admits-type '[.results[] | select(.check_id | endswith($r))] | length == 1' >/dev/null`. MEASURED 2026-10-30: exits 1 on this fixture and 0 on the same component with `default:` last.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-BEFORE-SPREAD",
    kind: "positive",
    cls: "Input `type` written BEFORE the spread of a `type`-admitting allow-list, where the spread wins",
    location: "src/owasp-react/prop-spread-allowlist-input-type-before-spread.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1517, the adversarial half of N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-OVERRIDDEN (the #1066 lesson). `<input type=\"text\" {...safeProps} />` and `{ type: \"text\", ...safeProps }` both look like a type that was fixed, but in JSX and in an object literal the LATER key wins, so the caller's allow-listed `type` overwrites the literal. Semgrep matches JSX attribute lists and object fields without regard to order (MEASURED 2026-10-22, semgrep 1.164.0: the pattern-only form of the override exclusion silenced both of these), so the exclusion is a regex over the element and literal text; this row is what fails if it stops reading order. Two components in the file and the row is satisfied by either; the quick-scan test counts both.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-SPELLINGS",
    kind: "positive",
    cls: "Every allow-list spelling the first prop-spread rule clears, with `type` admitted and the spread on a native input",
    location: "src/owasp-react/prop-spread-allowlist-input-type-spellings.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1517. harvey-jsx-prop-spread-injection recognises an allow-list in three spellings (a .has/.includes filter over Object.entries, pick(), a for-of copy over a named list), and the planted positive uses one. The file holds eight components: a named array and an `as const` array with .includes, a function-local Set, an inline array and an inline Set in the predicate, pick() with an array and with variadic keys, and the named-list loop. A corpus row is satisfied by any single hit, so this row alone would stay green with seven of the eight arms deleted; src/cli/quick-scan.test.ts counts the findings in the file and fails on any shortfall. A for-of over an INLINE array is deliberately not an arm: the first rule does not clear it (its loop sanitizer needs a bare identifier), so that spread is already reported there and a second report would count it twice.",
  },
  {
    id: "P-OWASP-REACT-PROP-SPREAD-INPUT",
    kind: "positive",
    cls: "Unfiltered untrusted object spread onto a native input",
    location: "src/owasp-react/prop-spread-input-unfiltered.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "GitLab #1517. The control for one finding per spread: an unfiltered spread onto a native <input> is the first rule's, and harvey-jsx-prop-allowlist-admits-type must NOT also report it (its sink requires a `type`-admitting allow-list to have run). MEASURED 2026-10-22: harvey-jsx-prop-spread-injection fires here at review tier and the second rule is silent. The match keyword is the rule id fragment, which the file's own path does not contain.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARD-NOT-EXITING",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input behind a type check that does not exit",
    location: "src/owasp-react/prop-spread-allowlist-input-type-guard-not-exiting.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1517, the adversarial half of N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARDED (the #1066 lesson). Twenty-four components each check `type` and each still lets a caller-chosen type reach the <input>: the check only logs, its exit is itself conditional, the switch default falls through, the list is read off the request, the check reads a different object, the throw is swallowed by a catch, or the check is ANDed with a flag (the first seven, which a guard sanitizer clearing on the mere presence of a type check would silence); the guard's own exit renders the unchecked value into the <input> (a polymorphic-field switch default, and an if whose failing branch returns the input); or the fixed list is mutated after its declaration (pushed to locally, or added to from another function); or the guard renders the unchecked input in the call it makes before it returns or throws; or the list is mutated through optional chaining (`PLUGIN_TYPES?.add(t)`, `PLUGIN_TYPE_LIST?.push(t)`); or the list is mutated through a TypeScript non-null assertion (`LIST!.add(t)`, `LIST![2] = t`, `(LIST!).push(t)`); or a switch case label is read off the request (`case search.get(\"t\"):`); or a switch case label is a function parameter, a member of a const object that is not `as const` or frozen, or a parameter's member beside an enum member (the GitLab #1552 shapes that keep the fixed-label exemption from admitting what the caller chooses); or a switch whose default throws and whose case label is read off the request or is a parameter (the exemption's switch subject once shared a metavariable with the thrown value, which silenced both). MEASURED 2026-10-23 (semgrep 1.164.0, live run of the rule file): the round-3 four were silent under the round-2 guard sanitizers, which cleared the value in the very exit that rendered it and never asked whether the list stayed fixed, and are reported with the round-3 exclusions; the round-4 four were silent under the round-3 rule and are reported with the call-slot and optional-chain exclusions; the round-5 four were silent under the round-4 rule (a `!` assertion hid the mutation from every exclusion, and a switch with a non-literal case label was read as a fixed list) and are reported with the non-null exclusions and the case-label pattern-not. A corpus row is satisfied by any single hit, so src/cli/quick-scan.test.ts counts twenty-four findings in the file. MEASURED 2026-11-05 (semgrep 1.173.0): the three #1552 shapes and the two throw-default shapes are reported, and N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-SWITCH-FIXED-LABELS is the negative that fails if a fixed label is read as chosen by the caller.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-TEXT-DECOYS",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input next to text that only looks like a type override",
    location: "src/owasp-react/prop-spread-allowlist-input-type-text-decoys.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1517. The JSX and object-literal type overrides are read from the source text because Semgrep matches attributes and object fields without regard to order. Four components carry ' type =' or ' type:' where no override is (an attribute string, a handler body, a string value in the literal) or end the literal with a spread of a constant that sets no type. MEASURED 2026-10-23 (semgrep 1.164.0): the first three were silent under the earlier scan-to-`>` regexes and the fourth because Semgrep drops a literal's taint when its last member is an untainted spread; all four fire now. src/cli/quick-scan.test.ts counts four.",
  },
  {
    id: "P-OWASP-REACT-PROP-SPREAD-INPUT-MERGED",
    kind: "positive",
    cls: "Unfiltered and `type`-admitting allow-listed paths merged into one spread onto a native input",
    location: "src/owasp-react/prop-spread-input-merged.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "GitLab #1517, the ONE LOCATION, ONE FINDING control. Six spreads each carry the caller's unfiltered object on one path and a `type`-admitting allow-listed object on another (a conditional reassignment, a ternary, Object.assign, a literal merge, two spreads on one element, and a merge whose unfiltered path had its type deleted), so both prop-spread rules match the same line in the raw Semgrep output. The unfiltered spread is the more serious defect, so harvey-jsx-prop-spread-injection keeps the finding and src/scan/semgrep.ts folds harvey-jsx-prop-allowlist-admits-type into it, naming it in the kept finding's evidence. MEASURED 2026-10-23: the verifier's first three shapes were reported twice before the fold. src/cli/quick-scan.test.ts asserts six first-rule findings, none from the second rule, and the fold note on each.",
  },
  {
    id: "P-OWASP-REACT-PROP-SPREAD-TRAILING-SPREAD",
    kind: "positive",
    cls: "Unfiltered untrusted object spread into a literal that ends with a spread of a constant, then onto an element",
    location: "src/owasp-react/prop-spread-literal-trailing-spread.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "GitLab #1517, found en route. `{ ...userInput, ...FIELD_DEFAULTS }` still hands the caller every prop the constant does not set, but Semgrep drops taint from a literal whose last member is an untainted spread. MEASURED 2026-10-23 (semgrep 1.164.0): harvey-jsx-prop-spread-injection was silent here while `{ ...userInput, id: 1 }` fired; its spread propagator closes it.",
  },

  // ---------------------------------------------------------------------------------------------
  // NEGATIVES — the sheet's correct forms. Must stay silent.
  // ---------------------------------------------------------------------------------------------
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST",
    kind: "negative",
    cls: "Untrusted props filtered against an allowlist before the spread",
    location: "src/owasp-react/prop-spread-allowlisted.tsx",
    note: "ProfileFormAllowlisted filters the parsed object through ALLOWED_PROPS before spreading — the sheet's own remedy, and the form harvey-jsx-prop-spread-injection has to clear to be shippable at all. #1237 moved it out of the positive's file: while it shared that location the positive's own finding satisfied this row's relevance and it could only score 'review-tier hit, triaged out', which reads as though the safe form was flagged. Confirmed FULLY silent 2026-07-27 against the shipped rule. KEPT AFTER THE MERGE (GitLab #707, 2026-10-22): its allow-list names `type`, which the merged sheet now says to avoid in input allow-lists unless the values are constrained. The spread here lands on a custom component, where `type` is that component's own prop and not an input's, so the row stands; the native-input form of the same list is P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE. Its companion guard is the no-op-filter probe recorded in the rule's own header: `Object.entries(x).filter(() => true)` must still FIRE, or the sanitizer is #1066 again.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-OVERRIDDEN",
    kind: "negative",
    cls: "`type`-admitting allow-list spread onto a native input whose type is then fixed",
    location: "src/owasp-react/prop-spread-allowlist-input-type-overridden.tsx",
    note: "GitLab #1517, the adversarial negative control (the #1066 lesson). Seven components, each filtering through an allow-list that names `type` and spreading onto an <input> — the shape the positive must report — and each then fixing the type: a literal `type=` after the spread (also across a multi-line element with an arrow handler), a validated expression after it, `delete safeProps.type`, `safeProps.type = \"text\"`, `{ ...safeProps, type: <validated> }`, and the quoted key `{ ...safeProps, \"type\": \"text\" }` (added 2026-10-23, when the literal override began tokenising strings). That is the sheet's own condition ('unless the permitted values are also constrained'). MEASURED 2026-10-22 (live Semgrep run, no SEM-00): fully silent. The exclusions are order-sensitive, and P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-BEFORE-SPREAD is the positive that fails if they stop being. The exclusion does not check that the overriding value is itself safe (the rule's message says so).",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-NO-TYPE",
    kind: "negative",
    cls: "Allow-list that omits `type`, spread onto a native input",
    location: "src/owasp-react/prop-spread-allowlist-input-no-type.tsx",
    note: "GitLab #1517. The same shape as the positive with `type` left out of the list — the merged sheet's advice followed. Proves harvey-jsx-prop-allowlist-admits-type keys on the list naming `type` and not on every allow-list that reaches an input. MEASURED 2026-10-22: silent from both prop-spread rules.",
  },
  {
    id: "N-OWASP-REACT-PROP-SPREAD-REST-SHADOWED",
    kind: "negative",
    cls: "Callback parameter that shares the name of an object-rest copy of request input, spread over a static list",
    location: "src/owasp-react/prop-spread-rest-shadowed.tsx",
    note: "GitLab #1547, the MR !107 verifier's probe R2. The object-rest propagators taint each later READ of the rest name, so `ITEMS.map((rest) => <Field {...rest} />)` (arrow) and `ITEMS.map(function (rest) { ... })` (function expression) over a static list fired harvey-jsx-prop-spread-injection twice while the real rest copy was only logged. MEASURED 2026-10-30 (semgrep 1.173.0): 2 hits before the shadowing exclusion in xss.yml, silent after; the rest positives P-OWASP-REACT-PROP-SPREAD-REST and P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-REST keep their 2 hits each.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-REST-BOUND",
    kind: "negative",
    cls: "`type`-admitting allow-list destructured with `type` taken out (or constrained) before the rest reaches an input",
    location: "src/owasp-react/prop-spread-allowlist-input-type-rest-bound.tsx",
    note: "GitLab #1547, the adversarial control for the object-rest propagator. Six components spread a rest object of a `type`-admitting allow-list onto an <input>, and each takes `type` out first (aliased `{ type: _ignored, ...rest }`, shorthand `{ type, ...rest }`, quoted `{ \"type\": requested, ...rest }`, in a `let`) or constrains it on the rest (`delete rest.type`, a fixed-list guard on `rest.type`). A propagator carrying the allow-listed label to `...rest` unconditionally reports all six. MEASURED 2026-10-30 (semgrep 1.173.0): silent from both prop-spread rules.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-OWN-PROPS",
    kind: "negative",
    cls: "`type`-admitting allow-list over a component's own props, spread onto a native input",
    location: "src/owasp-react/prop-spread-allowlist-input-own-props.tsx",
    note: "GitLab #1517. A design-system input wrapper forwarding a subset of its own props, `type` included. The object comes from the parent component and not from a request or the URL, so nothing attacker-controlled chooses the type. The rule's allow-list label requires an untrusted object; this row is what fails if that tie is dropped, because the rule would then report every such wrapper in every React codebase. MEASURED 2026-10-23: silent from both prop-spread rules.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARDED",
    kind: "negative",
    cls: "`type`-admitting allow-list spread onto a native input after a guard that exits unless the type is in a fixed list",
    location: "src/owasp-react/prop-spread-allowlist-input-type-guarded.tsx",
    note: "GitLab #1517, the operator's ruling applied: report only where `type`'s values are not otherwise constrained. Five components each guard the allow-listed type before the spread and leave the function when it fails: a switch whose default returns (the acceptance verifier's a01 shape), `if (!SAFE_TYPES.has(String(x.type))) return null` (its a02 shape), an `as const` list with a logging call before the return, an inline list with a throw, and a switch whose default throws. MEASURED 2026-10-23 (live Semgrep run, no SEM-00): silent from both prop-spread rules, where the first two fired before the guard sanitizers. P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARD-NOT-EXITING is the positive that fails if the guard stops requiring an exit.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-SWITCH-FIXED-LABELS",
    kind: "negative",
    cls: "`type`-admitting allow-list spread onto a native input after a switch over enum or const-member case labels",
    location: "src/owasp-react/prop-spread-allowlist-input-type-switch-fixed-labels.tsx",
    note: "GitLab #1552. Four components each switch on the allow-listed type with a default that returns or throws, over case labels that are not literals but are fixed: members of a TypeScript enum declared in the file (string and numeric), a member of an `as const` object, and a member of an Object.freeze'd object beside a string literal. The caller cannot choose what the switch admits, so harvey-jsx-prop-allowlist-admits-type must stay silent. MEASURED 2026-11-05 (semgrep 1.173.0): silent with the fixed-label exemption, three of the four reported with the rule as it was on origin/main. P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARD-NOT-EXITING holds the positives that fail if the exemption reads a parameter, a member of a mutable object, or a parameter's member as fixed.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-LIST-LEAKS",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input behind a fixed-list guard whose list leaks or whose exit renders the value",
    location: "src/owasp-react/prop-spread-allowlist-input-type-list-leaks.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1550, the adversarial half of N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARDED. Eight components each guard `type` against a fixed list and return when it fails, and each still lets a caller-chosen type reach the <input>: the list is mutated through a second name (`const other = LIST; other.push(t)`), is handed to a function that adds to it (`registerAll(LIST, extras)`), or is pushed to by a function declared ABOVE it (hoisted); the failing exit passes the object to a helper (`return renderInput(x)`, bare and braced) or spreads it onto a custom component; and two exits return an <input> held in a variable (a switch default and an if), which the issue listed as silent and which MEASURED reported before this change, kept here so they stay reported. MEASURED 2026-10-31 (semgrep 1.173.0, the CI pin): the first six were silent from the rule before the change and are reported after, and the last two were reported both before and after. Benign twins stay silent: a list only read, copied with spread or Array.from, or frozen, and a guard whose exit only logs the value (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARDED, N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES). A list exported from this file and mutated by another module is the measured gap P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-EXPORTED-LIST.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-AND-PROPERTY-ALIAS",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input behind a fixed-list guard whose exit hands a helper a copy, or whose list is held under a property, index or container",
    location: "src/owasp-react/prop-spread-allowlist-input-type-guard-copy-and-property-alias.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1686, the sibling of P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-LIST-LEAKS. Twelve components guard `type` against a fixed list and return when it fails, and each still lets a caller-chosen type reach the <input>: the failing exit hands a helper a copy of the object (`renderInput({ ...x })`, `renderInput(Object.assign({}, x))`, `renderInput([x])`, each as `if (c) return ...` and as a block with a statement first), or the list is held under a second name that is not `const other = LIST` (`registry.types = LIST`, `(window as any).types = LIST`, `registry[\"types\"] = LIST`, `const reg = { types: LIST }`, `const reg = { LIST }`, `const reg = [LIST]`). MEASURED 2026-11-07 (semgrep 1.173.0): all twelve were silent from the rule before the change and are reported after (the verifier's probes p07 and p09 are the first and fourth shapes); each of the ten new rule arms, removed alone, loses at least one of them, and the cast-property and shorthand components are read by the property and object-literal arms. MEASURED LIMITS, recorded in the rule message and tracked in GitLab #1777: a copy made by another call (`structuredClone(x)`) and a list held in a `let` or `var` object or array still clear the finding. The twelve each own a distinct line, so the exact count in src/cli/quick-scan.test.ts names the arm that was dropped.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-TYPE-FIXED",
    kind: "negative",
    cls: "`type`-admitting allow-list behind a fixed-list guard whose exit hands a helper a copy that ends in a string-literal `type`",
    location: "src/owasp-react/prop-spread-allowlist-input-type-guard-copy-type-fixed.tsx",
    note: "GitLab #1686 fix round 1, the benign twins of P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-AND-PROPERTY-ALIAS. Five components guard `type` against a fixed list, and the failing exit hands a helper a copy that writes a string-literal `type` after the copied object (`renderInput({ ...x, type: \"text\" })` and `renderInput(Object.assign({}, x, { type: \"text\" }))`, each as `if (c) return ...` and as a block with a statement first, plus `Object.assign({}, x, extra, { type: \"text\" })` with another argument between the copy and the literal). The later key wins, so the helper receives a fixed type and the <input> cannot take the caller's. MEASURED 2026-11-07 (semgrep 1.173.0): the first version of the copy arms reported all four (the verifier's probe lines 11 and 18 are the first and third shapes); zero findings now, exactly five components (the fifth added in round 2). P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-TYPE-FIRST and P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-RAW-AFTER-LITERAL are the positives that fail if the exemption widens to a `type` written before the copy, or to a literal that another object follows.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-TYPE-FIRST",
    kind: "positive",
    cls: "`type`-admitting allow-list behind a fixed-list guard whose exit hands a helper a copy with a literal `type` written BEFORE the copied object",
    location: "src/owasp-react/prop-spread-allowlist-input-type-guard-copy-type-first.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1686 fix round 1, the adversarial half of N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-TYPE-FIXED. Four components guard `type` against a fixed list and the failing exit hands a helper a copy that writes a literal `type` FIRST (`{ type: \"text\", ...x }`, `Object.assign({ type: \"text\" }, x)`, each bare and in a block): the copied object's own `type` key is written after it and wins, so the caller still chooses the type. MEASURED 2026-11-07 (semgrep 1.173.0): reported by the first version of the arms, and still reported with the override exemption. Semgrep reads the keys of an object pattern in any order, so an exemption written as `{..., ...$X, ..., type: \"...\", ...}` silenced the two spread shapes (measured: 2 of 4 reported); the object text is matched by regex instead (it must end in a literal `type` key). src/cli/quick-scan.test.ts counts four findings in the file.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-RAW-AFTER-LITERAL",
    kind: "positive",
    cls: "`type`-admitting allow-list behind a fixed-list guard whose exit hands a helper a copy whose literal `type` is followed by the caller's own object",
    location: "src/owasp-react/prop-spread-allowlist-input-type-guard-copy-raw-after-literal.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1686 fix round 2, the third half of N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-TYPE-FIXED. Four components guard `type` against a fixed list and the failing exit hands a helper a copy whose literal `type` is followed by another object that carries the caller's `type`: `Object.assign({}, x, { type: \"text\" }, userInput)` (bare and in a block), `Object.assign({}, x, { type: \"text\" }, x)`, and `{ ...x, type: \"text\", ...userInput }`. The last object written wins, so the caller still chooses the type. MEASURED 2026-11-07 (semgrep 1.173.0): round 1's exemption took ANY later Object.assign argument ending in a literal `type` as fixing it and silenced the three Object.assign components (1 of 4 reported at 274f871a); the exemption now requires the literal-type object to be the LAST argument, and all four are reported. The spread shape was already reported because the object text no longer ends in the literal. src/cli/quick-scan.test.ts counts four findings in the file.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-EXPORTED-LIST",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input behind a guard over a list that another module mutates",
    location: "src/owasp-react/prop-spread-allowlist-input-type-exported-list.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1550 planted it as a measured gap and GitLab #1678 closed it. This file exports `FIELD_TYPES = new Set([\"text\", \"email\"])` and guards the spread with it; prop-spread-allowlist-input-type-exported-list-plugin.ts imports it and calls `FIELD_TYPES.add(\"image\")`, so the caller can still make the input an image input. Semgrep reads one file at a time, so the rule alone reads the guard as a fixed list and clears the finding (MEASURED 2026-10-31, semgrep 1.173.0: zero results over both files). runCrossFileGuardListPass (src/scan/semgrep.ts, using crossFileMutatedGuardLists in src/scan/cross-file-guard-lists.ts) finds the exported-and-mutated list across the scan and re-runs the rule on this file with a synthetic mutation appended, so the finding is reported against the original file and line. Its benign twin, a list exported and only read elsewhere, is N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-EXPORTED-LIST-UNMUTATED.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-EXPORTED-LIST-UNMUTATED",
    kind: "negative",
    cls: "`type`-admitting allow-list spread onto a native input behind a guard over an exported list that no other module mutates",
    location: "src/owasp-react/prop-spread-allowlist-input-type-exported-list-unmutated.tsx",
    note: "GitLab #1678, the benign twin of P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-EXPORTED-LIST. The list is exported and another module imports it (prop-spread-allowlist-input-type-exported-list-unmutated-reader.ts) but only reads it (`FIELD_TYPES.has(...)`), so it stays a fixed list and the guard clears the finding. Proves the cross-file pass keys on a mutation in the importing file and not on a list being exported or imported.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES-REPORTED",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input behind a look-alike of a constraint shape that does not constrain it",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constraint-shapes-reported.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, the adversarial half of N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES. Twenty-five components, twenty-seven findings, each a look-alike of a shape the rule now clears and each still reported: a spread constant that sets no `type`, whose `type` is not a string literal (as an attribute and inside an object literal), that comes BEFORE the caller's object, or is a parameter; a positive guard whose list is mutated, read off the request, negated, ORed with another condition, tests another object, has the input in its else branch (an if, and a ternary), has it in both branches (two findings each, one for the if and one for the ternary), or only logs; an equality chain ORed with another condition, ANDed with a flag, joined by `||`, compared to a non-literal, with no exit, whose exit renders the input, on another object, or inside a try. MEASURED 2026-10-31 (semgrep 1.173.0): all reported before and after the change, so each is a guard on the new arms: widening an arm (dropping the string-literal requirement, the else exclusion, the fixed-list conditions, the last-spread requirement, the single-object requirement) clears the matching component, shown by the mutation runs recorded on the MR.",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a later constant spread that is itself mutated",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, found by the MR !128 acceptance verifier (probes p03 and p19). Twenty-six components (thirteen from the first two rounds, thirteen from the third: cast, non-null, satisfies, ||, ??, && and comma wrappers, three deletes, an array callback) spread a same-file constant whose declaration sets `type` to a string literal after the caller's allow-listed object, the shape N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES clears, but the constant does not stay fixed: a property is assigned on it (`FIXED.type = <request>`, attribute form), Object.assign writes request data into it (object-literal form), it is held under a second name (const, var, reassigned `let`), it is passed to a function that sets `type`, an index is assigned under a request-chosen key, it is stored in an object literal or an array, handed to a constructor, picked by a ternary (both arms), or returned from a function. MEASURED 2026-11-01 (semgrep 1.173.0): with every arm removed 0 of 26 are reported, and removing one arm at a time drops this file's count by exactly the components only that arm reads (property assignment 1, index assignment 1, plain-name alias 4, non-null 1, satisfies 1, each of the four ||/?? forms 1, && 1, comma 1, delete property 2 (plain and cast), delete index 1, array callback 1, holder object 1, holder array 1, ternary then 1, ternary else 1, constructor 1, return 1, call argument 2 (it also reads Object.assign)); the function-above forms live in the HOISTED rows. The boundary is the list in the rule message; every other way of changing the constant is not read and the spread stays cleared, tracked as a class on GitLab #1690 (log 2026-11-01-sweep-1478-mutants4.log, mutant YAMLs beside it).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a hoisted function assigns",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, the hoisted twin of P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED: a function declared above the constant assigns `HOISTED_TYPE.type`, so the assignment runs against the constant although it precedes the declaration. MEASURED 2026-10-31 (semgrep 1.173.0): reported with the hoisted-function arm, cleared without it. The arm matches any function above that assigns some object's `type` (Semgrep does not unify a name bound before its declaration with the later one, MEASURED: the name-tied form never matched), which disqualifies the constant arms for everything below it and costs precision only; an Object.assign or a mutator call in a hoisted function is not read (GitLab #1690).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-ARROW-TYPE",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (an arrow function bound above the constant assigns `.type` (probe m01))",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-arrow-type.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 3: an arrow function bound above the constant assigns `.type` (probe m01). MEASURED 2026-11-01 (semgrep 1.173.0): reported, and silent with the arrow/function-expression arms removed (Semgrep treats an arrow and a function expression as the same pattern, so one arm pair reads all four files; removing the type arm silences the two type files, the index arm the two index files; mutants in 2026-11-01-sweep-1478-mutants4.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-ARROW-INDEX",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (an arrow function bound above the constant writes through an index (probe m03))",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-arrow-index.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 3: an arrow function bound above the constant writes through an index (probe m03). MEASURED 2026-11-01 (semgrep 1.173.0): reported, and silent with the arrow/function-expression arms removed (Semgrep treats an arrow and a function expression as the same pattern, so one arm pair reads all four files; removing the type arm silences the two type files, the index arm the two index files; mutants in 2026-11-01-sweep-1478-mutants4.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-FNEXPR-TYPE",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (a function expression bound above the constant assigns `.type` (probe m02))",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-fnexpr-type.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 3: a function expression bound above the constant assigns `.type` (probe m02). MEASURED 2026-11-01 (semgrep 1.173.0): reported, and silent with the arrow/function-expression arms removed (Semgrep treats an arrow and a function expression as the same pattern, so one arm pair reads all four files; removing the type arm silences the two type files, the index arm the two index files; mutants in 2026-11-01-sweep-1478-mutants4.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-FNEXPR-INDEX",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (a function expression bound above the constant writes through an index)",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-fnexpr-index.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 3: a function expression bound above the constant writes through an index. MEASURED 2026-11-01 (semgrep 1.173.0): reported, and silent with the arrow/function-expression arms removed (Semgrep treats an arrow and a function expression as the same pattern, so one arm pair reads all four files; removing the type arm silences the two type files, the index arm the two index files; mutants in 2026-11-01-sweep-1478-mutants4.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-LET-TYPE",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (an arrow function bound with `let` above the input assigns `.type` (probes p17, q13))",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-let-type.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 4: an arrow function bound with `let` above the input assigns `.type` (probes p17, q13). Only the const-bound arrow arms read this before the let/var arms were added (let and var bindings cleared the spread). MEASURED 2026-11-01 (semgrep 1.173.0): reported, silent with the let/var arm for its form removed (mutants in 2026-11-01-sweep-1478-mutants5.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-LET-INDEX",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (an arrow function bound with `let` above the input writes through an index (probe q03))",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-let-index.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 4: an arrow function bound with `let` above the input writes through an index (probe q03). Only the const-bound arrow arms read this before the let/var arms were added (let and var bindings cleared the spread). MEASURED 2026-11-01 (semgrep 1.173.0): reported, silent with the let/var arm for its form removed (mutants in 2026-11-01-sweep-1478-mutants5.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-VAR-TYPE",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (a function expression bound with `var` above the input assigns `.type` (probes q01, q02))",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-var-type.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 4: a function expression bound with `var` above the input assigns `.type` (probes q01, q02). Only the const-bound arrow arms read this before the let/var arms were added (let and var bindings cleared the spread). MEASURED 2026-11-01 (semgrep 1.173.0): reported, silent with the let/var arm for its form removed (mutants in 2026-11-01-sweep-1478-mutants5.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-VAR-INDEX",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a function bound above it mutates (a function expression bound with `var` above the input writes through an index)",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-var-index.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, MR !128 verifier round 4: a function expression bound with `var` above the input writes through an index. Only the const-bound arrow arms read this before the let/var arms were added (let and var bindings cleared the spread). MEASURED 2026-11-01 (semgrep 1.173.0): reported, silent with the let/var arm for its form removed (mutants in 2026-11-01-sweep-1478-mutants5.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-BRACKET",
    kind: "positive",
    cls: "`type`-admitting allow-list spread onto a native input before a constant that a hoisted function index-assigns",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constant-mutated-hoisted-bracket.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1548, the MR !128 verifier's probe x19: a function declared above the constant writes `HOISTED_INDEXED[key] = value`, so the write runs against the constant although it precedes the declaration. MEASURED 2026-11-01 (semgrep 1.173.0): reported with the hoisted index-assignment arm, cleared without it (mutant hoisted_bracket_removed in 2026-11-01-sweep-1478-mutants3.log).",
  },
  {
    id: "P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-LOOP-INLINE",
    kind: "positive",
    cls: "`type`-admitting for-of copy over an inline array literal, spread onto a native input",
    location: "src/owasp-react/prop-spread-allowlist-input-type-loop-inline.tsx",
    match: ["allowlist-admits-type"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "GitLab #1546/#1517. harvey-jsx-prop-spread-injection now clears a for-of copy over an inline array literal of string literals, which would have left `for (const k of [\"placeholder\", \"type\"]) ...` spread onto an <input> reported by neither rule. harvey-jsx-prop-allowlist-admits-type carries the inline loop spelling (plain and `as const`) so the type-admitting list is still reported, at review tier. MEASURED 2026-10-31 (semgrep 1.173.0): before the change both components were reported by harvey-jsx-prop-spread-injection at High; after, by the type rule once each.",
  },
  {
    id: "P-OWASP-REACT-PROP-LOOP-INLINE-LIST-UNSAFE",
    kind: "positive",
    cls: "Key-by-key copy over an inline array literal that holds a non-literal member, then spread",
    location: "src/owasp-react/prop-spread-loop-inline-list-unsafe.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "GitLab #1546, the adversarial half of N-OWASP-REACT-PROP-LOOP-INLINE-LIST. Five loops iterate an array LITERAL with one member that is not a string literal (a request field, a spread of a request field, a template literal that interpolates one, a string concatenated with one, a nested array that holds one), so the caller still chooses the prop names. MEASURED 2026-10-31 (semgrep 1.173.0): all five reported before and after; loosening the literal-list regex to accept any array literal clears them (the mutation run is recorded on the MR). The `raw.fields` and `Object.keys(raw)` loops remain P-OWASP-REACT-PROP-LOOP-ATTACKER-ALLOWLIST and P-OWASP-REACT-PROP-LOOP-OWN-KEYS.",
  },
  {
    id: "N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES",
    kind: "negative",
    cls: "`type`-admitting allow-list spread onto a native input after a later constant spread, a positive guard or an equality chain",
    location: "src/owasp-react/prop-spread-allowlist-input-type-constraint-shapes.tsx",
    note: "GitLab #1548. Twelve components each filter through an allow-list that names `type`, spread onto an <input>, and constrain the type in a shape the rule did not read before: a later spread of a same-file constant whose `type` is a string literal (attribute form, with a following attribute, and inside an object literal), a positive guard whose branch holds the input (an if, an if with a block, a ternary, an &&, and an inline list), and an equality chain that returns, returns after logging, or throws unless the type is one of one to three literals. MEASURED 2026-10-31 (semgrep 1.173.0): all twelve reported before the change, all silent after. P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES-REPORTED is the positive that fails if any arm is widened.",
  },
  {
    id: "N-OWASP-REACT-PROP-LOOP-INLINE-LIST",
    kind: "negative",
    cls: "Untrusted props copied key-by-key from an inline array literal of string literals before the spread",
    location: "src/owasp-react/prop-spread-loop-inline-list.tsx",
    note: "GitLab #1546. `for (const k of [\"placeholder\", \"disabled\"]) if (k in raw) safe[k] = raw[k]`, plain, `as const` and single-quoted, spread onto a component, plus a type-naming literal list whose <input> has a later `type` attribute and a list that omits `type`. The keys are source text, so no attacker-chosen name can reach the component; harvey-jsx-prop-spread-injection reported all five before the loop sanitizer accepted a list of string literals. MEASURED 2026-10-31 (semgrep 1.173.0): five reported before, none after, from either prop-spread rule. P-OWASP-REACT-PROP-LOOP-INLINE-LIST-UNSAFE is the positive that keeps the sanitizer honest.",
  },
  {
    id: "P-OWASP-REACT-PROP-LITERAL-RESPREAD",
    kind: "positive",
    cls: "Untrusted object spread back into an object literal before the JSX spread",
    location: "src/owasp-react/prop-spread-literal-respread.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "#1237/#1344: the ADVERSARIAL half of the literal-pick exclusion. `{...{ placeholder: \"Name\", ...raw }}` is an object literal, so the structural exclusion added for prop-spread-literal-pick.tsx would clear it — except the literal spreads the untrusted object straight back in, so every name in `raw`, dangerouslySetInnerHTML included, still reaches the component. Planted so the exclusion is falsifiable in the one way it is spoofable, rather than trusted because it sounds structural (#989/#1066). MEASURED 2026-07-27: fires with the exclusion in place.",
  },
  {
    id: "N-OWASP-REACT-PROP-LITERAL-PICK",
    kind: "negative",
    cls: "JSX spread of an object literal whose prop names are source literals",
    location: "src/owasp-react/prop-spread-literal-pick.tsx",
    note: "#1237/#1344: harvey-jsx-prop-spread-injection fired High on `{...{ placeholder: raw.placeholder, disabled: raw.disabled }}` — MEASURED 2026-07-27. The rule's own message says the weakness is that \"the caller chooses which props the component receives\"; here the prop NAMES are literals in the source, so no name can be injected and the sink does not exist (a tainted value reaching `placeholder` is a different question and not XSS). The existing negative prop-spread-allowlisted.tsx could not catch this: it uses the single `Object.fromEntries(...filter(...includes))` spelling the rule lists as a sanitizer, so \"the planted negative stays silent\" was satisfiable by matching one literal spelling — the #1191 lesson one level up. NOT fixed by a widened sanitizer, which would have traded precision for silently-cleared bugs; fixed structurally, with P-OWASP-REACT-PROP-LITERAL-RESPREAD as the adversarial control. The loop-copy allowlist spelling (`for (const k of ALLOWED) safe[k] = raw[k]`) was the residual left open here; it is CLOSED by the #1237(a) rows below, again with adversarial positives rather than a bare widening.",
  },
  // #1237(a) — the residual the literal-pick fix left open: the OWASP sheet's remedy written
  // IMPERATIVELY. MEASURED 2026-07-31, `for (const k of ALLOWED_PROPS) if (k in raw) safe[k] =
  // raw[k]` fired at High, so the rule was reporting a correct fix. Cleared by a sanitizer arm whose
  // whole guard is that $ALLOW must be a bare identifier — the key must come from somewhere other
  // than the untrusted object. The two positives below are the shapes that spoof a looser version of
  // that arm; drop the identifier constraint and both go silent, which is the #989/#1066 trade.
  {
    id: "N-OWASP-REACT-PROP-LOOP-ALLOWLIST",
    kind: "negative",
    cls: "Untrusted props copied key-by-key from a named allowlist before the spread",
    location: "src/owasp-react/prop-spread-loop-allowlist.tsx",
    note: "#1237(a): `for (const k of ALLOWED_PROPS) if (k in raw) safe[k] = raw[k]` — the same remedy prop-spread-allowlisted.tsx expresses functionally. MEASURED 2026-07-31 before the fix: harvey-jsx-prop-spread-injection fired High here, so the rule flagged a correct fix, and the existing negative could not catch that because it matched the ONE spelling the sanitizer list named (the #1191 lesson, one level up, for the second time in this rule). Its adversarial siblings are prop-spread-loop-own-keys.tsx and prop-spread-loop-tainted-list.tsx — one file each, so no row can satisfy another's relevance check.",
  },
  {
    id: "P-OWASP-REACT-PROP-LOOP-OWN-KEYS",
    kind: "positive",
    cls: "Key-by-key copy iterating the untrusted object's OWN keys, then spread",
    location: "src/owasp-react/prop-spread-loop-own-keys.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "#1237(a) adversarial control: `for (const k of Object.keys(raw)) safe[k] = raw[k]` is a for-of copy that looks exactly like the negative above, and every prop name is still the caller's choice — dangerouslySetInnerHTML reaches the component. It must keep firing, which is what makes the sanitizer's identifier constraint falsifiable rather than merely plausible. MEASURED 2026-07-31: fires with the arm in place, goes silent without the constraint.",
  },
  {
    id: "P-OWASP-REACT-PROP-LOOP-ATTACKER-ALLOWLIST",
    kind: "positive",
    cls: "Key-by-key copy whose allowlist comes out of the untrusted object",
    location: "src/owasp-react/prop-spread-loop-tainted-list.tsx",
    match: ["prop-spread-injection"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "#1237(a) adversarial control: `for (const k of raw.fields) safe[k] = raw[k]` — structurally identical to the safe form apart from where the key list originates, which is exactly the difference the sanitizer has to read. MEASURED 2026-07-31: a first attempt that excluded only `Object.keys(...)` cleared this one silently; constraining $ALLOW to a bare identifier is what brings it back. Its own bound is stated in the rule message and measured: the same allowlist laundered through a local const (`const allowed = raw.fields; for (const k of allowed) ...`) is NOT reported — the one-hop indirection the .has/.includes arm has always had.",
  },
  {
    id: "N-RSC-PARAM-PLAIN-PARAMETER",
    kind: "negative",
    cls: "A plain function parameter named `params` / `searchParams` in server-internal code",
    location: "src/lib/job-runner.ts",
    reviewTierHits: ["src.scan.rules.semgrep.harvey-lib-command-injection", "src.scan.rules.semgrep.harvey-lib-path-traversal"],
    note: "#1344: the FP twin of P-OWASP-REACT-RSC-SSRF, and the row that makes #1240's source falsifiable. That source reaches `params.<field>` by NAME; its only guard excluded a name bound by ASSIGNMENT, and a function parameter is never assigned. MEASURED 2026-07-27 on this file against its own twin with the parameter renamed to `opts`: 6 findings vs 3 — a name-dependent delta of 3 on a scheduler job runner with no request anywhere near it, including `harvey-command-injection` at Critical / precisionTier \"high\", which is GRADED and therefore drops a repo's free-tier letter. The two recorded review-tier rows are the pre-existing `harvey-lib-*` family, which flags exported-function parameters as library entry points BY DESIGN (see NARROW_BY_DESIGN in shared-sources.test.ts) — they fire identically on the renamed twin, so they are name-INdependent and are not this defect. Fixed by excluding a plain-identifier parameter binding. #1544 CORRECTED THE SOUNDNESS ARGUMENT RECORDED HERE: it used to read that the exclusion is sound because the real RSC shape is destructured and therefore unmatchable by semgrep OSS, which was ASSUMED and is false — MEASURED 2026-07-31 (semgrep 1.164.0), `function $F(..., { ..., $B, ... }: $T, ...) { ... }` matches the RSC fixture, and the destructuring binding is now a REQUIRED conjunct of the source rather than something inferred from the name. The exclusion is kept as a second, independent narrowing, so this row still fails if it is widened away, and P-OWASP-REACT-RSC-SSRF still fails if the source is widened too far. N-RSC-PARAM-NON-PARAM-BINDING is the row that keeps the new requirement falsifiable.",
  },
  {
    id: "N-RSC-PARAM-NON-PARAM-BINDING",
    kind: "negative",
    cls: "`params` / `searchParams` bound by a loop variable, an array destructure, or an import",
    location: "src/lib/job-queue.ts",
    note: "#1544: the row that makes the DESTRUCTURING REQUIREMENT falsifiable, as job-runner.ts does for the plain-parameter exclusion. Three bindings that are not parameters at all — a for-of loop variable over DB rows, `const [searchParams] = loadQueue()`, and an imported module constant — none reachable from a request. MEASURED 2026-07-31 (semgrep 1.164.0) against the pre-#1544 rule files: this file produced 3 findings, `harvey-command-injection` at ERROR/Critical on the loop variable (GRADED, so it drops a repo's free-tier letter) plus two `harvey-path-traversal`; with the binding requirement it produces 0, while job-runner.ts's three `harvey-lib-*` review rows and P-OWASP-REACT-RSC-SSRF are unchanged. The pre-#1544 three not-insides could see none of these shapes: on all three the block fired exactly as an unguarded bare name did, which is why the parameter exclusion alone was never the discriminator it was recorded as.",
  },
  {
    id: "P-CLIENT-HOOK-URL-PARAM",
    kind: "positive",
    cls: "Client component reads a URL param through an array-destructured hook, then interpolates it into a storage path",
    location: "src/owasp-react/client-hook-url-param.tsx",
    match: ["path-traversal"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "#1544 planted this as the ONE row the destructuring requirement costs (full history in that entry's prior note, preserved in git blame) — modelled on carbon (crbnos/carbon@92e19c0) apps/erp/app/modules/production/ui/Jobs/JobBillOfProcess.tsx:444 → :655, `const [params] = useUrlParams()` reaching `storage.from('private').upload(...)`. #1708 CLOSES THE GAP: harvey-path-traversal's `pattern-sources` now carries `*client_url_source` alongside `*request_source` (src/scan/rules/semgrep/injection.yml) because its Supabase Storage sink is a supabase-js call reachable directly from a client component — the exact mechanism this fixture models. Re-tiered from `expectedTier: \"none\"`/`gapKind: \"measured-gap\"` to a normal review-tier positive, matching the WARNING/harveySeverity-High the rule already carries; `neighbourTaxonomies` dropped because it is meaningless off a `none` row (misplacedNeighbourDeclarations, src/scan/calibration/graduation.ts) and this row no longer needs a graduation-guard exclusion list — it is graduated. MEASURED 2026-08-01, semgrep 1.164.0: `semgrep --config src/scan/rules/semgrep/injection.yml` on this fixture reports `harvey-path-traversal` on its `storage.from('private').upload(...)` call, and nothing at all before #1708. The source it arrives on is injection.yml's `x-client-url-source`, which is a NARROWING of xss.yml's `x-dom-source` rather than a copy — the receiver-agnostic `$SP.get(...)` and `$RT.query.$K` arms are scored against four benign negatives in targets/calibration/src/client-url-source/.",
  },
  {
    id: "N-OWASP-REACT-PROP-SHAPED",
    kind: "negative",
    cls: "Only the two fields the child renders are projected out before the prop",
    location: "src/owasp-react/oversharing-props-shaped.tsx",
    note: "#1252: the sheet's own remedy — same account type, same Avatar, the only difference being the projection. Moved out of the positive's file by #1252 for the reason #1237 and #1238 both hit in this directory: while it shared that location the positive's own finding satisfied its relevance check and it could only score trivially.",
  },
  {
    id: "N-OWASP-REACT-PROP-BENIGN-OBJECT",
    kind: "negative",
    cls: "Whole domain object passed as one prop, with nothing sensitive in its type",
    location: "src/owasp-react/oversharing-props-benign.tsx",
    note: "#1252: the harder negative, and the one the shaped twin structurally cannot be. It fully satisfies the SYNTACTIC half of the rule — a whole domain object handed to a component as a single prop — and is correct code because the type carries nothing sensitive. A rule that fires here has stopped reading the type and become 'any object passed as a prop', which on a real repo is hundreds of rows. `email` is in the type deliberately: it is the field most likely to be swept into a sensitive-name list, and a profile component legitimately renders it.",
  },
  {
    id: "N-OWASP-REACT-SHAPED-BOUNDARY",
    kind: "negative",
    cls: "Server Component passes only the two fields the Client Component renders",
    module: "M9",
    location: "src/owasp-react/rsc-boundary-shaped.tsx",
    note: "UserProfileShaped passes name and avatarUrl individually instead of the row — the same query and the same Client Component, so the ONLY difference is the projection. #1238 moved it out of the positive's file: while the positive produced nothing this row could not fail, and once the positive fires a negative sharing its location is satisfied by the positive's own finding and can only be scored trivially. Confirmed silent 2026-07-27 against the widened row-read shape, which is exactly what it now guards.",
  },

  // ---------------------------------------------------------------------------------------------
  // NEGATIVES FOR THE MERGED-SHEET ADDITIONS (GitLab #707, 2026-10-22) — the merged sheet's own
  // remedies, each in its own file so no positive's finding can stand in for it.
  // ---------------------------------------------------------------------------------------------
  {
    id: "N-OWASP-REACT-JSON-STATE-SERIALIZED",
    kind: "negative",
    cls: "The same hydration payload serialized with serialize-javascript instead of JSON.stringify",
    location: "src/owasp-react/ssr-json-state-serialized.tsx",
    reviewTierHits: ["src.scan.rules.semgrep.harvey-dangerously-set-inner-html-prop"],
    note: "Merged sheet's remedy for P-OWASP-REACT-JSON-STATE-JSX: serialize-javascript escapes `<`, `>`, `/` and the U+2028/2029 separators, so `</script>` inside a state string cannot end the element. MEASURED 2026-10-22: silent at high tier. It draws the review-tier harvey-dangerously-set-inner-html-prop row, recorded as accepted noise because that rule reports ANY non-literal reaching __html and says in its own message that it cannot see what produced the value — and it is the evidence for the positive's gap: the identical finding appears on the unescaped twin, so the rule does not distinguish the two. GitLab #1513 landed that detector, harvey-json-state-injection: MEASURED 2026-10-27 it is silent here, so this row now fails if the new rule stops telling the remedy from the defect.",
  },
  {
    id: "N-OWASP-REACT-JSON-STATE-ESCAPED",
    kind: "negative",
    cls: "Hydration and JSON-LD payloads with `<` escaped after JSON.stringify",
    location: "src/owasp-react/ssr-json-state-unescaped-fixed.tsx",
    reviewTierHits: ["src.scan.rules.semgrep.harvey-dangerously-set-inner-html-prop"],
    note: "GitLab #1513: the remedy Next.js documents for JSON-LD, `JSON.stringify(x).replace(/</g, ...)`, plus the template-literal spelling with `.replaceAll(\"<\", ...)`. MEASURED 2026-10-27: harvey-json-state-injection is silent on both. The review-tier harvey-dangerously-set-inner-html-prop row is the same accepted noise N-OWASP-REACT-JSON-STATE-SERIALIZED records: that rule reports any non-literal reaching __html.",
  },
  {
    id: "N-OWASP-REACT-ROUTER-STATE-BENIGN",
    kind: "negative",
    cls: "Router state carrying a return path, a session id, an OAuth code and vocabulary look-alikes",
    location: "src/owasp-react/router-state-secret-safe.tsx",
    note: "GitLab #1515: `navigate(to, { state: { from, sessionId, code } })` and a Link whose state holds `tokenizer`, `secretary` and `passwordlessEnabled`. The first proves the url-param rule's deliberate omissions (`session`, `code`) carried over unchanged; the second that the vocabulary is matched as a WORD of the key, not a substring. A widening of either fails this row.",
  },
  {
    id: "N-OWASP-REACT-RESOURCE-URL-ORIGIN-ALLOWLIST",
    kind: "negative",
    cls: "Query-string URL checked against an allow-list of origins before it reaches an iframe src",
    location: "src/owasp-react/resource-url-origin-allowlist.tsx",
    note: "Merged sheet's remedy for P-OWASP-REACT-RESOURCE-URL-ORIGIN: the destination is compared against a fixed set of expected ORIGINS, not just a scheme. MEASURED 2026-10-22: fully silent. It was silent before GitLab #1514 for the trivial reason that nothing read the class; harvey-unvalidated-resource-origin now reads it and clears this form through its origin-gated-return sanitizer, so the row fails if that sanitizer stops recognising the remedy.",
  },
  {
    id: "N-OWASP-REACT-RESOURCE-URL-MAP-GET",
    kind: "negative",
    cls: "A Map lookup, not the page address, reaches an iframe src",
    location: "src/owasp-react/resource-url-map-get-safe.tsx",
    note: "GitLab #1595: a module-constant Map looked up by a prop. MEASURED 2026-11-05 firing harvey-unvalidated-resource-origin before #1595 (the shared *dom_source's bare `$SP.get(...)`), with a message claiming the URL came from the query string; silent once the rule's sources are bound to the page address.",
  },
  {
    id: "N-OWASP-REACT-RESOURCE-URL-SETTINGS-GET",
    kind: "negative",
    cls: "A settings-store read, not the page address, reaches an iframe src",
    location: "src/owasp-react/resource-url-settings-get-safe.tsx",
    note: "GitLab #1595: `settings.get(\"dashboardUrl\")` into iframe src. MEASURED 2026-11-05 firing before #1595 for the same reason as N-OWASP-REACT-RESOURCE-URL-MAP-GET; silent after.",
  },
  {
    id: "N-OWASP-REACT-RESOURCE-URL-ALIAS-NOT-LOCATION",
    kind: "negative",
    cls: "Locals named and shaped like the page-address aliases that come from a widget store, a typed store parameter, a config object and a constant",
    location: "src/owasp-react/resource-url-alias-not-location-safe.tsx",
    note: "GitLab #1595 repair: `loc.search`, `r.query.embed`, destructured `search`/`query`/`href` and `new URL(href)` where nothing came from the page address. MEASURED 2026-11-05: silent with the repaired list; fires when the location-alias binding is widened to any assigned value, or the Location parameter type to any type.",
  },
  {
    id: "N-OWASP-REACT-RESOURCE-URL-BINDING-CROSS-NAMED",
    kind: "negative",
    cls: "Reads named like the page-address names but bound to a settings value, a widget-store router or a non-Location props key",
    location: "src/owasp-react/resource-url-binding-cross-named-safe.tsx",
    note: "GitLab #1755 and its second-verifier addition: `search` destructured from the location beside a `hash` read from a settings store, `query` destructured from a non-useRouter variable, a `loc` key typed as a store, and a store key beside a `Location` key. MEASURED 2026-11-09 (semgrep 1.173.0): the main rule fired once (the settings `hash`, with the page-address message); silent with the destructure arm requiring the read to be the bound name; the one finding returns with that comparison deleted. P-OWASP-REACT-RESOURCE-URL-DESTRUCTURED-SEARCH keeps firing.",
  },
  {
    id: "N-OWASP-REACT-SSR-DOMPURIFY-JSDOM",
    kind: "negative",
    cls: "DOMPurify on the server with a jsdom window supplied, in an async Server Component",
    location: "src/owasp-react/ssr-dompurify-jsdom.tsx",
    note: "The merged sheet's REVERSED recommendation: 'To use DOMPurify in Node.js, follow its server-side setup with a current, supported DOM implementation such as jsdom.' The pinned revision said DOMPurify cannot run there. The module supplies its own DOM through `createDOMPurify(new JSDOM(\"\").window)`, so it is not P-OWASP-REACT-SSR-SANITIZER's defect, and the detector clears it on the jsdom import. MEASURED 2026-10-22 (live Semgrep run, no SEM-00): fully silent, with the instance named `DOMPurify` as DOMPurify's own documentation names it. The SAME recipe with the instance named `purify` draws a HIGH-tier harvey-dangerously-set-inner-html finding — a false positive on the sheet's recommended form, indistinguishable from a locally defined fake sanitizer in the same position — so it was deliberately not committed as a row while it would have failed the free-count gate. GitLab #1518 fixed it: the alias is N-OWASP-REACT-SSR-DOMPURIFY-ALIAS and the fake-sanitizer twin is P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE.",
  },
  {
    id: "N-OWASP-REACT-SSR-DOMPURIFY-ALIAS",
    kind: "negative",
    cls: "Server-side DOMPurify instance from createDOMPurify(jsdom) under a name other than DOMPurify",
    location: "src/owasp-react/ssr-dompurify-jsdom-alias.tsx",
    note: "GitLab #1518. The merged sheet's jsdom recipe with the instance named `purify`, rendered from a CMS body and from the query string. MEASURED 2026-10-22: the CMS form drew the HIGH-tier harvey-dangerously-set-inner-html and the review-tier -prop rule, a false positive on the recipe the sheet recommends. The five XSS rules that list DOMPurify.sanitize (base.yml harvey-dangerously-set-inner-html, xss.yml harvey-dom-innerhtml, -stored and -prop, injection.yml harvey-html-template-literal) now clear `$P.sanitize(...)` where `$P` is a const initialised by calling the default export of \"dompurify\" and its `.sanitize` is never reassigned. MEASURED 2026-10-30 (semgrep 1.173.0): fully silent. The query-string component is what makes this row able to fail at HIGH tier when the instance arm is removed; its twin is P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE. The file also carries one sink for each of the other three rules (a DOM innerHTML assignment from location.hash, a Supabase-read body, an Express res.send of an HTML template literal), each drawing its rule on main's rules and silent with the bound instance arm; their fake twins are P-OWASP-REACT-SSR-DOMPURIFY-FAKE-DOM, -FAKE-STORED and -FAKE-SEND.",
  },
  {
    id: "N-OWASP-REACT-SSR-DOMPURIFY-DEFAULT-ALIAS",
    kind: "negative",
    cls: "The default export of dompurify under a name other than DOMPurify, called as an instance",
    location: "src/owasp-react/ssr-dompurify-default-alias.tsx",
    note: "GitLab #1639, the second shape left after #1518. `import DP from \"dompurify\"; DP.sanitize(x)`: the default export is itself a DOMPurify instance, and only an instance BUILT by calling it was cleared. MEASURED 2026-11-09 (semgrep 1.173.0, `validate-calibration`): with the binding arm the row is cleared and the gate exits 0; with base.yml, xss.yml and injection.yml reverted to main the row is a high-tier FALSE POSITIVE in the free count and the gate exits 1. The fixture is a client module because the same import in an async Server Component is P-OWASP-REACT-SSR-SANITIZER's defect. The arm clears `$P.sanitize(...)` when `$P` is the default import (or require) of \"dompurify\" or \"isomorphic-dompurify\" and its `.sanitize` is never reassigned, so a local object with a `sanitize` method stays reported: P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE and its -DOM, -STORED and -SEND siblings are the failing direction.",
  },
  {
    id: "N-OWASP-REACT-SSR-DOMPURIFY-ISOMORPHIC",
    kind: "negative",
    cls: "The default export of isomorphic-dompurify under a name other than DOMPurify, called as an instance",
    location: "src/owasp-react/ssr-dompurify-isomorphic.tsx",
    note: "GitLab #1639. `import purify from \"isomorphic-dompurify\"; purify.sanitize(x)`. The issue asked for `createDOMPurify` imported from isomorphic-dompurify, but MEASURED 2026-11-09 (npm pack isomorphic-dompurify 4.7.0, dist/index.d.ts): the package exports a DOMPurify instance as its default and has no createDOMPurify, so the real shape is the default export under an alias, the same shape as N-OWASP-REACT-SSR-DOMPURIFY-DEFAULT-ALIAS with a different module. MEASURED 2026-11-09 (semgrep 1.173.0, `validate-calibration`): with the binding arm the row is cleared and the gate exits 0; with base.yml, xss.yml and injection.yml reverted to main it is a high-tier FALSE POSITIVE in the free count and the gate exits 1. The twins that keep firing are the P-OWASP-REACT-SSR-DOMPURIFY-FAKE-* rows.",
  },
  {
    id: "P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE",
    kind: "positive",
    cls: "Local object with a sanitize method that returns its input, used like a DOMPurify instance",
    location: "src/owasp-react/ssr-dompurify-fake-instance.tsx",
    match: ["dangerously-set-inner-html"],
    expectedTier: "high",
    expectedSeverity: "High",
    mustCatch: true,
    note: "GitLab #1518, the #1066 shape: the adversarial twin of N-OWASP-REACT-SSR-DOMPURIFY-ALIAS. `fakePurify = { sanitize: (html) => html }` reads exactly like an instance, so a sanitizer recognised by spelling would clear it; the instance arm requires a const built from the dompurify import. mustCatch because it guards a sanitizer EXCLUSION, not a recall aspiration. MEASURED 2026-10-30 (semgrep 1.173.0): the query-string component draws harvey-dangerously-set-inner-html (high) and -prop (review); the CMS component draws -prop only, because a CMS read is not request input (N-OWASP-REACT-DSIH-NON-REQUEST-BODY).",
  },
  {
    id: "P-OWASP-REACT-SSR-DOMPURIFY-FAKE-DOM",
    kind: "positive",
    cls: "Fake DOMPurify-like instance on a DOM innerHTML assignment from location.hash",
    location: "src/owasp-react/ssr-dompurify-fake-instance-sinks.tsx",
    match: ["dom-innerhtml"],
    expectedTier: "high",
    expectedSeverity: "High",
    mustCatch: true,
    note: "GitLab #1518, the #1066 shape on the harvey-dom-innerhtml rule: a local object with a `sanitize` method that returns its input, in the position a DOMPurify instance takes. Its twin is the matching component in ssr-dompurify-jsdom-alias.tsx (N-OWASP-REACT-SSR-DOMPURIFY-ALIAS). mustCatch because it guards a sanitizer EXCLUSION. MEASURED 2026-10-30 (semgrep 1.173.0): reported; with the instance arm's import binding removed from every rule, silent.",
  },
  {
    id: "P-OWASP-REACT-SSR-DOMPURIFY-FAKE-STORED",
    kind: "positive",
    cls: "Fake DOMPurify-like instance on a Supabase-read body rendered through dangerouslySetInnerHTML",
    location: "src/owasp-react/ssr-dompurify-fake-instance-sinks.tsx",
    match: ["inner-html-stored"],
    expectedTier: "review",
    expectedSeverity: "High",
    mustCatch: true,
    note: "GitLab #1518, the #1066 shape on the harvey-dangerously-set-inner-html-stored rule: a local object with a `sanitize` method that returns its input, in the position a DOMPurify instance takes. Its twin is the matching component in ssr-dompurify-jsdom-alias.tsx (N-OWASP-REACT-SSR-DOMPURIFY-ALIAS). mustCatch because it guards a sanitizer EXCLUSION. MEASURED 2026-10-30 (semgrep 1.173.0): reported; with the instance arm's import binding removed from every rule, silent.",
  },
  {
    id: "P-OWASP-REACT-SSR-DOMPURIFY-FAKE-SEND",
    kind: "positive",
    cls: "Fake DOMPurify-like instance on request input in an HTML template literal sent with res.send",
    location: "src/owasp-react/ssr-dompurify-fake-instance-sinks.tsx",
    match: ["html-template-literal"],
    expectedTier: "review",
    expectedSeverity: "High",
    mustCatch: true,
    note: "GitLab #1518, the #1066 shape on the harvey-html-template-literal rule: a local object with a `sanitize` method that returns its input, in the position a DOMPurify instance takes. Its twin is the matching component in ssr-dompurify-jsdom-alias.tsx (N-OWASP-REACT-SSR-DOMPURIFY-ALIAS). mustCatch because it guards a sanitizer EXCLUSION. MEASURED 2026-10-30 (semgrep 1.173.0): reported; with the instance arm's import binding removed from every rule, silent.",
  },
  {
    id: "N-OWASP-REACT-DSIH-NON-REQUEST-BODY",
    kind: "negative",
    cls: "A `.body` read off a CMS object, not the request, reaching dangerouslySetInnerHTML",
    location: "src/owasp-react/dsih-non-request-body.tsx",
    reviewTierHits: ["src.scan.rules.semgrep.harvey-dangerously-set-inner-html-prop"],
    note: "GitLab #1518, criterion 3. harvey-dangerously-set-inner-html (base.yml) read `$REQ.query`/`$REQ.body` with `$REQ` unbound, so `article.body` off a CMS read was request input and drew the HIGH, free-count finding. `$REQ` now carries the canonical request-source block's name constraint (req, request, nextReq, nextRequest, httpReq, incoming, optionally `_`-prefixed). MEASURED 2026-10-30 (semgrep 1.173.0): silent at high tier. The review-tier prop row is accepted and listed: an unsanitized stored body reaching __html is that rule's class, and its message says a sanitized value can still appear there.",
  },
  {
    id: "N-OWASP-REACT-DSIH-LOCAL-DEFAULT",
    kind: "negative",
    cls: "DOMPurify with its default configuration, result held in a const, then rendered",
    location: "src/owasp-react/dsih-local-sanitized-default.tsx",
    note: "GitLab #1518 (added criterion): the default-configuration twin of N-OWASP-REACT-DSIH-NAMED-PROPS, written with `DOMPurify.sanitize` and with a bound jsdom instance named `purify`. MEASURED 2026-10-22 the DOMPurify form drew the review-tier -prop row; MEASURED 2026-10-30 (semgrep 1.173.0) fully silent once a const initialised directly by an accepted sanitizer is cleared.",
  },
  {
    id: "P-OWASP-REACT-DSIH-LOCAL-UNSANITIZED",
    kind: "positive",
    cls: "A local named like a sanitized value that holds a raw, fake-sanitized or re-pointed value",
    location: "src/owasp-react/dsih-local-unsanitized.tsx",
    match: ["dangerously-set-inner-html-prop"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    mustCatch: true,
    note: "GitLab #1518, the adversarial positives for the local-const exclusion in harvey-dangerously-set-inner-html-prop: `const clean = rawHTML`, `const clean = fakePurify.sanitize(rawHTML)` and `let clean = DOMPurify.sanitize(rawHTML); clean = `${clean}${rawHTML}``. MEASURED 2026-10-30 (semgrep 1.173.0): all three components draw the review-tier -prop row. An exclusion keyed on the local's name, or on any `.sanitize` call, or on `let`, would silence one of them.",
  },
  {
    id: "N-OWASP-REACT-DSIH-NAMED-PROPS",
    kind: "negative",
    cls: "The merged sheet's first example: DOMPurify with SANITIZE_NAMED_PROPS, result held in a local, then rendered",
    location: "src/owasp-react/dsih-named-props-sanitized.tsx",
    note: "Reproduced as the sheet writes it. MEASURED 2026-10-22: silent at high tier, and it drew the review-tier harvey-dangerously-set-inner-html-prop row because the sanitized value sits in `clean`, an identifier, before it reaches __html. GitLab #1518 cleared it: that rule now excludes a CONST initialised directly by a sanitizer call it already accepts inline, so this row's reviewTierHits entry was removed and the row is FULLY silent (MEASURED 2026-10-30, semgrep 1.173.0). The default-configuration twin is N-OWASP-REACT-DSIH-LOCAL-DEFAULT and the adversarial positives, a local holding a raw, fake-sanitized or re-pointed value, are P-OWASP-REACT-DSIH-LOCAL-UNSANITIZED. The SANITIZE_NAMED_PROPS option itself (DOM Clobbering hardening) is not a separate class: MEASURED 2026-10-22 in scratch, the same component with the DEFAULT configuration (`DOMPurify.sanitize(rawHTML)` into a local) draws the identical review-tier row, and the inline spelling WITH the option draws nothing, so the scanner sees the sanitizer call and never its options — which is why it is out-of-universe in the header.",
  },
  {
    id: "N-OWASP-REACT-URL-SAFE-HREF",
    kind: "negative",
    cls: "The merged sheet's safeHref: normalize with new URL, allow-list the scheme, render the normalized href",
    location: "src/owasp-react/url-safe-href.tsx",
    note: "Reproduced from the merged sheet's SafeLink. MEASURED 2026-10-22: fully silent. Its unsafe twin (`<a href={untrustedUrl}>` with the URL arriving as a prop) was also scanned, in scratch, and is ALSO silent — nothing at the call site says a prop is untrusted — so the unsafe form is out-of-universe rather than a positive row. A rule that ever fires on this safe form has stopped reading the scheme check.",
  },
];
