# mw-sole-authz: the confirmed gate shapes (GitLab #1001)

`mw-sole-authz` (`src/scan/mw-sole-authz.ts`) reports a Next.js route whose only authorization is its middleware. It claims this only where what it reads from the source proves the middleware matches a confirmed gate shape over that route. This note records what it reads, what it does not, and why.

## The ruling

**Operator ruling, 2026-11-02: narrow allowlist.** Three verifier rounds on MR !113 each found false gates: middlewares reported as an authorization layer when they let anonymous callers through. Each round found them in a different general reading of middleware control flow:

- name-based identity;
- a whole-module deny search;
- an anonymous-caller evaluator.

So the pass no longer evaluates middleware code. It recognizes a short, enumerated list of shapes, by literal and structural matching. It discloses every other middleware, by name, as not confirmed.

A fourth verifier round then ran 61 valid lookalike probes inside the two shapes. It found 15 false gates, two of them confirmed at runtime, plus two silent zeros. Every one came from a binding the shape names but did not resolve, or from a statement the shape allowed but did not constrain. The tightening below closes each one, and the probes are committed (see "The guards").

A fifth verifier round ran 53 more lookalikes and found 20 false gates. Three were confirmed on a real `next@16.2.10` server: D1 (the prefetch exemption), D3 (a dynamic route under a numeric-only matcher) and B10 (a 401 that copies `NextResponse.next()`'s headers). The principle is unchanged: **claim only what is provable from what the pass reads, and disclose everything else.** Round 7 therefore reads four more things before it claims anything:
- the matcher's conditions;
- every URL a dynamic route serves;
- the deny response's init, and the arguments the library calls get;
- the module around the gate, the app's next.config, its Next version and its tsconfig.

A sixth round ran 69 more lookalikes and found 12 false gates. Four were confirmed on `next@16.2.10`:
- N1 and N2: a next.config rewrite added after the literal;
- P1: a `(.*)` matcher over an optional catch-all;
- M11: a duplicate `matcher` key.

It also found disclosures whose reasons were wrong. Round 8 closes each class rather than each probe. next.config gets the module rule, duplicate keys are unresolved, an optional catch-all's bare URL is tested, version overrides are read, every environment form is resolved, and intercepting routes are counted.

**Operator ruling, 2026-11-03: scope the claim, then ship.** The eighth verifier found 8 false gates and 3 forgeable claims at round 10's head, every one from a build-time input or a version edge case the pass did not read. Rather than chase each input class, the claim says what it rests on. The client-facing evidence of every row now reads: "Scope of this claim: from the source as committed, this pass verified the gate's shape (read literally, not executed), the matcher, that next.config sets only keys it confirms leave routing and module resolution alone, that each verification library is a listed registry package with no override, and that the app's Next version is at or above the CVE-2025-29927 fix. It does not evaluate these build-time inputs: a Babel config, instrumentation.* files, committed .env* files, tsconfig path aliases in any file other than a tsconfig*.json or jsconfig*.json, and package.json browser, imports and exports aliases. Where it found one that could change the gate, it disclosed the middleware instead of making this claim." The old wording, "so it denies a caller with no session before anything else runs", was an absolute that went beyond what this pass reads, and a test refuses it.

Round 11 also makes the cheap fixes the ruling named, each a presence or version check (see "Build-time inputs" below). The remaining build-input classes, and a closed-world build-input allowlist, are tracked as a follow-up (GitLab #1720).

## Which function, and which matcher

**The entry point is the one Next runs.** `next@16.2.10` resolves the handler at `dist/build/templates/middleware.js:77`:

```js
const handlerUserland = (isProxy ? mod.proxy : mod.middleware) || mod.default;
```

`isProxy` is true for a `proxy.*` file. So a `middleware.*` file that exports `middleware` runs that export, never its default; a `proxy` export from a `middleware.*` file never runs. The pass resolves the entry the same way. It reads an exported binding only when the module binds it exactly once. A binding reassigned after its declaration, a re-export, an imported binding or `export *` is reported as an entry point this pass does not read.

**The middleware file** is any `middleware.*` or `proxy.*` beside an `app/` or `pages/` directory, or beside a `src/` that holds one. Every path in the target counts as evidence of that directory, including `page.mdx`: the registry passes the scan context's whole path inventory (GitLab #1705). Only these files can be gates:
- a `.ts`, `.tsx`, `.js` or `.jsx` file, which are Next's default `pageExtensions`. Any other suffix (`.mts`, `.mjs`, `middleware.page.ts`) is named in `M1-MWSOLE-01` with its extension as the reason.
- a file at one of the project's two convention levels, the project root or its `src/`. **Next 16 loads a middleware at either level, whichever holds the app.** This was measured on `next@16.2.10`: `src/middleware.ts` beside a root `app/` gated the page (probe L1), and so did a root `middleware.ts` beside `src/app` (probe F3), which until round 9 this note called "never loaded". Next 16 also treats both `/` and `/src` as convention levels (`dist/build/index.js`, the `isAtConventionLevel` test). That holds only from 16, so a middleware one level away from its app needs a Next provably 16 or later; otherwise it is disclosed with that reason. Routes are read only where Next serves them: a root `app/` or `pages/` if one exists, else `src/`. A `src/app` tree beside a root `app/` is not served, so it is not judged (L2). Two middleware or proxy files for one app make which one runs unresolved, so both are disclosed (L6, L7).
- a `middleware.*` file only where the app's Next is **provably patched for CVE-2025-29927**. Before the fix, a request carrying `x-middleware-subrequest` skipped middleware entirely. The fixed releases are 12.3.5, 13.5.9, 14.2.25 and 15.2.3, and 16.x was never affected (GHSA-f82v-jwr5-mffw). The seventh verifier confirmed the bypass on `next@15.1.0`: the gated page served its data to `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` (probe K3).
  - The installed version decides, from a `package-lock.json` beside the declaring package.json or the scan context's root lockfile. From the context it is the ROOT importer's own next (round 11, probes LK1, LK5, LK6): package-lock records it by path (`node_modules/next`, never a nested copy). With no such entry the pass discloses, even when the lockfile records a single next (round 12, probes X1-X3): that one may be a nested package's or another workspace importer's. A package-lock beside the manifest with no root next is disclosed the same way.
  - The installed version counts only when it satisfies what package.json declares (round 12, probe X5). A stale lockfile whose next falls outside the declaration (`"15.1.0"` declared, `16.2.10` locked) is disclosed: an install resolves the declaration, not the lockfile. The check is a small `satisfies` for the forms the pass accepts (`||` branches of one `^`, `~`, `>=`, `=` or bare comparator, with x/* wildcards and prereleases on the same X.Y.Z); any other form is disclosed. It agreed with npm's semver 7.8.5 on all 800 pairs of a 32-range by 25-version differential (`2026-11-03-sweep-1001-r19-semver-diff.log`). The calibration plant's pair, `^14.2.5` and 14.2.35, satisfies it.
  - A prerelease below 16 is never provably patched (round 11, V01 confirmed at runtime, V02). `14.3.0-canary.87` sorts above 14.2.25 but was published on 2024-05-28, ten months before the fix (MEASURED from the npm registry's publish times). Every 16.x release, prerelease or not, was published after 2025-10-10, after the fix.
  - Without one, every version the declared range admits must be patched. Each `||` branch is one comparator whose lower bound is patched. A `>=` branch must start on 15.2.3 or later, because `>=` reaches every later release line.
  - The calibration plant stays a gate because `targets/calibration/package-lock.json` installs next 14.2.35. Its manifest range `^14.2.5` alone would not prove it.
- a gate whose packages are what they claim. `next`, `next-auth`, `jose`, `jsonwebtoken`, `@supabase/ssr` and `server-only` are checked in every package.json from the app up to the root.
  - Where one of them is declared, it must be a registry version or range. `file:`, `link:`, `npm:` aliases, `workspace:`, git and URL specifiers are disclosed (K1, K2).
  - An npm override, yarn resolution or pnpm override naming one is disclosed, as is a `.pnpmfile.cjs` (its `readPackage` can rewrite any dependency, K4) or a `pnpm-workspace.yaml`.
  - A gate library the middleware imports (`next-auth`, `jose`, `jsonwebtoken`, `@supabase/ssr`) must be **listed** in a package.json from the app up to the root (operator ruling 2026-11-03). An unlisted one is disclosed with that reason: the import may resolve to a hoisted transitive copy, a stub or nothing, so the pass has not proved it is the library. Any of `dependencies`, `devDependencies`, `peerDependencies` or `optionalDependencies` counts. A listing in a sibling app does not: Node resolves upward from the importing file only. The Next CVE reason is checked first, so an app failing both is disclosed for the CVE.
  - To keep the calibration plant a gate, `targets/calibration/package.json` now lists `jsonwebtoken` `^9.0.2` and `next-auth` `^4.24.15` (round 11 raised its floor from 4.24.11, which OSV lists four advisories against, to 4.24.15, which has none: MEASURED 2026-11-03 by an api.osv.dev query; jsonwebtoken 9.0.2 has none either). The ruling asked for a range matching the lockfile version, but `targets/calibration/package-lock.json` has no entry for either package, so each is the plain caret range of a published release (MEASURED 2026-11-03 with `npm view`: the latest 9.x is 9.0.3 and the latest 4.x is 4.24.15, both inside those ranges). The manifest is part of the pinned OSV snapshot's input inventory, so `src/scan/__fixtures__/dry-run-osv/calibration-snapshot.json` was recaptured with `src/cli/dry-run-advisory-snapshot.ts`. The rows this moved are listed in MR !113's round-10 section.
- a `proxy.*` file only where the app's Next is **provably 16 or later**. Next runs `proxy.*` only from 16, so an older Next ignores the file (probe D9).
  - The version is read from the nearest `package.json` at or above the app that declares `next`. Every comparator of its range must have a lower bound of 16 or more.
  - The declared range proves the installed version only when nothing at or above the app can override it: npm `overrides`, yarn `resolutions` or `pnpm.overrides` naming `next` at any depth (probes V4 to V6). The same goes for a `pnpm-workspace.yaml`, which this pass does not read but which can carry overrides and catalogs.
  - A missing, unparseable, `catalog:` or `workspace:` declaration is disclosed. The lockfile is not read.
- a file outside a `test`, `fixtures` or `examples` directory. One inside is not read as product code, and is still named in `M1-MWSOLE-01` with that reason rather than dropped.

**The app's next.config** must leave middleware routing at Next's defaults. If the app has a `next.config.*`, the middleware's module rule applies to it too. The module may contain only:
- imports;
- function and type declarations;
- inert declarations (literals, identifiers, functions, environment reads, and objects or arrays of those, each key once);
- the config literal;
- ONE export of it (`module.exports = …` or `export default …`).

Any of the following is disclosed:
- a write anywhere in the module, even inside a method, to the config binding, `module.exports` or `exports`, by property or element access (probes N1, N2 and N4; N1 was confirmed on `next@16.2.10`, where `/stats` served the data past the matcher);
- an `Object.*` or `Reflect.*` call such as `Object.assign` (N3), or a `delete`;
- an IIFE (N12), a conditional (Q3) or any other statement;
- a second export (N11);
- a wrapper or function config (N5, N6), a spread, a computed key, a getter, a duplicate key;
- a config path that is not a readable file.

**Then the config itself is held to an allowlist (supervisor decision, round 9, in the spirit of the narrow-allowlist ruling).** A list of dangerous keys kept missing new ones. In the seventh round, `webpack` and `turbopack.resolveAlias` aliased a gate library to a stub (C2, C3, confirmed on `next@16.2.10`), `output: "export"` removed the server (C4), `env` inlined a literal secret into `process.env` (E8, E9), and a helper called from `headers()` added a rewrite (C1). So the blocklist is deleted. A gate is claimed only where next.config is absent, or sets nothing but these keys, each with literal values only (no function, method, identifier or environment read):

| key | why it leaves routing, request handling, module resolution and the environment alone | seen in |
|---|---|---|
| `reactStrictMode` | a client React development check | boxyhq, cravab, saas-lite; calibration |
| `productionBrowserSourceMaps` | whether browser source maps ship; build output only | Next's own docs |
| `poweredByHeader` | drops the `X-Powered-By` response header | cravab |
| `compress` | gzip of served responses | cravab |
| `generateEtags` | ETag headers on served pages | cravab |
| `images` | sources and sizes for the `/_next/image` optimizer, a route of its own that middleware matchers do not reach into the app's pages | boxyhq, proposit, saas-lite |
| `typescript`, `eslint` | build-time failure flags (`ignoreBuildErrors`, `ignoreDuringBuilds`) | cravab, proposit, saas-lite |

Any other key is disclosed with the reason "not one of the keys this pass confirms leave routing, request handling, module resolution and the environment alone". The same goes for any method, function or wrapper. That covers `env`, `headers`, `rewrites`, `redirects`, `webpack`, `turbopack`, `experimental`, `output`, `basePath`, `i18n`, `trailingSlash`, `pageExtensions`, the skip flags and every key not listed.

**The matcher** is read only from an exported `config`, because Next reads no other: a module-local `config` leaves the middleware running on every route. It is compared case-sensitively, as Next compares it. Next keeps only the regexp's source (`dist/lib/try-to-parse-path.js:58`) and rebuilds it with no flags (`dist/shared/lib/router/utils/middleware-route-matcher.js:15`). So `/ADMIN/:path*` does not admit `/admin`.

**A matcher object may hold only `source`.** Any `has` or `missing` condition makes whether the middleware runs depend on the request, so the route is unresolved (`M1-MWSOLE-00`). That includes the prefetch exemption from Next's own docs, `missing: [{ type: "header", key: "next-router-prefetch" }]`: anyone can send that header and skip the middleware. The fifth verifier confirmed this on a `next@16.2.10` server. A request without the header got 401; the same request with `next-router-prefetch: 1` got the data. Until round 7 the pass treated the exemption as a cover. The committed probe FP3b and the `{ source }` matcher unit test asserted that wrong answer, and both are corrected.

**A dynamic route is covered only when the matcher provably admits every URL it serves.** That means a dynamic segment (`[id]`), a catch-all (`[...slug]`) or an optional catch-all (`[[...slug]]`). Testing one stand-in URL is unsound. `/admin/:id(\d+)` admits `/admin/1`, while the same `[id]` page serves `/admin/abc` with no middleware (probe D3, confirmed on `next@16.2.10`). The rule has three outcomes:
- **Covered:** a matcher is `<prefix>/:name*` or `<prefix>/(.*)`, and its literal prefix is a prefix of the route's static segments.
- **Excluded:** every matcher's literal prefix diverges from the route's static prefix, as with `/blog/[slug]` under `/admin/:path*`.
- **Unresolved, and disclosed:** everything else (probes D3 to D6, and D13, which used to be a silent "excluded").

`<prefix>/(.*)` does not admit the bare `<prefix>`, and an optional catch-all `[[...x]]` serves that URL too. So for an optional catch-all, the bare prefix is tested against the matcher as well. The sixth verifier confirmed this on `next@16.2.10`: `/admin/(.*)` guarded `/admin/x` and served `/admin` (probe P1).

An **intercepting route** (`(.)x`, `(..)x`, `(...)x`) renders at a URL that depends on client navigation. It is counted and disclosed as not judged (`M1-MWSOLE-00`), never claimed and never dropped (probe P6).

**The middleware's config** may hold only plain `key: value` pairs, each key once. With a duplicate key, Next runs the last (probe M11, confirmed on `next@16.2.10`). A spread can override a key (M10), and a getter runs code (M9). Any of these makes the matcher unresolved. A matcher object holds exactly one `source`.

## The shapes

A middleware is a confirmed gate only when that entry function matches one of the two shapes below. In both, the shape comes first. Only declarations that run nothing may precede it: no initializer, a literal, or an identifier. Anything else can let a caller through, or forge what the shape reads, before the check runs: an `if`, a `return`, a call, an IIFE, or a write to the request's cookies.

Every library name in a shape must be the import itself. A local declaration anywhere in the module that shadows `getToken`, `createServerClient`, `jwtVerify`, `jwt` or `NextResponse` is not the library.

**The library must be the package.** A `paths` entry in a tsconfig or jsconfig governing the middleware can map `next-auth/jwt`, `jose`, `jsonwebtoken`, `@supabase/ssr` or `next/server` to a local stub (probe B8), exactly or through a wildcard such as `next-auth/*`. So can a `baseUrl` under which a same-named local module exists. Either is disclosed. A config that `extends` another config is followed when that file is in the target; an `extends` of a package, which this pass does not read, is disclosed.

**The module runs nothing at load** but these:
- value imports from the gate's own libraries (`next/server`, `next-auth/jwt`, `jose`, `jsonwebtoken`, `@supabase/ssr`), and type-only imports;
- function, interface and type declarations;
- declarations whose initializers are literals, identifiers, functions or environment reads;
- the entry, and the config.

A top-level assignment can replace `NextResponse.redirect` or `jwt.verify` (probes C1, C2). A value import from any other module runs that module's load-time code, which this pass does not read. Both are disclosed.

| shape | statements, read literally | why a caller with no session is denied | used by |
|---|---|---|---|
| `read-then-deny` | One of: `const <v> = await getToken({ req })` or `getToken({ req, secret: process.env.X })` (from `next-auth/jwt`; `req` is the entry's own request parameter, and nothing else is passed); or `const { data: { user } } = await <c>.auth.getUser()` with no argument, where `<c>` was declared earlier in the function as `createServerClient(<env or literal>, <env or literal>, { cookies: { getAll: () => <req>.cookies.getAll(), setAll… } })` from `@supabase/ssr`, and `user` has no default. The read must be awaited, and IMMEDIATELY followed by `if (!<v>) <deny>` with no else. | Each read yields `null` for a caller with no session, so `!<v>` is true and the deny is the next thing that runs. Nothing runs between the read and the check, so nothing can rebind `<v>`. | the coordinator's canonical example. No pinned corpus target uses it. |
| `verify-or-deny` | A declaration that reads the entry's own request parameter: `<req>.cookies.get("<name>")?.value` (optionally `?? ""`) or `<req>.headers.get("authorization")`, into `<t>`. `<t>` is bound exactly once in the function. Then `try { <s> = jwt.verify(<t>, <secret>[, <options>]) \| await jwtVerify(<t>, <secret>[, <options>]) … } catch { <deny> }`, with no `finally`. `jwt` comes from `jsonwebtoken` and is called with no callback. `jwtVerify` comes from `jose` and is awaited. | With no session the token is empty or missing, the verifier throws, and the catch's first statement denies. An un-awaited `jwtVerify` rejects outside the try, and a callback makes `jwt.verify` report the error instead of throwing it. Both were confirmed at runtime by the fourth verifier. | `targets/calibration/apps/console/middleware.ts` (the P-MW-SOLE-AUTHZ plant; it was a `proxy.ts` until round 7, but the calibration target declares next ^14, which never runs `proxy.*`) |

**What counts as a deny** is decided by structure, never by a function's name:
- `return NextResponse|Response.redirect(new URL("<path>", …)[, <3xx | init>])` to a literal path other than the route. The path is compared as the URL parser resolves it: dot segments collapse, and a trailing slash is the same route.
- `return new NextResponse|Response(…, <init>)`;
- `return NextResponse|Response.json(…, <init>)`;
- or a `throw` (in `read-then-deny` only);

as the first statement of the branch.

**The init carries only what makes it a deny:**
- a literal `status` of 401 or 403 (`401 as const` counts; a redirect's is a literal 3xx);
- optionally, a literal `statusText`;
- optionally, `headers` as an object of literal strings, none of whose names starts with `x-middleware-`.

Nothing else is accepted: no spread, no variable, no module constant, no `NextResponse.next().headers`, and no other key. An `x-middleware-next` header makes Next continue to the route despite the 401 (probes A7, B9). Copying `NextResponse.next()`'s headers carries that header, as B10 confirmed on a `next@16.2.10` server.

A redirect to the route's own URL protects nothing, so such a route is disclosed as not judged (`M1-MWSOLE-00`).

**A rewrite is not a deny.** It serves another route's content at this URL. That content may be the protected page itself: a `[slug]` or catch-all page that also serves the rewrite's destination, or the same path with a query string. Proving the destination is not served by the route's own page pattern needs route resolution this pass does not do. The simplest sound rule is the one applied: only redirects and 401/403 responses deny.

## Build-time inputs

Round 11 (operator ruling 2026-11-03). Each of these can change what the gate runs, and the pass does not evaluate them, so finding one discloses the middleware with its own reason:

- a Babel config (`.babelrc*`, `babel.config.*`) at or above the app, which can rewrite any module at build (probe O01);
- `instrumentation.*` at the app or its `src/`, which Next runs at server start and which can set the environment the gate reads (O03);
- a `.env` file Next loads from the app directory: `.env`, `.env.local`, `.env.<mode>` and `.env.<mode>.local` for development, production and test (O02). Next does not load `.env.example` or `.env.staging`, nor a `.env` above the app directory. The pass does not read these files' contents, so presence alone discloses. That is broader than "a file defining the secret the gate reads", but it never claims what it has not read;
- a next.config `typescript.tsconfigPath`, which points the build at a tsconfig the pass does not read (N05);
- a package.json `browser`, `imports` or `exports` field, at or above the app, that names a gate package as a key or a value (L09).

A key literal that contains a `PRIVATE KEY` block is refused too, with its own reason (K04): anyone who reads the code holds a signing key.

## Forgeable credentials are not gates

**Supervisor decision, 2026-11-02 (conservative).** A read that a caller can satisfy with a credential they forged themselves is not a gate. These are disclosed, never claimed:

- **Supabase `auth.getSession()`.** It reads the session from the cookie without verifying it with the Supabase server, so it is not a shape. `getUser()` is.
- **`getToken({ raw: true })`.** It returns the raw cookie string without verifying it. A `getToken` with an empty-literal `secret` is rejected for the same reason: the key is known.
- **`getToken` given anything but the entry's own request,** or any option but an environment `secret`. A custom `decode` replaces next-auth's verification (probe B1). A fabricated `req` authenticates every caller (B2, confirmed against next-auth). A literal `secret` is a known key.
- **Supabase `getUser(<token>)`,** which validates the token it is given instead of the caller's (B4). The same goes for a cookie adapter that returns anything but the request's own cookies (B5).
- **A key nothing in the source can sign with is sound, and accepted** (round 9, probes R1 and R2; J1):
  - a jose `createRemoteJWKSet(new URL("https://…"))`, inline or in a module constant. It is lazy and fetches the issuer's public keys over https. A JWKS URL from the environment is not proven https, so it is disclosed with that reason (R3).
  - a PEM `-----BEGIN PUBLIC KEY-----` literal given to `jwt.verify` with `algorithms` limited to RS/PS/ES/EdDSA. Without that list it is disclosed with its reason, because a public key read as an HMAC secret would let anyone holding it sign.
- **`jwt.verify` / `jwtVerify` with `algorithms` including `"none"`, or with a secret that is not read from the environment.** `String(<env>)` and `Buffer.from(<env>, "<encoding>")` count as environment reads (R4, R5). Only a secret that IS a literal, falls back to one, or is a module constant holding one is called a literal: a JWKS URL, a public key or an encoding argument is never mistaken for one. An environment read is resolved in every form the pass can follow:
  - `process.env.X` or `process.env["X"]`;
  - a module `const` holding one;
  - `const { X } = process.env`;
  - `env.X` after `const env = process.env`;
  - `new TextEncoder().encode(<any of these>)`.

  A literal, or a fallback to one, is refused: `process.env.X ?? "dev-secret"` (probe A5), `?? ""`, `""` or `"hardcoded"`. Anyone who reads the code holds that key. So is a **`NEXT_PUBLIC_*`** variable (probe S4): Next inlines it into the client bundle, so every visitor holds it. A secret in a form the pass does not follow is disclosed with that TRUE reason ("read in a form this pass does not resolve"), never called a literal (S1 to S3 once were). An `algorithms` list that is not a literal array is rejected too.
- **`getServerSession`** is no longer a shape. Its options can replace verification the same way a custom `decode` does, and this pass does not read them.

Each of these is disclosed in `M1-MWSOLE-01` with **its own reason**, not the generic "matches none of the confirmed gate shapes": the getSession, raw, decode, `none`, literal-secret, public-secret or unresolved-secret text (scored by `P-MW-SOLE-AUTHZ-FORGEABLE-DISCLOSED`). Every unconfirmed middleware is named, with no "and N more" cap.

## Everything else is disclosed

Every other app-root middleware is named in `M1-MWSOLE-01` as **not confirmed to block a caller with no session**. That holds whether it reads identity or not, and whether or not it denies. The row gives each middleware's own reason, for example:

- the middleware matched no shape;
- its exported entry point was not read (a re-export such as next-auth v5's `export { auth as middleware } from "./auth"`, tracked on GitLab #1702, or a rebound export);
- it sits under a test, fixture or example directory;
- its placement, extension, next.config or Next version, or a forgeable credential, as described above.

No middleware produces a silent zero, so "no finding" behind an unconfirmed middleware is never read as "every route re-checks". The allowlist is narrow on purpose: not recognizing a gate is not evidence that there is none.

**The real gates in the pinned corpus fall outside the allowlist.** Each was measured on 2026-11-02 and is now disclosed rather than judged:

| target | its gate | why it is outside the allowlist |
|---|---|---|
| boxyhq | `getToken` | it sits behind a `micromatch` public-route bypass and a session-strategy branch |
| cravab | Supabase `getUser` | the check is a compound condition with path exclusions |
| multi-tenant-starter | Supabase `getUser` | the check is a compound condition through a public-path helper |
| saas-lite | a sign-in redirect | it lives in a URLPattern handler table, so it is reached through a function value |

## The guards

Each shape and each boundary has its own test in `src/scan/mw-sole-authz.test.ts`. A mutant proves each test can fail: `mutate5.py` in the MR !113 sweep logs, `~/.cache/claude-raw-logs/Harvey/2026-11-02-sweep-1001-r9-mut-*.log`.

These mutations turn both the unit suite AND `validate-calibration` red:

| mutation | the calibration row that catches it |
|---|---|
| accept an unlisted shape (statements before the shape) | `N-MW-SOLE-AUTHZ-GET-BYPASS` (`apps/portal/`: every GET returns before the read) |
| drop the disclosure | `P-MW-SOLE-AUTHZ-UNCONFIRMED-DISCLOSED` (`M1-MWSOLE-01` naming `apps/portal/middleware.ts`) |
| deny by name | `N-MW-SOLE-AUTHZ-DENY-BY-NAME` (`apps/kiosk/`: `if (!token) return unauthorized(req)`, a function that lets the caller through) |
| ignore the matcher | `N-MW-SOLE-AUTHZ-MATCHER-EXCLUDED` (`apps/console/app/reports/`) |
| accept any verifier (any call in the try) | `N-MW-SOLE-AUTHZ-DECODE-NOT-VERIFY` (`apps/ledger/`: the try guards `jwt.decode`, given the secret as if it were `verify`) |
| treat the prefetch exemption as a cover | `N-MW-SOLE-AUTHZ-PREFETCH-EXEMPT` (`apps/prefetch/`) |
| test a dynamic route at one stand-in URL | `N-MW-SOLE-AUTHZ-DYNAMIC-SEGMENT` (`apps/vault/`: `/reports/:id(\d+)` over `[id]`) |
| leave the deny init's headers unchecked | `N-MW-SOLE-AUTHZ-DENY-PASSTHROUGH` (`apps/relay/`: a 401 carrying `x-middleware-next`) |
| leave getToken's arguments unchecked | `N-MW-SOLE-AUTHZ-FORGEABLE-DECODE` (`apps/forge/`: a custom `decode`) |
| leave the module's top level unchecked | `N-MW-SOLE-AUTHZ-MODULE-PATCH` (`apps/patched/`: `NextResponse.redirect` replaced at load) |
| skip the Next-version check for `proxy.*` | `N-MW-SOLE-AUTHZ-PROXY-OLD-NEXT` (`apps/legacy/proxy.ts` under next ^14) |
| leave next.config unread | `N-MW-SOLE-AUTHZ-NEXTCONFIG-REWRITES` (`apps/rewired/`: `/stats` rewritten to `/reports`) |
| disclose a forgeable credential with the generic reason | `P-MW-SOLE-AUTHZ-FORGEABLE-DISCLOSED` (`M1-MWSOLE-01` naming `apps/forge/middleware.ts` with its `decode` reason) |
| read next.config as its literal only, ignoring writes | `N-MW-SOLE-AUTHZ-NEXTCONFIG-MUTATED` (`apps/remapped/`: `nextConfig.rewrites = …` after the literal) |
| leave an optional catch-all's bare prefix untested | `N-MW-SOLE-AUTHZ-OPTIONAL-CATCHALL` (`apps/archive/`: `/reports/(.*)` over `[[...slug]]`) |
| allow duplicate config keys | `N-MW-SOLE-AUTHZ-DUPLICATE-MATCHER` (`apps/dupe/`: `matcher` given twice) |
| accept a `NEXT_PUBLIC_` secret | `N-MW-SOLE-AUTHZ-PUBLIC-SECRET` (`apps/beacon/`) |
| read an intercepting route as a plain one | `N-MW-SOLE-AUTHZ-INTERCEPTING` (`apps/gallery/`: `(.)photo`) |

The round-10 listing rule has a calibration control, N-MW-SOLE-AUTHZ-UNLISTED-LIBRARY (`apps/unlisted`, a jose gate that no manifest lists), and its disclosure row P-MW-SOLE-AUTHZ-UNLISTED-DISCLOSED. The sub-app brings no package.json, so it needs no snapshot recapture. The round-9 config allowlist, package-specifier, request-rebinding and CVE-2025-29927 rules have unit tests and mutants, but no calibration row. A CVE control needs an app whose next is unpatched, which means a new package.json in the target. Every manifest in the target is part of the pinned OSV snapshot's input inventory, so adding one fails the dry-run ("OSV input inventory differs from the complete prepared-target population") and validate-calibration ("OSV snapshot … has no query for npm/next-auth"), both MEASURED 2026-11-02 (`2026-11-02-sweep-1001-r14-dryrun.log`). Hosting it needs a live OSV recapture of the manifest snapshot too (GitLab #1036's territory), tracked as GitLab #1712. The calibration target's own config already exercises the allowlist: the root middleware's app sets `env` and `headers()`, and is disclosed for it. The round-8 version-override rule has unit tests and mutants but no calibration row. Hosting it would need a package.json with `overrides` in the target, which every dependency detector reads. Some round-7 rules have unit tests and mutants but no calibration row too. A tsconfig `paths` or `baseUrl` shadow is one: the target has no tsconfig, and adding one would change module resolution for every other row. The Supabase `getUser`-argument and cookie-adapter rules are others: a calibration sub-app could host them, but none was added this round. The same goes for the rules on local imports, config `extends`, `.mts` extensions and the root-beside-`src/` placement.

**Every probe the MR !113 verifiers ran** is committed as `src/scan/__fixtures__/mw-sole-authz-probes.json`: 377 probes from rounds 2 to 9, plus 7 round-10 probes for the listing rule (N1 to N4 unlisted, N5 to N7 listed controls), 384 in all. The test gives each probe a default package.json (next ^16.2.10 and the gate libraries from the registry) unless the probe brings its own, since a gate is now claimed only where the packages are read. Two round-6 probes are left out as invalid. R8 declares a function under an imported name, which is a SyntaxError in a module. D15 is a `.cjs` middleware, which is outside Next's default `pageExtensions`. Round 9 relabels two more from runtime evidence: F3 and L1 are gates, because Next 16 loads a middleware at either convention level (`2026-11-02-sweep-1001-r14-runtime-F3x.log`, `...-runtime-L1.log`). One round-8 label is corrected from runtime evidence. P9, a `/admin/metrics/` matcher, was labelled a gate, but on `next@16.2.10` it never runs the middleware for `/admin/metrics`, which served the data with no session (`2026-11-02-sweep-1001-r13-runtime-P9.log`). The listing rule moves three round-8 probes from confirmed to disclosed: V3, V7 and V10 bring a package.json that lists next but not next-auth. Their labels stand; disclosure is an allowed outcome for an expected row.

The test `every verifier probe so far` requires each probe to come out either correct, or disclosed when a row was expected and none came. A false gate or a silent zero fails it. Since round 7, "no row" is not enough for a probe whose app-root middleware is not a confirmed gate: that middleware must be named in `M1-MWSOLE-01`. The test finds the middleware from the probe's own file names, independently of the detector.

## Adding a shape

A new shape needs four things:
1. Evidence that a pinned corpus target or the calibration answer key uses it.
2. A row in the table above.
3. A positive test, plus a test for each way it must fail.
4. A mutant per rule.

Re-run the 15-target corpus census and explain every row that moves. A shape that needs evaluation (a condition the pass would have to compute, a helper it would have to follow) is not a shape; it stays disclosed.
