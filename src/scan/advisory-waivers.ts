// GitLab #1503 part 2 — the high/critical advisories on curated packages that deliberately have no
// curated entry, each with its written reason. `pnpm osv-staleness` discovers every high/critical
// advisory for those packages (OSV plus the vendor's GitHub repository advisories) and fails on any
// that is neither a curated claim nor listed here, and on any entry here that no longer names a
// discovered advisory. A new advisory therefore turns the check red until someone decides.
//
// Kinds:
//   osv-delivered            OSV carries the advisory for this package, so the live OSV pass
//                            delivers it on every target: osv-scanner for lockfiles,
//                            src/scan/manifest-osv.ts for lockfile-less manifests. osv-staleness
//                            re-verifies that OSV carries it, so a vendor-only advisory (the
//                            2026-10-14 Next.js gap, #1499) can never be waived this way.
//   osv-delivered-free-tier  The same, plus a commitment that the advisory reaches the FREE report:
//                            OSV states it with plain SEMVER ranges, so a lockfile-resolved or
//                            exactly pinned match is tiered high (osvMatchTier, GitLab #1509).
//                            osv-staleness re-verifies the SEMVER property, so OSV re-expressing
//                            the advisory as an ECOSYSTEM or limit-bearing range fails the check
//                            instead of quietly moving it to the paid report. Used for the
//                            advisories #1509 retired from the curated table, which were in the
//                            free report by construction, and for the Critical unauthenticated
//                            RCEs the #1509 scope note named.

// The vendor repository whose GitHub security advisories are read for discovery, per watched
// package. A vendor can publish there days before OSV ingests the record — the 2026-10-14 Next.js
// advisories reached OSV on 2026-10-22 (MEASURED). MEASURED 2026-10-22: every repository below
// answers GET /repos/<repo>/security-advisories with HTTP 200.
//
// GitLab #1509: these keys are also the watched population. Discovery used to watch "every package
// with a curated claim", which shrank to two packages when #1509 retired the free-tier entries; the
// other eight would have gone unwatched and every one of their waivers would have read as stale.
export const VENDOR_ADVISORY_REPOS: Readonly<Record<string, string>> = {
  next: "vercel/next.js",
  sharp: "lovell/sharp",
  axios: "axios/axios",
  undici: "nodejs/undici",
  ws: "websockets/ws",
  jsonwebtoken: "auth0/node-jsonwebtoken",
  "next-auth": "nextauthjs/next-auth",
  "follow-redirects": "follow-redirects/follow-redirects",
  minimist: "minimistjs/minimist",
  cookie: "jshttp/cookie",
};

/** Every package osv-staleness discovers advisories for: the vendor-watched set, every curated
 *  package, every waived one and every free-tier promise's, so none of them can name an unwatched
 *  package. */
export function watchedPackages(claims: readonly { pkg: string }[]): string[] {
  return [...new Set([...Object.keys(VENDOR_ADVISORY_REPOS), ...claims.map((claim) => claim.pkg), ...ADVISORY_WAIVERS.map((waiver) => waiver.pkg), ...FREE_TIER_PROMISES.map((promise) => promise.pkg)])].sort();
}

export interface AdvisoryWaiver {
  advisory: string;
  pkg: string;
  kind: "osv-delivered" | "osv-delivered-free-tier";
  summary: string;
  reason: string;
  recorded: string;
}

const OSV_DELIVERED = "OSV carries this advisory for this package with SEMVER ranges, so the live OSV pass delivers it on every target (osv-scanner for lockfiles, the declared-range query for lockfile-less manifests), at high tier where the version is lockfile-resolved or exactly pinned and review tier for a declared range. Nothing about it is missing or wrong in OSV, so no curated entry is kept.";

// GitLab #2485: the date a waiver was recorded is an argument of the helper that builds it, never a literal inside it, so a
// waiver added later never inherits an earlier batch's date. Each batch below binds the date it was recorded on once.
const waiveOn = (recorded: string) => (pkg: string, advisory: string, summary: string): AdvisoryWaiver => ({ advisory, pkg, kind: "osv-delivered", summary, reason: OSV_DELIVERED, recorded });
const waive = waiveOn("2026-10-22");

// GitLab #1509: `retired` names the curated entry the advisory had until the operator's 2026-10-22
// ruling, whose only reason to exist was carrying the advisory into the free report.
const freeTierOn = (recorded: string) => (pkg: string, advisory: string, summary: string, retired?: string): AdvisoryWaiver => ({
  advisory, pkg, kind: "osv-delivered-free-tier", summary, recorded,
  reason: `${retired ? `Retired curated entry ${retired} (kept "free-tier" until GitLab #1509). ` : "Named by the GitLab #1509 scope note as a Critical RCE that must reach the free report. "}OSV carries this advisory for this package with plain SEMVER ranges, so a lockfile-resolved or exactly pinned version inside one is delivered at high (free-report) tier by the live OSV pass, and a declared range at review tier. osv-staleness fails this waiver if OSV stops stating it as plain SEMVER.`,
});
const freeTier = freeTierOn("2026-10-23");

// GitLab #1553: the five undici advisories GitLab #1503 curated as `osv-missing` from the vendor's
// repository advisories. OSV ingested each on 2026-10-23/27 with the curated ranges verbatim and a
// HIGH rating (MEASURED 2026-10-30), so the entries were retired; while curated each reached the free
// report at high tier, so each keeps that promise here.
// GitLab #2485: the same shape for any package, with the date and the issue that retired the entry as arguments; the ws
// GHSA-37g9 entries (GitLab #2462) were curated "osv-missing" and reached the free report at high tier the same way.
const ingestedBy = (pkg: string, recorded: string, issue: string) => (advisory: string, summary: string, retired: string): AdvisoryWaiver => ({
  advisory, pkg, kind: "osv-delivered-free-tier", summary, recorded,
  reason: `Retired curated entry ${retired} (kept "osv-missing" until OSV ingested the advisory; GitLab ${issue}). OSV carries this advisory for this package with plain SEMVER ranges, so a lockfile-resolved or exactly pinned version inside one is delivered at high (free-report) tier by the live OSV pass, and a declared range at review tier. osv-staleness fails this waiver if OSV stops stating it as plain SEMVER.`,
});

const ingested = ingestedBy("undici", "2026-10-30", "#1553");
const wsIngested = ingestedBy("ws", "2026-12-02", "#2462");
const axiosIngested = ingestedBy("axios", "2026-12-24", "#3418");
const wsDecemberIngested = ingestedBy("ws", "2026-12-31", "#4108");

/**
 * GitLab #2485: curated entries that were retired because OSV now carries the advisory, and that reached the free report
 * while they were curated. Each must be waived with the free-tier kind, so osv-staleness keeps checking that OSV still
 * states it in plain SEMVER ranges at high severity; a plain `osv-delivered` waiver would let it move to review tier
 * without failing anything. Add the entry here when a curated one is retired this way (advisory-waivers.test.ts holds the rule).
 */
export const RETIRED_FREE_REPORT_CURATED: readonly { pkg: string; advisory: string; retired: string }[] = [
  { pkg: "ws", advisory: "GHSA-37g9-w4hg-h9qr", retired: "GHSA-37g9-w4hg-h9qr" },
  { pkg: "axios", advisory: "GHSA-6746-99mh-37fc", retired: "GHSA-6746-99mh-37fc" },
  { pkg: "ws", advisory: "GHSA-25qv-j4h4-x525", retired: "GHSA-25qv-j4h4-x525" },
  { pkg: "ws", advisory: "GHSA-8862-65x6-997w", retired: "GHSA-8862-65x6-997w" },
  { pkg: "ws", advisory: "GHSA-rx28-c24h-x234", retired: "GHSA-rx28-c24h-x234" },
  { pkg: "ws", advisory: "GHSA-w7p6-25gg-jppr", retired: "GHSA-w7p6-25gg-jppr" },
];

export const ADVISORY_WAIVERS: readonly AdvisoryWaiver[] = [
  waive("axios", "GHSA-35jp-ww65-95wh", "axios Vulnerable to Full Man-in-the-Middle via Prototype Pollution Gadget in `config.proxy`"),
  waive("axios", "GHSA-3g43-6gmg-66jw", "axios Vulnerable to Credential Theft and Response Hijacking via Prototype Pollution Gadget in Config Merge"),
  waive("axios", "GHSA-3pq3-5fj3-cg6v", "Axios: HTTP/2 adapter bypasses configured DNS lookup and proxy controls"),
  waive("axios", "GHSA-42xw-2xvc-qx8m", "Denial of Service in axios"),
  waive("axios", "GHSA-43fc-jf86-j433", "Axios is Vulnerable to Denial of Service via __proto__ Key in mergeConfig"),
  waive("axios", "GHSA-4hjh-wcwx-xvwj", "Axios is vulnerable to DoS attack through lack of data size check"),
  waive("axios", "GHSA-542g-h47m-68v8", "Axios: Denial of Service via Unhandled 'error' Event in HTTP/2 ClientHttp2Session Initialization"),
  axiosIngested("GHSA-6746-99mh-37fc", "Prototype-polluted unsubscribe causes an uncaught exception in fetch signal cleanup", "GHSA-6746-99mh-37fc"),
  waive("axios", "GHSA-6chq-wfr3-2hj9", "Axios: Header Injection via Prototype Pollution"),
  waive("axios", "GHSA-777c-7fjr-54vf", "Allocation of Resources Without Limits or Throttling in Axios"),
  waive("axios", "GHSA-8hc4-vh64-cxmj", "Server-Side Request Forgery in axios"),
  waive("axios", "GHSA-c29m-xwm3-cm6r", "Axios: ReDoS in fromDataURI data: URL parser freezes the Node event loop (DoS)"),
  waive("axios", "GHSA-cph5-m8f7-6c5x", "axios Inefficient Regular Expression Complexity vulnerability"),
  waive("axios", "GHSA-gcfj-64vw-6mp9", "Axios Node HTTP adapter can use an inherited proxy after interceptor config cloning"),
  waive("axios", "GHSA-hfxv-24rg-xrqf", "Axios: Regular Expression Denial of Service (ReDoS) via Cookie Name Injection"),
  waive("axios", "GHSA-j5f8-grm9-p9fc", "Axios: Proxy-Authorization header leaks to redirect target when proxy is re-evaluated to direct connection"),
  freeTier("axios", "GHSA-jr5f-v2jv-69x6", "axios Requests Vulnerable To Possible SSRF and Credential Leakage via Absolute URL", "CVE-2025-27152"),
  waive("axios", "GHSA-m8m8-qj5v-23w3", "Axios: Node HTTP adapter prototype-pollution gadget allows request socket hijack via inherited createConnection"),
  waive("axios", "GHSA-mghh-pgcx-3jjj", "Axios: ReDoS (O(N²)) in shouldBypassProxy host normalization, reachable via untrusted redirect Location"),
  waive("axios", "GHSA-p92q-9vqr-4j8v", "Axios: Proxy-Authorization Credential Leak to Origin Server Across HTTP-to-HTTPS Redirect in Axios Node.js HTTP Adapter"),
  waive("axios", "GHSA-pf86-5x62-jrwf", "Axios: Prototype Pollution Gadgets - Response Tampering, Data Exfiltration, and Request Hijacking"),
  waive("axios", "GHSA-pjwm-pj3p-43mv", "axios's shouldBypassProxy does not recognize IPv4-mapped IPv6 addresses, allowing NO_PROXY bypass (incomplete fix for CVE-2025-62718)"),
  waive("axios", "GHSA-pmwg-cvhr-8vh7", "Axios: Incomplete Fix for CVE-2025-62718 — NO_PROXY Protection Bypassed via RFC 1122 Loopback Subnet (127.0.0.0/8) in Axios 1.15.0"),
  waive("axios", "GHSA-q8qp-cvcw-x6jj", "Axios has prototype pollution read-side gadgets in HTTP adapter that allow credential injection and request hijacking"),
  waive("axios", "GHSA-r4gj-5m52-g5wh", "Axios: maxRedirects: 0 is not enforced by the fetch adapter, allowing redirect-based SSRF"),
  waive("axios", "GHSA-x97p-jq2g-jp4f", "Axios: Prototype Pollution Gadget in axios toFormData Options"),
  waive("follow-redirects", "GHSA-74fj-2j2h-c42q", "Exposure of sensitive information in follow-redirects"),
  waive("follow-redirects", "GHSA-8r9p-f939-6h3c", "follow-redirects sensitiveHeaders regex escaping can expose credential headers"),
  waive("follow-redirects", "GHSA-mrwp-f3q8-3g9p", "follow-redirects: Cross-realm sensitiveHeaders arrays are discarded and custom credentials can follow redirects"),
  waive("follow-redirects", "GHSA-q3jh-wrc6-jgq8", "follow-redirects array-form headers bypass cross-origin credential stripping"),
  waive("jsonwebtoken", "GHSA-8cf7-32gw-wr33", "jsonwebtoken unrestricted key type could lead to legacy keys usage "),
  waive("jsonwebtoken", "GHSA-c7hr-j4mj-j2w6", "Verification Bypass in jsonwebtoken"),
  freeTier("minimist", "GHSA-xvch-5gv4-984h", "Prototype Pollution in minimist", "CVE-2021-44906"),
  freeTier("next", "GHSA-2464-fhr4-w9xw", "Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used", "CVE-2026-96889"),
  waive("next", "GHSA-25mp-g6fv-mqxx", "Unexpected server crash in Next.js."),
  waive("next", "GHSA-267c-6grr-h53f", "Next.js has a Middleware / Proxy bypass in App Router applications via segment-prefetch routes"),
  waive("next", "GHSA-26hh-7cqf-hhc6", "Next.js has a Middleware / Proxy bypass in App Router applications via segment-prefetch routes - Incomplete Fix Follow-Up"),
  freeTier("next", "GHSA-2xp9-vwfh-vxw4", "Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used"),
  waive("next", "GHSA-36qx-fr4f-26g5", "Next.js has a Middleware / Proxy bypass in Pages Router applications using i18n"),
  waive("next", "GHSA-3f5c-4qxj-vmpf", "Next.js Directory Traversal Vulnerability"),
  waive("next", "GHSA-492v-c6pp-mqqv", "Next.js has a Middleware / Proxy bypass through dynamic route parameter injection"),
  waive("next", "GHSA-5j59-xgg2-r9c4", "Next has a Denial of Service with Server Components - Incomplete Fix Follow-Up"),
  waive("next", "GHSA-5vj8-3v2h-h38v", "Remote Code Execution in next"),
  freeTier("next", "GHSA-673q-mjm6-r5xr", "Next.js: Unauthenticated Remote Code Execution in `use cache` functions returning typed arrays", "GHSA-673q-mjm6-r5xr"),
  waive("next", "GHSA-67rr-84xm-4c7r", "Next.JS vulnerability can lead to DoS via cache poisoning "),
  waive("next", "GHSA-6gpp-xcg3-4w24", "Next.js: Middleware / Proxy bypass in App Router applications using Turbopack and single locale"),
  waive("next", "GHSA-77r5-gw3j-2mpf", "Next.js Vulnerable to HTTP Request Smuggling"),
  waive("next", "GHSA-7gfc-8cq8-jh5f", "Next.js authorization bypass vulnerability"),
  waive("next", "GHSA-89xv-2m56-2m9x", "Next.js: Server-Side Request Forgery in Server Actions on custom servers"),
  waive("next", "GHSA-8h8q-6873-q5fj", "Next.js Vulnerable to Denial of Service with Server Components"),
  waive("next", "GHSA-9gr3-7897-pp7m", "XSS in Image Optimization API for Next.js"),
  freeTier("next", "GHSA-9qr9-h5gf-34mp", "Next.js is vulnerable to RCE in React flight protocol", "CVE-2025-55182"),
  freeTier("next", "GHSA-c4j6-fc7j-m34r", "Next.js vulnerable to server-side request forgery in applications using WebSocket upgrades", "CVE-2026-44578"),
  waive("next", "GHSA-cjq9-62q9-8jv4", "Next.js has Server-Side Request Forgery in Image Optimization"),
  freeTier("next", "GHSA-f82v-jwr5-mffw", "Authorization Bypass in Next.js Middleware", "CVE-2025-29927"),
  waive("next", "GHSA-fq54-2j52-jc42", "Next.js Denial of Service (DoS) condition"),
  waive("next", "GHSA-fr5h-rqp8-mj6g", "Next.js Server-Side Request Forgery in Server Actions"),
  waive("next", "GHSA-gp8f-8m3g-qvj9", "Next.js Cache Poisoning"),
  waive("next", "GHSA-h25m-26qc-wcjf", "Next.js HTTP request deserialization can lead to DoS when using insecure React Server Components"),
  waive("next", "GHSA-m34x-wgrh-g897", "Directory traversal vulnerability in Next.js"),
  waive("next", "GHSA-m99w-x7hq-7vfj", "Next.js: Denial of Service in App Router using Server Actions"),
  waive("next", "GHSA-mg66-mrh9-m8jx", "Next.js vulnerable to Denial of Service via connection exhaustion in applications using Cache Components"),
  waive("next", "GHSA-mwv6-3258-q52c", "Next Vulnerable to Denial of Service with Server Components"),
  freeTier("next", "GHSA-p293-qw3h-jr36", "Next.js: Unauthenticated Remote Code Execution on windows-hosted servers"),
  freeTier("next", "GHSA-p3m5-59mp-jv5r", "Next.js: Denial of Service in App Router using Server Actions", "GHSA-p3m5-59mp-jv5r"),
  waive("next", "GHSA-p9j2-gv94-2wf4", "Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname"),
  waive("next", "GHSA-q4gf-8mx6-v5v3", "Next.js has a Denial of Service with Server Components"),
  freeTier("next", "GHSA-vcvr-r3jv-pc5j", "Next.js: Remote Code Execution in next/og ImageResponse"),
  freeTier("next-auth", "GHSA-7r7x-4c4q-c4qf", "Missing proper state, nonce and PKCE checks for OAuth authentication", "CVE-2023-27490"),
  waive("next-auth", "GHSA-7rqj-j65f-68wh", "Auth.js: Email normalizer validates the address before Unicode normalization, allowing a homoglyph @ bypass"),
  waive("next-auth", "GHSA-8fpg-xm3f-6cx3", "Auth.js: Configuration errors can cause existence-based auth checks to fail open (auth object populated with an error)"),
  waive("next-auth", "GHSA-f9wg-5f46-cjmw", "NextAuth.js default redirect callback vulnerable to open redirects"),
  waive("next-auth", "GHSA-g5fm-jp9v-2432", "Improper Handling of `callbackUrl` parameter in next-auth"),
  waive("next-auth", "GHSA-pg53-56cg-4m8q", "Token verification bug in next-auth"),
  waive("next-auth", "GHSA-pgjx-7f9g-9463", "Improper handling of email input"),
  waive("next-auth", "GHSA-q2mx-j4x2-2h74", "URL Redirection to Untrusted Site ('Open Redirect') in next-auth"),
  waive("next-auth", "GHSA-xmf8-cvqr-rfgj", "Auth.js: getToken() throws an uncaught exception on malformed Bearer authorization headers"),
  waive("next-auth", "GHSA-xv97-c62v-4587", "NextAuth.js before 4.10.3 and 3.29.10 sending verification requests (magic link) to unwanted emails"),
  freeTier("sharp", "GHSA-54xq-cgqr-rpm3", "sharp vulnerability in libwebp dependency CVE-2023-4863", "CVE-2023-4863"),
  waive("sharp", "GHSA-f88m-g3jw-g9cj", "sharp inherited vulnerabilities in libvips: CVE-2026-33327, CVE-2026-33328, CVE-2026-35590, CVE-2026-35591"),
  waive("sharp", "GHSA-rgj7-g3m4-5g8c", "sharp: Vulnerabilities in libheif: GHSA-g89c-p67h-r497 and GHSA-2jg2-4ch7-h545"),
  waive("sharp", "GHSA-wq5f-xc86-pv6w", "sharp : Vulnerability in librsvg dependency CVE-2026-96889"),
  ingested("GHSA-2m5v-pch6-74hx", "undici vulnerable to TLS certificate validation bypass via dropped tls options in Agent", "CVE-2026-109383"),
  ingested("GHSA-4w7w-5xrc-9h26", "undici vulnerable to cache poisoning and cross-user disclosure via cross-origin redirects", "CVE-2026-109829"),
  ingested("GHSA-qq8j-7v2v-3rwp", "undici WebSocket client vulnerable to Denial of Service via failed HTTP/2 handshake", "CVE-2026-109855"),
  ingested("GHSA-qrxm-fqhp-jwvm", "undici vulnerable to Denial of Service via TLS 1.2 certificate-changing renegotiation", "CVE-2026-87018"),
  ingested("GHSA-xjj6-f33q-929c", "undici vulnerable to Denial of Service via unhandled error on excessive content-encodings", "CVE-2026-109869"),
  waive("undici", "GHSA-38rv-x7px-6hhq", "undici WebSocket client vulnerable to denial of service via cumulative fragment bypass"),
  waive("undici", "GHSA-4cwx-7wf7-3272", "undici vulnerable to cross-user information disclosure and parse-time crash via degenerate private cache directives"),
  waive("undici", "GHSA-f269-vfmq-vjvj", "Undici: Malicious WebSocket 64-bit length overflows parser and crashes the client"),
  waive("undici", "GHSA-hm92-r4w5-c3mj", "undici vulnerable to cross-origin request routing via SOCKS5 proxy pool reuse"),
  waive("undici", "GHSA-pgw7-wx7w-2w33", "ProxyAgent vulnerable to MITM"),
  waive("undici", "GHSA-r6ch-mqf9-qc9w", "Regular Expression Denial of Service in Headers"),
  waive("undici", "GHSA-rfgv-xxqx-mfg5", "undici vulnerable to Denial of Service via unrequested WebSocket subprotocol"),
  waive("undici", "GHSA-v9p9-hfj2-hcw8", "Undici has Unhandled Exception in WebSocket Client Due to Invalid server_max_window_bits Validation"),
  waive("undici", "GHSA-vmh5-mc38-953g", "undici vulnerable to TLS certificate validation bypass via dropped requestTls in SOCKS5 ProxyAgent"),
  waive("undici", "GHSA-vp8m-p9jh-q5pm", "undici vulnerable to cross-origin cache poisoning via missing origin isolation in interceptors"),
  waive("undici", "GHSA-vrm6-8vpv-qv8q", "Undici has Unbounded Memory Consumption in WebSocket permessage-deflate Decompression"),
  waive("undici", "GHSA-vxpw-j846-p89q", "undici WebSocket client vulnerable to denial of service via fragment count bypass"),
  waive("undici", "GHSA-w293-vg96-wgc3", "undici vulnerable to TLS certificate validation bypass via dropped connect options in BalancedPool"),
  wsIngested("GHSA-37g9-w4hg-h9qr", "ws: Memory exhaustion DoS via unbounded automatic pong responses", "GHSA-37g9-w4hg-h9qr"),
  wsDecemberIngested("GHSA-25qv-j4h4-x525", "ws: DoS via event loop blocking when parsing WebSocket frames", "GHSA-25qv-j4h4-x525"),
  wsDecemberIngested("GHSA-8862-65x6-997w", "ws: DoS via unaborted decompression after payload limit exceeded", "GHSA-8862-65x6-997w"),
  wsDecemberIngested("GHSA-rx28-c24h-x234", "ws: Memory exhaustion DoS via retained backing buffers", "GHSA-rx28-c24h-x234"),
  wsDecemberIngested("GHSA-w7p6-25gg-jppr", "ws: DoS via uncaught TypeError when parsing WebSocket frames", "GHSA-w7p6-25gg-jppr"),
  waive("ws", "GHSA-3h5v-q93c-6h6q","ws affected by a DoS when handling a request with many HTTP headers"),
  waive("ws", "GHSA-5v72-xg48-5rpm", "Denial of Service in ws"),
  waive("ws", "GHSA-6663-c963-2gqg", "DoS due to excessively large websocket message in ws"),
  waive("ws", "GHSA-96hv-2xvq-fx4p", "ws: Memory exhaustion DoS from tiny fragments and data chunks"),
];

// GitLab #1509 (MR !76 fix round): the advisories retired from the curated table that discovery
// never sees, because OSV rates each MODERATE or LOW and discovery watches high/critical only. Each
// was in the free report by construction while curated, so it carries the same promise a free-tier
// waiver does, without a waiver to hold it.
const RETIRED_BELOW_HIGH: readonly { pkg: string; advisory: string; retired: string }[] = [
  { pkg: "next", advisory: "GHSA-mq59-m269-xvcx", retired: "CVE-2026-27978" },
  { pkg: "next-auth", advisory: "GHSA-5jpx-9hw9-2fx4", retired: "GHSA-5jpx-9hw9-2fx4" },
  { pkg: "follow-redirects", advisory: "GHSA-cxjh-pqwp-8mfp", retired: "CVE-2024-28849" },
  { pkg: "undici", advisory: "GHSA-8qr4-xgw6-wmr3", retired: "CVE-2022-35949" },
  { pkg: "undici", advisory: "GHSA-3787-6prv-h9w3", retired: "CVE-2024-24758" },
  { pkg: "cookie", advisory: "GHSA-pxg6-pf52-xh8x", retired: "CVE-2024-47764" },
  { pkg: "ws", advisory: "GHSA-6fc8-4gx4-v693", retired: "CVE-2021-32640" },
];

export interface FreeTierPromise {
  pkg: string;
  advisory: string;
  /** Where the promise was made, for the failure message. */
  madeBy: string;
}

/** Every advisory Harvey promises reaches the free report: each free-tier waiver and each retired
 *  below-high entry. osv-staleness re-verifies, at any severity, that OSV still returns each one for
 *  its package, unwithdrawn, with plain SEMVER ranges (brokenFreeTierPromises). */
export const FREE_TIER_PROMISES: readonly FreeTierPromise[] = [
  ...ADVISORY_WAIVERS.filter((waiver) => waiver.kind === "osv-delivered-free-tier").map((waiver) => ({ pkg: waiver.pkg, advisory: waiver.advisory, madeBy: "its free-tier waiver" })),
  ...RETIRED_BELOW_HIGH.map(({ pkg, advisory, retired }) => ({ pkg, advisory, madeBy: `retired curated entry ${retired}` })),
  // GitLab #2485: the ledger holds the promise even if a waiver is later written with the plain kind.
  ...RETIRED_FREE_REPORT_CURATED.map(({ pkg, advisory, retired }) => ({ pkg, advisory, madeBy: `retired curated entry ${retired}` })),
].filter((promise, index, all) => all.findIndex((other) => other.pkg === promise.pkg && other.advisory === promise.advisory) === index);
