// GitLab #1503 part 2 — the high/critical advisories on curated packages that deliberately have no
// curated entry, each with its written reason. `pnpm osv-staleness` discovers every high/critical
// advisory for those packages (OSV plus the vendor's GitHub repository advisories) and fails on any
// that is neither a curated claim nor listed here, and on any entry here that no longer names a
// discovered advisory. A new advisory therefore turns the check red until someone decides.
//
// Kinds:
//   osv-delivered  OSV carries the advisory for this package, so the live OSV pass delivers it on
//                  every target: osv-scanner for lockfiles, src/scan/manifest-osv.ts for
//                  lockfile-less manifests (both review tier). osv-staleness re-verifies that OSV
//                  carries it, so a vendor-only advisory (the 2026-10-14 Next.js gap, #1499) can
//                  never be waived this way.

export interface AdvisoryWaiver {
  advisory: string;
  pkg: string;
  kind: "osv-delivered";
  summary: string;
  reason: string;
  recorded: string;
}

const OSV_DELIVERED = "OSV carries this advisory for this package with SEMVER ranges, so the live OSV pass delivers it on every target (osv-scanner for lockfiles, the declared-range query for lockfile-less manifests). Nothing about it is missing or wrong in OSV, so no curated entry is kept.";

const waive = (pkg: string, advisory: string, summary: string): AdvisoryWaiver => ({ advisory, pkg, kind: "osv-delivered", summary, reason: OSV_DELIVERED, recorded: "2026-10-22" });

export const ADVISORY_WAIVERS: readonly AdvisoryWaiver[] = [
  waive("axios", "GHSA-35jp-ww65-95wh", "axios Vulnerable to Full Man-in-the-Middle via Prototype Pollution Gadget in `config.proxy`"),
  waive("axios", "GHSA-3g43-6gmg-66jw", "axios Vulnerable to Credential Theft and Response Hijacking via Prototype Pollution Gadget in Config Merge"),
  waive("axios", "GHSA-3pq3-5fj3-cg6v", "Axios: HTTP/2 adapter bypasses configured DNS lookup and proxy controls"),
  waive("axios", "GHSA-42xw-2xvc-qx8m", "Denial of Service in axios"),
  waive("axios", "GHSA-43fc-jf86-j433", "Axios is Vulnerable to Denial of Service via __proto__ Key in mergeConfig"),
  waive("axios", "GHSA-4hjh-wcwx-xvwj", "Axios is vulnerable to DoS attack through lack of data size check"),
  waive("axios", "GHSA-542g-h47m-68v8", "Axios: Denial of Service via Unhandled 'error' Event in HTTP/2 ClientHttp2Session Initialization"),
  waive("axios", "GHSA-6chq-wfr3-2hj9", "Axios: Header Injection via Prototype Pollution"),
  waive("axios", "GHSA-777c-7fjr-54vf", "Allocation of Resources Without Limits or Throttling in Axios"),
  waive("axios", "GHSA-8hc4-vh64-cxmj", "Server-Side Request Forgery in axios"),
  waive("axios", "GHSA-c29m-xwm3-cm6r", "Axios: ReDoS in fromDataURI data: URL parser freezes the Node event loop (DoS)"),
  waive("axios", "GHSA-cph5-m8f7-6c5x", "axios Inefficient Regular Expression Complexity vulnerability"),
  waive("axios", "GHSA-gcfj-64vw-6mp9", "Axios Node HTTP adapter can use an inherited proxy after interceptor config cloning"),
  waive("axios", "GHSA-hfxv-24rg-xrqf", "Axios: Regular Expression Denial of Service (ReDoS) via Cookie Name Injection"),
  waive("axios", "GHSA-j5f8-grm9-p9fc", "Axios: Proxy-Authorization header leaks to redirect target when proxy is re-evaluated to direct connection"),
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
  waive("follow-redirects", "GHSA-q3jh-wrc6-jgq8", "follow-redirects array-form headers bypass cross-origin credential stripping"),
  waive("jsonwebtoken", "GHSA-8cf7-32gw-wr33", "jsonwebtoken unrestricted key type could lead to legacy keys usage "),
  waive("jsonwebtoken", "GHSA-c7hr-j4mj-j2w6", "Verification Bypass in jsonwebtoken"),
  waive("next", "GHSA-25mp-g6fv-mqxx", "Unexpected server crash in Next.js."),
  waive("next", "GHSA-267c-6grr-h53f", "Next.js has a Middleware / Proxy bypass in App Router applications via segment-prefetch routes"),
  waive("next", "GHSA-26hh-7cqf-hhc6", "Next.js has a Middleware / Proxy bypass in App Router applications via segment-prefetch routes - Incomplete Fix Follow-Up"),
  waive("next", "GHSA-2xp9-vwfh-vxw4", "Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used"),
  waive("next", "GHSA-36qx-fr4f-26g5", "Next.js has a Middleware / Proxy bypass in Pages Router applications using i18n"),
  waive("next", "GHSA-3f5c-4qxj-vmpf", "Next.js Directory Traversal Vulnerability"),
  waive("next", "GHSA-492v-c6pp-mqqv", "Next.js has a Middleware / Proxy bypass through dynamic route parameter injection"),
  waive("next", "GHSA-5j59-xgg2-r9c4", "Next has a Denial of Service with Server Components - Incomplete Fix Follow-Up"),
  waive("next", "GHSA-5vj8-3v2h-h38v", "Remote Code Execution in next"),
  waive("next", "GHSA-67rr-84xm-4c7r", "Next.JS vulnerability can lead to DoS via cache poisoning "),
  waive("next", "GHSA-6gpp-xcg3-4w24", "Next.js: Middleware / Proxy bypass in App Router applications using Turbopack and single locale"),
  waive("next", "GHSA-77r5-gw3j-2mpf", "Next.js Vulnerable to HTTP Request Smuggling"),
  waive("next", "GHSA-7gfc-8cq8-jh5f", "Next.js authorization bypass vulnerability"),
  waive("next", "GHSA-89xv-2m56-2m9x", "Next.js: Server-Side Request Forgery in Server Actions on custom servers"),
  waive("next", "GHSA-8h8q-6873-q5fj", "Next.js Vulnerable to Denial of Service with Server Components"),
  waive("next", "GHSA-9gr3-7897-pp7m", "XSS in Image Optimization API for Next.js"),
  waive("next", "GHSA-cjq9-62q9-8jv4", "Next.js has Server-Side Request Forgery in Image Optimization"),
  waive("next", "GHSA-fq54-2j52-jc42", "Next.js Denial of Service (DoS) condition"),
  waive("next", "GHSA-fr5h-rqp8-mj6g", "Next.js Server-Side Request Forgery in Server Actions"),
  waive("next", "GHSA-gp8f-8m3g-qvj9", "Next.js Cache Poisoning"),
  waive("next", "GHSA-h25m-26qc-wcjf", "Next.js HTTP request deserialization can lead to DoS when using insecure React Server Components"),
  waive("next", "GHSA-m34x-wgrh-g897", "Directory traversal vulnerability in Next.js"),
  waive("next", "GHSA-m99w-x7hq-7vfj", "Next.js: Denial of Service in App Router using Server Actions"),
  waive("next", "GHSA-mg66-mrh9-m8jx", "Next.js vulnerable to Denial of Service via connection exhaustion in applications using Cache Components"),
  waive("next", "GHSA-mwv6-3258-q52c", "Next Vulnerable to Denial of Service with Server Components"),
  waive("next", "GHSA-p293-qw3h-jr36", "Next.js: Unauthenticated Remote Code Execution on windows-hosted servers"),
  waive("next", "GHSA-p9j2-gv94-2wf4", "Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname"),
  waive("next", "GHSA-q4gf-8mx6-v5v3", "Next.js has a Denial of Service with Server Components"),
  waive("next", "GHSA-vcvr-r3jv-pc5j", "Next.js: Remote Code Execution in next/og ImageResponse"),
  waive("next-auth", "GHSA-7rqj-j65f-68wh", "Auth.js: Email normalizer validates the address before Unicode normalization, allowing a homoglyph @ bypass"),
  waive("next-auth", "GHSA-8fpg-xm3f-6cx3", "Auth.js: Configuration errors can cause existence-based auth checks to fail open (auth object populated with an error)"),
  waive("next-auth", "GHSA-f9wg-5f46-cjmw", "NextAuth.js default redirect callback vulnerable to open redirects"),
  waive("next-auth", "GHSA-g5fm-jp9v-2432", "Improper Handling of `callbackUrl` parameter in next-auth"),
  waive("next-auth", "GHSA-pg53-56cg-4m8q", "Token verification bug in next-auth"),
  waive("next-auth", "GHSA-pgjx-7f9g-9463", "Improper handling of email input"),
  waive("next-auth", "GHSA-q2mx-j4x2-2h74", "URL Redirection to Untrusted Site ('Open Redirect') in next-auth"),
  waive("next-auth", "GHSA-xmf8-cvqr-rfgj", "Auth.js: getToken() throws an uncaught exception on malformed Bearer authorization headers"),
  waive("next-auth", "GHSA-xv97-c62v-4587", "NextAuth.js before 4.10.3 and 3.29.10 sending verification requests (magic link) to unwanted emails"),
  waive("sharp", "GHSA-f88m-g3jw-g9cj", "sharp inherited vulnerabilities in libvips: CVE-2026-33327, CVE-2026-33328, CVE-2026-35590, CVE-2026-35591"),
  waive("sharp", "GHSA-rgj7-g3m4-5g8c", "sharp: Vulnerabilities in libheif: GHSA-g89c-p67h-r497 and GHSA-2jg2-4ch7-h545"),
  waive("sharp", "GHSA-wq5f-xc86-pv6w", "sharp : Vulnerability in librsvg dependency CVE-2026-96889"),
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
  waive("ws", "GHSA-3h5v-q93c-6h6q", "ws affected by a DoS when handling a request with many HTTP headers"),
  waive("ws", "GHSA-5v72-xg48-5rpm", "Denial of Service in ws"),
  waive("ws", "GHSA-6663-c963-2gqg", "DoS due to excessively large websocket message in ws"),
  waive("ws", "GHSA-96hv-2xvq-fx4p", "ws: Memory exhaustion DoS from tiny fragments and data chunks"),
];
