import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { createBoundedLineRedactor, createLineRedactionScope, credentialSecretsFromUrl, declareCredentialNamesToChildren, environmentCredentialValues, heldCredentials, redactAdjacentHexTokens, redactConfiguredSecrets, redactConfiguredSecretsKeepingNames, redactSecretsKeepingNames, redactJsonStrings, redactSecrets, redactSecretsWithoutQuotedValues, redactSecretsTail, routeCredentialSecrets, safeNativeDiagnostic, spilledBaseSecrets } from "./secret-redact.js";

// GitLab #1470/#1571: the value-based layer lighthouse-scan applies to every output. It must find the
// credential wherever a tool copied it (a raw LHR repeats the --url's userinfo on each resource URL)
// without rewriting the rest of the evidence.
// GitLab #1642, the value half for a --url base: passwords WHATWG reads as path, or rejects.
describe("spilledBaseSecrets", () => {
  it.each([
    ["numeric port, then the password as path", "http://u:12/TOKSPILLED@host.example", "http://u:12/TOKSPILLED@host.example/"],
    ["empty username (WHATWG rejects it)", "http://:TOKSPILLED/@host.example", "http://:TOKSPILLED/@host.example"],
    ["numeric port, password holding a space", "http://u:12/TOK SPILLED@host.example", "http://u:12/TOK%20SPILLED@host.example/"],
    // Chrome removes the dot segments from the href, so only its own serialization shows the token
    // without the typed `a/../` (GitLab #1629): the typed forms do not match it.
    ["numeric port, dot segments before the password", "http://u:12/a/../TOKSPILLED@host.example/x", "http://u:12/TOKSPILLED@host.example/x"],
    ["numeric port, encoded dot segments", "http://u:80/a/%2e%2e/./TOKSPILLED@host.example/x", "http://u:80/TOKSPILLED@host.example/x"],
    ["numeric port, quoted password", 'http://u:12/a/../"TOKSPILLED"@host.example/x', "http://u:12/%22TOKSPILLED%22@host.example/x"],
    ["numeric port, apostrophe and dot segments", "http://u:12/q'/../TOKSPILLED@host.example/x", "http://u:12/TOKSPILLED@host.example/x"],
  ])("removes the spilled password as typed and as Chrome serializes it: %s", (_name, base, href) => {
    const secrets = spilledBaseSecrets(base);
    for (const text of [base, href, `lighthouse: auditing ${href}slow`]) expect(redactConfiguredSecrets(text, secrets)).not.toMatch(/TOK.?(%20)?SPILLED/);
    expect(credentialSecretsFromUrl(base).some((s) => s.includes("SPILLED"))).toBe(false);
  });

  // Chrome's href for a numeric-port spill is rewritten (dot segments removed, quotes and spaces
  // encoded, \ becomes /), so the typed text alone does not cover it. Over a seeded population the
  // token must be gone from the typed base, the href Chrome reports, and a resource beneath it.
  it("property: a numeric-port spilled password does not survive in Chrome's href", () => {
    let seed = 0x1629a;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)]!;
    const pieces = ["a/", "b", "../", "./", "..\\", "%2e%2e/", "%2E/", "/", "\\", "'", '"', " ", "<", ">", "`", "{", "}", "?", "#", "7"];
    const TOKEN = "ZQTOKENSECRET";
    let dotSegments = 0;
    let quoted = 0;
    let rewritten = 0;
    for (let i = 0; i < 2000; i++) {
      const lead = Array.from({ length: Math.floor(rand() * 5) }, () => pick(pieces)).join("");
      const base = `${pick(["http", "https", "ws"])}://${pick(["u", "canaryuser"])}:${pick(["1", "12", "80", "3000", "65535"])}/${lead}${TOKEN}@host.example${pick(["", "/x", "/x/y"])}`;
      if (!URL.canParse(base)) continue;
      const href = new URL(base).href;
      if (/\.\.|%2e/i.test(lead)) dotSegments++;
      if (/['"]/.test(lead)) quoted++;
      if (!href.includes(`/${lead}${TOKEN}`)) rewritten++;
      const secrets = [...credentialSecretsFromUrl(base), ...spilledBaseSecrets(base)];
      for (const copy of [base, href, href.replace(/#.*$/s, ""), new URL("a.js", href).href]) {
        expect(redactConfiguredSecrets(copy, secrets), `${JSON.stringify(base)}: ${JSON.stringify(copy)}`).not.toContain(TOKEN);
      }
    }
    // The population holds the shapes the rows above name; a generator change that empties one shows here.
    expect(dotSegments).toBeGreaterThan(200);
    expect(quoted).toBeGreaterThan(200);
    expect(rewritten).toBeGreaterThan(200);
  });

  // A rejected URL has no origin, so whatever names one cuts it at its first / and keeps the password before the cut.
  it("removes the password of a rejected URL cut at its first slash", () => {
    expect(redactConfiguredSecrets("origin http://:TOKSPILLED, page http://:TOKSPILLED/@host.example/x", spilledBaseSecrets("http://:TOKSPILLED/@host.example"))).not.toContain("TOKSPILLED");
    expect(redactConfiguredSecrets("origin http://u:ab", spilledBaseSecrets("http://u:ab/@host.example"))).toBe("origin http:/[REDACTED]");
  });

  it("finds nothing in a credential-free base, ported or not", () => {
    for (const base of ["http://localhost:3000", "https://app.example", "http://localhost:3000/@scope/pkg"]) expect(spilledBaseSecrets(base)).toEqual([]);
  });
});

// GitLab #1779: a spilled piece too short to match bare (`t` in `http://u:/a?t@app.example`) was matched after its ? or
// # alone, so every `?t` in a raw Lighthouse result was redacted. It is now matched only after the audited origin and
// the password text before it.
describe("short spilled password pieces (GitLab #1779)", () => {
  const secretsOf = (base: string): string[] => [...credentialSecretsFromUrl(base), ...spilledBaseSecrets(base)];

  // The second base also reaches credentialSecretsFromUrl's query pass, which read `t` as the URL's whole query.
  it.each([
    ["http://u:/a?t@app.example", ["http://u:/a?t@app.example", "http://u/a?t@app.example", "http://u/a?t@app.example/x.js"]],
    ["http://u:/a?t#x@app.example", ["http://u:/a?t#x@app.example", "http://u/a?t#x@app.example", "http://u/a?t"]],
  ])("keeps lib.js?t=123 and still removes the piece from every form Chrome reports: %s", (base, copies) => {
    const secrets = secretsOf(base);
    expect(redactConfiguredSecrets("https://cdn.example/lib.js?t=123", secrets)).toBe("https://cdn.example/lib.js?t=123");
    expect(redactConfiguredSecrets("http://localhost:3000/lib.js?t=123#top", secrets)).toBe("http://localhost:3000/lib.js?t=123#top");
    for (const copy of copies) expect(redactConfiguredSecrets(copy, secrets)).not.toMatch(/[?#][tx]/);
  });

  // The request URL drops the fragment, so the query piece is all of the password it carries.
  it.each([
    ["query piece before a fragment", "http://u:/a?t#x@app.example", "http://u/a?t", /[?#]t/],
    ["fragment piece", "http://u:/a#t@app.example", "http://u/a#t@app.example", /[?#]t/],
    // Chrome removes the dot segments, so only the href's own text (with its empty `?`) shows the piece.
    ["empty query before the fragment", "http://u:/b/../a?#t@app.example", "http://u/a?#t@app.example", /[?#]t/],
    ["userinfo kept in the href", "http://v@u:/a?t#x@app.example", "http://v@u/a?t", /[?#]t/],
    // A resource resolved against the password's directory, under the userinfo Chrome keeps in the href.
    ["userinfo kept in the href, directory prefix", "http://v@u:/ab/c@app.example", "http://v@u/ab/x.js", /ab\//],
  ])("removes a short piece from the URL Chrome requests: %s", (_name, base, requested, piece) => {
    expect(redactConfiguredSecrets(`GET ${requested} 200`, secretsOf(base))).not.toMatch(piece);
  });

  // Review 297-S1-1: the piece is hidden in every URL on the audited host, not only after the audited path. A server's
  // trailing-slash redirect reports `http://localhost/a/?Pw4Xy9Q`; main hid every password character there, and so must
  // this rule. Off the host, and in prose, the piece is ordinary text.
  it("hides a short piece in a same-host redirect URL as main did, and nowhere off the host", () => {
    const secrets = secretsOf("http://localhost:/a?Pw4Xy9Q#z@app.example");
    expect(redactConfiguredSecrets("http://localhost/a/?Pw4Xy9Q", secrets)).toBe("http:[REDACTED]/[REDACTED]");
    expect(redactConfiguredSecrets("http://localhost/?Pw4Xy9Q", secrets)).toBe("http://localhost/[REDACTED]");
    expect(redactConfiguredSecrets("see https://LocalHost:443/b?x=1?Pw4Xy9Q", secrets)).toBe("see https://LocalHost:443/b?x=1[REDACTED]");
    const short = secretsOf("http://localhost:/a?t#z@app.example");
    for (const text of ["https://cdn.example/lib.js?t=123", "load http://cdn.example/a/?t=1 now"]) expect(redactConfiguredSecrets(text, short)).toBe(text);
    // Round 3 (297-S2-1): the same hostname on another port is not provably another host.
    expect(redactConfiguredSecrets("http://localhost:3000/b?t=1", short)).toBe("http://localhost:3000/b[REDACTED]=1");
    expect(redactConfiguredSecrets("http://localhost/b?t=1 and https://cdn.example/x?next=http://localhost/c?t", short)).toBe("http://localhost/b[REDACTED]=1 and https://cdn.example/x?next=http://localhost/c[REDACTED]");
    // Round 3 (297-S2-1): prose names no host, so the piece is hidden there, as on main.
    expect(redactConfiguredSecrets("then ?t in prose", short)).toBe("then [REDACTED] in prose");
  });

  // A relative reference names no host (review 297-S1-1 lists `/a?t` in a node snippet): main hid the piece there and
  // so does this rule. Only an absolute address on another host keeps it.
  it("hides a short piece in a path-absolute reference, and not in an off-host URL's path", () => {
    const secrets = secretsOf("http://localhost:/a?t#z@app.example");
    expect(redactConfiguredSecrets(`<link rel="canonical" href="/a?t">`, secrets)).toBe(`<link rel="canonical" href="/a[REDACTED]">`);
    expect(redactConfiguredSecrets("snippet: /b/?t=1, src=/c?t", secrets)).toBe("snippet: /b/[REDACTED]=1, src=/c[REDACTED]");
    expect(redactConfiguredSecrets("https://cdn.example/x/?t=1", secrets)).toBe("https://cdn.example/x/?t=1");
    expect(redactConfiguredSecrets("ratio 1/?t", secrets)).toBe("ratio 1/[REDACTED]");
    expect(redactConfiguredSecrets("cdn.example/lib.js?t=123", secrets)).toBe("cdn.example/lib.js[REDACTED]=123");
  });

  // Review 297-S2-1 (round 2, confirmed blocking): forms that name the audited host, or no host, that round 2's
  // positive matchers missed. Each is hidden, as on main.
  it.each([
    ["relative query link", "http://localhost:/a?Pw4Xy9Q#z@app.example", `<a href="?Pw4Xy9Q&amp;page=2">`, `<a href="[REDACTED]&amp;page=2">`],
    ["form action", "http://localhost:/a?Pw4Xy9Q#z@app.example", `<form action="?Pw4Xy9Q">`, `<form action="[REDACTED]">`],
    ["relative path link", "http://localhost:/a?Pw4Xy9Q#z@app.example", `<a href="page2?Pw4Xy9Q">`, `<a href="page2[REDACTED]">`],
    ["protocol-relative same host", "http://localhost:/a?Pw4Xy9Q#z@app.example", `<img src="//localhost/a/?Pw4Xy9Q">`, `<img src="[REDACTED]/[REDACTED]">`],
    ["JSON-escaped path", "http://localhost:/a?Pw4Xy9Q#z@app.example", `{"u":"\\/a\\/?Pw4Xy9Q"}`, `{"u":"\\/a\\/[REDACTED]"}`],
    ["bracketed path", "http://localhost:/a?Pw4Xy9Q#z@app.example", "[/a/?Pw4Xy9Q]", "[/a/[REDACTED]]"],
    ["path after a pipe", "http://localhost:/a?Pw4Xy9Q#z@app.example", "x|/a/?Pw4Xy9Q", "x|/a/[REDACTED]"],
    ["raw Unicode host of a punycode-audited host", "http://bücher.example:/a?Pw4Xy9Q#z@app.example", "http://bücher.example/a/?Pw4Xy9Q", "http://bücher.example/a/[REDACTED]"],
  ])("hides a short piece in a form round 2 missed: %s", (_name, base, text, expected) => {
    expect(redactConfiguredSecrets(text, secretsOf(base))).toBe(expected);
  });

  // GitLab #2134 (round-3 security review of !297): forms that name the audited host, or may, inside an address the rule
  // read as another site's. Each is hidden, as before GitLab #1779; each fails with its part of the fix removed.
  it.each([
    ["a nested address with backslashes", "https://cdn.example/x?next=http:\\\\localhost\\a?Pw4Xy9Q"],
    ["a nested address with one slash", "https://cdn.example/x?next=http:/localhost/a?Pw4Xy9Q"],
    ["a nested address after a digit", "https://cdn.example/x?next=1http://localhost/a?Pw4Xy9Q"],
    ["a nested address after a dash", "https://cdn.example/x?next=-http://localhost/a?Pw4Xy9Q"],
    ["a rooted path in another site's query", "https://cdn.example/x?next=/b?Pw4Xy9Q"],
    ["a JSON-escaped nested address", `"https:\\/\\/cdn.example\\/x?next=http:\\/\\/localhost\\/a?Pw4Xy9Q"`],
    ["an apostrophe in the user before the audited host", "http://x'@localhost/a?Pw4Xy9Q"],
    ["an IPv4-mapped loopback", "http://[::ffff:127.0.0.1]/a?Pw4Xy9Q"],
    ["the unspecified IPv4 address", "http://0.0.0.0/a?Pw4Xy9Q"],
    ["the unspecified IPv6 address", "http://[::]:3000/a?Pw4Xy9Q"],
  ])("hides a short piece in %s (GitLab #2134)", (_name, text) => {
    expect(redactConfiguredSecrets(text, secretsOf("http://localhost:/a?Pw4Xy9Q#z@app.example"))).not.toContain("?Pw4Xy9Q");
  });

  // Review 317-S1-4 (round 1): round 1 read only the host after the @, which moved these addresses off the audited host,
  // and the piece printed where main hid it. The reading that stops at the apostrophe counts too.
  it.each([
    "http://localhost'@cdn.example/a?Pw4Xy9Q",
    "http://app.example'@cdn.example/a?Pw4Xy9Q",
    "see http://localhost'x@cdn.example/?Pw4Xy9Q now",
  ])("hides a short piece when either reading of an apostrophe authority is the audited host: %s (review 317-S1-4)", (text) => {
    expect(redactConfiguredSecrets(text, secretsOf("http://localhost:/a?Pw4Xy9Q#z@app.example"))).not.toContain("?Pw4Xy9Q");
  });

  // The edges of those rules: another site's address keeps the piece when its apostrophe has no @ after it, and when its
  // query holds a colon or a slash that starts no scheme and no rooted path.
  it.each([
    "'https://cdn.example/lib.js?Pw4Xy9Q'",
    "https://cdn.example/x?at=12:30&p=a/b&Pw4Xy9Q",
    "https://cdn.example/x/y?Pw4Xy9Q",
  ])("keeps the piece in another site's address: %s (GitLab #2134)", (text) => {
    expect(redactConfiguredSecrets(text, secretsOf("http://localhost:/a?Pw4Xy9Q#z@app.example"))).toBe(text);
  });

  // The other side of the inverted rule: an absolute address whose host is provably another host keeps the piece,
  // after lowercasing, a trailing dot, the port and Unicode/punycode are normalised away; the same host in any of
  // those spellings does not, nor does a loopback alias or the host typed after the @.
  it.each([
    ["http://localhost:/a?t#z@app.example", "https://cdn.other.example/lib.js?t=123", true],
    ["http://localhost:/a?t#z@app.example", `<script src="//cdn.other.example/lib.js?t=123">`, true],
    ["http://localhost:/a?t#z@app.example", "HTTPS://CDN.OTHER.EXAMPLE/lib.js?t=123", true],
    ["http://localhost:/a?t#z@app.example", "https://cdn.other.example./lib.js?t=123", true],
    ["http://localhost:/a?t#z@app.example", "http://cdn.other.example:80/lib.js?t=123", true],
    ["http://localhost:/a?t#z@app.example", `"https:\\/\\/cdn.other.example\\/lib.js?t=123"`, true],
    ["http://localhost:/a?t#z@app.example", "http://LOCALHOST./x?t", false],
    ["http://localhost:/a?t#z@app.example", "http://localhost:80/x?t", false],
    ["http://localhost:/a?t#z@app.example", "//localhost:443/x?t", false],
    ["http://localhost:/a?t#z@app.example", "http://localhost/a?next=https://cdn.other.example/x&b=?t", false],
    // Not provably another host: another port, a loopback alias, the host typed after the @.
    ["http://localhost:/a?t#z@app.example", "http://localhost:3000/x?t", false],
    ["http://localhost:/a?t#z@app.example", "http://127.0.0.1/x?t", false],
    ["http://localhost:/a?t#z@app.example", "http://[::1]:8080/x?t", false],
    ["http://localhost:/a?t#z@app.example", "https://APP.example/x?t", false],
    // A typed host that does not parse leaves no address provably elsewhere.
    ["http://u:/a?t#z@", "https://cdn.other.example/x?t", false],
    ["http://bücher.example:/a?t#z@app.example", "https://xn--bcher-kva.example/x?t", false],
    ["http://xn--bcher-kva.example:/a?t#z@app.example", "http://BÜCHER.example/x?t", false],
    ["http://bücher.example:/a?t#z@app.example", "https://bucher.example/x?t=1", true],
    ["http://localhost:/a?t#z@app.example", "http://[::2]:8080/x?t=1", true],
    // An IPv6 base is not read as a spill by credentialSecretsFromUrl, so its `?t` stays hidden everywhere, as on main
    // (the GitLab #2132 class).
    ["http://[::1]:/a?t#z@app.example", "http://[::1]/x?t", false],
  ])("for --url %s, %s keeps the piece: %s", (base, text, keeps) => {
    const out = redactConfiguredSecrets(text, secretsOf(base));
    if (keeps) expect(out).toBe(text);
    else expect(out).not.toMatch(/\?t(?![a-z])/);
  });

  // The value layer also holds environment credentials (environmentCredentialValues). A database driver connects to the
  // host typed after the @, not the one WHATWG reads, and its log names that host: the piece stays hidden there.
  // GitLab #2133: a child holding the variable can name any host (a replica, a mirror), so an environment value's
  // piece is hidden on every host, as before GitLab #1779. The rows are the places the redactor before #1779 (blob
  // d60e0a1e) hid `?Xy7` and `#q` and #1779's host scoping showed them; each fails with the scoping restored.
  it.each([
    "connect postgres://admin@db.example:5432/app?Xy7 failed",
    "replica postgres://replica.other.example:5432/app?Xy7 failed",
    "redis://cache.other.example/0?Xy7",
    "ftp://mirror.other.example/p#q",
    "cdn https://cdn.other.example/x?Xy7=1",
  ])("hides a short piece of an environment URL's spilled password on any host: %s (GitLab #2133)", (text) => {
    const values = environmentCredentialValues({ DATABASE_URL: "postgres://admin:/p?Xy7#q@db.example:5432/app" });
    for (const out of [redactSecrets(text, values), redactConfiguredSecrets(text, values)]) expect(out).not.toMatch(/\?Xy7|#q/);
  });

  // The Lighthouse value list keeps #1779's scoping: the --url's pieces still leave another host's address readable.
  it("keeps the --url's short piece readable on another host (GitLab #2133)", () => {
    expect(redactConfiguredSecrets("cdn https://cdn.other.example/x?Xy7=1", secretsOf("postgres://admin:/p?Xy7#q@db.example:5432/app"))).toBe("cdn https://cdn.other.example/x?Xy7=1");
  });

  // Review 297-S1-2: a password whose query part is `?` alone; Chrome requests `http://localhost//&??`.
  it("hides a delimiter-only query piece in the URL Chrome requests, as main did", () => {
    expect(redactConfiguredSecrets("http://localhost//&??", secretsOf("http://localhost://&??#@app.example"))).toBe("http:[REDACTED]");
    expect(redactConfiguredSecrets("http://u/?/%&a@?", secretsOf("http://u:?/%&a@?#@app.example"))).not.toMatch(/\?$/);
  });

  // Over generated passwords and same-host URLs: a redirect to the password's directory, to the root, to another path,
  // over https or with the default port written, and the base as typed without its @ (`http://u:/Zq?t`, review advisory
  // 297-A1), plus relative links (round 3). The piece never survives after its ? anywhere but an absolute address on
  // another host, and a cdn copy of the same URL (scheme, protocol-relative or JSON-escaped) is untouched.
  it("property: a short piece is hidden in every same-host URL form and kept off the host", () => {
    let seed = 0x2971;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)]!;
    const chars = [..."ABCXYZabcxyz0189_-~."];
    let forms = 0;
    for (let i = 0; i < 500; i++) {
      const piece = Array.from({ length: 1 + Math.floor(rand() * 7) }, () => pick(chars)).join("");
      // An apostrophe stays raw in a WHATWG path (`/'2/?X`), so it must not end the URL (probe2 of review 297, round 2).
      const dir = pick(["a", "app", "Zq", "a/b", "x-1", "'2.", "q'1"]);
      const host = pick(["localhost", "127.0.0.1", "app.local"]);
      const secrets = secretsOf(`http://${host}:/${dir}?${piece}${pick(["#z", "#", ""])}@app.example`);
      const sameHost = [`http://${host}/${dir}/?${piece}`, `http://${host}/?${piece}`, `http://${host}/other/page?${piece}`, `https://${host}/${dir}?${piece}`, `http://${host}:80/x?${piece}`, `http://${host}:/${dir}?${piece}`];
      // Round 3 (297-S2-1): relative and unrecognised forms name no other host, so the piece is hidden in them too.
      const relative = [`<a href="?${piece}&amp;page=2">`, `<a href="page2?${piece}">`, `<img src="//${host}/${dir}/?${piece}">`, `{"u":"\\/${dir}\\/?${piece}"}`, `[/${dir}/?${piece}]`, `x|/${dir}/?${piece}`];
      for (const url of [...sameHost, ...relative]) {
        forms++;
        expect(redactConfiguredSecrets(`GET ${url} 200`, secrets), url).not.toContain(`?${piece}`);
      }
      for (const offHost of [`https://cdn.example/${dir}/?${piece}=1`, `<script src="//cdn.example/lib.js?${piece}">`, `"https:\\/\\/cdn.example\\/x?${piece}"`]) {
        expect(redactConfiguredSecrets(offHost, secrets), offHost).toBe(offHost);
      }
    }
    expect(forms).toBe(6000);
  });

  // Each short piece's anchor is bounded, so a password of n short pieces gives values linear in n, not one prefix of
  // up to n characters per piece (32M characters for 4,000 `?a` pieces before the bound).
  it("keeps the values linear in a password made of many short pieces", () => {
    for (const unit of ["?a", "#a?b"]) {
      const total = (n: number): number => secretsOf(`http://u:${unit.repeat(n)}@app.example`).reduce((sum, value) => sum + value.length, 0);
      expect(total(4000), unit).toBeLessThan(total(1000) * 5);
    }
  });

  // GitLab #2131: one value per directory prefix of a spilled password's path, with its encoded forms, was quadratic in
  // the path's segments (5.2 million characters at 1,000 `/a` segments, 83.6 million at 4,000).
  it("keeps the values linear in a password made of many path segments (GitLab #2131)", () => {
    for (const derive of [credentialSecretsFromUrl, spilledBaseSecrets]) {
      const total = (n: number): number => derive(`http://u:${"/a".repeat(n)}@app.example`).reduce((sum, value) => sum + value.length, 0);
      expect(total(4000), derive.name).toBeLessThan(total(1000) * 5);
    }
  });

  // GitLab #2131: the prefixes are now matched as one family per form, so each one main matched as a value of its own is
  // still hidden whole wherever it stands: as typed, decoded, with \ as /, URI-encoded, in base64 and base64url. A
  // prefix's base64 ends in a group of its own, so prefixes of 8, 9 and 10 bytes are each tried.
  it.each([
    ["http://u:/Zq9dir/Kp2w/x7Mn/last@app.example", ["Zq9dir/Kp2w/", "Zq9dir/Kp2w/x7Mn/"]],
    ["http://u:/Zq9dirX/Kp2w/x7@app.example", ["Zq9dirX/Kp2w/"]],
    ["http://u:/Zq9dirXY/Kp2w/x7@app.example", ["Zq9dirXY/Kp2w/"]],
    ["x1://u:/Zq9%41b%20c/d\\e7/f@app.example", ["Zq9%41b%20c/", "Zq9%41b%20c/d\\e7/"]],
  ])("hides every directory prefix of %s in every form main hid it in (GitLab #2131)", (url, prefixes) => {
    const secrets = secretsOf(url);
    for (const prefix of prefixes) {
      let decoded = prefix;
      try {
        decoded = decodeURIComponent(prefix);
      } catch {
        // As addUrlComponent reads it.
      }
      for (const form of new Set([prefix, decoded, prefix.replaceAll("\\", "/")])) {
        for (const shown of [form, encodeURIComponent(form), Buffer.from(form).toString("base64"), Buffer.from(form).toString("base64url")]) {
          expect(redactConfiguredSecrets(`lib at ${shown}next.js, then ok`, secrets), `${prefix} as ${shown}`).toBe("lib at [REDACTED]next.js, then ok");
        }
      }
    }
  });

  // Review 322-R1-2: main held every directory prefix as a value of its own, so a long spilled path took its total past
  // the cover budget and main hid the whole text. The families must decide that exactly as main's sum did.
  const LINE = "Lighthouse audited the page; LCP 2.1s, score 88.";
  const segmentedPassword = (segments: number): string => Array.from({ length: segments }, (_, i) => `s${((i * 7919) % 100000).toString(36)}x`).join("/");
  it("hides the whole text when main's per-prefix values pass the cover budget (review 322-R1-2)", () => {
    expect(redactConfiguredSecrets(LINE, credentialSecretsFromUrl(`http://u:/${segmentedPassword(150)}@app.example/`))).toBe("[REDACTED]");
    expect(redactConfiguredSecrets(LINE, credentialSecretsFromUrl(`http://u:/${segmentedPassword(100)}@app.example/`))).toBe(LINE);
  });

  // Main's total, computed here as main computed it: the plain values, and each directory prefix of 8 or more characters
  // in every form and encoding addUrlComponent gave it, all distinct. A filler value takes it to exactly the budget and one
  // past it.
  it("fills at exactly main's budget (review 322-R1-2)", () => {
    const password = segmentedPassword(60);
    const secrets = credentialSecretsFromUrl(`http://u:/${password}@app.example/`);
    const mainValues = new Set(secrets.filter((value) => !value.startsWith("\u0000")));
    for (let slash = password.indexOf("/"); slash >= 0; slash = password.indexOf("/", slash + 1)) {
      const prefix = password.slice(0, slash + 1);
      if (prefix.length < 8) continue;
      for (const form of new Set([prefix, decodeURIComponent(prefix), prefix.replaceAll("\\", "/")])) {
        for (const value of [form, encodeURIComponent(form), Buffer.from(form).toString("base64"), Buffer.from(form).toString("base64url")]) mainValues.add(value);
      }
    }
    const total = [...mainValues].reduce((sum, value) => sum + value.length, 0);
    expect(total).toBeGreaterThan(20_000);
    expect(redactConfiguredSecrets(LINE, [...secrets, "Q".repeat(262_144 - total)])).toBe(LINE);
    expect(redactConfiguredSecrets(LINE, [...secrets, "Q".repeat(262_145 - total)])).toBe("[REDACTED]");
  });

  // GitLab #2200: a weight read before the build counted a plain path and its family's last member twice, and a base64 and
  // a base64url member that coincide twice, so the whole text was hidden below main's total. Main's total here is every
  // distinct plain value and family member, expanded (the families hold exactly the strings main's per-prefix values
  // were, GitLab #2131). The filler is nested values (`Q`, `QQ`, ...) and one run for the rest, so its trie stays small.
  const FAMILY = "\u0000prefix-family\u0000";
  // Read up to the first value that takes it past the budget (a long path's members are quadratic in its length).
  const mainTotal = (values: readonly string[]): number => {
    const distinct = new Set<string>();
    let total = 0;
    const add = (value: string): void => {
      if (distinct.has(value)) return;
      distinct.add(value);
      total += value.length;
    };
    for (const value of values) {
      if (!value || value.startsWith("\u0000host-scoped\u0000")) continue;
      if (!value.startsWith(FAMILY)) {
        add(value);
        continue;
      }
      const [base, ends] = JSON.parse(value.slice(FAMILY.length)) as [string, (number | [number, string])[]];
      for (const end of ends) {
        add(typeof end === "number" ? base.slice(0, end) : base.slice(0, end[0]) + end[1]);
        if (total > 262_144) return total;
      }
    }
    return total;
  };
  const filler = (length: number): string[] => {
    const values: string[] = [];
    let left = length;
    for (let k = 1; left >= k; k++) {
      values.push("Q".repeat(k));
      left -= k;
    }
    return left > 0 ? [...values, "R".repeat(left)] : values;
  };
  const fillTo = (values: readonly string[], total: number, to: number): string => redactConfiguredSecrets(LINE, [...values, ...filler(to - total)]);
  const decides = (values: readonly string[], total: number): { atBudget: string; past: string } => ({ atBudget: fillTo(values, total, 262_144), past: fillTo(values, total, 262_145) });

  it.each(["abcdefghij/", "abcdefgh/", "p%C3%A9sswordX/", "a\\bcdefghij/", "Zq9x7Kp2/Lm4N/"])("prints at exactly main's total for a short password %s ending in / (GitLab #2200)", (password) => {
    const values = credentialSecretsFromUrl(`http://u:/${password}@app.example/`);
    expect(values.some((value) => value.startsWith(FAMILY))).toBe(true);
    const total = mainTotal(values);
    expect(mainTotal([...values, ...filler(262_144 - total)])).toBe(262_144);
    expect(decides(values, total)).toEqual({ atBudget: LINE, past: "[REDACTED]" });
  });

  // Each filled list builds a cover of the budget's size, so the population is kept small: origin/main 6b3e24eb1 hid the
  // whole text at main's exact total for 49 of 437 such lists from this generator (MEASURED 2026-11-25).
  it("decides the whole-text hide exactly at main's total over generated lists (GitLab #2200)", () => {
    let seed = 0x2200;
    const r = (k: number): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * k);
    };
    const alphabet = ["a", "b", "Z", "9", "%41", "%2F", "%C3%A9", "%C3", "%ZZ", "%", "\\", "é", "€", "-", "_", "~", "%25", "x", "q", "+", "/", "?", ".", "..", " ", "AAA", "QQQ"];
    const password = (): string => Array.from({ length: 1 + r(r(4) === 0 ? 400 : 30) }, () => Array.from({ length: 1 + r(9) }, () => alphabet[r(alphabet.length)]).join("")).join("/") + (r(2) === 0 ? "/" : "");
    let lists = 0;
    let filled = 0;
    let pastAlready = 0;
    const mismatches: string[] = [];
    for (let c = 0; c < 60; c++) {
      const pw = password(), pw2 = password();
      const url = [`http://u:/${pw}@app.example/`, `https://user:${pw}@app.example/x`, `http://u:\\${pw}@app.example/`, `postgres://u:/${pw}@db.example:5432/app`, `http://u:/${pw}?q=${pw2}@app.example/`][c % 5]!;
      for (const values of [credentialSecretsFromUrl(url), environmentCredentialValues({ DATABASE_URL: url, API_TOKEN: pw }), [...credentialSecretsFromUrl(url), ...credentialSecretsFromUrl(`http://u:/${pw2}@app.example/`), ...spilledBaseSecrets(url)]]) {
        lists++;
        const total = mainTotal(values);
        if (total > 262_144) {
          pastAlready++;
          if (redactConfiguredSecrets(LINE, values) !== "[REDACTED]") mismatches.push(`${url}: main ${total} hid, this printed`);
          continue;
        }
        filled++;
        if (fillTo(values, total, 262_144) !== LINE) mismatches.push(`${url}: hidden at main's total`);
        if (filled % 4 === 0 && fillTo(values, total, 262_145) !== "[REDACTED]") mismatches.push(`${url}: printed past main's total`);
      }
    }
    expect(lists).toBe(180);
    expect(filled).toBeGreaterThan(150);
    expect(pastAlready).toBeGreaterThan(2);
    expect(mismatches.length, mismatches.slice(0, 5).join("\n")).toBe(0);
  });

  // The check exists so the automaton's Map never grows past the budget: the build counts the nodes it makes, not the
  // members' total. No producer makes a family whose base runs past its members; one here (members' total 1, a trie of
  // more than the budget's nodes) is hidden whole instead of built.
  it("hides the whole text rather than build a trie of more than the budget's nodes (GitLab #2200)", () => {
    const longBase = `${FAMILY}${JSON.stringify(["a".repeat(262_150), [1]])}`;
    expect(redactConfiguredSecrets(LINE, [longBase])).toBe("[REDACTED]");
    expect(redactConfiguredSecrets(LINE, [`${FAMILY}${JSON.stringify(["a".repeat(262_144), [1]])}`])).toBe(LINE.replaceAll("a", "[REDACTED]"));
  });

  // Plain secrets alone are decided by their lengths' sum before any search, the few searched one at a time included.
  it("hides the whole text for a few plain secrets past the budget, and searches them at it (GitLab #2200)", () => {
    expect(redactConfiguredSecrets(`${LINE} Kx7RealSekrit1`, ["Kx7RealSekrit1", "Z".repeat(262_131)])).toBe("[REDACTED]");
    expect(redactConfiguredSecrets(`${LINE} Kx7RealSekrit1`, ["Kx7RealSekrit1", "Z".repeat(262_130)])).toBe(`${LINE} [REDACTED]`);
  });

  // The family matches its members and nothing else: text that shares a prefix's beginning but not the whole of it stays.
  it("keeps text that is not a whole directory prefix readable (GitLab #2131)", () => {
    const secrets = secretsOf("http://u:/Zq9dir/Kp2w/x7Mn/last@app.example");
    for (const text of ["see Zq9dir/Kp2 now", "see Zq9dir/Kp2wX/ now", "see WnE5ZGlyL0tw now", "see Zq9dir%2FKp now"]) expect(redactConfiguredSecrets(text, secrets)).toBe(text);
  });

  // Criterion 1: the over-redaction rate on a raw LHR captured from a real run (placeholders filled as the
  // HARVEY_LIGHTHOUSE_FAKE_LHRS seam fills them), with resource URLs in the shapes a real Next.js LHR holds
  // (`?_rsc=`, `icon.svg?icon.`, MEASURED in ~/.cache/claude-raw-logs/Harvey/2026-10-15-274-atc-lhr-system-root.json)
  // and the issue's `lib.js?t=123`. Every 1-character piece and every 1-3 character piece that follows a ? or # in
  // the LHR is tried. A string off the audited host that changes is over-redacted. A URL on the audited host (`//u`)
  // is the disclosed trade-off: there every occurrence of the piece is hidden (review 297-S1-1), and that is asserted.
  it("over-redacts no credential-free string of a raw LHR for a 1-3 character piece", () => {
    const fixture = JSON.parse(readFileSync(new URL("./__fixtures__/lighthouse-fake-measured.json", import.meta.url), "utf8")) as { audits: Record<string, { details?: { items?: { url: string }[] } }> };
    const extra = [
      "https://cdn.example/lib.js?t=123",
      "https://cdn.example/signup?_rsc=5CB68i4pnAekjehf",
      "https://static.example/icon.svg?icon.21526pyuxb_3m.svg",
      "https://fonts.example/css2?family=Inter#swap",
      "__HARVEY_FAKE_ORIGIN__/signup?_rsc=5CB68i4pnAekjehf",
      "__HARVEY_FAKE_ORIGIN__/icon.svg?icon.21526pyuxb_3m.svg",
    ];
    fixture.audits["network-requests"]!.details!.items!.push(...extra.map((url) => ({ url })));
    const template = JSON.stringify(fixture);
    const strings = (value: unknown, out: string[] = []): string[] => {
      if (typeof value === "string") out.push(value);
      else if (value && typeof value === "object") for (const v of Object.values(value)) strings(v, out);
      return out;
    };
    const inLhr = new Set<string>();
    for (const m of template.matchAll(/([?#])([A-Za-z0-9_]{1,3})/g)) for (let k = 1; k <= m[2]!.length; k++) inLhr.add(`${m[1]!}${m[2]!.slice(0, k)}`);
    const population = new Set([...inLhr, ...[..."abcdefghijklmnopqrstuvwxyz0123456789_"].flatMap((c) => [`?${c}`, `#${c}`])]);
    let mangled = 0;
    let sameHost = 0;
    let mangledByDelimiterAnchor = 0;
    let credentialStrings = 0;
    // A query piece is tried followed by the @ and followed by a fragment, which credentialSecretsFromUrl's query
    // pass reads as the URL's whole query.
    const cases = [...population].flatMap((piece) => [[piece, `http://u:/a${piece}@app.example`], ...(piece.startsWith("?") ? [[piece, `http://u:/a${piece}#z@app.example`]] : [])]);
    for (const [piece, base] of cases as [string, string][]) {
      const href = new URL(`${base}/`).href;
      const json = (s: string): string => JSON.stringify(s).slice(1, -1);
      const lhr: unknown = JSON.parse(template.replaceAll("__HARVEY_FAKE_URL__", json(href)).replaceAll("__HARVEY_FAKE_ORIGIN__", "http://u"));
      const before = strings(lhr);
      const after = strings(redactJsonStrings(lhr, secretsOf(base)));
      for (const [i, text] of before.entries()) {
        if (text.includes(href)) {
          credentialStrings++;
          expect(after[i], JSON.stringify(text)).not.toContain(`//u/a${piece}`);
        } else if (/\/\/u(?:[/?#:]|$)/.test(text)) {
          if (!text.includes(piece)) continue;
          sameHost++;
          expect(after[i], JSON.stringify(text)).not.toContain(piece);
        } else {
          if (after[i] !== text) mangled++;
          // What a match after the delimiter alone (the rule before this change) rewrites.
          if (text.includes(piece)) mangledByDelimiterAnchor++;
        }
      }
    }
    expect(population.size).toBeGreaterThan(80);
    expect(credentialStrings).toBeGreaterThan(population.size);
    expect(sameHost).toBeGreaterThan(5);
    expect(mangled).toBe(0);
    // The fixture is not degenerate: the delimiter-only rule rewrote this many credential-free strings.
    expect(mangledByDelimiterAnchor).toBeGreaterThan(20);
  });
});

describe("credentialSecretsFromUrl", () => {
  const scrub = (url: string, text: string): string => redactConfiguredSecrets(text, credentialSecretsFromUrl(url));

  it.each([
    ["userinfo", "http://canaryuser:TOKSECRETPW@127.0.0.1:3871"],
    ["query token", "https://app.vercel.app/?x-vercel-protection-bypass=TOKSECRETQ"],
    ["fragment token", "http://h/#access_token=TOKSECRETF"],
    ["password with )", "http://u:p)TOKSECRET@h/"],
    ["password with a space", "http://u:pa TOKSECRET@h/"],
    ["password with ; after a space", "http://u:pa ;TOKSECRET@host/"],
    ["password with # (WHATWG rejects it)", "http://u:pa#TOKSECRET@h/"],
    ["password with /", "https://user:TOKSECRET/x@github.com/o/r.git"],
    ["token as the user", "https://ghp_TOKSECRET0123@github.com/o/r.git"],
    ["password starting with /", "http://u:/TOKSECRETPW@host.example/x"],
    // Chrome's href for this one is `http://u/TOKSECRETPW@host.example/x`: the "\" becomes "/".
    ["password starting with \\", "http://u:\\TOKSECRETPW@host.example/x"],
  ])("removes the credential from a copy of the URL and its encoded forms: %s", (_name, url) => {
    const parsed = (() => {
      try {
        return new URL(url).href;
      } catch {
        return url;
      }
    })();
    const text = `requested ${url} then ${parsed} and ${encodeURIComponent(url)}`;
    expect(scrub(url, text)).not.toContain("TOKSECRET");
  });

  // GitLab #1643: forms WHATWG (and Chrome) accept that are not `scheme://` as typed.
  it.each([
    ["no slash after a special scheme", "http:u:/TOKSHAPEPW#@h"],
    ["one slash after a special scheme", "http:/u:/TOKSHAPEPW#@h"],
    ["backslashes after a special scheme", "http:\\\\u:/TOKSHAPEPW#@h"],
    ["leading C0 control", "\u0001http://u:TOKSHAPEPW@h/"],
    ["tab inside the scheme", "ht\ttp://u:TOKSHAPEPW@h/"],
    ["LF inside the password", "http://u:TOKSH\nAPEPW@h/"],
    ["a URL inside an opaque path", "blob:http://u:pa#TOKSHAPEPW@h"],
  ])("finds the credential in a non-canonical form WHATWG accepts: %s", (_name, url) => {
    const href = URL.canParse(url) ? new URL(url).href : url;
    const text = `requested ${url} then ${href}`;
    expect(scrub(url, text)).not.toMatch(/TOKSH\n?APEPW/);
  });

  // GitLab #1629: a password WHATWG reads as path (host `u`, empty port) reaches Chrome's href
  // rewritten: \ becomes /, dot segments are removed, a ? or # splits it into query or fragment, and
  // ' " and space are percent-encoded, so the typed text is not in it. Over a seeded population of
  // such passwords, no 4-character piece of the password (as typed, with / for \, percent-encoded,
  // or as the href serializes it) survives the scrub of the typed URL, the href, the request URL
  // (fragment dropped) or a resource resolved relative to the page.
  it("property: no 4-character piece of a /- or \\-prefixed password survives in Chrome's forms", () => {
    let seed = 0x1629;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)]!;
    const pieces = ["Z", "Q", "X", "W", "K", "J", "7", "9", "ZQXW", ".", "..", "./", "../", "\\.\\", "/./", "%2e", "/", "\\", "?", "#", "'", '"', " ", "%"];
    const encoded = (s: string): string => s.replace(/'/g, "%27").replace(/"/g, "%22").replace(/ /g, "%20");
    const windows = (s: string): string[] => Array.from({ length: Math.max(0, s.length - 3) }, (_, i) => s.slice(i, i + 4));
    let checked = 0;
    for (let i = 0; i < 4000; i++) {
      const password = `${pick(["/", "\\"])}${Array.from({ length: 1 + Math.floor(rand() * 14) }, () => pick(pieces)).join("")}`;
      const url = `http://${pick(["u", "canaryuser"])}:${password}@host.example${pick(["", "/x", "/x?q=1"])}`;
      const href = new URL(url).href;
      // The password as the href serializes it: between the host and the @ that ended it.
      const serialized = href.slice(href.indexOf("/", "http://".length) + 1, href.lastIndexOf("@"));
      const fragments = new Set([password, password.replaceAll("\\", "/"), encoded(password), encoded(password.replaceAll("\\", "/")), serialized].flatMap(windows));
      const secrets = credentialSecretsFromUrl(url);
      for (const copy of [url, href, href.replace(/#.*$/s, ""), new URL("a.js", href).href]) {
        const scrubbed = redactConfiguredSecrets(copy, secrets);
        const left = [...fragments].filter((w) => scrubbed.includes(w));
        expect(left, `${JSON.stringify(url)}: ${JSON.stringify(copy)} -> ${JSON.stringify(scrubbed)}`).toEqual([]);
        checked++;
      }
    }
    expect(checked).toBe(16_000);
  });

  // GitLab #1629, found by its property test: secrets that overlap in the text (`/S#9` and `9@h/x`
  // in `http://u:/S#9@h/x`) are both removed; replacing the longer first used to leave the shorter.
  it("redactConfiguredSecrets removes overlapping secrets together", () => {
    expect(redactConfiguredSecrets("a TOKENSECRET9@host b", ["TOKENSECRET9", "9@host"])).toBe("a [REDACTED] b");
    expect(redactConfiguredSecrets("x ab y ab", ["ab"])).toBe("x [REDACTED] y [REDACTED]");
    expect(redactConfiguredSecrets("nothing here", ["absent", ""])).toBe("nothing here");
  });

  it("keeps a short credential out by its URL context without rewriting unrelated text", () => {
    const url = "http://u:pw@localhost:3000/?t=ab";
    const out = scrub(url, "load http://u:pw@localhost:3000/a.js?t=ab then HeadlessChrome/155 pwa t=abc");
    expect(out).not.toContain("u:pw@");
    expect(out).not.toContain("t=ab ");
    expect(out).toContain("HeadlessChrome/155 pwa");
  });

  it("returns nothing for a URL with no credential", () => {
    expect(credentialSecretsFromUrl("http://localhost:3000/dashboard")).toEqual([]);
  });

  it("redactJsonStrings applies it to every string in a structure", () => {
    const secrets = credentialSecretsFromUrl("http://canaryuser:TOKSECRETPW@h:1");
    const lhr = { requestedUrl: "http://canaryuser:TOKSECRETPW@h:1/", audits: { a: { details: { items: [{ url: "http://canaryuser:TOKSECRETPW@h:1/a.js", ms: 5 }] } } } };
    const out = JSON.stringify(redactJsonStrings(lhr, secrets));
    expect(out).not.toContain("TOKSECRET");
    expect(out).toContain('"ms":5');
  });
});

// GitLab #2127: an audited route's credentials, for the Lighthouse tier (redactConfiguredSecrets over the URL Chrome
// reports) and the capacity reader (redactSecrets over a verdict subject). Made-up values. Hidden: a credential-shaped
// segment after a reset, token, invite or verify step, a `user:password@` in the path, a credential-named parameter, a
// credential-shaped value, and anything the shared patterns hide. Readable: an ordinary query and an ordinary path.
describe("routeCredentialSecrets (GitLab #2127)", () => {
  // The route as typed after the base, as Chrome reports it (WHATWG's href), and as a capacity verdict subject.
  const forms = (route: string): string[] => {
    const secrets = routeCredentialSecrets(route);
    return [
      redactConfiguredSecrets(`http://localhost:3000${route}`, secrets),
      redactConfiguredSecrets(new URL(`http://localhost:3000${route}`).href, secrets),
      redactSecrets(`GET ${route} (measure)`, secrets),
    ];
  };

  it.each([
    ["/reset/MadeUpPathTok0012", "MadeUpPathTok0012"],
    ["/verify-email/Zq9verifyTok42/done", "Zq9verifyTok42"],
    ["/invitations/3f2a9b7c-1d4e-4f5a-9b8c-7d6e5f4a3b2c", "3f2a9b7c-1d4e-4f5a-9b8c-7d6e5f4a3b2c"],
    ["/u:MadeUpUserPass11@x/orders", "MadeUpUserPass11"],
    ["/u:ab9@x/orders", "u:ab9@"],
    ["/hooks/sk_live_51HzQwErTyMadeUp0123456789", "51HzQwErTyMadeUp0123456789"],
    ["/orders?page=2&token=Zq9t0kenVal", "Zq9t0kenVal"],
    ["/orders?page=2&x-vercel-protection-bypass=TOKSECRETQ", "TOKSECRETQ"],
    ["/orders?page=2&sig=ab12", "sig=ab12"],
    ["/orders?page=2&ref=Zq9x7Kp2Lm4N", "Zq9x7Kp2Lm4N"],
    ["/orders#access_token=MadeUpFragTok9", "MadeUpFragTok9"],
  ])("hides the credential in route %s (GitLab #2127)", (route, secret) => {
    for (const out of forms(route)) expect(out).not.toContain(secret);
  });

  // Review 317-R1-1, 317-S1-1 and 317-R1-2 (round 1): every route the reviews and the confirm pass found printing on
  // the Lighthouse and capacity seams, where main hid each (a credential name the word list missed, a camelCase or
  // percent-encoded name, a token in the name position, a long number, a one-letter name, a tab Chrome removes).
  it.each([
    ["/login?passphrase=correct-horse-battery-staple", "correct-horse-battery-staple"],
    ["/verify?passcode=48213977", "48213977"],
    ["/a?pw=Tr0ub4!", "Tr0ub4!"],
    ["/mfa?totp=482913", "482913"],
    ["/x?privatekey=abcdefghijklmnop", "abcdefghijklmnop"],
    ["/x?accesskey=Ab3$xYz", "Ab3$xYz"],
    ["/v?otpCode=48213977", "48213977"],
    ["/v?verificationCode=482139", "482139"],
    ["/v?authCode=48213977", "48213977"],
    ["/r?resetCode=839201746523", "839201746523"],
    ["/p?pinCode=4829", "4829"],
    ["/m?mfa=482139", "482139"],
    ["/t?ticket=839201746523", "839201746523"],
    ["/login?%70assword=hunter2", "hunter2"],
    ["/cb?dXNlcjpaOXdYN3ZCM25NNQ==", "dXNlcjpaOXdYN3ZCM25NNQ"],
    ["/cb#Zq9wX7vB3nM5kL2pQ==", "Zq9wX7vB3nM5kL2pQ"],
    ["/dl?page=2&Zq9wX7vB3nM5kL2p=", "Zq9wX7vB3nM5kL2p"],
    ["/t?t=12345678901234567890", "12345678901234567890"],
    // The same long number under a plain name, and a bare token with no `=` at all.
    ["/t?ref=12345678901234567890", "12345678901234567890"],
    ["/cb?Zq9wX7vB3nM5kL2p", "Zq9wX7vB3nM5kL2p"],
    ["/x?c=482913", "482913"],
    ["/x?state=abc", "state=abc"],
    ["/x?access_token=Ab12\tCd34Ef56", "Cd34Ef56"],
  ])("hides the credential in route %j that round 1 printed (review 317-S1-1)", (route, secret) => {
    for (const out of forms(route)) expect(out).not.toContain(secret);
  });

  // Review 317-R2-1 and 317-S2-1 (round 2): credential names written as one word, and names no stem list names, printed
  // with round 2's stem rule; only the allowlisted names may show a plain value. Made-up values, three seams each.
  it.each([
    "/a?clientsecret=4829130000", "/a?CLIENTSECRET=4829130000", "/a?usertoken=12345678", "/a?refreshtoken=abcdefghijk", "/a?idtoken=4829130000",
    "/a?csrftoken=8329104821", "/a?xapikey=3829104821", "/signup?newpassword=sunshine", "/a?onetimepassword=hunter", "/a?ONETIMEPASSWORD=48291377",
    "/a?userpwd=48291377", "/a?usersession=1234567890", "/verify?smscode=482913", "/a?onetimecode=48291377", "/a?emailcode=482913",
    "/a?securitycode=482913", "/a?verifycode=482913", "/a?verification=482913", "/a?confirmation=482913", "/a?smsotp=482913",
    "/a?twofactor=482913", "/a?oauthcode=482913", "/a?userpin=1234", "/a?tk=48291377", "/a?otc=482913", "/a?cvv=123", "/a?ssn=123456789",
  ])("hides the credential in route %j that round 2 printed (review 317-R2-1)", (route) => {
    const value = route.slice(route.indexOf("=") + 1);
    for (const out of forms(route)) expect(out).not.toContain(`=${value}`);
  });

  // The narrowing GitLab #2127 asks for, pinned: under a name that names no credential, a plain word or a number of at
  // most 10 digits prints where main hid it.
  it("prints ?ref=482913, the narrowing #2127 states (GitLab #2127)", () => {
    expect(forms("/orders?ref=482913")).toEqual(["http://localhost:3000/orders?ref=482913", "http://localhost:3000/orders?ref=482913", "GET /orders?ref=482913 (measure)"]);
  });

  it.each([
    "/orders?page=2",
    "/orders?sort=asc&q=shoes",
    "/orders?q=running-shoes&from=2024-01-01",
    "/orders?sort=asc&dir=desc",
    "/p?id=12345",
    "/x?lang=en&utm_source=newsletter",
    "/a?limit=20&offset=40",
    "/a?to=2024-02-01",
    "/a?utm_campaign=spring-sale",
    "/orders/12345/items",
    // An id is not a credential unless a reset, token, invite or verify step names it one.
    "/orders/3f2a9b7c-1d4e-4f5a-9b8c-7d6e5f4a3b2c/items",
    "/verify/email",
    "/password-reset/start",
  ])("keeps ordinary route %s readable (GitLab #2127)", (route) => {
    expect(routeCredentialSecrets(route)).toEqual([]);
    for (const out of forms(route)) expect(out).not.toContain("[REDACTED]");
  });

  // GitLab #2187: a camelCase step name, and a token two segments after the step (Django's `/reset/<uidb64>/<token>/`),
  // printed whole on main. Made-up values; each row fails with the case split or the second-segment reading removed.
  it.each([
    ["/resetPassword/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/passwordReset/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/verifyEmail/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/acceptInvite/Zq9x7Kp2Lm4NabC/accept", "Zq9x7Kp2Lm4NabC"],
    ["/api/ResetPasswordToken/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/XMLReset/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/confirmMagicLink/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/activateAccount/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/password/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/reset/MQ/c3x-1a2b3c4d5e6f7a8b9c0d/", "c3x-1a2b3c4d5e6f7a8b9c0d"],
    ["/accounts/reset/MTIzNDU2/c3x-1a2b3c4d5e6f7a8b9c0d", "c3x-1a2b3c4d5e6f7a8b9c0d"],
    ["/verifyEmail/u42/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
  ])("hides the token in route %s (GitLab #2187)", (route, secret) => {
    for (const out of forms(route)) expect(out).not.toContain(secret);
  });

  // Review 322-R1-1/322-S1-1: a step word with a case change inside it, which main's case-insensitive test reads, printed
  // when only the case-split form was tested. Made-up values.
  it.each([
    ["/email/unSubscribe/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/reSet/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/TOKENs/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/API_KEYs/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/forGot/Zq9x7Kp2Lm4NabC", "Zq9x7Kp2Lm4NabC"],
    ["/reSet/MQ/c3x-1a2b3c4d5e6f7a8b9c0d/", "c3x-1a2b3c4d5e6f7a8b9c0d"],
  ])("hides the token after a step main read case-insensitively in route %s (review 322-R1-1/322-S1-1)", (route, secret) => {
    for (const out of forms(route)) expect(out).not.toContain(secret);
  });

  it.each([
    "/resetPassword",
    "/verifyEmail/sent",
    "/acceptInvite/12345678",
    "/reset/12345/67890",
    "/resetPassword/done/thanks",
    "/verifyEmail/sent/again",
    "/orders/12345/items/67890",
  ])("keeps ordinary route %s readable (GitLab #2187)", (route) => {
    expect(routeCredentialSecrets(route)).toEqual([]);
    // The route itself; in `GET /resetPassword (measure)` the credential word `Password` still takes the next word, as on
    // main.
    for (const out of forms(route)) expect(out).toContain(route);
  });
});

// GitLab #1853: the userinfo rule read too much as userinfo. Each row fails with its guard removed.
describe("redactSecrets: URL userinfo (GitLab #1853)", () => {
  it.each([
    ["an @ in the query is not userinfo: the host stays", "see https://example.com?ref=user@example.com now", "see https://example.com?[REDACTED] now"],
    ["an @ in the fragment of a non-http URL", "redis://cache.internal#owner@team", "redis://cache.internal#[REDACTED]@team"],
    ["a port before the query", "amqp://mq.internal:5672?k=a@b", "amqp://mq.internal:5672?[REDACTED]@b"],
    ["a git user with no password", "clone git+ssh://git@github.com/org/repo.git failed", "clone git+ssh://git@github.com/org/repo.git failed"],
    ["a registry user with no password", "resolve npm://registry@latest", "resolve npm://registry@latest"],
    ["a user with no password before a query @", "ssh://deploy@host.example?via=a@b", "ssh://deploy@host.example?[REDACTED]@b"],
    ["a password: the whole userinfo, as before", "postgres://app:Pw9xq7zz@db.local:5432/app", "postgres://[REDACTED]@db.local:5432/app"],
    ["a password holding ? and @", "redis://default:pw?9@x7@cache:6379", "redis://[REDACTED]@cache:6379"],
    // 283-S1-1 and Q4: with a password present the region is hidden whole, as on main, so no fragment of it prints.
    ["a password, then an @ in the query: hidden whole, as on main", "fetch https://u:Pw9xq7zz@host.example?ref=a@b.com", "fetch https://[REDACTED]@b.com"],
    ["a password, then an @ in a non-http query: hidden whole", "postgres://app:Pw9xq7zz@db?opt=a@b/app", "postgres://[REDACTED]@b/app"],
    ["a password holding an unencoded @ and a later ?: hidden whole", "redis://default:p@ss?w0rd@cache:6379", "redis://[REDACTED]@cache:6379"],
    ["a password with an @ and a later ?, the Q4 probe", "redis://default:Zq9@Spring2024Secret?x@cache:6379", "redis://[REDACTED]@cache:6379"],
    // 283-S1-1: an @ in the user part, then `:password`: the password sits where a port would, so it is not a host.
    ["an email user, then a password ending in #", "smtp://alerts@corp.com:Hunter2024#@smtp.corp.com:587", "smtp://[REDACTED]@smtp.corp.com:587"],
    ["an email user, then a password holding ?", "ftp://me@corp.com:Zq9pa?ss@ftp.corp.com/x", "ftp://[REDACTED]@ftp.corp.com/x"],
    ["Azure's user@server, then a password holding #", "postgres://pgadmin@mydemoserver:Zq9pa#ss7@mydemoserver.postgres.database.azure.com:5432/app", "postgres://[REDACTED]@mydemoserver.postgres.database.azure.com:5432/app"],
    ["a user@host, then a password holding ?", "amqp://ops@mq.example.org:Wx7?Yz3mN@broker.example.org:5672", "amqp://[REDACTED]@broker.example.org:5672"],
    ["an IPv6 literal, then a password", "postgres://u@[::1]:Zq9pw?x@h", "postgres://[REDACTED]@h"],
    ["a host that is not a host before a query @", "https://Zq9!sec$ret?q=a@example.com", "https://[REDACTED]@example.com"],
    ["a user that is not one word before a query @", "ssh://Zq9user@host.example?via=a@b", "ssh://[REDACTED]@b"],
    ["a one-word user and an IPv6 host with a port before a query @: kept", "redis://u@[::1]:6379?k=a@b", "redis://u@[::1]:6379?[REDACTED]@b"],
    ["a bare IPv6 host: its first colon reads as a password, so hidden, as on main", "redis://[::1]:6379?k=a@b", "redis://[REDACTED]@b"],
    ["a digit-only password is not a port", "mysql://root:8080@db/app", "mysql://[REDACTED]@db/app"],
    ["a token used as the user", "https://Zq9wX7vB3nM5kL2p@github.com/o/r.git", "https://[REDACTED]@github.com/o/r.git"],
    ["a user that is not one word", "npm://user_1@latest", "npm://[REDACTED]@latest"],
    ["two @ in the userinfo", "ssh://git@x@host/r", "ssh://[REDACTED]@host/r"],
    ["a scheme inside another URL's userinfo: the word may be its password", "http://u://Secretword@h/x", "http://u://[REDACTED]@h/x"],
    ["a scheme after a colon", "jdbc:postgresql://app@db/x", "jdbc:postgresql://[REDACTED]@db/x"],
  ])("%s", (_label, text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  // GitLab #2112, operator ruling 2026-11-23: the password is hidden; the host stays readable unless the text reads the
  // same as a password holding an @, in which case the host stays hidden. Measured on main cedbaf2a3 before any edit:
  // main already does this, so these rows pin it and no production line changed.
  it.each([
    ["a password, then a path, then a query @: the host is readable", "https://u:Pw9xq7zz@host.example/path?ref=a@b.com", "https://[REDACTED]@host.example/path?[REDACTED]"],
    ["a password, then a port and a path, then a query @: the host is readable", "https://u:Pw9xq7zz@host.example:8443/x?ref=a@b.com", "https://[REDACTED]@host.example:8443/x?[REDACTED]"],
    ["a password, then a query with no @: the host is readable", "https://u:Pw9xq7zz@host.example?ref=a", "https://[REDACTED]@host.example?[REDACTED]"],
    ["a password with no @, ? or #: the host is readable", "postgres://app:Pw9xq7zz@db.local:5432/app", "postgres://[REDACTED]@db.local:5432/app"],
    ["no password, a query @ after a plain host: the host is readable", "https://example.com/p?ref=user@example.com", "https://example.com/p?[REDACTED]"],
    // The ambiguous shape: `Zq9@my.secret.ab?ref=a` can be the password, so neither it nor the name before the @ prints.
    ["a password holding @, a dotted name and ?: the host stays hidden", "redis://u:Zq9@my.secret.ab?ref=a@b.com@host.example", "redis://[REDACTED]@host.example"],
    ["a password, then a localhost query @: the host stays hidden", "https://u:Pw9xq7zz@localhost?ref=a@b.com", "https://[REDACTED]@b.com"],
    ["a password, then an IPv4 query @: the host stays hidden", "https://u:Pw9xq7zz@10.0.0.5?ref=a@b.com", "https://[REDACTED]@b.com"],
    // Criterion 2: a password holding ?, # and @ in each order.
    ["a password holding ? then #", "redis://u:Zq9pw?x#y@host.example/db", "redis://[REDACTED]@host.example/db"],
    ["a password holding # then ?", "redis://u:Zq9pw#y?z@host.example/db", "redis://[REDACTED]@host.example/db"],
    ["a password holding an @", "redis://u:Zq9p@w@host.example/db", "redis://[REDACTED]@host.example/db"],
  ])("GitLab #2112: %s", (_label, text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  it.each([
    ["https://u:Pw9xq7zz@host.example?ref=a@b.com", ["Pw9xq7zz", "ref=a"]],
    ["redis://u:Zq9@my.secret.ab?ref=a@b.com@host.example", ["Zq9", "my.secret", "ref=a"]],
    ["redis://u:Zq9pw?x#y@host.example/db", ["Zq9pw", "x#y"]],
    ["redis://u:Zq9p@w@host.example/db", ["Zq9p", "w@"]],
  ])("GitLab #2112: no password text prints for %s", (text, pieces) => {
    const out = redactSecrets(text);
    for (const piece of pieces) expect(out).not.toContain(piece);
  });

  // Main read a long run of scheme characters again from every later letter: 3.5 s for 80,000 letters on main
  // f89ca6ef1. Across 2,000 to 80,000 characters the time may grow at most as the 1.5th power of the input.
  const fill = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  const steadiest = (text: string): number => {
    let fastest = Infinity;
    for (let passes = 0, spent = 0; passes < 3 || (passes < 10 && spent < 100); passes++) {
      const started = performance.now();
      redactSecrets(text);
      const took = performance.now() - started;
      fastest = Math.min(fastest, took);
      spent += took;
    }
    return fastest;
  };
  it.each([
    ["one long run of letters", (n: number) => fill("a", n)],
    ["letters and digits", (n: number) => fill("a1", n)],
    ["a scheme then a run with no @", (n: number) => `x://${fill("b", n)}`],
    ["a scheme at every start", (n: number) => fill(":a://", n)],
    ["digits before every scheme", (n: number) => fill("1a://b@", n)],
    ["a query @ at every start", (n: number) => fill("x://h?a@", n)],
    ["http:// repeated with no query", (n: number) => fill("http://", n)],
    ["http:// repeated, one ? at the end", (n: number) => `${fill("http://", n)}?`],
    ["http://? repeated", (n: number) => fill("http://?", n)],
  ])("grows linearly on a hostile %s input (GitLab #1853)", (_label, make) => {
    const sizes = [2_000, 20_000, 80_000];
    const times = sizes.map((n) => Math.max(steadiest(make(n)), 0.05));
    const growth = Math.log(times[2]! / times[0]!) / Math.log(sizes[2]! / sizes[0]!);
    expect(growth, `${times.map((t) => t.toFixed(2)).join(" ms, ")} ms at 2,000, 20,000 and 80,000 characters`).toBeLessThan(1.5);
  });
});

// GitLab #1711: the CLI boundary prints exception text, so redactSecrets must hold every common credential
// shape with no configured value to help. Each planted secret fails when its pattern is removed.
describe("redactSecrets: credential shapes with no configured value (GitLab #1711)", () => {
  const SECRET = "Zq9wX7vB3nM5kL2p";
  const KEY = "sk_live_Mn4Bv8Cx2Zq7Lk9a";
  it.each([
    ["Authorization Basic header", "request failed: Authorization: Basic dXNlcjpodW50ZXIycHc=", "dXNlcjpodW50ZXIycHc="],
    ["Authorization Bearer header", 'headers {"Authorization": "Bearer abcDEF123456789xyz"}', "abcDEF123456789xyz"],
    ["aws_secret_access_key", "env aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"],
    ["AKIA access key id", "key AKIAIOSFODNN7EXAMPLE rejected", "AKIAIOSFODNN7EXAMPLE"],
    ["Slack bot token", "slack xoxb-123456789012-abcdefghijklmn", "xoxb-123456789012"],
    ["Slack user token", "slack xoxp-123456789012-abcdefghijklmn", "xoxp-123456789012"],
    ["Slack app token", "slack xapp-1-A0123456789-abcdefghij", "xapp-1-A0123456789"],
    ["redis userinfo whose password holds an @", "redis://default:p@ssw0rdX@cache.internal:6379", "ssw0rdX"],
    ["mysql userinfo", "mysql://root:rootpw99@db/app", "rootpw99"],
  ])("redacts %s", (_label, text, secret) => {
    const out = redactSecrets(text);
    expect(out).not.toContain(secret);
    expect(out).toContain("[REDACTED]");
  });

  it.each([
    ["password: Hunt3rPassw0rd!", "login failed password: Hunt3rPassw0rd! for user", "Hunt3rPassw0rd!"],
    ["password=ab!cdefgh", "password=ab!cdefgh", "ab!cdefgh"],
    ["secret_key=wJalr...", "secret_key=wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI"],
    ["aws_secret_access_key = ...", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI"],
    ["quoted secret", 'secret: "plainlowercase"', "plainlowercase"],
  ])("redacts an assignment-shaped %s whole", (_label, text, secret) => {
    expect(redactSecrets(text)).not.toContain(secret);
  });

  it.each([
    "password=CorrectHorseBatteryStaple", "password: correct-horse-battery-staple", "PASSWORD=supersecretpassword", "DB_PASSWORD=lettersonlypassword",
    "token: abcdefghijklmnopqrst", "token=abcdefghijklmnopqrst", "api_key=abcdefghijklmnopqrstuv", "api_key: abcdefghijklmnopqrstuv",
    "secret: abcdefghij", "secret=abcdefghij", "client_secret=abcdefghijklmnopqrstuvwx",
  ])("redacts a letters-only value after a bare credential word, as before the suffix widening: %s", (text) => {
    const value = text.split(/[=:]\s*/)[1]!;
    const out = redactSecrets(text);
    expect(out).not.toContain(value);
    expect(out).toContain("[REDACTED]");
  });

  it.each([
    "M1 secret-scanning: gitleaks unavailable on PATH",
    "secrets: unavailable-tool",
    "the secretary: Johnathan",
  ])("leaves credential-word prose untouched in a client row: %s", (prose) => {
    expect(redactSecrets(prose)).toBe(prose);
  });

  it.each([
    ["a bare 32-hex value after =", "digest=5f4dcc3b5aa765d61d8327deb882cf99", "5f4dcc3b5aa765d61d8327deb882cf99"],
    ["a quoted 40-hex value", 'key: "da39a3ee5e6b4b0d3255bfef95601890afd80709"', "da39a3ee5e6b4b0d3255bfef95601890afd80709"],
    ["a 64-hex value after a colon", "secretish: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"],
  ])("redactAdjacentHexTokens removes %s", (_label, text, secret) => {
    expect(redactAdjacentHexTokens(text)).not.toContain(secret);
  });

  // GitLab #1848: vendor formats and the passwd/pwd words. Every value is made up; each row fails when its
  // alternative is removed from VENDOR_KEY, SENDGRID_KEY or the credential words.
  it.each([
    ["Stripe secret key", "charge failed for sk_live_51HzQwErTy0123456789abcdef", "51HzQwErTy0123456789abcdef"],
    ["Stripe test key", 'stripe = Stripe("sk_test_4eC39HqLyjWDarjtT1zdp7dc")', "4eC39HqLyjWDarjtT1zdp7dc"],
    ["Stripe restricted key", "using rk_live_51HzQwErTy0123456789abcdef", "51HzQwErTy0123456789abcdef"],
    ["Stripe webhook secret", 'sign(payload, "whsec_QwErTy0123456789abcdefGh")', "QwErTy0123456789abcdefGh"],
    ["SendGrid key", "SENDGRID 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 rejected", "Mn12Op34Qr56St78Uv90Wx12Yz34Ab56Cd78Ef90Gh1"],
    ["Google API key", "GET https://maps.example/v1/AIzaSyQwErTyUiOp1234567890AsDfGhJkL/geo", "SyQwErTyUiOp1234567890AsDfGhJkL"],
    ["GitLab personal access token", "remote: glpat-Ab12Cd34Ef56Gh78Ij90 is expired", "Ab12Cd34Ef56Gh78Ij90"],
    ["GitLab deploy token", "deploy gldt-Ab12Cd34Ef56Gh78Ij90", "Ab12Cd34Ef56Gh78Ij90"],
    ["a vendor key after a percent-escape", "next=%2Fcb%3Fkey%3Dsk_live_51HzQwErTy0123456789abcdef", "51HzQwErTy0123456789abcdef"],
    ["passwd: value", "login: passwd: Hunt3rZq9x for root", "Hunt3rZq9x"],
    ["pwd=value", "mysql -u root pwd=Hunt3rZq9x", "Hunt3rZq9x"],
    ["MYSQL_PWD=value", "env MYSQL_PWD=Hunt3rZq9x", "Hunt3rZq9x"],
    ["a letters-only secret_key", "config secret_key=lettersonlyvalue", "lettersonlyvalue"],
    ["a letters-only aws_secret_access_key", "aws_secret_access_key = lettersonlyvalue", "lettersonlyvalue"],
  ])("redacts %s (GitLab #1848)", (_label, text, secret) => {
    const out = redactSecrets(text);
    expect(out).not.toContain(secret);
    expect(out).toContain("[REDACTED]");
  });

  // 283-R1-1: a declined or hidden match takes no text it does not hide, so the assignment after it is read. Main hid
  // every one of the first eight; the last three printed on main too.
  it.each([
    ["the passwd file, then a secret key", "cat /etc/passwd secret_key=Zq9wX7vB3nM5kL2p", "Zq9wX7vB3nM5kL2p"],
    ["$PWD, then a password", "echo $PWD password=Hunter2hunter", "Hunter2hunter"],
    ["$OLDPWD, then an api key", "echo $OLDPWD api_key=Zz1Yy2Xx3Ww4Vv5U", "Zz1Yy2Xx3Ww4Vv5U"],
    ["OLDPWD= holding a password assignment", "OLDPWD=password=Hunter2hunter", "Hunter2hunter"],
    ["PWD= holding a path that ends in a token", "PWD=/home/app/token=abc123xyz99", "abc123xyz99"],
    ["pwd before a quoted api key", "pwd 'api_key=Zq9wX7vB3nM5kL2p'", "Zq9wX7vB3nM5kL2p"],
    ["a longer name ending in pwd", "xpwd=api_key=Zq9wX7vB3nM5kL2p", "Zq9wX7vB3nM5kL2p"],
    ["user.pwd, then a password", "git config user.pwd password=Gh7Jk9Lz2Xc4Vb6N", "Gh7Jk9Lz2Xc4Vb6N"],
    ["a suffixed secret word, then a password", "secrets password=Hunter2hunter", "Hunter2hunter"],
    ["secret-scanning, then a token", "secret-scanning token=Zq9wX7vB3nM5kL2p", "Zq9wX7vB3nM5kL2p"],
    ["a hidden passwd value that is itself a credential label", "passwd=password: Zq9wX7vB3nM5kL2p", "Zq9wX7vB3nM5kL2p"],
  ])("redacts the assignment after %s (283-R1-1)", (_label, text, secret) => {
    expect(redactSecrets(text)).not.toContain(secret);
  });

  // GitLab #2090: a hidden value that runs to a quote or a newline held the next credential word, whose own value printed.
  // The issue's shapes and the two from its comments (made up), through redactSecrets and the bounded line redactor; the
  // last row puts the swallowed label at a line's end and its value on the next line.
  it.each([
    ["passwd x,token='abc,password='Hunter2hunter'", "Hunter2hunter"],
    ["token='abc,password='Hunter2hunter'", "Hunter2hunter"],
    ["passwd x,api_key='v1,token='Zq9wX7vB3nM5kL2p'", "Zq9wX7vB3nM5kL2p"],
    ["token Zq9tokenvalue,password: Kx7RealPass1", "Kx7RealPass1"],
    ['secret_name "token Zq9tokenvalue,password: Kx7RealPass1"', "Kx7RealPass1"],
    ['secrets "x" token Zq9abcdefgh-secret: Kx7RealSecret1', "Kx7RealSecret1"],
    ["token Zq9tokenvalue,password:\nKx7RealPass1\nnext line", "Kx7RealPass1"],
    // A key glued to a password makes main's value carried by its text; the inside value is carried the same way.
    ["sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1 secret_key='abc,token='Hu9ter2hu8ter'", "Hu9ter2hu8ter"],
    // From the differential fuzz: the redaction before #2090 shows `TOKEN` at the line's end and the line redactor held it,
    // which hid the next line's last value; read alone, that line shows it.
    ["apikey: Zq9abcdefgh\",secret_name = sk_live_Mn4Bv8Cx2Zq7Lk9a;secret_key='Zq9tokenvalue_GITHUB_TOKEN\nhttps://h?x=a@b\",pwd\": \"a1/b2/c3/Kd4! tail", "a1/b2/c3/Kd4!"],
  ])("hides the value of a credential word inside a hidden value: %s (GitLab #2090)", (text, secret) => {
    let lines = "";
    const redactor = createBoundedLineRedactor({ write: (chunk) => { lines += chunk; } });
    redactor.write(text);
    redactor.end();
    expect(redactSecrets(text)).not.toContain(secret);
    expect(lines).not.toContain(secret);
  });

  // The control from the issue, and ordinary text after a hidden value, come out as before.
  it.each([
    ["token Zq9tokenvalue\npassword: Kx7RealPass1", "token [REDACTED]\npassword: [REDACTED]"],
    ["token Zq9tokenvalue,next: ordinary words", "token [REDACTED] ordinary words"],
  ])("leaves the rest of a line readable after a hidden value: %s (GitLab #2090)", (text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  // Review 317-S1-2 (round 1): an inner word glued after a letter, digit or `_` (a JSON-escaped `\n`, a snake_case name)
  // with no `=` or `:` was not read, and its value printed; the fix pipeline's retired scrubber hid each. Made-up values,
  // through redactSecrets and the line redactor.
  it.each([
    ["token: abc\\npassword Kx7RealSekrit1", "Kx7RealSekrit1"],
    ["token='abc,client_secret'Zq9wX7vB3nM5'", "Zq9wX7vB3nM5"],
    ["token Zq9tokenvalue,db_password' Zq9wX7vB3nM5", "Zq9wX7vB3nM5"],
    ["token: abc=access_token'Zq9wX7vB3nM5'", "Zq9wX7vB3nM5"],
  ])("hides the value of a glued inner word: %s (review 317-S1-2)", (text, secret) => {
    let lines = "";
    const redactor = createBoundedLineRedactor({ write: (chunk) => { lines += chunk; } });
    redactor.write(text);
    redactor.end();
    expect(redactSecrets(text)).not.toContain(secret);
    expect(lines).not.toContain(secret);
  });

  // Review 317-R1-5 (round 1): main's Authorization rule takes the `=` after the scheme as the credential. Made-up values.
  it.each([
    ["authorization: Bearer = Zq9wX7vB3nM5kL2p", "Zq9wX7vB3nM5kL2p"],
    ["Authorization: Basic : dXNlcjpodW50ZXIycHc=", "dXNlcjpodW50ZXIycHc="],
    ['headers {"Authorization":"Bearer=Zq9wX7vB3nM5kL2p"}', "Zq9wX7vB3nM5kL2p"],
  ])("hides the credential after `=` or `:` behind an Authorization scheme: %s (review 317-R1-5)", (text, secret) => {
    expect(redactSecrets(text)).not.toContain(secret);
  });

  // A word inside a hidden value (`$RENOVATE_TOKEN`) takes nothing after the value; a single pass that read hidden values
  // again blanked this flag (measured in .gitlab-ci.yml:306 during round 2).
  it("keeps the flag after a hidden token value readable (283-R1-1)", () => {
    expect(redactSecrets('renovate --token="$RENOVATE_TOKEN" --require-config=required')).toBe('renovate --token="[REDACTED]" --require-config=required');
  });

  // 283-R2-2: the usual shell errors that name passwd or pwd stay byte for byte as main leaves them, and a
  // credential-shaped passwd/pwd value is still hidden.
  it.each([
    "cat: /etc/passwd: Permission denied",
    "grep: /etc/passwd: Permission denied",
    "open /etc/passwd: permission denied",
    "bash: pwd: unrecognized option",
    "sed: /etc/passwd: Operation not permitted",
    "zsh: pwd: permission denied",
    "chmod: /etc/passwd: Read-only file system",
    // A line of the file itself, as grep prints it: only the path rule keeps it, its value holds digits and symbols.
    "grep -H root /etc/passwd: /etc/passwd: root:x:0:0:root:/root:/bin/bash",
  ])("keeps a shell error naming passwd or pwd readable: %s (283-R2-2)", (text) => {
    expect(redactSecrets(text)).toBe(text);
  });

  it.each([
    ["passwd=Hunter2hunter", "Hunter2hunter"],
    ["MYSQL_PWD=Zq9wX7vB3n", "Zq9wX7vB3n"],
    ['"pwd":"Zq9wX7vB3n"', "Zq9wX7vB3n"],
    ["DB_PWD: 's3cr3t-Value9'", "s3cr3t-Value9"],
  ])("still hides a credential-shaped passwd or pwd value: %s (283-R2-2)", (text, secret) => {
    expect(redactSecrets(text)).not.toContain(secret);
  });

  // 283-R3-1: a credential word glued to a URL whose query holds an @, or to a vendor key, was removed by the URL, query
  // or key rule before its value was found; main hid the value. The round-3 confirm pass's leaking inputs (made up).
  it.each([
    "GET https://app.example.com?invite=bob@corp.com,token SECRET",
    "https://h.example?ref=a@b.example;password SECRET",
    "https://h?x=a@b,token: SECRET",
    "https://h?x=a@b;token SECRET",
    "https://h?x=a@b,password: SECRET",
    'log url="https://h?x=a@b",token SECRET',
    'mypasswd"KEYpassword\'SECRET"',
    "PWD'KEYapi_key=SECRET\"",
    "KEYtoken SECRET",
    "KEY_password=SECRET",
    "KEYpassword SECRET",
    "KEYsecret=SECRET",
    // From the round-3 defect fuzz: main's value holds text this change rewrites differently (`pwd:git+ssh://...`), so
    // only its words reach the output whole; and the same value hidden twice by main, once by these passes.
    'user.pwdhttps://token:1?x@h"secret_key: SECRET&pwd:git+ssh://git@h/,$PWD: KEY"',
    'passwd: abc,OLDPWD="x\nsecret\nSECRET"$PWD https://token:1?x@h&password\nSECRET ',
  ])("redacts the value of a credential word glued to a URL or key: %s (283-R3-1)", (shape) => {
    expect(redactSecrets(shape.replaceAll("KEY", KEY).replaceAll("SECRET", SECRET))).not.toContain(SECRET);
  });

  // 283-R4-1, 283-S4-1: past 64 carried pieces, or when this change rewrote part of a piece, the input fails closed to
  // main's own hiding. Made-up values; each row printed part of a value main hid at round 4.
  it.each([
    ["a vendor key that starts a glued value", `GET https://api.example.com?invite=bob@corp.com,token AIzaSyQwErTyUiOp1234567890AsDf.Hunter.2024!`, ".Hunter.2024!"],
    ["a vendor key that starts a glued password", `GET https://api.example.com?invite=bob@corp.com,password AIzaSyQwErTyUiOp1234567890AsDf.Zx9!qLmNop`, ".Zx9!qLmNop"],
    ["a GitLab token that starts a glued value", "https://h?x=a@b,password glpat-ABCDEFGHIJKLMNOPQRST:Zq9.pw!", ":Zq9.pw!"],
    ["a GitLab token after a key glued to a password", "sk_live_Zq9wX7vB3nM5kL2ppassword=glpat-ABCDEFGHIJKLMNOPQRST/Pw.24!", "/Pw.24!"],
    ["the 65th of many glued values", Array.from({ length: 65 }, (_, i) => `https://h?x=a@b,token Zq.${i}x.Kp!.m${i}`).join("\n"), "Zq.64x.Kp!.m64"],
    ["the 65th symbol-dense value behind 64 decoys", `${Array.from({ length: 64 }, (_, i) => `sk_live_ABCDEFGHIJ1234password=Zq9decoy${i}x! `).join("")}sk_live_ABCDEFGHIJ1234password=Ab3!Cd4$Ef5%`, "Ab3!Cd4$Ef5%"],
  ])("fails closed on %s (283-R4-1, 283-S4-1)", (_label, text, secret) => {
    expect(redactSecrets(text)).not.toContain(secret);
  });

  // 283-R4-2: a value main hid whose text main's output still shows elsewhere is not carried by its text, so that text
  // stays. The clone lines come out exactly as at round 3; in the two glued lines the glued value stays hidden (main
  // hides it; round 3 printed it, the 283-R3-1 leak) and the later error line reads as at round 3.
  it.each([
    ["export GIT_TOKEN=https://x-access-token@github.com/acme/widgets-service.git; git clone https://github.com/acme/widgets-service.git", "export GIT_TOKEN=[REDACTED] git clone https://github.com/acme/widgets-service.git"],
    ["TOKEN=https://git@github.com/acme/widgets-service.git git clone https://github.com/acme/widgets-service.git", "TOKEN=[REDACTED] git clone https://github.com/acme/widgets-service.git"],
    ["token=https://git@github.com/org/repo.git cloned; see https://docs.github.com/en for help", "token=[REDACTED] cloned; see https://docs.github.com/en for help"],
    ["https://h?x=a@b,secret undefined\nTypeError: cannot read properties of undefined", "https://[REDACTED]@b,secret [REDACTED]\nTypeError: cannot read properties of undefined"],
    ["https://h?x=a@b,token required\nerror: field email is required", "https://[REDACTED]@b,token [REDACTED]\nerror: field email is required"],
  ])("keeps text main's output shows: %s (283-R4-2)", (text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  it("hides every one of 200 glued short values, as main does (283-R4-1)", () => {
    // Main hides a value of 8 or more characters; the first ten here are shorter, and main prints them too.
    const values = Array.from({ length: 200 }, (_, i) => `q!${i}x#z${i}`).filter((value) => value.length >= 8);
    const out = redactSecrets(values.map((value) => `https://h?x=a@b,token ${value}`).join("\n"));
    expect(values.filter((value) => out.includes(value))).toEqual([]);
  });

  // 283-R5-1, 283-S5-1: what this change's rules leave of a value main hid can be 1 to 3 characters (a tail after a key,
  // text between keys, the rest of a value a credential word inside it took), and those printed. Any piece not in the
  // output whole now fails the input closed. The reviewers' inputs, made up; each printed at round 5. The last three
  // rows are round-3 neighbours that the query rule hid whole: they now fail closed too, and print main's text.
  it.each([
    ["https://h?x=a@b,password glpat-ABCDEFGHIJKLMNOPQRST:Zq", "https://[REDACTED]@b,password [REDACTED]"],
    ["GET https://api.example.com?invite=bob@corp.com,token AIzaSyQwErTyUiOp1234567890AsDf.P!", "GET https://[REDACTED]@corp.com,token [REDACTED]"],
    [`https://h?x=a@b,secret\nwhsec_${"A".repeat(18)}7%Q_ghp_${"B".repeat(21)}@K: ok`, "https://[REDACTED]@b,secret\n[REDACTED] ok"],
    ["https://h?x=a@b,token Hu!sk_live_ABCDEFGHIJ5678!n!sk_live_ABCDEFGHIJ9999!er", "https://[REDACTED]@b,token [REDACTED]"],
    ["https://h?x=a@b,token ab,pwd=Hunter2hunter", "https://[REDACTED]@b,token [REDACTED]"],
    ["https://h?x=a@b,token=Zq9wX7vB3nM5kL2p", "https://[REDACTED]@b,token=[REDACTED]"],
    ["{\"url\":\"https://h?x=a@b\",\"token\":\"Zq9wX7vB3nM5kL2p\"}", "{\"url\":\"https://[REDACTED]@b\",\"token\":\"[REDACTED]\"}"],
    ["url=https://h?x=a@b&token=Zq9wX7vB3nM5kL2p", "url=https://[REDACTED]@b&token=[REDACTED]"],
  ])("prints main's text when a piece of a value main hid is cut short: %s (283-R5-1, 283-S5-1)", (text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  // Two of the reviewers' inputs come out hiding more than main: this change also hides the keys main printed or left.
  it.each([
    ["https://h?x=a@b,token ghp_ABCDEFGHIJKLMNOPQRSTUx99!xQ", "https://h?[REDACTED] [REDACTED][REDACTED]"],
    ["sk_live_ABCDEFGHIJ1234password=Hu!sk_live_ABCDEFGHIJ5678!n!sk_live_ABCDEFGHIJ9999!er", "[REDACTED]=[REDACTED]"],
  ])("hides every short piece of a value main hid: %s (283-R5-1, 283-S5-1)", (text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  // Their non-leaking neighbours come out exactly as before this change.
  it.each([
    ["https://h?x=a@b token Zq9wX7vB3nM5kL2p", "https://h?[REDACTED] token [REDACTED]"],
    ["https://h?x=a@b token=Zq9wX7vB3nM5kL2p", "https://h?[REDACTED] token=[REDACTED]"],
    ["log url=\"https://h?x=a@b\" token Zq9wX7vB3nM5kL2p", "log url=\"https://h?[REDACTED] token [REDACTED]"],
    ["sk_live_Mn4Bv8Cx2Zq7Lk9a password=Zq9wX7vB3nM5kL2p", "[REDACTED] password=[REDACTED]"],
    ["sk_live_Mn4Bv8Cx2Zq7Lk9a, password: Zq9wX7vB3nM5kL2p", "[REDACTED], password: [REDACTED]"],
    ["sk_live_Mn4Bv8Cx2Zq7Lk9a\" password Zq9wX7vB3nM5kL2p", "[REDACTED]\" password [REDACTED]"],
    ["sk_live_Mn4Bv8Cx2Zq7Lk9a&password=Zq9wX7vB3nM5kL2p", "[REDACTED]&password=[REDACTED]"],
    ["{\"key\":\"sk_live_Mn4Bv8Cx2Zq7Lk9a\",\"password\":\"Zq9wX7vB3nM5kL2p\"}", "{\"key\":\"[REDACTED]\",\"password\":\"[REDACTED]\"}"],
    ["key=sk_live_Mn4Bv8Cx2Zq7Lk9a\npassword=Zq9wX7vB3nM5kL2p", "key=[REDACTED]\npassword=[REDACTED]"],
  ])("leaves a non-glued neighbour as it was: %s (283-R3-1)", (text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  it.each([
    ["a word that ends in sk_test_", "ran task_test_runnerabcdefghij twice"],
    ["AIza inside a word", "xAIzaSyQwErTyUiOp1234567890AsDfGhJkL"],
    ["a short Stripe-looking name", "sk_live_short"],
    ["the passwd file in a command", "cat /etc/passwd /etc/shadowfile"],
    ["pwd as a command", "pwd ; ls -la /var/www/application"],
    ["OLDPWD in an environment dump", "OLDPWD=Hunt3rZq9xpath"],
    ["PWD holding the working directory", "PWD=/home/app/workspace"],
    ["a secret word without key, token or password", "the secretary: Johnathan"],
  ])("keeps %s readable (GitLab #1848)", (_label, text) => {
    expect(redactSecrets(text)).toBe(text);
  });

  // Every rule GitLab #1848 adds runs on target-controlled text: across 2,000 to 80,000 characters the time may grow
  // at most as the 1.5th power of the input (a linear rule grows as the first, a quadratic one as the second).
  const fill = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  const steadiest = (text: string): number => {
    let fastest = Infinity;
    for (let passes = 0, spent = 0; passes < 3 || (passes < 10 && spent < 100); passes++) {
      const started = performance.now();
      redactSecrets(text);
      const took = performance.now() - started;
      fastest = Math.min(fastest, took);
      spent += took;
    }
    return fastest;
  };
  it.each([
    ["Stripe prefix at every start", (n: number) => fill("sk_live_", n)],
    ["vendor prefixes, each one short", (n: number) => fill("sk_test_a whsec_a glpat-a AIzaa ", n)],
    ["one long vendor key run", (n: number) => `glpat-${fill("a", n)}`],
    ["percent-escapes before every prefix", (n: number) => fill("%3Dsk_live_", n)],
    ["SendGrid prefix at every start", (n: number) => fill("SG.", n)],
    ["SendGrid first part, no second", (n: number) => fill("SG.aaaaaaaaaaaaaaaaaaaaaa.", n)],
    ["pwd= at every start", (n: number) => fill("pwd=", n)],
    ["passwd and separators with no value", (n: number) => `passwd${fill(": ", n)}`],
    ["a suffixed key at every start", (n: number) => fill("secret_key=", n)],
    // 283-R1-1: declined matches resume after the word, hidden ones at their value's start.
    ["OLDPWD= at every start", (n: number) => fill("OLDPWD=", n)],
    ["a hidden passwd value holding a credential label at every start", (n: number) => fill("passwd=password: ", n)],
    ["password= at every start in one run", (n: number) => fill("password=", n)],
    ["a declined suffixed word before an assignment at every start", (n: number) => fill("secrets token=Ab12Cd34Ef ", n)],
    // 283-S1-2 (older than this branch): one run of secret_ or secreta was read again from every `secret` in it.
    ["secret_ repeated in one run", (n: number) => fill("secret_", n)],
    ["secreta repeated in one run", (n: number) => fill("secreta", n)],
    // 283-R3-1: every glued value distinct, so the values carried from main's reading are many.
    ["distinct values glued to a URL", (n: number) => Array.from({ length: Math.ceil(n / 30) }, (_, k) => `https://h?x=a@b,token Zq9v${k.toString(36)}x `).join("").slice(0, n)],
    ["distinct values glued to a vendor key", (n: number) => Array.from({ length: Math.ceil(n / 40) }, (_, k) => `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9v${k.toString(36)}x" `).join("").slice(0, n)],
    ["distinct values behind a token:port URL", (n: number) => Array.from({ length: Math.ceil(n / 40) }, (_, k) => `https://token:1?x@h,client_secret Zq9v${k.toString(36)}x `).join("").slice(0, n)],
    // GitLab #2090: the passes that read inside hidden values, on the plain and the fail-closed paths.
    ["a glued assignment inside every hidden value", (n: number) => fill("token='abc,password='", n)],
    ["a label inside every hidden value", (n: number) => fill("token Zq9tokenvalue,password: ", n)],
    ["distinct inside values on the fail-closed path", (n: number) => Array.from({ length: Math.ceil(n / 60) }, (_, k) => `https://h?x=a@b,token ab,password='Zq9v${k.toString(36)}x' `).join("").slice(0, n)],
    // Review 317 (round 1): the passes round 2 adds after main's.
    ["a PGP BEGIN line at every start", (n: number) => fill("-----BEGIN PGP PRIVATE KEY BLOCK-----", n)],
    ["a private-key block with a long body", (n: number) => `-----BEGIN RSA PRIVATE KEY-----\n${fill("MIIEabcdefgh ", n)}\n-----END RSA PRIVATE KEY-----`],
    ["an Authorization scheme at every start", (n: number) => fill("authorization: Bearer token ", n)],
    ["a glued inner word in every hidden value", (n: number) => fill("token='abc_password'", n)],
    ["a variable-glued inner word in one run", (n: number) => `token=${fill("$X_TOKEN_password", n)}`],
  ])("grows linearly on a hostile %s input (GitLab #1848)", (_label, make) => {
    const sizes = [2_000, 20_000, 80_000];
    const times = sizes.map((n) => Math.max(steadiest(make(n)), 0.05));
    const growth = Math.log(times[2]! / times[0]!) / Math.log(sizes[2]! / sizes[0]!);
    expect(growth, `${times.map((t) => t.toFixed(2)).join(" ms, ")} ms at 2,000, 20,000 and 80,000 characters`).toBeLessThan(1.5);
  });

  const spilledPieces = [...credentialSecretsFromUrl("http://u:/a?t#z@app.example"), ...spilledBaseSecrets("http://u:/a?t#z@app.example")];

  // 283-S4-2: every occurrence of a value that overlaps the one before it (a run of one character against a long piece
  // of it) was searched for and filled again from its own start: about 300 s at 1 MB, where a linear scan takes
  // milliseconds. A configured value meets target-controlled text through redactSecrets. A size that already takes a
  // second ends the row, so a quadratic scan fails here in seconds instead of holding the worker for minutes.
  it.each([
    ["a run against a quarter of itself", (n: number) => () => redactConfiguredSecrets(fill("a", n), [fill("a", n / 4)])],
    ["a two-character period against an eighth of itself", (n: number) => () => redactConfiguredSecrets(fill("ab", n), [fill("ab", n / 8)])],
    ["a configured value over a run of it", (n: number) => () => redactSecrets(fill("a", n), [fill("a", n / 4)])],
    // GitLab #1779 / 297-S1-1: host-scoped pieces read every URL of the text, nested ones included.
    ["same-host URLs nested in one run", (n: number) => () => redactConfiguredSecrets(fill("http://u/?t", n), spilledPieces)],
    ["colons and slashes with no host", (n: number) => () => redactConfiguredSecrets(fill("a:/", n), spilledPieces)],
    ["one same-host URL holding a run of the piece", (n: number) => () => redactConfiguredSecrets(`http://u/${fill("?t", n)}`, spilledPieces)],
    ["path-absolute references in one run", (n: number) => () => redactConfiguredSecrets(fill("=/?t", n), spilledPieces)],
    // Round 3 (297-S2-1): many absolute other-host addresses, apart and nested in one run.
    ["absolute other-host addresses", (n: number) => () => redactConfiguredSecrets(fill(" https://cdn.example/?t", n), spilledPieces)],
    ["other-host addresses nested in one run", (n: number) => () => redactConfiguredSecrets(fill("https://c.example/?t=", n), spilledPieces)],
    ["protocol-relative addresses in one run", (n: number) => () => redactConfiguredSecrets(fill("=//c.example/?t", n), spilledPieces)],
    // GitLab #2134: an apostrophe after every authority, with and without an @ after it, and a scheme in every query.
    ["an apostrophe after every authority", (n: number) => () => redactConfiguredSecrets(fill(" http://c.example'x?t", n), spilledPieces)],
    ["an apostrophe and an @ after every authority", (n: number) => () => redactConfiguredSecrets(fill(" http://x'@c.example/?t", n), spilledPieces)],
    ["a long apostrophe run with no @", (n: number) => () => redactConfiguredSecrets(`http://c.example'${fill("a", n)}?t`, spilledPieces)],
    ["a nested scheme in every query", (n: number) => () => redactConfiguredSecrets(fill("https://c.example/?x=a:/?t", n), spilledPieces)],
  ])("grows linearly on an overlapping run: %s (283-S4-2)", (_label, make) => {
    const sizes = [80_000, 320_000, 1_000_000];
    const times: number[] = [];
    for (const n of sizes) {
      const run = make(n);
      let fastest = Infinity;
      for (let passes = 0, took = 0; passes < 3 && took < 1_000; passes++) {
        const started = performance.now();
        run();
        took = performance.now() - started;
        fastest = Math.min(fastest, took);
      }
      expect(fastest, `${n} characters took ${fastest.toFixed(0)} ms`).toBeLessThan(1_000);
      times.push(Math.max(fastest, 0.05));
    }
    const growth = Math.log(times[2]! / times[0]!) / Math.log(sizes[2]! / sizes[0]!);
    expect(growth, `${times.map((t) => t.toFixed(2)).join(" ms, ")} ms at 80,000, 320,000 and 1,000,000 characters`).toBeLessThan(1.5);
  });

  // Review 317-R2-2 and 317-S2-2 (round 2): the after-passes add one secret per distinct value, and one search per secret
  // made them quadratic (5 s at 100,000 characters where main took 16 ms). Distinct made-up hex values, through
  // redactSecrets and the fix pipeline's redaction (the same with this process's credential values; GitLab #2188 bounds
  // what of a capture it reads, src/fix/verify.test.ts), at 100,000 and 1,000,000 characters. Past the cover budget the
  // larger inputs fail closed, which is part of the shape measured.
  const scrubSecrets = (text: string): string => redactSecrets(text, environmentCredentialValues(process.env));
  const distinctHex = (n: number, line: (hex: (length: number) => string) => string): string => {
    let seed = 0x317;
    const hex = (length: number): string => {
      let out = "";
      while (out.length < length) {
        seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
        out += (seed >>> 4).toString(16);
      }
      return out.slice(0, length);
    };
    let text = "";
    while (text.length < n) text += line(hex);
    return text.slice(0, n);
  };
  it.each([
    ["authorization: Basic: lines", (n: number) => distinctHex(n, (hex) => `authorization: Basic: ${hex(16)}\n`)],
    ["authorization: Bearer = lines", (n: number) => distinctHex(n, (hex) => `authorization: Bearer = ${hex(20)}\n`)],
    ["a PGP block of distinct body runs", (n: number) => `-----BEGIN PGP PRIVATE KEY BLOCK-----\n${distinctHex(n, (hex) => `${hex(9)} `)}\n-----END PGP PRIVATE KEY BLOCK-----\n`],
  ])("grows linearly on distinct after-pass values: %s (review 317-R2-2)", (_label, make) => {
    for (const redact of [redactSecrets, scrubSecrets]) {
      // A size that already takes two seconds ends the row, so a quadratic cover fails here instead of holding the worker
      // for minutes at 1,000,000 characters.
      const times: number[] = [];
      for (const n of [100_000, 1_000_000]) {
        const text = make(n);
        const started = performance.now();
        redact(text);
        times.push(Math.max(performance.now() - started, 0.05));
        expect(times.at(-1)!, `${n} characters took ${times.at(-1)!.toFixed(0)} ms`).toBeLessThan(n === 100_000 ? 2_000 : 20_000);
      }
      const growth = Math.log(times[1]! / times[0]!) / Math.log(10);
      expect(growth, `${times.map((t) => t.toFixed(1)).join(" ms, ")} ms at 100,000 and 1,000,000 characters`).toBeLessThan(1.5);
    }
  });

  // The cover's budget: past 1 << 18 characters of distinct secrets no automaton is built and the whole text is hidden.
  it("hides the whole text when the distinct secrets pass the cover budget (review 317-R2-2)", () => {
    const secrets = Array.from({ length: 30_000 }, (_, i) => `Zq9secret${String(i).padStart(6, "0")}`);
    expect(redactConfiguredSecrets("ordinary text Zq9secret000001 more", secrets)).toBe("[REDACTED]");
    expect(redactConfiguredSecrets("ordinary text Zq9secret000001 more", secrets.slice(0, 1_000))).toBe("ordinary text [REDACTED] more");
  });

  // Under the budget the one-pass cover hides exactly what one search per secret hid: a seeded differential over random
  // texts and secret sets on a small alphabet, against a reference that marks every occurrence of every secret.
  it("covers exactly what a search per secret covers, under the budget (review 317-R2-2)", () => {
    let seed = 0x2172;
    const r = (n: number): number => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return (seed >>> 8) % n;
    };
    const alphabet = "ab[RED]\n= ";
    const reference = (text: string, secrets: readonly string[]): string => {
      const covered = new Uint8Array(text.length);
      for (const secret of new Set(secrets)) {
        if (!secret) continue;
        for (let at = text.indexOf(secret); at >= 0; at = text.indexOf(secret, at + 1)) covered.fill(1, at, at + secret.length);
      }
      if (!covered.includes(1)) return text;
      let out = "";
      for (let i = 0, j = 0; i < text.length; i = j) {
        while (j < text.length && covered[j] === covered[i]) j++;
        out += covered[i] ? "[REDACTED]" : text.slice(i, j);
      }
      return out;
    };
    let differing = 0;
    let hidden = 0;
    for (let k = 0; k < 100_000; k++) {
      let text = "";
      for (let i = 1 + r(40); i > 0; i--) text += alphabet[r(alphabet.length)];
      const secrets: string[] = [];
      // Half the cases hold more than FEW_SECRETS (8) secrets, so they go through the automaton, not one search each.
      for (let j = r(6) + (k % 2 === 0 ? 0 : 12); j > 0; j--) {
        if (r(3) === 0) {
          let secret = "";
          for (let i = 1 + r(5); i > 0; i--) secret += alphabet[r(alphabet.length)];
          secrets.push(secret);
        } else {
          const a = r(text.length);
          secrets.push(text.slice(a, a + 1 + r(Math.min(8, text.length - a))));
        }
      }
      const expected = reference(text, secrets);
      if (expected !== text) hidden++;
      if (redactConfiguredSecrets(text, secrets) !== expected) differing++;
    }
    expect(hidden).toBeGreaterThan(50_000);
    expect(differing).toBe(0);
  });

  // Review 317-R3-1 and 317-S3-1 (round 3): the last automaton was keyed by the secrets joined with NUL, so a list ending
  // in "S\0T" and one ending in "S", "T" shared a key, and the second call ran on the first list's automaton.
  it("rebuilds the cover for a list that joins to the same text as the last one (review 317-R3-1)", () => {
    const pad = Array.from({ length: 8 }, (_, i) => `PadSecretValue${i}`);
    redactConfiguredSecrets("first call", [...pad, "Kx7RealSekrit1\u0000Zq9wX7vB3nM5"]);
    expect(redactConfiguredSecrets("db Kx7RealSekrit1 and Zq9wX7vB3nM5", [...pad, "Kx7RealSekrit1", "Zq9wX7vB3nM5"])).toBe("db [REDACTED] and [REDACTED]");
  });

  // 283-S1-2: the bounded line redactor's held-label check read a `secret_secret_...` line again from every `secret`.
  it.each([
    ["secret_ repeated, then a label separator", (n: number) => `${fill("secret_", n)}:\n`],
    ["secreta repeated, then a label separator", (n: number) => `${fill("secreta", n)}:\n`],
    ["separators with no word before them", (n: number) => `${fill(" :", n)}\n`],
    // An end-anchored pattern matches at the first secret when the run ends the line; these make every secret fail.
    ["secret_ repeated, then a separator and more text", (n: number) => `${fill("secret_", n)}:x\n`],
    ["secreta repeated, then a space and more text", (n: number) => `${fill("secreta", n)} x\n`],
    // GitLab #2090: a label hidden inside a value at the end of every line, read again on the next.
    ["a hidden label ending every line", (n: number) => `${fill("token Zq9tokenvalue,password:\n", n)}\n`],
  ])("the line redactor grows linearly on a hostile %s line (283-S1-2)", (_label, make) => {
    const sizes = [2_000, 20_000, 60_000];
    const once = (text: string): number => {
      let fastest = Infinity;
      for (let passes = 0; passes < 3; passes++) {
        const started = performance.now();
        const redactor = createBoundedLineRedactor({ write: () => {}, maxLineChars: 64 * 1024 });
        redactor.write(text);
        redactor.end();
        fastest = Math.min(fastest, performance.now() - started);
      }
      return Math.max(fastest, 0.05);
    };
    const times = sizes.map((n) => once(make(n)));
    const growth = Math.log(times[2]! / times[0]!) / Math.log(sizes[2]! / sizes[0]!);
    expect(growth, `${times.map((t) => t.toFixed(2)).join(" ms, ")} ms at 2,000, 20,000 and 60,000 characters`).toBeLessThan(1.5);
  });

  it("leaves what is not a credential: a git sha in a sentence, scp and file and jdbc and s3 and mailto forms, public keys and certificates", () => {
    const keep = [
      "reverted commit da39a3ee5e6b4b0d3255bfef95601890afd80709 on main",
      "clone git@github.com:acme/repo.git failed",
      "open file:///var/log/app.log",
      "jdbc:postgresql://h:5432/db refused",
      "s3://bucket/key@v2 not found",
      "mailto:ops@example.com",
      "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQ\n-----END PUBLIC KEY-----",
      "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgI\n-----END CERTIFICATE-----",
      // GitLab #2149 criterion 3: a PGP public key is published on purpose and stays readable.
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBF0MadeUpPublicBody0123\n=Ab12\n-----END PGP PUBLIC KEY BLOCK-----",
    ];
    for (const text of keep) {
      expect(redactSecrets(text), text).toBe(text);
      expect(redactAdjacentHexTokens(text), text).toBe(text);
    }
  });

  // GitLab #2149: a PGP private key's label ends in `PRIVATE KEY BLOCK`, which the PEM rule read as no private key.
  // The END line must carry the BEGIN line's label: a block whose END names another label runs to the text's end.
  // Made-up key bodies.
  it.each([
    ["a PGP private key block", "key:\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF0MadeUpPrivateBody0123\n=Ab12\n-----END PGP PRIVATE KEY BLOCK-----\nafter", "key:\n[REDACTED]\nafter"],
    ["an indented PGP private key block", "      KEY: |\n        -----BEGIN PGP PRIVATE KEY BLOCK-----\n        lQOYBF0MadeUpPrivateBody0123\n        -----END PGP PRIVATE KEY BLOCK-----", "      KEY: |\n        [REDACTED]"],
    ["a PGP private key cut short", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF0MadeUpPrivateBody0123", "[REDACTED]"],
    // Main's rule ends this block at the foreign END; the label-matched reading hides the rest of the text by value.
    ["a private key whose END names another label", "-----BEGIN RSA PRIVATE KEY-----\nMIIEMadeUpBodyOne\n-----END PRIVATE KEY-----\nMIIEMadeUpBodyTwo", "[REDACTED]\n[REDACTED]"],
  ])("hides %s (GitLab #2149)", (_label, text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  // Review 317-R1-3 and 317-S1-3 (round 1): round 1 changed main's own PEM rule, so a PGP block hidden whole joined the
  // text around it and a credential word's value, or the text after a nested BEGIN, printed where main hid it. Main's
  // rule is main's again and blocks are hidden by value afterwards. Made-up values, through redactSecrets and the line
  // redactor (fix evidence goes through redactSecrets, src/fix/verify.test.ts).
  it.each([
    ["a credential word after an escaped PGP block", "secret: -----BEGIN PGP PRIVATE KEY BLOCK-----\\nabc\\n-----END PGP PRIVATE KEY BLOCK-----\\npassword Kx7RealSekrit1", "Kx7RealSekrit1"],
    ["a token after an escaped PGP block", "secret: -----BEGIN PGP PRIVATE KEY BLOCK-----\\nabc\\n-----END PGP PRIVATE KEY BLOCK-----\\ntoken Kx7RealSekrit1", "Kx7RealSekrit1"],
    // A multi-line block: the line redactor carries the open block to the next line (GitLab #2176).
    ["text after a nested RSA BEGIN inside a PGP block", "-----BEGIN PGP PRIVATE KEY BLOCK----------BEGIN RSA PRIVATE KEY-----secret--\n-----END PGP PRIVATE KEY BLOCK-----Hu9ter2hu8ter", "Hu9ter2hu8ter"],
  ])("hides %s, as main did (review 317-S1-3)", (_label, text, secret) => {
    expect(redactSecrets(text)).not.toContain(secret);
    let lines = "";
    const redactor = createBoundedLineRedactor({ write: (chunk) => { lines += chunk; } });
    redactor.write(text);
    redactor.end();
    expect(lines).not.toContain(secret);
  });
});

// GitLab #2176: the line redactor read each line alone, so a private key's body lines printed (corpus-m8 forwards its
// child's output to the CI log through it). Made-up key bodies, written in random chunk sizes from a fixed seed.
describe("the line redactor carries an open private-key block across lines (GitLab #2176)", () => {
  const rsaBody = ["MIIEMadeUpPemBody0123abcdef", "AnotherBodyLine9876543210xyz", "q2"];
  const pgpBody = ["", "lQOYBGMadeUpPgpBody0123456789", "=AbCd"];
  const blocks = [
    "build started",
    "-----BEGIN RSA PRIVATE KEY-----",
    ...rsaBody,
    "-----END RSA PRIVATE KEY-----",
    "between the keys",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ...pgpBody,
    "-----END PGP PRIVATE KEY BLOCK----- trailing words",
    "build finished",
    "",
  ].join("\n");
  const bodyLines = [...rsaBody, ...pgpBody].filter((line) => line.length > 0);
  const seeded = (seed: number) => (): number => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const inChunks = (text: string, rand: () => number, maxLineChars?: number): string => {
    let out = "";
    const redactor = createBoundedLineRedactor({ write: (chunk) => { out += chunk; }, maxLineChars });
    for (let at = 0; at < text.length;) {
      const size = 1 + Math.floor(rand() * 40);
      redactor.write(text.slice(at, at + size));
      at += size;
    }
    redactor.end();
    return out;
  };

  it("prints no body line of an RSA or a PGP block, whatever the chunk sizes", () => {
    const rand = seeded(0x2176);
    for (let run = 0; run < 200; run++) {
      const out = inChunks(blocks, rand);
      for (const body of bodyLines) expect(out, JSON.stringify(out)).not.toContain(body);
      expect(out).toBe("build started\n[REDACTED]\nbetween the keys\n[REDACTED] trailing words\nbuild finished\n");
    }
  });

  it("hides to the end of the stream when the END never comes, or comes with another label", () => {
    const rand = seeded(0x2177);
    expect(inChunks("before\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEMadeUpBody0123\nlater output\n", rand)).toBe("before\n[REDACTED]");
    expect(inChunks("-----BEGIN RSA PRIVATE KEY-----\nMIIEMadeUpBodyOne\n-----END PRIVATE KEY-----\nMIIEMadeUpBodyTwo\n", rand)).toBe("[REDACTED]");
    // Another BEGIN inside the block runs it to the text's end, as PRIVATE_KEY_BLOCK reads a whole text.
    expect(inChunks("-----BEGIN PGP PRIVATE KEY BLOCK-----\n-----BEGIN CERTIFICATE-----\nlQOYMadeUpBody\n-----END PGP PRIVATE KEY BLOCK-----\nafter\n", rand)).toBe("[REDACTED]");
  });

  // Found under GitLab #2242. A BEGIN label longer than the 1,024 characters kept between pieces lost its first dash
  // when a piece ended inside it, so the block never opened and the body printed: such a label, known only in part,
  // now runs its block to the stream's end. And an END label of 70,000 characters made the pattern built from the open
  // label too large to compile, so the redactor threw.
  it("follows a block whose label passes what is kept between pieces, or is 70,000 characters", () => {
    const long = `${"A ".repeat(700)}RSA PRIVATE KEY`;
    const cut = `before\n-----BEGIN ${long}-----\nMIIEMadeUpPemBody0123abcdef\n-----END ${long}-----\nafter\n`;
    expect(redactSecrets(cut)).toBe("before\n[REDACTED]\nafter\n");
    const rand = seeded(0x2242);
    for (let run = 0; run < 20; run++) expect(inChunks(cut, rand)).toBe("before\n[REDACTED]");
    // In two writes, cut at every character of the BEGIN line: the block runs to the end of the stream when the cut
    // falls inside the marker after more than 1,024 characters of its label, and to its END otherwise.
    const beginEnd = cut.indexOf("\n", 7);
    let toStreamEnd = 0;
    for (let at = 7; at <= beginEnd; at++) {
      let twice = "";
      const redactor = createBoundedLineRedactor({ write: (chunk) => { twice += chunk; } });
      redactor.write(cut.slice(0, at));
      redactor.write(cut.slice(at));
      redactor.end();
      const labelCut = at - "before\n-----BEGIN ".length > 1_024 && at < beginEnd;
      if (labelCut) toStreamEnd++;
      expect(twice, `cut at ${at}`).toBe(labelCut ? "before\n[REDACTED]" : "before\n[REDACTED]\nafter\n");
    }
    expect(toStreamEnd).toBe(long.length + "-----".length - 1_025);
    const huge = `${"A ".repeat(35_000)}PRIVATE KEY`;
    let out = "";
    const redactor = createBoundedLineRedactor({ write: (chunk) => { out += chunk; }, maxLineChars: 200_000 });
    redactor.write(`before\n-----BEGIN ${huge}-----\nMIIEMadeUpPemBody0123abcdef\n-----END ${huge}-----\nafter\n`);
    redactor.end();
    expect(out).toBe("before\n[REDACTED]\nafter\n");
  });

  // 346-R1-1: a line ending inside a BEGIN label longer than what is kept left its cut flag set for the next line, so a
  // key block at the start of that line ran to the stream's end and every later line was dropped.
  it("starts each line without a BEGIN label cut at the end of the line before", () => {
    const rand = seeded(0x3461);
    const key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEMadeUpPemBody0123abcdef\n-----END RSA PRIVATE KEY-----\n";
    for (const unterminated of [`-----BEGIN ${"A".repeat(1_100)}`, `DUMP -----BEGIN DATA ${"0A 1B ".repeat(200)}`]) {
      const text = `start\n${unterminated}\n${key}after line one\nafter line two\n`;
      const expected = `start\n${unterminated}\n[REDACTED]\nafter line one\nafter line two\n`;
      expect(redactSecrets(text)).toBe(expected);
      let once = "";
      const redactor = createBoundedLineRedactor({ write: (chunk) => { once += chunk; } });
      redactor.write(text);
      redactor.end();
      expect(once).toBe(expected);
      for (let run = 0; run < 20; run++) expect(inChunks(text, rand)).toBe(expected);
    }
  });

  it("follows a block through a body line too long to keep", () => {
    const long = "MIIE".repeat(40);
    const out = inChunks(`-----BEGIN RSA PRIVATE KEY-----\n${long}\nMIIEMadeUpPemBody0123abcdef\n-----END RSA PRIVATE KEY-----\nafter\n`, seeded(0x2178), 64);
    expect(out).toBe("[REDACTED][diagnostic line exceeded 64 characters; content suppressed]\n\nafter\n");
  });

  it("leaves ordinary multi-line output and public-key blocks readable", () => {
    const keep = [
      "line one\nline two: value\n\n  indented line\nlast line\n",
      "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQ\n-----END PUBLIC KEY-----\nafter\n",
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBF0MadeUpPublicBody0123\n=Ab12\n-----END PGP PUBLIC KEY BLOCK-----\nafter\n",
      "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgI\n-----END CERTIFICATE-----\n",
    ];
    const rand = seeded(0x2179);
    for (const text of keep) for (let run = 0; run < 20; run++) expect(inChunks(text, rand)).toBe(text);
  });
});

// GitLab #2252: the whole-text scrub hides each key block, body run and scheme credential value wherever it occurs, and the
// line redactor read each line alone, so a value it hid on one line printed when it came again on a later one (corpus-m8
// forwards a child's output to the CI log through it). Made-up values.
describe("the line redactor hides on later lines what an earlier line hid by value (GitLab #2252)", () => {
  const inChunks = (text: string, size: number, options: { maxLineChars?: number; work?: { built: number; scanned: number } } = {}): string => {
    let out = "";
    const redactor = createBoundedLineRedactor({ write: (chunk) => { out += chunk; }, ...options });
    for (let at = 0; at < text.length; at += size) redactor.write(text.slice(at, at + size));
    redactor.end();
    return out;
  };
  const SIZES = [1, 2, 3, 5, 7, 13, 1_000];

  it.each([
    // The issue's input: a body run, then the same run on a later line.
    ["a key body run", "-----BEGIN RSA PRIVATE KEY-----\nMIIEbodySecret0123abcdefXYZ\n-----END RSA PRIVATE KEY-----\nMIIEbodySecret0123abcdefXYZ4 shown?\n", "MIIEbodySecret0123abcdefXYZ"],
    ["the credential after an Authorization scheme's `=`", "Authorization: Bearer = Zq9SchemeValue02\nretry Zq9SchemeValue02 now\n", "Zq9SchemeValue02"],
    // The Authorization rule and the scheme tail read across a line break.
    ["an Authorization scheme on the line after its header", "authorization:\nBearer = Zq9SchemeValue01\nretry Zq9SchemeValue01\n", "Zq9SchemeValue01"],
    ["a Basic credential on the line after its scheme", "Authorization: Basic\n Zq9BasicValue001\nnext\n", "Zq9BasicValue001"],
    // The GitLab #2237 class: a credential word glued to a vendor key sends the text down the path that hides the inside
    // passes' values by their text.
    ["an inside value on the carried path", "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1 secret_key='abc,token='Hu9ter2hu8ter'\nretry with Hu9ter2hu8ter\n", "Hu9ter2hu8ter"],
    // Review 353-R1-1: the carried path's lost piece, hidden by its text, then in a URL's user-name slot, which this
    // tree's URL rule releases as a word.
    ...["clone https://deploykeyvalue@example.com/acme/repo.git", "git+ssh://deploykeyvalue@example.com/x", "npm://deploykeyvalue@registry.example.com"].map((repeat) =>
      [`a lost piece repeated as ${repeat.split("://")[0]} user name`, `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=deploykeyvalue\nordinary\n${repeat}\nlast\n`, "deploykeyvalue"] as [string, string, string]),
    // 353-R1-1, 353-S1-1: an inside value whose label ends the line before; the value is hidden through a held label or
    // hideNextValue, and the whole-text scrub hides it by its text.
    ["an inside value whose label ends the line before", "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1\ntoken Zq9tokenvalue,password:\nHu9ter2hu8terX\nretry with Hu9ter2hu8terX\n", "Hu9ter2hu8terX"],
    ["an inside value after a quote, its label ending the line before", "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1 secret_key='abc,token=\n'Hu9ter2hu8ter'\nretry with Hu9ter2hu8ter\n", "Hu9ter2hu8ter"],
    ["an inside value after a colon label ending the line before", "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1 secret_key='abc,token:\nHu9ter2hu8ter\nretry with Hu9ter2hu8ter\n", "Hu9ter2hu8ter"],
    // 353-S2-1, 353-R2-1: a held value that starts with dashes, even with `BEGIN` after them, is no key marker.
    ...["-----Hu9ter2hu8ter", "------Hu9ter2", "-----BEGINHu9ter2hu8ter"].flatMap((value) => [
      [`a dash-led inside value ${value} after a quote`, `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1 secret_key='abc,token=\n'${value}'\nretry with ${value}\n`, value],
      [`a dash-led inside value ${value} after a hidden label`, `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1\ntoken Zq9tokenvalue,password:\n${value}\nretry with ${value}\n`, value],
    ] as [string, string, string][]),
    // Review 353-R2-2: an inside value is hidden by its text once main has hidden a value the passes lost, here on a line
    // after the inside value and before its repeat.
    ["an inside value whose path is decided by a later line", "token Zq9tokenvalue,password:\nHu9ter2hu8terX\nsk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1\nretry with Hu9ter2hu8terX\n", "Hu9ter2hu8terX"],
    // 353-R2-2: once main's own rules show a lost piece the whole text fails closed, and a later line is rendered as its
    // fail-closed path is: the URL user name this tree releases is hidden there by main's rule.
    ["a lost piece in a URL after the whole text failed closed", "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=deploykeyvalue\nretry deploykeyvalue\nclone https://deploykeyvalue@example.com/r.git\n", "deploykeyvalue@"],
  ])("prints what the whole-text scrub prints for %s, at every chunk size", (_label, text, secret) => {
    const whole = redactSecrets(text);
    expect(whole).not.toContain(secret);
    for (const size of SIZES) expect(inChunks(text, size), `chunks of ${size}`).toBe(whole);
  });

  // Found under GitLab #2252, on main too: a line too long to print was not read, so a credential label it ended in was
  // not held, and the value on the next line printed.
  it.each([
    ["a credential word", `${"y ".repeat(40)}password:\n\nZq9LabelValue01x\nnext\n`, "[diagnostic line exceeded 64 characters; content suppressed]\n\n[REDACTED]\nnext\n"],
    ["an Authorization header", `${"y ".repeat(40)}authorization:\nBearer = Zq9LabelValue02x\nretry Zq9LabelValue02x\n`, "[diagnostic line exceeded 64 characters; content suppressed]\nBearer [REDACTED] [REDACTED]\nretry [REDACTED]\n"],
  ])("holds the label %s ends a line too long to print in", (_label, text, expected) => {
    for (const size of SIZES) expect(inChunks(text, size, { maxLineChars: 64 }), `chunks of ${size}`).toBe(expected);
  });

  it("reads a line too long to print for the values it carries", () => {
    const text = `${"y ".repeat(200)}authorization: Bearer = Zq9SchemeValue03\n-----BEGIN EC PRIVATE KEY-----\n${"MHcC".repeat(40)} Zq9LongBodyRun04\n-----END EC PRIVATE KEY-----\nretry Zq9SchemeValue03 and Zq9LongBodyRun04\n`;
    for (const size of SIZES) {
      expect(inChunks(text, size, { maxLineChars: 64 })).toBe("[diagnostic line exceeded 64 characters; content suppressed]\n[REDACTED][diagnostic line exceeded 64 characters; content suppressed]\n\nretry [REDACTED] and [REDACTED]\n");
    }
  });

  // Criterion 2: past the budget the rest is withheld, and the output says so. A line too long to read whole withholds the
  // rest only when it can carry something.
  const BUDGET = "[REDACTED: the rest of this output is withheld because the earlier output holds more credential-bearing text than Harvey's redaction budget covers]\n";
  const LONG_LINE = "[REDACTED: the rest of this output is withheld because a line too long for Harvey to check held credential-bearing text that later lines could repeat]\n";
  it("withholds the rest of the output, and says so, past the budget the whole-text scrub hides everything at", () => {
    const values = Array.from({ length: 12_000 }, (_, i) => `Authorization: Bearer = Zq9${i.toString(36).padStart(4, "0")}DistinctBearerValue`).join("\n");
    const text = `${values}\nretry Zq90000DistinctBearerValue\nlast line\n`;
    expect(redactSecrets(text)).toBe("[REDACTED]");
    const out = inChunks(text, 4_096);
    expect(out.endsWith(`Authorization: Bearer [REDACTED] [REDACTED]\n${BUDGET}`)).toBe(true);
    expect(out.split("\n").length).toBeLessThan(12_000);
    // Below the budget nothing is withheld.
    const fewer = `${values.split("\n").slice(0, 5_000).join("\n")}\nretry Zq90000DistinctBearerValue\nlast line\n`;
    expect(inChunks(fewer, 4_096).endsWith("retry [REDACTED]\nlast line\n")).toBe(true);
  });

  it.each([
    ["a credential word", `${"x".repeat(300_000)} secret_key='abc,token='Zq9LongValue05'\nretry Zq9LongValue05\n`, LONG_LINE],
    ["an Authorization scheme", `${"y ".repeat(150_000)}authorization: Bearer = Zq9LongValue06\nretry Zq9LongValue06\n`, LONG_LINE],
    ["a key body", `-----BEGIN RSA PRIVATE KEY-----\n${"MIIE".repeat(70_000)}\nZq9LongValue07\n-----END RSA PRIVATE KEY-----\nretry Zq9LongValue07\n`, "[REDACTED][diagnostic line exceeded 65536 characters; content suppressed]\n" + LONG_LINE],
    ["nothing that can carry", `${"x".repeat(300_000)}\nretry Zq9LongValue08\n`, "retry Zq9LongValue08\n"],
    // 353-S1-1: the line holds nothing that carries, but the label held from the line before reads its first value.
    ["a value read through a label held from the line before", `Authorization: Bearer\n= Zq9LongValue09 ${"y ".repeat(140_000)}\nlater Zq9LongValue09\n`, LONG_LINE],
  ])("withholds the rest after a line longer than the budget only when it can carry: %s", (_label, text, ending) => {
    for (const size of [997, 65_536]) expect(inChunks(text, size).endsWith(ending), `chunks of ${size}`).toBe(true);
  });

  // Review 353-R1-2: the budget counts each distinct value once, as the whole-text scrub does, so a test that prints the
  // same fixture key 200 times (about 347,000 characters of key text) withholds nothing; on 99e34adc7 it withheld after
  // copy 153. The differential pins the withhold point to the whole-text scrub's hide-all point.
  // Review 353-R2-2: the line redactor hides on a later line nothing the whole-text scrub shows there. A word after an
  // ordinary trailing label is hidden in place only, as the whole text hides it; an inside value is not hidden by its text
  // while main has hidden no lost value; a lost piece main's own output shows elsewhere fails the whole text closed, so it
  // is not hidden in prose (on aba15aed1 `here, there,` printed as `her[REDACTED] ther[REDACTED]`).
  it.each([
    ["a vitest line ending in `token`", " ✓ src/auth.test.ts > rotates the refresh token\nIntegration suite for billing\n Test Files  2 passed (2)\nIntegration suite finished\n"],
    ["a pnpm line ending in `token`", "Fetching the registry auth token\nProgress: resolved 1, reused 0, downloaded 0, added 0\nProgress: resolved 57, reused 50, downloaded 7, added 0\nSuccessfully installed dependencies\n"],
    ["a password prompt", "Enter password:\nAuthentication succeeded\nAuthentication succeeded for the second host\n"],
    ["an inside value with no lost value anywhere", "token Zq9tokenvalue,password:\nHu9ter2hu8terX\nretry with Hu9ter2hu8terX\n"],
    ["a lost piece main's output shows on a later line", "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=deploykeyvalue\nretry deploykeyvalue now\nlast\n"],
  ])("prints on later lines what the whole-text scrub prints after %s", (_label, text) => {
    for (const size of SIZES) expect(inChunks(text, size), `chunks of ${size}`).toBe(redactSecrets(text));
  });

  it("does not hide a short lost piece in later prose", () => {
    const text = "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=e,ghp_ABCDEFGHIJKLMNOPQRSTUV\nsome ordinary line\nhere, there, everywhere, more\n";
    const whole = redactSecrets(text).split("\n");
    for (const size of SIZES) expect(inChunks(text, size).split("\n").slice(1), `chunks of ${size}`).toEqual(whole.slice(1));
  });

  it("counts a key block printed again and again once", () => {
    const key = ["-----BEGIN RSA PRIVATE KEY-----", ...Array.from({ length: 25 }, (_, i) => `MIIEfixture${i.toString().padStart(2, "0")}${"A".repeat(53)}`), "-----END RSA PRIVATE KEY-----"].join("\n");
    const text = `${Array.from({ length: 200 }, (_, i) => `test ${i} prints its fixture key\n${key}`).join("\n")}\nM8 PHASES: test baseline 1.0s, mutation 2.0s, line coverage 3.0s\n`;
    expect(redactSecrets(text)).toContain("M8 PHASES:");
    const out = inChunks(text, 4_096);
    expect(out).toBe(redactSecrets(text));
  });

  // Review 353-S1-2: redactors given one scope share what they hid and whether they withheld (corpus-m8's stdout and
  // stderr reach one CI log).
  it("shares what it hid, and a withhold, with the other redactors of its scope", () => {
    let log = "";
    const scope = createLineRedactionScope();
    const [stdout, stderr] = [0, 1].map(() => createBoundedLineRedactor({ scope, write: (chunk) => { log += chunk; } }));
    stdout!.write("-----BEGIN RSA PRIVATE KEY-----\nZq9FakeBodyVal0123xyz\n-----END RSA PRIVATE KEY-----\n");
    stderr!.write("Error: bad key Zq9FakeBodyVal0123xyz\n");
    expect(log).toBe("[REDACTED]\nError: bad key [REDACTED]\n");
    expect(scope.withheld()).toBeUndefined();
    stdout!.write(`${"x".repeat(300_000)} token=abc\n`);
    stderr!.write("printed after the withhold\n");
    stdout!.end();
    stderr!.end();
    expect(log.endsWith(LONG_LINE)).toBe(true);
    expect(scope.withheld()).toBe(LONG_LINE);
  });

  // Criterion 4, by count: every value inserted into an automaton, every line scan. Values are rebuilt once per level a
  // group climbs (at most 19 levels under the budget) plus the merges scanning paid for (a quarter of the scanning), and
  // each line is scanned by at most 19 groups, so the work is linear in the input. Rebuilding one automaton per line, the
  // quadratic shape, builds about 4,000 times the values' length here.
  it("does work linear in its input, counted", () => {
    const measure = (count: number): { input: number; distinct: number; built: number; scanned: number } => {
      const lines = Array.from({ length: count }, (_, i) => `Authorization: Bearer = Zq9${i.toString(36).padStart(5, "0")}Value\nsome text line ${i}\n`);
      const text = `${lines.join("")}${"ordinary line after the values\n".repeat(count)}`;
      const work = { built: 0, scanned: 0 };
      inChunks(text, 65_536, { work });
      return { input: text.length, distinct: count * "Zq900000Value".length, ...work };
    };
    for (const count of [2_000, 8_000]) {
      const { input, distinct, built, scanned } = measure(count);
      expect(built, `${count} values`).toBeLessThanOrEqual(19 * distinct + scanned / 4);
      expect(scanned, `${count} values`).toBeLessThanOrEqual(19 * input);
    }
    const small = measure(2_000), large = measure(8_000);
    expect((large.built + large.scanned) / (small.built + small.scanned)).toBeLessThan(4 * 1.5);
  });
});

// 283-S1-3: HARVEY_APP_COOKIE_* is a Cookie header of several cookies (supabaseSsrSessionCookie builds
// `sb-<ref>-auth-token.0=<URI-encoded JSON>; sb-<ref>-auth-token.1=...`). A child or an app log can print one cookie
// alone, raw or decoded; each is held by value. Made-up values.
describe("environmentCredentialValues holds each cookie of a held Cookie header (283-S1-3)", () => {
  const cookie = "sb-ref-auth-token.0=%7B%22access_token%22%3A%22opaqueAccessZq9%22; sb-ref-auth-token.1=%22refresh_token%22%3A%22Zq9refreshTok12%22%7D; sb-ref-chunk=%5B%22Zq9chunkValue77%22%2C%22Zq9more%22%5D";
  const values = environmentCredentialValues({ HARVEY_APP_COOKIE_A: cookie, HOME: "/Users/someone" });
  it.each([
    ["one cookie as a name=value pair", "app log: cookie sb-ref-auth-token.1=%22refresh_token%22%3A%22Zq9refreshTok12%22%7D rejected", "Zq9refreshTok12"],
    ["one cookie's value alone", "value %7B%22access_token%22%3A%22opaqueAccessZq9%22 expired", "opaqueAccessZq9"],
    // Decoded, with no credential word in it, so only the held value can hide it.
    ["one cookie's value decoded", 'parsed ["Zq9chunkValue77","Zq9more"] from the cookie', "Zq9chunkValue77"],
    ["the whole header", `session ${cookie} rejected`, "opaqueAccessZq9"],
  ])("redacts %s", (_label, text, secret) => {
    expect(redactSecrets(text, values)).not.toContain(secret);
  });

  it("splits only cookie-named variables, and holds no part under 8 characters", () => {
    expect(environmentCredentialValues({ API_TOKEN: "abcdefgh12; x=yz123456789" })).toEqual(["abcdefgh12; x=yz123456789"]);
    expect(environmentCredentialValues({ HARVEY_APP_COOKIE_B: "a=b; longcookie=Zq9value1234" })).not.toContain("b");
  });
});

// GitLab #2411: the held values are found on the text as given and join what the pattern rules hide there. Hidden first,
// a held value that is a credential's anchor took the anchor away and the secret after it printed; hidden after the
// rules, a held value holding a part the rules hide no longer matched whole. Every value is made up.
describe("redactSecrets hides the union of the pattern rules' matches and the held values' (GitLab #2411)", () => {
  const SERVICE_ACCOUNT = JSON.stringify({
    type: "service_account", project_id: "zq9-fixture", private_key_id: "Zq9KeyId0123456789abcdef",
    private_key: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCZq9fixturebody\n-----END PRIVATE KEY-----\n",
    client_email: "zq9-runner@zq9-fixture.iam.gserviceaccount.com", client_id: "104729871234567890123",
  });
  const ROWS: { text: string; held: string[] }[] = [
    { text: "login failed with password=Pr0dS3cretVal", held: environmentCredentialValues({ DB_PASSWORD: "password" }) },
    { text: "login failed with { password: 'Pr0dS3cretVal' }", held: environmentCredentialValues({ DATABASE_URL: "postgres://user:password@localhost:5432/app_test" }) },
    { text: "sent token=Qx7vLm2pRt9wZk4nBy6c upstream", held: ["token=Qx7vLm2p"] },
    { text: "Authorization: Bearer Qx7vLm2pRt9wZk4nBy6c", held: ["Bearer Qx7vLm2p"] },
    { text: "used key AKIAABCDEFGHIJKLMNOP", held: ["AKIAABCD"] },
    { text: "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlLTIzNjcifQ.Qx7vLm2pRt9wZk4nBy6cTb1sUe3dVf5g", held: ["eyJhbGci"] },
    { text: "expected 'Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP' to be undefined", held: ["Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP"] },
    { text: `expected ${SERVICE_ACCOUNT} to equal {}`, held: [SERVICE_ACCOUNT] },
    { text: "connect id=zq9client;secret=Qx7vLm2pRt9w refused", held: ["id=zq9client;secret=Qx7vLm2pRt9w"] },
    { text: "see http://h.example/p#frag?x=1 then Zq9heldValue and token Qx7vLm2pRt9w#tail", held: ["Zq9heldValue", "frag?x=1"] },
    { text: "[REDACTED] already, then Zq9heldValue[REDACTED]Zq9heldValue and password: ab cd ef ghXYZ", held: ["Zq9heldValue", "ab cd ef gh"] },
    { text: "Zq9heldValue Zq9heldValue Zq9heldValue", held: ["Zq9heldValue"] },
    { text: "a plain line with nothing held in it", held: ["Zq9heldValue"] },
  ];
  const shownRuns = (redacted: string): string[] => redacted.split("[REDACTED]").filter(Boolean);
  // A held value's characters are shown if a run of three of them is shown that the text holds nowhere outside the held
  // values: any other shown three-character run is the text's own.
  const heldShown = (text: string, held: readonly string[], redacted: string): string[] => {
    const outside = held.reduce((rest, value) => rest.split(value).join("\u0000"), text);
    return held.flatMap((value) => Array.from({ length: Math.max(0, value.length - 2) }, (_, i) => value.slice(i, i + 3)))
      .filter((gram) => !outside.includes(gram) && shownRuns(redacted).some((run) => run.includes(gram)));
  };
  // Every row checked alone and in one run with every other row's held values too, in both orders, so a value cached
  // between calls (the last automaton built) or a held value of another row does not decide a row.
  const runs = (held: (row: (typeof ROWS)[number]) => string[]): [string, string[]][] => [
    ...ROWS.map((row): [string, string[]] => [row.text, held(row)]),
    ...[...ROWS].reverse().map((row): [string, string[]] => [row.text, [...held(row)].reverse()]),
  ];
  const everyHeld = ROWS.flatMap((row) => row.held);
  for (const [mode, held] of [["its own held values", (row: (typeof ROWS)[number]) => row.held], ["every row's held values at once", () => everyHeld]] as const) {
    it(`keeps hidden every character pattern-only redaction hides, and every held value whole: ${mode}`, () => {
      for (const [text, values] of runs(held)) {
        const patternOnly = shownRuns(redactSecrets(text));
        const redacted = redactSecrets(text, values);
        for (const run of shownRuns(redacted)) expect({ text, run, shownByPatternOnly: patternOnly.some((shown) => shown.includes(run)) }).toEqual({ text, run, shownByPatternOnly: true });
        expect({ text, shown: heldShown(text, values, redacted) }).toEqual({ text, shown: [] });
      }
    });
  }

  // The held-first output (main's order) hid the rest of a value glued to a held value; this keeps it hidden.
  it("hides at least what hiding the held values first hid", () => {
    expect(redactSecrets("password: ab cd ef ghXYZ tail", ["ab cd ef gh"])).toBe("password: [REDACTED] tail");
  });

  it.each([
    ["the anchor word", "login failed with password=Pr0dS3cretVal", environmentCredentialValues({ DB_PASSWORD: "password" }), "Pr0dS3cretVal", "login failed with [REDACTED]=[REDACTED]"],
    ["a Bearer prefix", "Authorization: Bearer Qx7vLm2pRt9wZk4nBy6c", ["Bearer Qx7vLm2p"], "Rt9wZk4nBy6c", "Authorization: [REDACTED]"],
    ["a held value holding an AWS key", "expected 'Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP' to be undefined", ["Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP"], "Zk4nBy6cQx7v", "expected '[REDACTED]' to be undefined"],
  ])("renders %s as one marker per hidden stretch", (_name, text, held, secret, expected) => {
    expect(redactSecrets(text, held)).toBe(expected);
    expect(redactSecrets(text, held)).not.toContain(secret);
  });

  // Output with no held value in the text is the pattern-only output, byte for byte, adjacent markers included.
  it("leaves the pattern-only output as it was when no held value occurs", () => {
    const text = "keys AKIAABCDEFGHIJKLMNOPAKIAQRSTUVWXYZ234567 and http://h.example/p#frag";
    expect(redactSecrets(text, ["Zq9notInTheText"])).toBe(redactSecrets(text));
    expect(redactSecrets(text)).toContain("[REDACTED][REDACTED]");
  });

  const fill = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  // The held values are placed among many pattern matches, so every piece the pattern-only output shows is placed in the
  // text, once forward and once backward; a size that already takes a second ends the row.
  it.each([
    ["held anchors among credential assignments", (n: number) => () => redactSecrets(fill("password=Pr0dS3cretVal Zq9heldValue ", n), ["password", "Zq9heldValue"])],
    ["held values glued to AWS keys", (n: number) => () => redactSecrets(fill("Zq9heldValueAKIAABCDEFGHIJKLMNOP ", n), ["Zq9heldValue"])],
    ["a held value over a run of one character between keys", (n: number) => () => redactSecrets(fill("aaaaaaaaaaaaAKIAABCDEFGHIJKLMNOP", n), ["aaaaaaaa"])],
  ])("grows linearly with held values joined to the pattern matches: %s", (_label, make) => {
    const sizes = [40_000, 160_000, 400_000];
    const times: number[] = [];
    for (const n of sizes) {
      const run = make(n);
      let fastest = Infinity;
      for (let passes = 0, took = 0; passes < 3 && took < 2_000; passes++) {
        const started = performance.now();
        run();
        took = performance.now() - started;
        fastest = Math.min(fastest, took);
      }
      expect(fastest, `${n} characters took ${fastest.toFixed(0)} ms`).toBeLessThan(4_000);
      times.push(Math.max(fastest, 0.05));
    }
    const growth = Math.log(times[2]! / times[0]!) / Math.log(sizes[2]! / sizes[0]!);
    expect(growth, `${times.map((t) => t.toFixed(2)).join(" ms, ")} ms at 40,000, 160,000 and 400,000 characters`).toBeLessThan(1.5);
  });
});

// GitLab #2411 (402-R1-1): run-audit names the declared variables to its children in HARVEY_REDACTION_NAMES, and a
// child holds their values. Made-up names and values.
describe("declareCredentialNamesToChildren (GitLab #2411)", () => {
  it("writes the names for every child, and a process holds the named values of 8 or more characters", () => {
    vi.stubEnv("HARVEY_REDACTION_NAMES", "ZQ9_STALE_PARENT");
    vi.stubEnv("ZQ9_DECLARED_A", "Zq9declaredValueA");
    vi.stubEnv("ZQ9_DECLARED_B", "short");
    try {
      declareCredentialNamesToChildren(["ZQ9_DECLARED_A", "ZQ9_DECLARED_B"]);
      expect(process.env.HARVEY_REDACTION_NAMES).toBe("ZQ9_DECLARED_A,ZQ9_DECLARED_B");
      expect(heldCredentials()).toContain("Zq9declaredValueA");
      expect(heldCredentials()).not.toContain("short");
      declareCredentialNamesToChildren([]);
      expect(process.env.HARVEY_REDACTION_NAMES).toBe("ZQ9_DECLARED_A,ZQ9_DECLARED_B");
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

// GitLab #2416: the local Supabase default makes the word `postgres` a held value, and every row naming the client's own
// `src/lib/postgres.ts` or `postgresClient` read `[REDACTED]`. An ordinary held value stays inside a name the caller
// vouches for; every other held value, and an ordinary one in a place nobody vouches for, is hidden as before.
describe("redactConfiguredSecretsKeepingNames (GitLab #2416)", () => {
  const LOCAL_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
  const held = environmentCredentialValues({ SUPABASE_DB_URL: LOCAL_URL });
  const vouch = (...names: string[]) => (name: string) => names.includes(name);

  it("holds `postgres` for the local Supabase URL, so the case below is the reported one", () => {
    expect(held).toContain("postgres");
    expect(redactConfiguredSecrets("Surviving mutant in src/lib/postgres.ts:12 (postgresClient)", held)).toBe("Surviving mutant in src/lib/[REDACTED].ts:12 ([REDACTED]Client)");
  });

  it("keeps a path and a name the caller vouches for, and hides them when it does not", () => {
    const text = "Surviving mutant in src/lib/postgres.ts:12 (postgresClient)";
    expect(redactConfiguredSecretsKeepingNames(text, held, vouch("src/lib/postgres.ts", "postgresClient"))).toBe(text);
    expect(redactConfiguredSecretsKeepingNames(text, held, vouch())).toBe("Surviving mutant in src/lib/[REDACTED].ts:12 ([REDACTED]Client)");
    expect(redactConfiguredSecretsKeepingNames(text, held, vouch("src/lib/postgres.ts"))).toBe("Surviving mutant in src/lib/postgres.ts:12 ([REDACTED]Client)");
  });

  it("decides each name on its own: one occurrence vouched, another not", () => {
    expect(redactConfiguredSecretsKeepingNames("postgresClient and postgresWorker", held, vouch("postgresClient"))).toBe("postgresClient and [REDACTED]Worker");
    expect(redactConfiguredSecretsKeepingNames("postgresWorker and postgresClient", held, vouch("postgresClient"))).toBe("[REDACTED]Worker and postgresClient");
  });

  it("hands the vouching function the whole name without a sentence's trailing dot", () => {
    const asked: string[] = [];
    redactConfiguredSecretsKeepingNames("see postgres. Then (postgres-pool) and `src/db/postgres.ts`", held, (name) => { asked.push(name); return true; });
    expect(asked).toEqual(["postgres", "postgres-pool", "src/db/postgres.ts"]);
  });

  // The rule for "ordinary": lowercase words (a single `_` or `-` between them), 32 characters or fewer. Anything else is
  // hidden wherever it occurs, even where the caller would vouch for the name.
  it.each([
    ["a word", "postgres", true],
    ["words joined by - and _", "super_secret-word", true],
    ["32 lowercase letters", "a".repeat(32), true],
    ["33 lowercase letters", "a".repeat(33), false],
    ["a capital", "Postgres", false],
    ["a digit", "postgres15", false],
    ["a dot", "postgres.db", false],
    ["a doubled separator", "post--gres", false],
    ["a leading separator", "-postgres", false],
    ["a colon pair", "postgres:postgres", false],
    ["a generated key", "Zq9generated2416Key", false],
    ["hex", "9f86d081884c7d659a2feaa0c55ad015", false],
  ])("treats %s as ordinary: %s -> %s", (_name, value, ordinary) => {
    const asked = vi.fn(() => true);
    const out = redactConfiguredSecretsKeepingNames(`name ${value} end`, [value], asked);
    expect(out).toBe(ordinary ? `name ${value} end` : "name [REDACTED] end");
    expect(asked).toHaveBeenCalledTimes(ordinary ? 1 : 0);
  });

  it("hides a credential label's value, a name over the limit and a held URL whole, whatever the caller vouches for", () => {
    const always = () => true;
    expect(redactConfiguredSecretsKeepingNames("password: postgres", held, always)).toBe("password: [REDACTED]");
    expect(redactConfiguredSecretsKeepingNames("export SECRET=postgres", held, always)).toBe("export SECRET=[REDACTED]");
    expect(redactConfiguredSecretsKeepingNames(`name ${"x".repeat(600)}postgres`, held, always)).toBe(`name ${"x".repeat(600)}[REDACTED]`);
    expect(redactConfiguredSecretsKeepingNames(`url=${LOCAL_URL} and src/postgres.ts`, held, always)).toBe("url=[REDACTED] and src/postgres.ts");
  });

  // GitLab #2435: a rule that let a separator into an ordinary value leaves a name that ends where the walk stands; the
  // walk must still advance, and the separator (part of the held value) is hidden rather than vouched for.
  it("finishes, and hides the separator, when the rule is widened to admit one (GitLab #2435)", () => {
    const widened = /^[\s\S]+$/;
    const asked = vi.fn(() => true);
    expect(redactConfiguredSecretsKeepingNames("ab\ncd\n\nef", ["\n"], asked, widened)).toBe("ab[REDACTED]cd[REDACTED]ef");
    expect(redactConfiguredSecretsKeepingNames("a postgres b", ["postgres"], () => true, widened)).toBe("a postgres b");
  });

  // GitLab #2433: the same rule with the pattern rules read in the same pass.
  it("redactSecretsKeepingNames keeps a vouched name, hides the rest, and keeps a held anchor in the union (GitLab #2433)", () => {
    const text = "src/lib/postgres.ts:12 postgresClient postgresWorker Zq9generated2416Key password=Pr0dS3cretVal ghp_Zq9FakeGithubTokenValue0123456789";
    const out = redactSecretsKeepingNames(text, [...held, "Zq9generated2416Key", "password"], vouch("src/lib/postgres.ts", "postgresClient"));
    expect(out).toContain("src/lib/postgres.ts:12 postgresClient [REDACTED]Worker [REDACTED]");
    for (const leaked of ["Zq9generated2416Key", "Pr0dS3cretVal", "ghp_Zq9"]) expect(out).not.toContain(leaked);
    expect(redactSecretsKeepingNames(text, held, vouch())).toBe(redactSecrets(text, held));
    // A later occurrence of the same word is decided on its own, in either order.
    expect(redactSecretsKeepingNames("postgresWorker postgresClient", held, vouch("postgresClient"))).toBe("[REDACTED]Worker postgresClient");
    expect(redactSecretsKeepingNames("postgresClient postgresWorker", held, vouch("postgresClient"))).toBe("postgresClient [REDACTED]Worker");
  });

  // 411-R1-1, 411-S1-1, 411-S1-2: what is hidden is decided on the text as given; a kept run is put back only where the
  // ordinary value alone hid it, and a name exactly equal to a held value is never kept.
  describe("redactSecretsKeepingNames hides what redactSecrets hides, except an ordinary word inside a longer vouched name", () => {
    const always = () => true;
    const anchors: [string, Record<string, string>, string, string][] = [
      ["`password` from DB_PASSWORD", { DB_PASSWORD: "password" }, "login failed with password=Pr0dS3cretVal", "Pr0dS3cretVal"],
      ["`password` from a DATABASE_URL", { DATABASE_URL: "postgres://user:password@localhost:5432/app_test" }, "login failed with { password: 'Pr0dS3cretVal' }", "Pr0dS3cretVal"],
      ["a value starting `token=`", { HARVEY_FIXTURE_TOKEN: "token=Qx7vLm2p" }, "sent token=Qx7vLm2pRt9wZk4nBy6c upstream", "Rt9wZk4nBy6c"],
      ["a value starting `Bearer `", { HARVEY_FIXTURE_AUTH: "Bearer Qx7vLm2p" }, "Authorization: Bearer Qx7vLm2pRt9wZk4nBy6c", "Rt9wZk4nBy6c"],
      ["an AKIA key prefix", { HARVEY_FIXTURE_ACCESS_KEY: "AKIAABCD" }, "used key AKIAABCDEFGHIJKLMNOP", "EFGHIJKLMNOP"],
      ["a JWT's first characters", { HARVEY_FIXTURE_SECRET: "eyJhbGci" }, "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlLTIzNjcifQ.Qx7vLm2pRt9wZk4nBy6cTb1sUe3dVf5g", "Qx7vLm2pRt9wZk4nBy6c"],
    ];
    it.each(anchors)("hides the secret after a held %s, whatever vouches for the name", (_name, env, text, secret) => {
      const keys = environmentCredentialValues(env);
      expect(redactSecretsKeepingNames(text, keys, always)).not.toContain(secret);
      expect(redactSecretsKeepingNames(text, keys, always)).toBe(redactSecrets(text, keys));
    });

    it("hides a URL's userinfo when the scheme is the held word", () => {
      const text = "connect postgres://admin:Pr0dPassw0rdX@db.prod.example.com:5432/app refused";
      expect(redactSecretsKeepingNames(text, held, always)).not.toContain("Pr0dPassw0rdX");
      expect(redactSecretsKeepingNames(text, held, always)).toBe(redactSecrets(text, held));
    });

    it.each([
      ["a colon", "postgres:Xk29ProdPw", "failed for postgres:Xk29ProdPw"],
      ["a space", "postgres Xk29ProdPw", "failed for postgres Xk29ProdPw"],
      ["a JSON pair", "Xk29ProdPw", 'failed for {"user":"postgres","pass":"Xk29ProdPw"}'],
    ])("hides a longer held value beside the held word: %s", (_name, extra, tail) => {
      const text = `psql at src/lib/postgres.ts:4 ${tail}`;
      const out = redactSecretsKeepingNames(text, [...held, extra], always);
      expect(out).not.toContain("Xk29ProdPw");
      expect(out).toContain("src/lib/postgres.ts:4");
    });

    it("hides a pattern token that holds the word, and a name exactly equal to the word", () => {
      const out = redactSecretsKeepingNames("tok.ts:1 sk_live_postgresAbCdEf1234567890ab value was postgres", held, always);
      expect(out).not.toContain("postgresAbCdEf");
      expect(out).toContain("value was [REDACTED]");
    });

    it("keeps the word only inside a longer name, and a second occurrence after a labelled one is hidden", () => {
      expect(redactSecretsKeepingNames("src/lib/postgres.ts:12 postgresClient", held, always)).toBe("src/lib/postgres.ts:12 postgresClient");
      expect(redactSecretsKeepingNames("dict.txt: password=sunshine; later sunshine", ["sunshine"], always)).not.toContain("sunshine");
    });
  });

  // 411-R2-2: rows whose kept run sits inside a longer, vouched name that a pattern or a non-ordinary held value also
  // covers. They assert the exact output, so each fails when the `alone` check that restores a run is removed.
  describe("redactSecretsKeepingNames puts a run back only where the ordinary value alone hid it (411-R2-2)", () => {
    const always = () => true;
    it("hides a pattern token that holds the held word, with every name vouched", () => {
      const text = "tok.ts:1 sk_live_postgresAbCdEf1234567890ab";
      const out = redactSecretsKeepingNames(text, held, always);
      expect(out).not.toContain("postgres");
      expect(out).toBe(redactSecrets(text, held));
    });

    it("hides the whole run when a non-ordinary held value overlaps it", () => {
      expect(redactSecretsKeepingNames("src/lib/postgres.ts:1 postgresCli9ent", [...held, "gresCli9"], always)).toBe("src/lib/postgres.ts:1 [REDACTED]ent");
    });
  });

  // 411-R2-1: a name past NAME_LIMIT is hidden unsearched, so a long run of dots after the held word is never trimmed.
  // Quadratic trimming took 22 s at 80k dots; the bound is far above the linear cost and far below that growth.
  describe("the name walk does not trim a name past NAME_LIMIT (411-R2-1)", () => {
    const text = `see postgres${".".repeat(80_000)}x here`;
    it.each([
      ["redactConfiguredSecretsKeepingNames", () => redactConfiguredSecretsKeepingNames(text, ["postgres"], () => true)],
      ["redactSecretsKeepingNames", () => redactSecretsKeepingNames(text, ["postgres"], () => true)],
    ])("%s finishes within a generous bound and hides the word", (_name, run) => {
      const started = Date.now();
      const out = run();
      expect(Date.now() - started).toBeLessThan(5_000);
      expect(out.startsWith("see [REDACTED]")).toBe(true);
    });
  });

  it("equals redactConfiguredSecrets when no held value is ordinary", () => {
    const keys = ["Zq9generated2416Key", "https://user:Zq9pass2416@host.example/db"];
    for (const text of ["x Zq9generated2416Key y", "dial https://user:Zq9pass2416@host.example/db now", "nothing held here"]) {
      expect(redactConfiguredSecretsKeepingNames(text, keys, () => true)).toBe(redactConfiguredSecrets(text, keys));
    }
  });
});

// GitLab #2495: a credential value ended at its first space or quote and needed 8 characters there, so a quoted value of
// several words printed whole (a short first word) or all but its first word (a long one). Every value here is made up.
describe("a quoted credential value is hidden to its closing quote, spaces included (GitLab #2495)", () => {
  it.each([
    ["a short first word, double quotes, `=`", `password="ab Qz7 lettersonly"`, `password="[REDACTED]"`],
    ["a long first word, double quotes, `=`", `password="Zq9wX7vB3n rest7 of9it"`, `password="[REDACTED]"`],
    ["single quotes, `: `", `password: 'ab Qz7 lettersonly'`, `password: '[REDACTED]'`],
    ["double quotes, `: `", `token: "ab Qz7 lettersonly"`, `token: "[REDACTED]"`],
    ["single quotes, `=`, a suffixed key", `secret_key='ab Qz7 lettersonly'`, `secret_key='[REDACTED]'`],
    ["a JSON key", `{"password": "ab Qz7 lettersonly", "user": "kept"}`, `{"password": "[REDACTED]", "user": "kept"}`],
    ["JSON escaped once more, as a log line holds it", String.raw`{\"password\":\"ab Qz7 lettersonly\",\"user\":\"kept\"}`, String.raw`{\"password\":\"[REDACTED]\",\"user\":\"kept\"}`],
    ["an escaped quote inside the value", String.raw`password="ab \"Qz7\" lettersonly" kept`, `password="[REDACTED]" kept`],
    ["a value followed by a path", `password = "ab Qz7 lettersonly" /Users/x/repo`, `password = "[REDACTED]" /Users/x/repo`],
    ["an environment name holding the word", `DB_PASSWORD='ab Qz7 lettersonly'`, `DB_PASSWORD='[REDACTED]'`],
    // A first run the other passes hide takes the rest of the quotes with it, whatever the key.
    ["a long first word after a compound key", `"forgotPassword": "Zq9wX7vB3n rest7"`, `"forgotPassword": "[REDACTED]"`],
    ["a long first word after a space, no assignment", `Bearer "Zq9wX7vB3n rest7 of9it"`, `Bearer "[REDACTED]"`],
    // No closing quote: the value runs to its line's end, so no word of it prints; the next line is read as before.
    ["an unterminated quote", `password="ab Qz7 lettersonly\nnext: kept`, `password="[REDACTED]\nnext: kept`],
    // Several values in one text, in more than one order: each is found from its own opening quote.
    ["three values, both quote kinds", `password="ab Qz7 x" token: 'cd Wv5 lettersonly' api_key="Zq9wX7vB3n rest7" kept`, `password="[REDACTED]" token: '[REDACTED]' api_key="[REDACTED]" kept`],
    ["the same three, reversed", `api_key="Zq9wX7vB3n rest7" token: 'cd Wv5 lettersonly' password="ab Qz7 x" kept`, `api_key="[REDACTED]" token: '[REDACTED]' password="[REDACTED]" kept`],
    ["a single-quoted value before a double-quoted one", `token: 'cd Wv5 lettersonly' password="ab Qz7 x" kept`, `token: '[REDACTED]' password="[REDACTED]" kept`],
  ])("%s", (_shape, text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  // A value whose first run the other passes do not hide is hidden only after an assignment to a key that is itself a
  // credential's name, so prose that names a credential word before a quoted phrase, and an interface label keyed by a
  // compound name (the shapes the external corpus mirror holds), are not blanked.
  it.each([
    `the token "shown on screen"`,
    `Click "Forgot password" then "Reset it now"`,
    `the password "is wrong" message`,
    `"password" is required and "another one"`,
    `"newPassword": "New Password"`,
    `"forgot-password": "Forgot your password?"`,
    `secretInput: 'input input-bordered',`,
    `x-api-key: "ab cd efgh"`,
    // A quote that closes a string, read as one that opens a value, blanked code in the first version of this pass.
    `aria-label={passwordVisible ? "Show password" : "Hide password"}`,
    `console.log('Direct link token:', directLink.token);`,
    `const { apiKey = '', endpoint = 'https://api.example.invalid/send' } = options;`,
  ])("leaves prose, labels and code alone: %s", (text) => {
    expect(redactSecrets(text)).toBe(text);
  });

  // A quote that closes a string: the line keeps what the other passes already show (they hide the first run here).
  it.each([
    ["getToken: () => fetch('/api/realtime-token').then((r) => r.json()),", "getToken: () => fetch('/api/realtime-token'[REDACTED] => r.json()),"],
    ["const [token] = (header || '').split('Bearer ').filter((s) => s.length > 0);", "const [token] = (header || '').split('Bearer '[REDACTED] => s.length > 0);"],
  ])("does not run a value on from a closing quote: %s", (text, expected) => {
    expect(redactSecrets(text)).toBe(expected);
  });

  it("the line redactor hides a quoted value on the line after its label, and after a label hidden inside a value", () => {
    const lines = (text: string, chunk: number): string => {
      let out = "";
      const redactor = createBoundedLineRedactor({ write: (redacted) => { out += redacted; } });
      for (let at = 0; at < text.length; at += chunk) redactor.write(text.slice(at, at + chunk));
      redactor.end();
      return out;
    };
    for (const [text, expected] of [
      [`password:\n"ab Qz7 lettersonly"\nkept\n`, `password:\n"[REDACTED]"\nkept\n`],
      [`token Zq9tokenvalue,password:\n"ab Qz7 lettersonly"\nkept\n`, `token [REDACTED]\n"[REDACTED]"\nkept\n`],
      [`x password="ab Qz7 lettersonly" y\nkept token: 'cd Wv5 lettersonly'\n`, `x password="[REDACTED]" y\nkept token: '[REDACTED]'\n`],
    ] as const) {
      for (const chunk of [1 << 20, 7]) expect(lines(text, chunk), JSON.stringify(text)).toBe(expected);
      expect(redactSecrets(text)).toBe(expected);
    }
  });

  // 461-S1-1: the line redactor decided which label to hold for the next line from a redaction that included the quoted
  // pass, which can swallow a label ending a line, so it dropped a label main held and a value two lines on printed. Its
  // decisions are main's now; each of these printed the value through the line redactor at the head the review read.
  it.each([
    String.raw`token=\"password` + "\nAuthorization\nREALTOKEN123456789\n",
    "secret: 'abcdefgh password\nAuthorization\nREALTOKEN123456789\n",
    "password=\"abcdefgh token\nAuthorization\nREALTOKEN123456789\n",
    "password = 'ab cd password=\r\nAuthorization:\n\"REALSECRET1234567x\"\n",
    "log: api_key = \"ab cd token:\r\nAuthorization\n\"REALSECRET7654321x\"\n",
    String.raw`{DB_PASSWORD:\"ab cd token:` + "\r\nAuthorization\r\nREALSECRET784346812x\n",
    String.raw`apikey=\"Authorization` + "\nBearer\nhunter2\n",
    "api_key: 'my value Authorization\nBearer\nhunter2\n",
  ])("the line redactor holds the label a quoted value ends in: %j", (text) => {
    for (const chunk of [1 << 20, 5]) {
      let out = "";
      const redactor = createBoundedLineRedactor({ write: (redacted) => { out += redacted; } });
      for (let at = 0; at < text.length; at += chunk) redactor.write(text.slice(at, at + chunk));
      redactor.end();
      expect(out).not.toMatch(/REALTOKEN|REALSECRET|hunter2/);
      expect(out.split("\n").length).toBe(text.split("\n").length);
    }
  });

  // 461-S2-1's rule: a cut is made on main's redaction. Hiding a long quoted value shortens the text, so a cut made after
  // it kept text the same cut on main's redaction left out (MEASURED: 3,831 of 20,000 cuts, x-2495/cut-fuzz.mts).
  it("cuts a native diagnostic where main's redaction is cut, then hides the quoted value", () => {
    const value = Array.from({ length: 150 }, (_, i) => `w${i}x`).join(" ");
    const text = `password="ab ${value}" ${"y ".repeat(1_750)}SHORT77z tail`;
    const shown = safeNativeDiagnostic(text);
    expect(shown).not.toContain("SHORT77z");
    expect(shown).not.toMatch(/w\d+x/);
    expect(shown.startsWith('password="[REDACTED]"')).toBe(true);
  });

  // redactSecretsTail starts its window after a space that no credential value runs across; a quoted value does, so a
  // window that started inside one printed the words after that point.
  it("redactSecretsTail starts no window inside a quoted value", () => {
    const words = Array.from({ length: 40 }, (_, i) => `Qw${i}z`).join(" ");
    const text = `${"lorem ipsum ".repeat(10)}\npassword="ab ${words}"\n${"x".repeat(1_048_576 - 200)}\nkept\n`;
    // The window's first possible start lies inside the quoted value.
    const from = text.length - 1_048_576;
    expect(text.indexOf('password="')).toBeLessThan(from);
    expect(text.indexOf('"\n', text.indexOf('password="') + 10)).toBeGreaterThan(from);
    const out = redactSecretsTail(text, 50);
    expect(out).not.toMatch(/Qw\d+z/);
    expect(out.endsWith("kept\n")).toBe(true);
  });
});

// GitLab #2744: a credential after `=>`, behind a bracket key, under a camelCase name, after a compound assignment operator, or as
// a call argument. A differential table of distinct bodies: "hide" bodies print an obviously fake value that must not survive,
// "readable" bodies are code or prose main leaves as it is and head must too. Each accepted over-redaction is marked with its reason.
describe("redactSecrets: assignment-like and argument positions (GitLab #2744)", () => {
  const V = "FAKEplaceholder123";
  const rows: [string, "hide" | "readable"][] = [
    // the issue's shapes
    [`'password' => '${V}'`, "hide"], [`:api_key => "${V}"`, "hide"], [`config['password'] = '${V}'`, "hide"], [`headers["X-Api-Key"] = "${V}"`, "hide"],
    [`$cfg{'token'} => '${V}'`, "hide"], [`signingKey = '${V}'`, "hide"], [`accessKey: '${V}'`, "hide"], [`encryptionKey = ${V}`, "hide"], [`masterKey = "${V}"`, "hide"],
    [`passphrase = '${V}'`, "hide"], [`pass = '${V}'`, "hide"], [`PASSWORD ?= ${V}`, "hide"], [`password += '${V}'`, "hide"], [`client_secret := ${V}`, "hide"],
    [`password＝'${V}'`, "hide"], [`setPassword("${V}")`, "hide"], [`.withApiKey('${V}')`, "hide"], [`sshpass -p ${V} ssh host`, "hide"], [`mysql -p${V} db`, "hide"],
    [`curl --password ${V} https://example.test`, "hide"],
    // operator families, blanks and escaped quotes
    [`passphrase ??= "${V}"`, "hide"], [`apiToken ||= '${V}'`, "hide"], [`ENV['PASSPHRASE'] ||= '${V}'`, "hide"], [`signingKey &&= "${V}"`, "hide"], [`masterKey |= "${V}"`, "hide"],
    [`options[:password] ||= '${V}'`, "hide"], [`@password ||= '${V}'`, "hide"], [`this.password ||= '${V}'`, "hide"], [`config.password ??= "${V}"`, "hide"],
    [`$password .= '${V}'`, "hide"], [`password &&= '${V}'`, "hide"], [`password |= '${V}'`, "hide"], [`password -= '${V}'`, "hide"], [`password <- "${V}"`, "hide"],
    [`password\u00a0=>\u00a0'${V}'`, "hide"], [`password =>\u00a0'${V}'`, "hide"], [`password\u3000＝\u3000${V}`, "hide"],
    [`{\\"password\\" => \\"${V}\\"}`, "hide"], [`'password' => '${V} and the rest of the line`, "hide"],
    // call arguments, prefixed literals, fallbacks and joined literals
    [`config.set("passphrase", "${V}")`, "hide"], [`headers.put("X-Api-Key", "${V}")`, "hide"], [`map.put("signingKey", "${V}")`, "hide"],
    [`authKey = b"${V}"`, "hide"], [`accessKey = r'${V}'`, "hide"], [`const encryptionKey = process.env.ENC ?? "${V}"`, "hide"], [`signingKey: "abc" + "${V}"`, "hide"],
    // accepted over-redaction: a lambda that returns a literal reads as an assignment of it, and a quoted value after a field
    // named `pass` is a literal (nodemailer's `pass: '...'` is one)
    [`secret => "${V}"`, "hide"], ['{ pass: "semantic", other: 1 }', "hide"],
    // names: any case, with or without separators inside a word
    [`passPhrase = '${V}'`, "hide"], [`pass_phrase => '${V}'`, "hide"], [`keyPassPhrase => '${V}'`, "hide"], [`passWord ||= '${V}'`, "hide"], [`PASS-PHRASE ?= ${V}`, "hide"],
    [`API-KEY := '${V}'`, "hide"], [`SIGNINGKEY = "${V}"`, "hide"],
    // quoted and template-literal values are literals
    [`auth: { user: 'svc', pass: '${V}' }`, "hide"], ["const cfg = { passphrase: `" + V + "` }", "hide"], ["client.setApiKey(`" + V + "`)", "hide"], [`openssl enc -pass pass:${V}`, "hide"],
    // main leaves these readable, and so does head
    ["secrets.forEach(secret => rotate(secret))", "readable"], ["users.filter(password => password.length > 12)", "readable"],
    ["const pass = findFreshPass(ctx, runner.module)", "readable"], ["const licenseKey = getLicenseFromDisk();", "readable"],
    ["privateKey: fs.readFileSync(keyPath),", "readable"], ["passphrase: Uint8Array;", "readable"], ["def check(passphrase: Optional[bytes] = None)", "readable"],
    ["t.pass('reached the callback')", "readable"], ['lexer.token("identifier")', "readable"], ["The CLI accepts --password on the command line", "readable"],
    ["Use --api-key or --secret in CI", "readable"], ["Tests pass: 1234/5678 ok", "readable"], ["docker run --name db mysql:8 -p3306:3306", "readable"],
    ["the password field is rotated", "readable"], ["pass the token to the function", "readable"], ["bypass = true", "readable"], ["cacheKey = lookupTable", "readable"],
    ["masterKey: CryptoKey", "readable"], ["sortKey = ascending", "readable"], ["pass: true", "readable"], ["mkdir -p build and mysql -p mydatabase", "readable"],
    ["getPassword(name) returns the stored hash", "readable"], ["compass = 'northwestern'", "readable"], ["if (password == other) return", "readable"],
    ["if (signingKey !== expected)", "readable"], ["total >= limit", "readable"],
    // code on the right: keywords, variables, a lambda's body, a continued expression, a template of placeholders only
    ["const passphrase = await loadPassphrase(vault);", "readable"], ['let passphrase = try keychain.get("backup")', "readable"], ["secrets.map(secret => secret)", "readable"],
    ["items.some(secret => !secret.rotated)", "readable"], ["passphrase = passphrase or default_passphrase", "readable"], ["$pass .= $suffix;", "readable"],
    ["const accessKey = `${prefix}-${id}`;", "readable"], ["see (`passphrase:`, a short `password:`) in the notes", "readable"],
  ];

  it.each(rows)("%s", (body, outcome) => {
    const out = redactSecrets(body);
    if (outcome === "hide") {
      expect(out).not.toContain(V);
      expect(out).toContain("[REDACTED]");
    } else {
      expect(out).toBe(redactSecretsWithoutQuotedValues(body));
    }
  });

  // Shapes in one text, in both orders: a verdict kept across them would clear a later one.
  it.each([false, true])("hides every shape of one text that holds them all (reversed: %s)", (reversed) => {
    const lines = rows.filter(([, outcome]) => outcome === "hide").map(([body]) => body);
    const out = redactSecrets((reversed ? [...lines].reverse() : lines).join("\n"));
    expect(out).not.toContain(V);
    expect(out.split("[REDACTED]").length - 1).toBeGreaterThanOrEqual(lines.length);
  });

  // The property: a character main hides is never readable at head. Main's own output is redactSecretsWithoutQuotedValues; every
  // visible piece of head's output must sit inside a visible piece of main's, in order.
  const shownInside = (text: string): boolean => {
    const mine = redactSecrets(text).split("[REDACTED]");
    const main = redactSecretsWithoutQuotedValues(text).split("[REDACTED]");
    let at = 0;
    let offset = 0;
    for (const piece of mine) {
      let found = main[at]!.indexOf(piece, offset);
      while (found < 0 && at < main.length - 1) {
        at++;
        offset = 0;
        found = main[at]!.indexOf(piece, offset);
      }
      if (found < 0) return false;
      offset = found + piece.length;
    }
    return true;
  };
  it("shows nothing that main hides, over every body above alone and joined, and over the neighbours of each credential word", () => {
    const words = ["password", "token", "api_key", "secret", "Bearer", "passwd", "pwd", "passphrase", "signingKey"];
    const seps = [" = ", ": ", "=", "=>", " := ", "='", ': "'];
    const values = ["Zq9PlainPass2500", "ab cd efgh", "short", "https://u:p@host/", "x"];
    const generated = words.flatMap((w) => seps.flatMap((s) => values.map((v) => `see ${w}${s}${v} and go on`)));
    for (const body of [...rows.map(([text]) => text), rows.map(([text]) => text).join("\n"), ...generated]) expect(shownInside(body), body).toBe(true);
  });

  // A limit never turns a hide into a print: each length the pass could once stop at (a name, a dotted key path, a gap, an operator
  // run, a bare value, a quoted value, a call name, a command's context, a chain of literals), at the bound before, at it, after it
  // and far beyond, hides the value, and nothing main hides is shown.
  const SIZES_AROUND = (bound: number): number[] => [bound - 1, bound, bound + 1, bound * 40];
  const longRows: [string, string][] = [
    ...[126, 127, 128, 129, 5_000].flatMap((n): [string, string][] => [[`a name of ${n} characters`, `${"q".repeat(n)}_passphrase = '${V}'`], [`a dotted key path past ${n} characters`, `${"ab.".repeat(Math.ceil(n / 3))}passphrase = '${V}'`]]),
    ...SIZES_AROUND(16).flatMap((n): [string, string][] => [[`${n} blanks before the operator`, `passphrase${" ".repeat(n)}= '${V}'`], [`${n} blanks after an arrow`, `'passphrase' =>${" ".repeat(n)}'${V}'`], [`${n} tabs around the operator`, `signingKey${"\t".repeat(n)}=${"\t".repeat(n)}"${V}"`]]),
    ...SIZES_AROUND(3).map((n): [string, string] => [`an operator run of ${n} characters`, `passphrase ${"?".repeat(n)}= '${V}'`]),
    ...SIZES_AROUND(4_096).map((n): [string, string] => [`a bare value of ${n} characters before the credential`, `signingKey = ${"A1".repeat(n / 2)}${V}`]),
    ...SIZES_AROUND(2_048).flatMap((n): [string, string][] => [[`an unterminated quote ${n} characters long`, `passphrase = '${"z".repeat(n)}${V}`], [`a quoted value ${n} characters long`, `passphrase = '${"z".repeat(n)}${V}' tail`]]),
    ...SIZES_AROUND(64).map((n): [string, string] => [`a call name of ${n} characters`, `with_${"a".repeat(n)}_api_key('${V}')`]),
    ...SIZES_AROUND(200).map((n): [string, string] => [`mysqldump ${n} characters before -p`, `mysqldump ${"x ".repeat(n / 2)}-p${V}`]),
    ...SIZES_AROUND(4).flatMap((n): [string, string][] => [[`sshpass -p and ${n} blanks`, `sshpass -p${" ".repeat(n)}${V} ssh host`], [`a keyed call and ${n} blanks`, `config.set("passphrase",${" ".repeat(n)}"${V}")`]]),
    ...[3, 4, 5, 6, 50].map((n): [string, string] => [`a chain of ${n} literals`, `signingKey: ${Array.from({ length: n }, () => '"a"').join(" + ")} + "${V}"`]),
  ];
  // A `-p` flag belongs to the command named after the line's last separator, however far back: a compiler's `-pthread` and
  // `-pedantic` stay readable on a short or a long line, and mysql's `-p<value>` is hidden on both.
  const PADDING = "src/module.cpp ".repeat(40);
  it.each([
    ["a short gcc line", "gcc -O2 main.c -pthread -o app", "readable"],
    ["a long g++ line", `g++ -O2 ${PADDING}-pthread -o app`, "readable"],
    ["a long clang line, -pedantic", `clang ${PADDING}-pedantic`, "readable"],
    ["a short mysqldump line", `mysqldump -u root -p${V} db`, "hide"],
    ["a long mysqldump line", `mysqldump -u root ${PADDING}-p${V}`, "hide"],
    ["a long mysql line after a pipe", `cat dump.sql | mysql ${PADDING}-p${V}`, "hide"],
    ["a long gcc line after a mysql one", `mysql -h db; gcc ${PADDING}-pthread`, "readable"],
  ])("reads the command of a short flag from the whole line: %s", (_name, body, outcome) => {
    const out = redactSecrets(body);
    if (outcome === "hide") expect(out).not.toContain(V);
    else expect(out).toBe(redactSecretsWithoutQuotedValues(body));
  });
  it.each(longRows)("hides the value past a limit: %s", (_name, body) => {
    expect(redactSecrets(body)).not.toContain(V);
    expect(shownInside(body), body).toBe(true);
  });

  // Work, not wall time (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"): a stand-in for RegExp.prototype.exec and
  // the string searches charges each call the characters it scanned; the work per input character may grow at most 1.5 times from
  // one size to the next (four times as long). A rule that scans the rest of the text again from each start grows it four times.
  const scannedBy = (run: () => void): number => {
    const exec = RegExp.prototype.exec;
    const indexOf = String.prototype.indexOf;
    const lastIndexOf = String.prototype.lastIndexOf;
    let scanned = 0;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = exec.call(this, text);
      scanned += 1 + (match ? match.index + match[0].length - from : this.sticky ? 0 : text.length - from);
      return match;
    };
    String.prototype.indexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, position ?? 0);
      const at = indexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? at + search.length - from : this.length - from);
      return at;
    };
    String.prototype.lastIndexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, Math.min(position ?? this.length, this.length));
      const at = lastIndexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? from - at : from);
      return at;
    };
    try {
      run();
    } finally {
      RegExp.prototype.exec = exec;
      String.prototype.indexOf = indexOf;
      String.prototype.lastIndexOf = lastIndexOf;
    }
    return scanned;
  };
  const SIZES = [5_000, 20_000, 80_000] as const;
  const growth = (make: (n: number) => string, run: (text: string) => void): number => {
    const perCharacter = SIZES.map((n) => scannedBy(() => run(make(n))) / n);
    return Math.max(...perCharacter.slice(1).map((w, i) => w / perCharacter[i]!));
  };
  it.each([
    ["a dotted run and a trailing operator", (n: number) => ".a".repeat(n / 2) + "="],
    ["a dashed run and a trailing operator", (n: number) => "-a".repeat(n / 2) + "="],
    ["a dotted run and an arrow", (n: number) => "a.".repeat(n / 2) + "a =>"],
    ["a repeated sshpass word", (n: number) => "sshpass ".repeat(n / 8) + "="],
    ["a repeated mysql word and a short flag", (n: number) => "mysql ".repeat(n / 6) + "-pabc"],
    ["a repeated short flag", (n: number) => "x -p ".repeat(n / 5)],
    ["unterminated quotes after assignments", (n: number) => "a='x ".repeat(n / 5)],
    ["unterminated quotes after calls", (n: number) => "f('x ".repeat(n / 5)],
    ["unterminated quotes after credential names", (n: number) => "password = '".repeat(n / 11)],
    ["a long name and an operator", (n: number) => "a".repeat(n) + "= b"],
    ["many credential assignments", (n: number) => "signingKey = 'v'\n".repeat(n / 17)],
  ])("does work in proportion to the text: %s", (_name, make) => {
    expect(growth(make, (text) => void redactSecrets(text))).toBeLessThan(1.5);
  });
  // The counter above does not see the steps inside one regular-expression execution, so each expression is held to a rule
  // instead: a repeat is either bounded (`{m,n}`, which then fails closed where it is used, see the rows above) or the expression
  // starts only where a run of name characters starts (a lookbehind that excludes `.` and `-`, or `\w` for a bare word), at a
  // literal `(`, or at a sticky index, so each run is scanned once. The key scan of the first version (`[\w.-]*` from every start
  // after a `.` or `-`) was 16 s on a 100 kB line, and no count shows it.
  it("anchors every unbounded repeat in the assignment-shape expressions", () => {
    const source = readFileSync(new URL("./secret-redact.ts", import.meta.url), "utf8");
    const names = ["ASSIGN_HEAD", "CALL_HEAD", "KEYED_CALL_HEAD", "LONG_FLAG_HEAD", "SHORT_FLAG_HEAD", "BARE_VALUE", "CONNECTOR"];
    const lines = names.map((name) => source.split("\n").find((line) => line.startsWith(`const ${name} = `)));
    expect(lines.map((line) => line !== undefined)).toEqual(names.map(() => true));
    for (const [i, line] of lines.entries()) {
      // Escaped characters and character classes hold no quantifier; what is left may carry `{m,n}`, `?` and groups only.
      const bare = line!.replace(/\\./g, "").replace(/\[(?:\\.|[^\]\\])*\]/g, "[]");
      const unbounded = /[*+]/.test(bare.replace(/\{\d+,\d+\}/g, ""));
      const anchored = /\(\?<!\[\\w\.-\]\)|\(\?<!\[\\w-\]\)|\(\?<!\\w\)|= \/\\\(|\/y;$/.test(line!);
      expect(!unbounded || anchored, names[i]).toBe(true);
    }
  });
  it("counts a rule that scans the rest of the text from each start as growing (the instrument's own failing direction)", () => {
    const rescanning = (text: string): void => {
      for (let i = 0; i < text.length; i += 50) text.indexOf("#", i);
    };
    expect(growth((n) => "a".repeat(n), rescanning)).toBeGreaterThan(3);
  });
});
