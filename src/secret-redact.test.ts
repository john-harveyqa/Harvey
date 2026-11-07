import { describe, expect, it } from "vitest";
import { credentialSecretsFromUrl, redactConfiguredSecrets, redactJsonStrings, spilledBaseSecrets } from "./secret-redact.js";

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

  it("finds nothing in a credential-free base, ported or not", () => {
    for (const base of ["http://localhost:3000", "https://app.example", "http://localhost:3000/@scope/pkg"]) expect(spilledBaseSecrets(base)).toEqual([]);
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
