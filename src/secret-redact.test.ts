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
  ])("removes the spilled password as typed and as Chrome serializes it: %s", (_name, base, href) => {
    const secrets = spilledBaseSecrets(base);
    for (const text of [base, href, `lighthouse: auditing ${href}slow`]) expect(redactConfiguredSecrets(text, secrets)).not.toMatch(/TOK.?(%20)?SPILLED/);
    expect(credentialSecretsFromUrl(base).some((s) => s.includes("SPILLED"))).toBe(false);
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
