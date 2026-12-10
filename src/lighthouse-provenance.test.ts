import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";
import { buildLhrProvenance, lhrFileName, readTargetIdentity, redactUrl, redactUrlsInText } from "./lighthouse-provenance.js";
import { credentialSecretsFromUrl, redactConfiguredSecrets, spilledBaseSecrets } from "./secret-redact.js";

const SHA = "bb2558441a6673ab76c89914c25018bffa27a2ba";

describe("lighthouse provenance (#274)", () => {
  let root: string;
  beforeEach(() => (root = mkdtempSync(join(tmpdir(), "harvey-lhprov-"))));
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function fakeRepo(opts: { packed?: boolean; url?: string } = {}): string {
    mkdirSync(join(root, ".git", "refs", "heads"), { recursive: true });
    writeFileSync(join(root, ".git", "HEAD"), "ref: refs/heads/main\n");
    if (opts.packed) writeFileSync(join(root, ".git", "packed-refs"), `# pack-refs\n${SHA} refs/heads/main\n`);
    else writeFileSync(join(root, ".git", "refs", "heads", "main"), `${SHA}\n`);
    writeFileSync(join(root, ".git", "config"), `[core]\n\tbare = false\n[remote "origin"]\n\turl = ${opts.url ?? "https://oauth2:SECRET@github.com/vercel/next-learn.git"}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n`);
    const app = join(root, "basics", "basics-final");
    mkdirSync(join(app, "node_modules", "next"), { recursive: true });
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "basics-final-app", dependencies: { next: "latest" } }));
    writeFileSync(join(app, "node_modules", "next", "package.json"), JSON.stringify({ version: "16.2.10" }));
    return app;
  }

  it("ties a subdirectory target to its repo remote, commit, package and installed next version", () => {
    const id = readTargetIdentity(fakeRepo());
    expect(id.gitCommit).toBe(SHA);
    expect(id.subdir).toBe(join("basics", "basics-final"));
    expect(id.packageName).toBe("basics-final-app");
    expect(id.dependencyVersions).toEqual({ next: "16.2.10" }); // resolved, not the `latest` range
  });

  it("strips credentials from the remote URL so the file is safe to share", () => {
    const id = readTargetIdentity(fakeRepo());
    expect(id.gitRemote).toBe("https://github.com/vercel/next-learn.git");
    expect(JSON.stringify(id)).not.toContain("SECRET");
  });

  // Every shape the verifier showed leaking through the original `^(https?://)[^/@]+@` regex.
  it.each([
    ["uppercase scheme", "HTTPS://user:SECRET@github.com/o/r.git", "HTTPS://github.com/o/r.git"],
    ["ssh scheme with token", "ssh://git:SECRET@github.com/o/r.git", "ssh://github.com/o/r.git"],
    ["ssh scheme with port", "ssh://user:SECRET@host.example:22/o/r.git", "ssh://host.example:22/o/r.git"],
    ["git+https scheme", "git+https://user:SECRET@github.com/o/r.git", "git+https://github.com/o/r.git"],
    ["private_token query", "https://github.com/o/r.git?private_token=SECRET", "https://github.com/o/r.git"],
    ["access_token query and fragment", "https://github.com/o/r.git?access_token=SECRET#frag", "https://github.com/o/r.git"],
    ["password containing @", "https://user:p@SECRET@github.com/o/r.git", "https://github.com/o/r.git"],
    ["password containing /", "https://user:SECRET/SECRET@github.com/o/r.git", "https://github.com/o/r.git"],
    ["git-config quoted value", '"https://user:SECRET@github.com/o/r.git"', "https://github.com/o/r.git"],
    ["scp-style with password", "user:SECRET@github.com:o/r.git", "github.com:o/r.git"],
    ["scp-style bare user is not a secret", "git@github.com:o/r.git", "git@github.com:o/r.git"],
    ["quoted password containing #", '"https://user:SE#SECRET@github.com/o/r.git"', "https://github.com/o/r.git"],
    ["quoted password containing ?", '"https://user:SE?SECRET@github.com/o/r.git"', "https://github.com/o/r.git"],
    ["@ in the path is not userinfo", "https://github.com/o/r@v2.git", "https://github.com/o/r@v2.git"],
    ["IPv6 host keeps its identity", "ssh://git:SECRET@[::1]:22/o/r.git", "ssh://[::1]:22/o/r.git"],
    ["inline comment", "https://u:SECRET@github.com/o/r.git ; mirror SECRET", "https://github.com/o/r.git"],
  ])("never writes a secret into gitRemote: %s", (_name, url, expected) => {
    const id = readTargetIdentity(fakeRepo({ url }));
    expect(JSON.stringify(id)).not.toContain("SECRET");
    expect(id.gitRemote).toBe(expected);
  });

  it("says why remote and commit are absent when .git is a file (worktree or submodule)", () => {
    mkdirSync(join(root, "app"), { recursive: true });
    writeFileSync(join(root, ".git"), "gitdir: /elsewhere/.git/worktrees/x\n");
    const id = readTargetIdentity(join(root, "app"));
    expect(id.gitCommit).toBeUndefined();
    expect(id.gitNote).toMatch(/\.git is a file/);
  });

  it("resolves a commit that only exists in packed-refs", () => {
    expect(readTargetIdentity(fakeRepo({ packed: true })).gitCommit).toBe(SHA);
  });

  it("reports no commit rather than inventing one outside a git checkout", () => {
    const id = readTargetIdentity(root);
    expect(id.gitCommit).toBeUndefined();
    expect(id.gitRemote).toBeUndefined();
    expect(id.gitNote).toMatch(/no \.git found/);
  });

  // A --url base is as shareable as the manifest, so it gets the same treatment as the git remote.
  it.each([
    ["userinfo", "http://u:TOKSECRET@localhost:1", "http://localhost:1"],
    ["query bypass token", "https://app.vercel.app/?x-vercel-protection-bypass=TOKSECRET", "https://app.vercel.app/"],
    ["userinfo, query and fragment", "http://u:TOKSECRET@localhost:3000/p?access_token=TOKSECRET#TOKSECRET", "http://localhost:3000/p"],
  ])("never writes a credentialed --url into baseUrl, failure or flags: %s", (_name, url, expected) => {
    const p = buildLhrProvenance({ baseUrl: url, lhrs: [], recordedAt: "2026-10-21T00:00:00.000Z", failure: `Lighthouse could not measure ${url}/x: NO_FCP` });
    expect(JSON.stringify(p)).not.toContain("SECRET");
    expect(p.baseUrl).toBe(expected);
    expect(p.failure).toMatch(/could not measure/);
  });

  it("keeps a plain localhost base as it is", () => {
    const p = buildLhrProvenance({ baseUrl: "http://localhost:3000", lhrs: [], recordedAt: "2026-10-21T00:00:00.000Z" });
    expect(p.baseUrl).toBe("http://localhost:3000");
  });

  // GitLab #1571: every form the !51 re-verifier found leaking, through BOTH text layers. The host
  // expected is the one the WHATWG URL parser resolves (what Chrome navigates to); a form WHATWG
  // rejects has no resolved host and is cut conservatively.
  it.each([
    ["password with )", "http://u:p)SECRET@h/x", "http://h/x"],
    ["password with a space", "http://u:pa SECRET@h/x", "http://h/x"],
    ["password with '", "http://u:pa'SECRET@h/x", "http://h/x"],
    ['password with "', 'http://u:pa"SECRET@h/x', "http://h/x"],
    ["password with ; after a space", "http://u:pa ;SECRET@host/x", "http://host/x"],
    ["password with # (WHATWG rejects it)", "http://u:pa#SECRET@h/x", "http://h/x"],
    ["password with ; and #", "http://u:p;a#SECRET@host/x", "http://host/x"],
    ["backslash: WHATWG resolves h, not evil", "http://u:SECRET@h\\@evil/x", "http://h/@evil/x"],
    // WHATWG reads these as host `u` with an EMPTY port and the would-be password as path: the host
    // stays `u`, and the path up to its last @ is redacted.
    ["password starting with /", "http://u:/SECRETPW@host.example/x", "http://u/[REDACTED]@host.example/x"],
    ["password starting with \\", "http://u:\\SECRETPW@host.example/x", "http://u/[REDACTED]@host.example/x"],
    ["password starting with / and a port", "http://canaryuser:/SECRETPW@host.example:8080/x?q=1", "http://canaryuser/[REDACTED]@host.example:8080/x"],
    ["non-special scheme, password starting with /", "foo://u:/SECRETPW@h/x", "foo://u/[REDACTED]@h/x"],
    ["password with @ then \\: WHATWG resolves *", "http://u:@*\\SECRETPW@host.example/x", "http://*/[REDACTED]@host.example/x"],
    ["password after an empty port, in the query", "http://u:?@\\]SECRETPW@host.example/x", "http://u/"],
    ["empty host after the password (WHATWG rejects it)", "http://u:a@/SECRETPW@host.example/x", "http://host.example/x"],
    // The password holds # or ?: the last @ is found before the query and fragment are dropped.
    ["empty port, password holding #", "http://u:/SECRET#@h", "http://u/[REDACTED]"],
    ["empty port, password holding ?", "http://u:/SECRET?@h", "http://u/[REDACTED]"],
    ["empty port, password holding @ and ?", "http://u:/@SECRET?@h", "http://u/[REDACTED]"],
    // No password: an empty port before a path that starts with @ keeps the host and the path whole.
    ["empty port, scoped-package path", "http://localhost:/@scope/pkg", "http://localhost/@scope/pkg"],
    ["empty port, crafted @ path: WHATWG resolves h, not evil", "http://h:/@evil.example/", "http://h/@evil.example/"],
  ])("redactUrl and redactUrlsInText remove the password and keep the WHATWG host: %s", (_name, url, expected) => {
    expect(redactUrl(url)).toBe(expected);
    // The host kept is the host WHATWG (and Chrome) resolves, wherever WHATWG accepts the URL.
    if (URL.canParse(url)) expect(new URL(redactUrl(url)).host).toBe(new URL(url).host);
    const text = `Lighthouse could not measure ${url}: NO_FCP (see ${url})`;
    const redacted = redactUrlsInText(text);
    expect(redacted).not.toContain("SECRET");
    expect(redacted).toBe(`Lighthouse could not measure ${expected}: NO_FCP (see ${expected})`);
  });

  // WHATWG deletes every tab, LF and CR before parsing, and skips any run of / and \ after a special
  // scheme, so these are the empty-port shapes: host `u`, the would-be password redacted. In free
  // text (GitLab #1630) an empty or non-numeric port carries the URL through its last @, across a
  // space, quote or line break; a scheme with no // starts a URL too (GitLab #1643).
  it.each([
    ["tab after the colon", "http://u:\t/SECRETPW#@h.example", "http://u/[REDACTED]"],
    ["CR after the colon, then \\", "http://u:\r\\SECRETPW?@h.example", "http://u/[REDACTED]"],
    ["LF after the colon, host after the last @", "http://u:\n/SECRETPW@h.example/x", "http://u/[REDACTED]@h.example/x"],
    ["tab inside the scheme, leading control", "\u0001ht\ttp://u:/SECRETPW@h.example/x", "http://u/[REDACTED]@h.example/x"],
    ["password starting with / holding a space", "http://u:/pa SECRETPW@h.example/x", "http://u/[REDACTED]@h.example/x"],
    ["password starting with / holding '", "http://u:/pa'SECRETPW@h.example/x", "http://u/[REDACTED]@h.example/x"],
    ['password starting with / holding "', 'http://u:/pa"SECRETPW@h.example/x', "http://u/[REDACTED]@h.example/x"],
    ["password starting with \\ holding a space and #", "http://u:\\pa SECRET#PW@h.example/x", "http://u/[REDACTED]"],
    ["password starting with / holding a quote and ?", "http://u:/pa'SECRET?PW@h.example/x", "http://u/[REDACTED]"],
    ["no slash after the scheme", "http:u:/SECRETPW#@h.example", "http://u/[REDACTED]"],
    ["one slash after the scheme", "http:/u:/SECRETPW#@h.example", "http://u/[REDACTED]"],
    ["backslashes after the scheme", "http:\\\\u:/SECRETPW#@h.example", "http://u/[REDACTED]"],
    ["no slash, userinfo WHATWG reads", "https:u:SECRETPW@h.example/x", "https://h.example/x"],
    // A \ ends only a special scheme's authority: here it is password, and the URL runs to the @.
    ["non-special scheme, password holding \\ and <", "foo://u:1\\SECRETPW<@h.example/x", "foo://h.example/x"],
  ])("redactUrl and redactUrlsInText read the URL as WHATWG normalizes it: %s", (_name, url, expected) => {
    expect(redactUrl(url)).toBe(expected);
    expect(new URL(redactUrl(url)).host).toBe(new URL(url).host);
    const redacted = redactUrlsInText(`Lighthouse could not measure ${url}: NO_FCP (see ${url})`);
    expect(redacted).not.toContain("SECRET");
    expect(redacted.split(expected)).toHaveLength(3);
  });

  // GitLab #1643: an opaque path holding a URL (WHATWG accepts `blob:` + any URL) is that URL, and
  // a bare value reads its userinfo to the last @ before it drops a query or fragment.
  it.each([
    ["blob: URL, password holding #", "blob:http://u:pa#SECRETPW@h.example", "blob:http://h.example"],
    ["bare value, password holding #", "u:pa#SECRETPW@h.example", "h.example"],
  ])("redactUrl leaves no password prefix: %s", (_name, url, expected) => {
    expect(redactUrl(url)).toBe(expected);
    expect(redactUrl(url, "/slow")).not.toMatch(/pa|SECRET/);
  });

  // Credential-free routes on a ported base are the client's evidence of which route failed: kept
  // whole (only the query and fragment go), both as base + route and quoted in free text.
  it.each([
    ["@ in a path segment", "http://localhost:3000", "/users/@alice", "http://localhost:3000/users/@alice"],
    ["@ in the query", "http://localhost:3000", "/x?mail=a@b.c", "http://localhost:3000/x"],
    ["scoped-package path", "http://localhost:3000", "/@scope/pkg", "http://localhost:3000/@scope/pkg"],
  ])("a credential-free route on a ported base is kept: %s", (_name, base, route, expected) => {
    expect(redactUrl(base, route)).toBe(expected);
    expect(redactUrl(`${base}${route}`)).toBe(expected);
    expect(redactUrlsInText(`Lighthouse could not measure ${base}${route}: NO_FCP`)).toBe(`Lighthouse could not measure ${expected}: NO_FCP`);
  });

  // Only a --url base can carry userinfo, so only there does a port also mark a spilled password.
  it.each([
    ["numeric port then the password as path", "http://u:12/SECRET@h.example", "/slow", "http://u:12/[REDACTED]@h.example/slow"],
    ["empty username (WHATWG rejects it)", "http://:SECRET/@h.example", "/slow", "http://h.example/slow"],
  ])("a --url base: %s", (_name, base, route, expected) => {
    expect(redactUrl(base, route)).toBe(expected);
    expect(redactUrl(base, "")).not.toContain("SECRET");
  });

  // GitLab #1652, operator ruling 2026-10-31 (option 1, keep it fail-safe): the text alone does not tell a password
  // typed unencoded after a numeric port apart from a credential-free base whose path holds an @, so as a --url BASE both are read
  // as a spilled password, and both reach every output redacted. Quoted in free text, and given as a route instead,
  // the credential-free one is kept whole.
  it.each([
    ["password after a numeric port", "http://u:12/SECRET@h.example", "http://u:12/[REDACTED]@h.example/slow"],
    ["credential-free base with an @ in its path", "http://localhost:3000/users/@alice", "http://localhost:3000/[REDACTED]@alice/slow"],
  ])("a --url base whose text reads both ways is redacted: %s", (_name, base, expected) => {
    expect(redactUrl(base, "/slow")).toBe(expected);
    expect(spilledBaseSecrets(base).length).toBeGreaterThan(0);
  });

  it("the credential-free @ path is kept whole as a route and in free text", () => {
    expect(redactUrl("http://localhost:3000", "/users/@alice")).toBe("http://localhost:3000/users/@alice");
    expect(redactUrlsInText("could not measure http://localhost:3000/users/@alice: NO_FCP")).toBe("could not measure http://localhost:3000/users/@alice: NO_FCP");
    expect(spilledBaseSecrets("http://localhost:3000")).toEqual([]);
  });

  // GitLab #1571: four rounds of hand-added rows each missed a shape, so the properties are checked
  // over a seeded, generated population. For every credentialed URL:
  //   (a) the planted token never reaches the output of redactUrl as a --url base (with a route
  //       appended), of redactUrl on its own (free text and git remotes), nor of redactUrlsInText
  //       over a sentence quoting the URL;
  //   (b) wherever WHATWG parses the input, every output's host is WHATWG's host.
  // And for every credential-free base with a port and an @-bearing route:
  //   (c) the output is WHATWG's href of base + route, with only the query and fragment dropped:
  //       nothing credential-free is redacted.
  // The population covers what WHATWG preprocesses away (leading C0 controls and spaces, a tab, LF
  // or CR anywhere, including inside the scheme), other C0 controls, %-escapes, non-ASCII,
  // | ^ ` { } < >, digit ports (`http://u:12/S@h`), an empty username (`http://:S/@h`), mixed-case
  // schemes, passwords holding whitespace, quotes, < > and ) in free text (GitLab #1630), and a
  // special scheme followed by no slash, one, or backslashes (`http:u:/S#@h`, GitLab #1643).
  // Excluded, with reasons:
  //   - (a) for redactUrl on its own and for redactUrlsInText, a password read as a numeric port plus
  //     a path (`http://u:12/S@h`, from the shape, not only the "12/" lead): there, without the base,
  //     nothing tells it apart from `http://localhost:3000/users/@alice`, which (c) keeps whole. As
  //     a base it is checked, and free text quoting it is checked through the value layer
  //     (GitLab #1642, criterion 1 as the operator reworded it on 2026-10-31).
  //   - (a) in free text for the one shape GitLab #1778 records: a password whose first line is
  //     only digits and which then holds LF or CR (`foo://canaryuser:1\n ZQXTOKEN@host.example/x`).
  //     The first line reads as a complete `host:port` URL, and a URL followed by a line break and
  //     an address on the next line has the same shape, so the tokenizer stays on its line. Every
  //     lighthouse-scan output also passes the value layer, so for that shape that layer alone
  //     (what lighthouse-scan derives from a --url) is asserted instead. Every OTHER password
  //     holding LF or CR is asserted through both layers. The dedicated block after the main loop
  //     draws that shape from a stream of its own, and pins its count and that it really leaks.
  //   - (a) where WHATWG itself resolves text from the typed password as the HOST
  //     (`http://u:a@TOKEN/=@h` navigates to host `token`): (a) and (b) contradict there, and (b)
  //     is kept, so the provenance names the host Chrome contacted. Open decision: GitLab #1637.
  //     (b) is still asserted for these inputs, and their count is pinned below.
  // The token is matched case-insensitively: WHATWG lowercases a special scheme's host.
  it("property: no generated password survives either text layer, and the WHATWG host is kept", () => {
    let seed = 0x1571;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)]!;
    const TOKEN = "ZQXTOKEN";
    const alphabet = [
      "a", "b", "1", "7", "/", "\\", "@", "#", "?", ":", ";", "'", '"', " ", ")", ".", "~", "&", "=", "[", "]",
      "\t", "\n", "\r", "\u0001", "\u001f", "%", "%2F", "%40", "%23", "%5C", "é", "ü", "|", "^", "`", "{", "}", "<", ">",
    ];
    const piece = (): string => Array.from({ length: Math.floor(rand() * 4) }, () => pick(alphabet)).join("");
    const scheme = (): string => {
      const s = pick(["http", "HTTP", "Https", "ws", "wSs", "foo", "Foo-Bar", "git+ssh"]);
      if (rand() >= 0.1) return s;
      const at = 1 + Math.floor(rand() * (s.length - 1));
      return `${s.slice(0, at)}${pick(["\t", "\n", "\r"])}${s.slice(at)}`;
    };
    // GitLab #1643: a special scheme's separator, drawn from a stream of its own so the rest of the
    // population (and the pinned #1637 count) is unchanged. WHATWG reads every one of these as `//`.
    let sepSeed = 0x1643;
    const sepRand = (): number => {
      sepSeed = (sepSeed + 0x6d2b79f5) | 0;
      let t = Math.imul(sepSeed ^ (sepSeed >>> 15), 1 | sepSeed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const separators = ["://", "://", "://", ":", ":/", ":\\", ":\\\\", ":/\\", ":\t//"];
    const withSeparator = (s: string): string =>
      /^(?:https?|wss?)$/i.test(s.replace(/[\t\n\r]/g, "")) ? `${s}${separators[Math.floor(sepRand() * separators.length)]!}` : `${s}://`;
    const routes = ["", "/slow", "/users/@alice", "/@scope/pkg", "/x?mail=a@b.c"];
    let parsed = 0;
    let inText = 0;
    // GitLab #1778: a password whose first line (tabs deleted, as WHATWG does) is only digits and
    // which holds a later LF or CR.
    const digitPortThenBreak = (password: string): boolean => /[\n\r]/.test(password) && /^\d+$/.test(password.split(/[\n\r]/)[0]!.replace(/\t/g, ""));
    let lineBroken = 0;
    let brokenBothLayers = 0;
    let hostIsToken = 0;
    let numericPortCases = 0;
    let emptyUserNumericPort = 0;
    const CASES = 4000;
    // The main stream draws no digit-port + line break password (its first lines hold no bare run of digits
    // then a break), so every line-broken case in it goes through both layers.
    const LINE_BROKEN_DIGIT_PORT = 0;
    const BROKEN_BOTH_LAYERS = 940;
    const NUMERIC_PORT_CASES = 591;
    for (let i = 0; i < CASES; i++) {
      const lead = pick(["", "/", "\\", "12/", "\t/", "\r\\", "a@"]);
      const password = `${lead}${piece()}${TOKEN}${piece()}`;
      const user = pick(["u", "canaryuser", "a.b", "", "%75ser", "U"]);
      const host = pick(["host.example", "host.example:8080", "127.0.0.1", "[::1]:3000", "LocalHost", "xn--bcher-kva.example"]);
      const leading = pick(["", "", " ", "\u0001", "\t"]);
      const schemeText = scheme();
      const url = `${leading}${withSeparator(schemeText)}${user}:${password}@${host}${pick(["", "/x", "/x?q=1", "/a/b#f", "?t", "/@scope/pkg"])}`;
      const flat = password.replace(/[\t\n\r]/g, "");
      const portEnd = flat.search(/^(?:https?|wss?)$/i.test(schemeText.replace(/[\t\n\r]/g, "")) ? /[/?#\\]/ : /[/?#]/);
      const numericPort = portEnd > 0 && /^\d+$/.test(flat.slice(0, portEnd));
      const route = pick(routes);
      const asBase = redactUrl(url, route);
      const alone = redactUrl(url);
      const tokenIsHost = URL.canParse(url) && new URL(url).host.toUpperCase().includes(TOKEN);
      if (tokenIsHost) hostIsToken++;
      else {
        expect(asBase.toUpperCase(), JSON.stringify(url)).not.toContain(TOKEN);
        if (numericPort) {
          // GitLab #1642 (criterion reworded by the operator, 2026-10-31): free text quoting this shape is covered by the
          // value layer lighthouse-scan applies to every output; redactUrlsInText keeps `host:port/a/@b` verbatim.
          numericPortCases++;
          if (!user) emptyUserNumericPort++;
          const sentence = `Lighthouse could not measure ${url}: NO_FCP (see ${url})`;
          expect(redactConfiguredSecrets(sentence, [...credentialSecretsFromUrl(url), ...spilledBaseSecrets(url)]).toUpperCase(), JSON.stringify(url)).not.toContain(TOKEN);
        } else {
          expect(alone.toUpperCase(), JSON.stringify(url)).not.toContain(TOKEN);
          const sentence = `Lighthouse could not measure ${url}: NO_FCP (see ${url})`;
          if (digitPortThenBreak(password)) {
            lineBroken++;
            expect(redactConfiguredSecrets(sentence, [...credentialSecretsFromUrl(url), ...spilledBaseSecrets(url)]), JSON.stringify(url)).not.toContain(TOKEN);
          } else {
            if (/[\n\r]/.test(password)) brokenBothLayers++;
            inText++;
            expect(redactUrlsInText(sentence).toUpperCase(), JSON.stringify(url)).not.toContain(TOKEN);
            expect(redactConfiguredSecrets(sentence, [...credentialSecretsFromUrl(url), ...spilledBaseSecrets(url)]), JSON.stringify(url)).not.toContain(TOKEN);
          }
        }
      }
      if (URL.canParse(url)) {
        parsed++;
        const whatwg = new URL(url).host;
        expect(new URL(alone).host, `${JSON.stringify(url)} -> ${JSON.stringify(alone)}`).toBe(whatwg);
        expect(new URL(asBase).host, `${JSON.stringify(url)} + ${route} -> ${JSON.stringify(asBase)}`).toBe(whatwg);
      }
    }
    // GitLab #1778: the digit-port + line break shape, from a stream of its own so the population
    // above (and its pinned counts) is unchanged. The first line is a complete `scheme://user:12`,
    // the password continues after the break, and WHATWG joins it into userinfo.
    let gapSeed = 0x1778;
    const gapRand = (): number => {
      gapSeed = (gapSeed + 0x6d2b79f5) | 0;
      let t = Math.imul(gapSeed ^ (gapSeed >>> 15), 1 | gapSeed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const gapPick = <T>(xs: readonly T[]): T => xs[Math.floor(gapRand() * xs.length)]!;
    const gapAlphabet = ["a", "7", " ", ";", ")", "'", '"', ".", "~", "&", "=", "%2F", "é", "\t"];
    const gapPiece = (): string => Array.from({ length: Math.floor(gapRand() * 3) }, () => gapPick(gapAlphabet)).join("");
    const GAP_CASES = 200;
    let gapShape = 0;
    let gapTextLeaks = 0;
    for (let i = 0; i < GAP_CASES; i++) {
      const password = `${gapPick(["1", "12", "80", "3000", "65535"])}${gapPick(["\n", "\r", "\r\n", "\n\n", "\t\n"])}${gapPiece()}${TOKEN}${gapPiece()}`;
      const url = `${gapPick(["foo", "http", "https", "ws", "git+ssh"])}://${gapPick(["u", "canaryuser", "a.b"])}:${password}@${gapPick(["host.example", "host.example:8080", "127.0.0.1"])}${gapPick(["", "/x", "/x?q=1"])}`;
      if (!digitPortThenBreak(password)) continue;
      gapShape++;
      const sentence = `Lighthouse could not measure ${url}: NO_FCP (see ${url})`;
      // Whichever way the text layer goes, every lighthouse-scan output still passes the value layer.
      expect(redactConfiguredSecrets(sentence, [...credentialSecretsFromUrl(url), ...spilledBaseSecrets(url)]), JSON.stringify(url)).not.toContain(TOKEN);
      expect(redactUrl(url, "/slow").toUpperCase(), JSON.stringify(url)).not.toContain(TOKEN);
      if (redactUrlsInText(sentence).toUpperCase().includes(TOKEN)) gapTextLeaks++;
    }
    // (c): credential-free ported bases with @-bearing routes, through every layer.
    // No ".": a "/./" segment is path normalization, which the route is appended without.
    const routeChars = ["a", "b", "7", "/", "@", "-", "_", "~"];
    let credentialFree = 0;
    for (let i = 0; i < 1000; i++) {
      const base = `${pick(["http", "https", "ws", "foo"])}://${pick(["localhost", "LocalHost", "127.0.0.1", "app.example", "[::1]"])}:${pick(["3000", "8443", "80", "443", "1"])}`;
      const route = `/${Array.from({ length: 1 + Math.floor(rand() * 8) }, () => pick(routeChars)).join("")}${pick(["", "", "?mail=a@b.c", "#x@y", "/@scope/pkg"])}`;
      const href = new URL(`${base}${route}`);
      const expected = `${href.protocol}//${href.host}${href.pathname}`;
      credentialFree++;
      expect(redactUrl(base, route), `${base} + ${route}`).toBe(expected);
      expect(redactUrl(`${base}${route}`), `${base}${route}`).toBe(expected);
      expect(redactUrlsInText(`Lighthouse could not measure ${base}${route}: NO_FCP`)).toBe(`Lighthouse could not measure ${expected}: NO_FCP`);
    }
    // The population is not degenerate, and the #1637 and #1778 exclusions are pinned: a seed,
    // generator or parser change that moves either shows here (Node is pinned by .nvmrc).
    expect(parsed).toBeGreaterThan(CASES / 2);
    expect(inText).toBeGreaterThan(CASES / 10);
    expect(credentialFree).toBe(1000);
    expect(hostIsToken).toBe(40);
    // GitLab #1642: digits after the colon and an empty username are drawn, and the free-text value-layer assertion
    // above runs for them.
    expect(numericPortCases).toBe(NUMERIC_PORT_CASES);
    expect(emptyUserNumericPort).toBeGreaterThan(0);
    expect(lineBroken).toBe(LINE_BROKEN_DIGIT_PORT);
    expect(brokenBothLayers).toBe(BROKEN_BOTH_LAYERS);
    expect(gapShape).toBe(GAP_CASES);
    // The exemption is not vacuous: the text layer really does leak this shape. When GitLab #1778 is
    // decided yes and fixed, this reads 0: delete the exemption and `digitPortThenBreak` then.
    expect(gapTextLeaks).toBe(GAP_CASES);
  });

  it("redactUrlsInText leaves prose with no URL credential untouched", () => {
    const text = "Lighthouse could not measure http://localhost:3000/a?b=1: NO_FCP — retry (mail ops)";
    expect(redactUrlsInText(text)).toBe("Lighthouse could not measure http://localhost:3000/a: NO_FCP — retry (mail ops)");
  });

  it("omits target for a --url run and keeps the LHR hashes", () => {
    const p = buildLhrProvenance({ baseUrl: "http://localhost:1", lhrs: [{ route: "/", attempt: 1, file: "lhr.root.json", sha256: "ab" }], recordedAt: "2026-10-21T00:00:00.000Z" });
    expect(p.target).toBeUndefined();
    expect(p.lhrs[0]!.sha256).toBe("ab");
  });

  it("gives distinct filesystem-safe names to distinct routes", () => {
    expect(lhrFileName("/", 1)).toMatch(/^lhr\.root\.[0-9a-f]{8}\.try1\.json$/);
    expect(lhrFileName("/a/b", 1)).toMatch(/^lhr\.a_b\.[0-9a-f]{8}\.try1\.json$/);
    expect(lhrFileName("/a/b", 1)).not.toBe(lhrFileName("/a_b", 1)); // same slug, different route
    expect(lhrFileName("/", 1)).not.toBe(lhrFileName("/", 2)); // a retried route must not overwrite its first LHR
  });
});

// GitLab #1778 (operator ruling 2026-12-10): redactUrlsInText does not join a URL across a line break, so
// a password holding LF after a digit-looking port survives it. Every output of src/cli/lighthouse-scan.ts
// also goes through the value layer, which is what removes it. A production caller outside that CLI would
// have the text layer alone, so the callers are pinned: the function and the two functions that call it for
// the CLI (buildLhrProvenance, lighthouseUnavailableFinding) may be named only in the files below.
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const TEXT_LAYER_CALLERS: Readonly<Record<string, readonly string[]>> = {
  redactUrlsInText: ["src/lighthouse-provenance.ts", "src/lighthouse.ts", "src/cli/lighthouse-scan.ts"],
  buildLhrProvenance: ["src/lighthouse-provenance.ts", "src/cli/lighthouse-scan.ts"],
  lighthouseUnavailableFinding: ["src/lighthouse.ts", "src/cli/lighthouse-scan.ts"],
};

/** Identifier nodes only: a comment or a string that quotes the name (a registry row) is not a use. */
function identifiersIn(source: string): Set<string> {
  const names = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node)) names.add(node.text);
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile("x.ts", source, ts.ScriptTarget.Latest, true));
  return names;
}

function strayTextLayerCallers(sources: Readonly<Record<string, string>>, allowed: Readonly<Record<string, readonly string[]>>): string[] {
  const out: string[] = [];
  for (const [file, source] of Object.entries(sources)) {
    const names = identifiersIn(source);
    for (const [name, files] of Object.entries(allowed)) if (names.has(name) && !files.includes(file)) out.push(`${file} uses ${name}`);
  }
  return out.sort();
}

function productionSources(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rel of readRecursiveSafe(join(ROOT, "src"))) {
    if (!rel.endsWith(".ts") || rel.endsWith(".test.ts") || rel.includes("__fixtures__/")) continue;
    out[`src/${rel}`] = readFileSync(join(ROOT, "src", rel), "utf8");
  }
  return out;
}

describe("redactUrlsInText callers must apply the value layer (#1778)", () => {
  it("no production file outside lighthouse-scan's value-scrubbed outputs uses the text layer", () => {
    expect(strayTextLayerCallers(productionSources(), TEXT_LAYER_CALLERS)).toEqual([]);
  });

  it("the CLI the callers feed still applies the value layer to its outputs", () => {
    const names = identifiersIn(readFileSync(join(ROOT, "src/cli/lighthouse-scan.ts"), "utf8"));
    for (const fn of ["credentialSecretsFromUrl", "spilledBaseSecrets", "redactJsonStrings", "redactConfiguredSecrets"]) expect(names.has(fn), fn).toBe(true);
  });

  it("the discovery is not vacuous: the real tree is flagged under an allowlist that omits a real caller", () => {
    const narrowed = { ...TEXT_LAYER_CALLERS, redactUrlsInText: ["src/lighthouse-provenance.ts"] };
    expect(strayTextLayerCallers(productionSources(), narrowed)).toEqual(["src/cli/lighthouse-scan.ts uses redactUrlsInText", "src/lighthouse.ts uses redactUrlsInText"]);
  });

  // Several units in one run, in both orders: the verdict for one file must not clear or taint another.
  const clean = "export const a = 1; // redactUrlsInText is only named in a comment\nconst row = 'lighthouseUnavailableFinding';";
  const text = "import { redactUrlsInText } from './lighthouse-provenance.js';\nexport const f = (s: string) => redactUrlsInText(s);";
  const viaFinding = "import { lighthouseUnavailableFinding } from './lighthouse.js';\nexport const g = lighthouseUnavailableFinding;";
  const aliased = "import { redactUrlsInText as r } from './lighthouse-provenance.js';\nexport const h = [].map(r);";
  const units: [string, string][] = [["src/cli/lighthouse-scan.ts", text], ["src/clean.ts", clean], ["src/other.ts", text], ["src/third.ts", viaFinding], ["src/fourth.ts", aliased]];
  const expected = ["src/fourth.ts uses redactUrlsInText", "src/other.ts uses redactUrlsInText", "src/third.ts uses lighthouseUnavailableFinding"];

  it("flags a stray caller (direct, through a wrapper, or aliased) whatever the file order, and not a comment or a string", () => {
    expect(strayTextLayerCallers(Object.fromEntries(units), TEXT_LAYER_CALLERS)).toEqual(expected);
    expect(strayTextLayerCallers(Object.fromEntries([...units].reverse()), TEXT_LAYER_CALLERS)).toEqual(expected);
    expect(strayTextLayerCallers({ "src/clean.ts": clean }, TEXT_LAYER_CALLERS)).toEqual([]);
  });
});
