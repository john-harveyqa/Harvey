import { linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertDistinctArtifactDestinations,
  captureReadinessAuthorization,
  describeBoundaryFailure,
  isCurrentArtifact,
  writeCurrentArtifact,
} from "./audit-readiness-cli-boundary.js";

let scratch: string | undefined;
const root = () => scratch ??= mkdtempSync(join(tmpdir(), "harvey-cli-boundary-"));
afterEach(() => { if (scratch) rmSync(scratch, { recursive: true, force: true }); scratch = undefined; });

describe("readiness CLI public boundary (#1897)", () => {
  it("reads safe redaction values from a rejected grant, but reads no values when any name is unsafe", () => {
    const valid = join(root(), "valid.json");
    writeFileSync(valid, JSON.stringify({ approvedEnvNames: ["READINESS_TOKEN"], unsupported: true }));
    expect(captureReadinessAuthorization(valid, { READINESS_TOKEN: "private-canary" })).toMatchObject({
      parsed: true, namesValidated: true, redactionNames: ["READINESS_TOKEN"], redactionValues: ["private-canary"],
    });

    const unsafe = join(root(), "unsafe.json");
    writeFileSync(unsafe, JSON.stringify({ approvedEnvNames: ["READINESS_TOKEN", "NODE_OPTIONS"] }));
    const observed = new Proxy({ READINESS_TOKEN: "private-canary", NODE_OPTIONS: "private-runtime" }, {
      get() { throw new Error("environment value was read"); },
      getOwnPropertyDescriptor() { throw new Error("environment value was inspected"); },
    });
    expect(() => captureReadinessAuthorization(unsafe, observed)).not.toThrow();
    expect(captureReadinessAuthorization(unsafe, observed)).toMatchObject({ namesValidated: false, redactionNames: [], redactionValues: [] });
  });

  it("rejects lexical, symlink and hard-link destination aliases", () => {
    const file = join(root(), "artifact.json");
    writeFileSync(file, "old\n");
    const symlink = join(root(), "symlink.json");
    const hardlink = join(root(), "hardlink.json");
    symlinkSync(file, symlink);
    linkSync(file, hardlink);
    for (const alias of [file, symlink, hardlink]) {
      expect(() => assertDistinctArtifactDestinations([
        { flag: "--readiness-plan-out", path: file },
        { flag: "--readiness-execute-out", path: alias },
      ])).toThrow(/destinations alias/);
    }
    expect(readFileSync(file, "utf8")).toBe("old\n");
  });

  it("requires a same-run byte/hash receipt and invalidates it when current bytes change", () => {
    const file = join(root(), "artifact.json");
    const writes = new Map<string, { bytes: number; sha256: string }>();
    writeFileSync(file, "stale\n");
    expect(isCurrentArtifact(file, writes)).toBe(false);
    writeCurrentArtifact(file, "current\n", writes);
    expect(isCurrentArtifact(file, writes)).toBe(true);
    writeFileSync(file, "altered\n");
    expect(isCurrentArtifact(file, writes)).toBe(false);
  });

  it("resolves aliases through an existing symlinked parent", () => {
    const physical = join(root(), "physical");
    const linked = join(root(), "linked");
    mkdirSync(physical);
    symlinkSync(physical, linked);
    expect(() => assertDistinctArtifactDestinations([
      { flag: "--out", path: join(physical, "new.json") },
      { flag: "--findings-out", path: join(linked, "new.json") },
    ])).toThrow(/destinations alias/);
  });
});

// GitLab #1711: the boundary used to print one fixed line for every unexpected failure.
describe("run-audit exception boundary diagnosis (GitLab #1711)", () => {
  it("names the error class, code and phase, and redacts a planted secret out of the message", () => {
    const error = Object.assign(new Error("request to https://h.example failed with token s3cret-canary-1711"), { code: "ECONNRESET" });
    const line = describeBoundaryFailure(error, "module:M5", ["s3cret-canary-1711"]);
    expect(line).toBe("AUDIT FAIL — Error [ECONNRESET] during module:M5: request to https://h.example failed with token [REDACTED]");
    expect(line).not.toContain("s3cret-canary-1711");
  });

  // The readiness value list is empty unless --readiness-authorizations is passed, so these secrets are
  // NOT on it: only the pattern redactor and the environment's secret-bearing values can catch them.
  const PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAxxxxsecretbodyxxxx\n-----END RSA PRIVATE KEY-----";
  const PLANTED: [string, string, string][] = [
    ["postgres userinfo", "connect failed: postgres://admin:hunter2pw@db.example.com:5432/prod", "hunter2pw"],
    ["redis userinfo", "redis://:rpass-9876543@cache.internal:6379", "rpass-9876543"],
    ["amqp userinfo", "amqp://svc:amqpSecretPw1@mq.internal/vhost", "amqpSecretPw1"],
    ["JWT", "bad token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36", "SflKxwRJSMeKKF2QT4fwpMeJf36"],
    ["GitHub token", "push rejected with ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"],
    ["PEM block", `key material ${PEM} end`, "secretbody"],
    ["execSync-style message", "Command failed: psql postgres://u:pw-not-listed@h/db\npsql: error: password authentication failed", "pw-not-listed"],
  ];
  it.each(PLANTED)("redacts a planted %s that is not on the readiness list", (_label, message, secret) => {
    const line = describeBoundaryFailure(new Error(message), "modules", [], {});
    expect(line).not.toContain(secret);
    expect(line).toContain("[REDACTED]");
    expect(describeBoundaryFailure(Object.assign(new Error("x"), { code: message }), "modules", [], {})).not.toContain(secret);
  });

  // GitLab #2411: a readiness value that is a credential's anchor was hidden before the pattern rules read the message,
  // and the made-up secret after it printed.
  it("hides the secret after a readiness value that is a credential's anchor", () => {
    const line = describeBoundaryFailure(new Error("login failed with password=Pr0dS3cretVal"), "modules", ["password"], {});
    expect(line).toContain("login failed with [REDACTED]=[REDACTED]");
    expect(line).not.toContain("Pr0dS3cretVal");
  });

  it("redacts the value of a secret-bearing environment variable that appears bare in a message", () => {
    const line = describeBoundaryFailure(new Error("timeout dialing host=db user=u pass=Zx9-bare-env-value"), "modules", [], { SUPABASE_DB_URL_main: "Zx9-bare-env-value", HOME: "/Users/someone" });
    expect(line).not.toContain("Zx9-bare-env-value");
    expect(line).toContain("timeout dialing");
  });

  it("redacts a connection string split across code and message, and shows no second line from a multi-line code", () => {
    const split = describeBoundaryFailure(Object.assign(new Error("@db.example.com:5432/prod refused"), { code: "postgres://admin:hunter2pw" }), "modules", [], {});
    expect(split).not.toContain("hunter2pw");
    const halves = describeBoundaryFailure(Object.assign(new Error(":hunter2pw@db.example.com refused"), { code: "postgres://admin" }), "modules", [], {});
    expect(halves).not.toContain("hunter2pw");
    const multi = describeBoundaryFailure(Object.assign(new Error("m"), { code: "E1\nAUDIT PASS — forged" }), "modules", [], {});
    expect(multi.split("\n")).toHaveLength(1);
  });

  // GitLab #2080: a provider token split between `code` and the message is whole in neither half. Made-up tokens, each
  // split at several points; no 4-character piece of the part after the provider prefix may print.
  const TOKENS: [string, string][] = [
    ["GitHub", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"],
    ["Stripe", "sk_live_51HzQwErTyMadeUp0123456789"],
    ["GitLab", "glpat-Ab12Cd34Ef56Gh78Ij90"],
    ["JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36"],
  ];
  const SPLITS = [1, 3, 4, 8, 12, 20, 30];
  it.each(TOKENS.flatMap(([vendor, token]) => SPLITS.filter((at) => at < token.length).map((at) => [vendor, at, token] as const)))(
    "hides a %s token split across code and message after %i characters (GitLab #2080)",
    (_vendor, at, token) => {
      const line = describeBoundaryFailure(Object.assign(new Error(`${token.slice(at)} rejected by the remote`), { code: token.slice(0, at) }), "modules", [], {});
      const body = token.replace(/^(?:ghp_|sk_live_|glpat-|eyJ)/, "");
      const pieces = Array.from({ length: body.length - 3 }, (_, i) => body.slice(i, i + 4));
      expect(pieces.filter((piece) => line.includes(piece)), line).toEqual([]);
      expect(line).toContain("[REDACTED] rejected by the remote");
    },
  );

  it.each([
    ["ECONNRESET", "read ECONNRESET", "AUDIT FAIL — Error [ECONNRESET] during modules: read ECONNRESET"],
    ["ENOENT", "ENOENT: no such file or directory, open '/tmp/x.json'", "AUDIT FAIL — Error [ENOENT] during modules: ENOENT: no such file or directory, open '/tmp/x.json'"],
    ["ERR_INVALID_URL", "Invalid URL", "AUDIT FAIL — Error [ERR_INVALID_URL] during modules: Invalid URL"],
  ])("still shows an ordinary code %s beside its message (GitLab #2080)", (code, message, expected) => {
    expect(describeBoundaryFailure(Object.assign(new Error(message), { code }), "modules", [], {})).toBe(expected);
  });

  it.each([
    ["Authorization Basic", "Authorization: Basic dXNlcjpodW50ZXIycHc=", "dXNlcjpodW50ZXIycHc="],
    ["aws_secret_access_key", "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI"],
    ["Slack token", "xoxb-123456789012-abcdefghijklmn", "xoxb-123456789012"],
    ["bare hex value", "api_digest=5f4dcc3b5aa765d61d8327deb882cf99", "5f4dcc3b5aa765d61d8327deb882cf99"],
    ["redis password with an @", "redis://default:p@ssw0rdX@host", "ssw0rdX"],
  ])("redacts %s at the boundary with nothing configured", (_label, message, secret) => {
    expect(describeBoundaryFailure(new Error(message), "modules", [], {})).not.toContain(secret);
  });

  it("keeps a git sha in an ordinary sentence", () => {
    const sha = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    expect(describeBoundaryFailure(new Error(`failed to resolve revision ${sha} in target`), "replay-binding", [], {})).toContain(sha);
  });

  it("redacts the password of a URL-valued secret env variable when a message quotes it alone", () => {
    const line = describeBoundaryFailure(new Error("auth failed for EnvOnlyPw123"), "modules", [], { SUPABASE_DB_URL: "postgres://svc:EnvOnlyPw123@db.internal:5432/app" });
    expect(line).not.toContain("EnvOnlyPw123");
  });

  // GitLab #1848: the pentest's engagement sessions match none of the general secret words, and a cookie or a
  // minted session matches no pattern. Made-up values.
  it.each([
    ["HARVEY_APP_COOKIE_A", "base64-Zq9plainCookieBodyTenantA"],
    ["HARVEY_APP_COOKIE_ADMIN", "sb-session=Zq9plainCookieBodyAdmin"],
    ["HARVEY_APP_JWT_B", "opaqueSessionZq9TenantB"],
    ["HARVEY_JWT_A", "opaqueSessionZq9SupabaseA"],
  ])("redacts the value of %s when an exception message quotes it", (name, value) => {
    const line = describeBoundaryFailure(new Error(`probe failed with cookie ${value} on /api/x`), "modules", [], { [name]: value, HOME: "/Users/someone" });
    expect(line).not.toContain(value);
    expect(line).toContain("probe failed with cookie [REDACTED] on /api/x");
  });

  it("keeps the value of a HARVEY_ variable that names no credential", () => {
    const line = describeBoundaryFailure(new Error("tables tenants,projects missing"), "modules", [], { HARVEY_TABLES: "tenants,projects" });
    expect(line).toContain("tables tenants,projects missing");
  });

  it("never prints a cause or a stack", () => {
    const line = describeBoundaryFailure(new Error("outer", { cause: new Error("inner-cause-text") }), "modules", [], {});
    expect(line).not.toContain("inner-cause-text");
    expect(line).not.toContain("    at ");
  });

  it("shows a deliberate operator-guidance error verbatim, as one line", () => {
    const guidance = "Replay refuses symlink ESCAPE.md -> ../outside.md: it resolves outside the target root, so the snapshot cannot cover its content.";
    expect(describeBoundaryFailure(new Error(`${guidance}\n  at stack`), "replay-binding", [])).toBe(`AUDIT FAIL — Error during replay-binding: ${guidance} at stack`);
  });

  it("describes a non-Error rejection by type", () => {
    expect(describeBoundaryFailure("plain string reason", "modules", [])).toBe("AUDIT FAIL — string during modules: plain string reason");
  });

  // GitLab #2495, 461-S2-1: a quoted value that opened in the code and closed in the message swallowed the join, so the
  // line skipped the split-credential check and printed a value main hid. The split and the check are main's; the quoted
  // values are hidden on top of each part. Made-up values.
  it.each([
    [`password="ab cd p`, `assword="REALSECRET123 x"`, "REALSECRET123"],
    [`ERR "password": "SEC450678x\\" p`, `assword="SEC280958y SEC100776w"`, "SEC280958y"],
  ])("keeps the split-credential check when a quoted value runs across the join: %s | %s", (code, message, value) => {
    const line = describeBoundaryFailure(Object.assign(new Error(message), { code }), "phase", [], {});
    expect(line).not.toContain(value);
    expect(line).toMatch(/^AUDIT FAIL — Error \[.*\] during phase: \[REDACTED\]/);
  });

  it("hides a quoted value of several words in the message", () => {
    expect(describeBoundaryFailure(Object.assign(new Error(`password="ab Qz7 lettersonly" failed`), { code: "E1" }), "phase", [], {})).toBe(`AUDIT FAIL — Error [E1] during phase: password="[REDACTED]" failed`);
  });

  // 461-S3-1: main's unfinished-userinfo rule ran after the quoted values were hidden; a value whose closing quote sat in
  // the userinfo took the `scheme://` with it, and the userinfo after the quote printed where main hid it. Made-up values.
  it.each([
    ["E", `api_key="SEC2502abcdefgh more postgres://admin:pa"SEC304888q`, "SEC304888q"],
    [`api_key="SEC988674ab postgre`, `s://admin:pa"SEC378997q"`, "SEC378997q"],
    ["E", `password="lettersonly phrase postgres://adm"SEC987455s:pw`, "SEC987455s"],
  ])("hides the unfinished userinfo of a connection string a quoted value runs into: %s | %s", (code, message, value) => {
    expect(describeBoundaryFailure(Object.assign(new Error(message), { code }), "p", [], {})).not.toContain(value);
  });

  // 461-S3-1: the cut is main's, made where main's cleaned message reaches 600 characters; made after the hiding, a long
  // quoted value hidden as one marker let in text past main's cut.
  it("cuts the message where main cuts it, whatever the quoted values hidden on top make of its length", () => {
    const words = Array.from({ length: 60 }, () => "word").join(" ");
    const message = `password="${words}" ${"x".repeat(300)} TAILTOKEN99`;
    const line = describeBoundaryFailure(Object.assign(new Error(message), { code: "E" }), "p", [], {});
    expect(line).not.toContain("TAILTOKEN99");
    expect(line).not.toContain("word word");
    expect(line).toMatch(/…$/);
  });

  it("shows a long message without quoted values exactly as main does, its whitespace collapsed and cut at 600", () => {
    const message = "  lead word  \n\tword ".repeat(60);
    const main = message.replace(/\s+/g, " ").trim();
    expect(describeBoundaryFailure(Object.assign(new Error(message), { code: "E" }), "p", [], {})).toBe(`AUDIT FAIL — Error [E] during p: ${main.slice(0, 600)}…`);
  });
});
