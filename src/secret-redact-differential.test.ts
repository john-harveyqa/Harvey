import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { redactSecrets } from "./secret-redact.js";

// GitLab #1848 and #1853: the rules these issues add or rewrite must hide everything main's redactSecrets hid.
// Main's redactor (pinned byte for byte below, checked by git blob id against main f89ca6ef1) and this tree's run
// side by side over generated inputs: every credential shape main reads, at every position a URL rule reads, in
// several surroundings. A planted value main hid that this tree shows fails its input, unless the input names one
// of the two releases GitLab #1853 asks for: the host before a query's or fragment's @, and a userinfo that is a
// word with no password. The `.pinned` extension keeps the copy out of typecheck, lint, knip and the duplication
// check, where it would count as a second redactor.
const MAIN_BLOB = "c5877caf8ed18e7ebed7e47242fd80476451c8ff";
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "__fixtures__", "secret-redact-main-f89ca6ef1", "secret-redact.ts.pinned");

let mainRedact: typeof redactSecrets;
let mainDir: string;
const gitBlobId = (bytes: Buffer): string => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");

beforeAll(async () => {
  const bytes = readFileSync(FIXTURE);
  expect(gitBlobId(bytes), "secret-redact.ts.pinned is not main's src/secret-redact.ts byte for byte").toBe(MAIN_BLOB);
  mainDir = mkdtempSync(join(tmpdir(), "harvey-secret-redact-main-"));
  writeFileSync(join(mainDir, "secret-redact.ts"), bytes);
  mainRedact = ((await import(join(mainDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets }).redactSecrets;
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

type Release = "host before a query @" | "word user with no password";
// `canary` is the planted value. A release row names the part GitLab #1853 shows (`shown`) and the parts main hid
// that must stay hidden (`kept`, each at least four characters).
type Input = { text: string; canary: string; release?: { kind: Release; shown: string; kept: string[] } };

// Made-up credential values: digits in each, so none is a word, and the @ ? # / : forms a password can hold.
const SECRETS = ["Zq9wX7vB3nM5kL2p", "Hunt3r-2024_xyz", "Kq7p9ss@w0rdQ7", "Qx7pw9?x9#z7qK", "Wv5Ab1:cd2:ef3", "9f86d081884c7d65"];
const SCHEMES = ["postgres", "redis", "https", "http", "amqp", "git+ssh", "npm", "mongodb+srv", "x1", "1x-y"];
const HOSTS = ["db.local:5432", "example.com", "h"];
const TAILS = ["", "/app", "?sslmode=require", "#frag", "/x?y=1", ":8080/x"];
const CREDENTIAL_WORDS = ["password", "passwd", "pwd", "token", "api_key", "secret", "secret_key", "client_secret", "Bearer", "aws_secret_access_key"];
const SEPARATORS = ["=", ": ", " ", '="', "='", " = "];
// 283-R1-1: words a rule may decline (a longer name, a path, a shell variable, a suffixed word) as well as the words above.
const LEADING_WORDS = [...CREDENTIAL_WORDS, "secrets", "secretary", "OLDPWD", "mypasswd", "user.pwd", "/etc/passwd", "$PWD", "PWD=/home/app/"];
const WRAPS: [string, string][] = [["", ""], [" ", " "], ['"', '"'], ["(", ")."], ["x=", "\n"], ["`", "`,"]];

function corpus(): Input[] {
  const rows: Input[] = [];
  const add = (text: string, canary: string, release?: Input["release"]): void => {
    for (const [before, after] of WRAPS) rows.push({ text: `${before}${text}${after}`, canary, ...(release ? { release } : {}) });
  };
  for (const secret of SECRETS) {
    for (const scheme of SCHEMES) for (const host of HOSTS) for (const tail of TAILS) {
      for (const user of ["app", "", "git", "Zq9user"]) add(`${scheme}://${user}:${secret}@${host}${tail}`, secret);
      // A value used as the user: hidden, unless a ? or # in it ends the authority (WHATWG reads what precedes it as
      // the host); then that host is the release and the rest stays hidden.
      const query = secret.search(/[?#]/);
      const asHost = query < 0 ? undefined : { kind: "host before a query @" as const, shown: secret.slice(0, query), kept: [secret.slice(query + 1)] };
      add(`${scheme}://${secret}@${host}${tail}`, secret, asHost);
      add(`${scheme}://git@${secret}@${host}${tail}`, secret, asHost && { ...asHost, shown: `git@${asHost.shown}` });
      // A query's or fragment's @: the planted value is in the query, which stays hidden.
      for (const mark of ["?", "#", "?k=", "#k=", ":8080?k=", ":8080#"]) add(`${scheme}://${host}${mark}${secret}@${host}${tail}`, secret);
      add(`${scheme}://user@${host}?k=${secret}@x${tail}`, secret);
      add(`${scheme}://${host}?a=1&t=${secret}`, secret);
      // The two releases, planted where GitLab #1853 shows them (a value holding @ ? # or : is not a host there).
      if (!/[@?#:]/.test(secret)) {
        add(`${scheme}://${secret}?ref=Qz8user@${host}${tail}`, secret, { kind: "host before a query @", shown: secret, kept: ["ref=Qz8user"] });
        add(`${scheme}://user@${secret}#Qz8a@${host}`, secret, { kind: "host before a query @", shown: `user@${secret}`, kept: ["Qz8a"] });
      }
      // A password, then a query's @: the host after the password stays; the password and the query stay hidden.
      if (!secret.includes("@")) {
        for (const user of ["app", "", "Zq9user"]) {
          add(`${scheme}://${user}:${secret}@${host}?k=Qz8v@x${tail}`, secret, { kind: "host before a query @", shown: `@${host}?`, kept: ["k=Qz8v", secret] });
        }
      }
    }
    for (const word of CREDENTIAL_WORDS) for (const sep of SEPARATORS) add(`${word}${sep}${secret}`, secret);
    add(`Authorization: Bearer ${secret}`, secret);
    add(`authorization="basic ${secret}"`, secret);
    add(`https://h/x?t=${secret}`, secret);
    add(`http://h/x#${secret}`, secret);
    add(`https://h/${secret}?x=1`, secret);
  }
  for (const word of ["deploykey", "registry", "lettersonlytokenvalue"]) {
    for (const scheme of SCHEMES) {
      add(`${scheme}://${word}@example.com/x`, word, { kind: "word user with no password", shown: word, kept: [] });
      // Not a release: a scheme inside another URL's userinfo or path, where the word may be a password (`//S`).
      for (const lead of ["http://u:/", "http://u://", "https://proxy.example/", "jdbc:", "a@", "\\"]) add(`${lead}${scheme}://${word}@example.com/x`, word);
      add(`http://u://${word}?q@example.com`, word);
    }
  }
  // 283-R1-1: every leading word and separator in front of every credential assignment; a match the redactor declines
  // must not take the assignment after it with it.
  for (const secret of ["Zq9wX7vB3nM5kL2p", "Wv5Ab1:cd2:ef3"]) {
    for (const lead of LEADING_WORDS) for (const gap of SEPARATORS) for (const word of CREDENTIAL_WORDS) for (const sep of SEPARATORS) {
      rows.push({ text: `${lead}${gap}${word}${sep}${secret}`, canary: secret });
    }
  }
  const tokens = ["ghp_Ab12Cd34Ef56Gh78Ij90", "github_pat_Ab12Cd34Ef56Gh78Ij90Kl", "sk-Ab12Cd34Ef56Gh78Ij90", "AKIAQWERTYUIOP123456", "xoxb-123456789012-abcdef", "xapp-1-A0123456789-abc",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fw"];
  for (const token of tokens) for (const lead of ["", "key ", "%3D", "x_", "/"]) add(`${lead}${token}`, token);
  add("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretbody9\n-----END RSA PRIVATE KEY-----", "secretbody9");
  return rows;
}

describe("redactSecrets hides everything main hid (GitLab #1848, #1853)", () => {
  const rows = corpus();

  it("generates a corpus that main hides and that exercises both releases", () => {
    expect(rows.length).toBeGreaterThan(20_000);
    const hidden = rows.filter((row) => !mainRedact(row.text).includes(row.canary));
    expect(hidden.length / rows.length).toBeGreaterThan(0.85);
    expect(new Set(rows.flatMap((row) => (row.release ? [row.release.kind] : []))).size).toBe(2);
  });

  // A part of a planted value counts: four characters of it that this tree shows and main did not (`app:Qx7pw` shown
  // before a `?` is a leak even though the whole value is not).
  const windows = (value: string): string[] => Array.from({ length: value.length - 3 }, (_, i) => value.slice(i, i + 4));
  it("shows no part of a planted value main hid, except in the two releases", () => {
    const leaked = rows.filter((row) => {
      const main = mainRedact(row.text), head = redactSecrets(row.text);
      const guarded = row.release ? row.release.kept : [row.canary];
      return guarded.some((value) => windows(value).some((piece) => head.includes(piece) && !main.includes(piece)));
    });
    expect(leaked.length, leaked.slice(0, 10).map((row) => `${JSON.stringify(row.text)} -> ${JSON.stringify(redactSecrets(row.text))}`).join("\n")).toBe(0);
  });

  it("shows the released part of each release row, and main hid it", () => {
    const releases = rows.filter((candidate) => candidate.release);
    expect(releases.length).toBeGreaterThan(1_000);
    for (const row of releases) {
      expect(mainRedact(row.text), row.text).not.toContain(row.release!.shown);
      expect(redactSecrets(row.text), row.text).toContain(row.release!.shown);
    }
  });

  // With no @ in the text the userinfo rule fires on neither side, so every other rule this change keeps, and
  // the http query rule it rewrites for linear time, must return exactly what main returned.
  it("returns main's text exactly for generated text holding no @ and no credential word", () => {
    let seed = 0x1853;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pieces = ["http://", "https://", "HTTP://", "x://", "h", "a", "Q7", ".", "-", "+", "/", "?", "#", " ", "\n", "\t", ":", "=", "x=1", "&", "1"];
    let differing = 0;
    let queried = 0;
    for (let i = 0; i < 20_000; i++) {
      const text = Array.from({ length: 1 + Math.floor(rand() * 24) }, () => pieces[Math.floor(rand() * pieces.length)]!).join("");
      const main = mainRedact(text);
      if (main.includes("?[REDACTED]")) queried++;
      if (main !== redactSecrets(text)) differing++;
      expect(redactSecrets(text), JSON.stringify(text)).toBe(main);
    }
    expect(differing).toBe(0);
    expect(queried).toBeGreaterThan(1_000);
  });
});
