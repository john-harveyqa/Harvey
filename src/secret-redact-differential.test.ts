import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createBoundedLineRedactor, redactSecrets, redactSecretsTail } from "./secret-redact.js";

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
let mainLines: typeof createBoundedLineRedactor;
let mainDir: string;
const gitBlobId = (bytes: Buffer): string => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");

beforeAll(async () => {
  const bytes = readFileSync(FIXTURE);
  expect(gitBlobId(bytes), "secret-redact.ts.pinned is not main's src/secret-redact.ts byte for byte").toBe(MAIN_BLOB);
  mainDir = mkdtempSync(join(tmpdir(), "harvey-secret-redact-main-"));
  writeFileSync(join(mainDir, "secret-redact.ts"), bytes);
  const main = (await import(join(mainDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets; createBoundedLineRedactor: typeof createBoundedLineRedactor };
  mainRedact = main.redactSecrets;
  mainLines = main.createBoundedLineRedactor;
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

type Input = { text: string; canary: string };

// The only two things this tree may show that main hid, each a predicate over what main read as one URL userinfo
// (`scheme://<region>@`, main's own pattern, so main's reading decides where a region is). 283-S1-1: a list of shown
// strings let a password written into the port position (`alerts@corp.com:pw#@smtp`) pass as a "host".
// - a one-word user with no password: the region, when it holds no ? # : or @ and is one word;
// - a host WHATWG accepts in front of the region's first ? or #, with any user part in front of it one word: that
//   host and that user. WHATWG's own parser decides what a host is.
const ONE_WORD_USER = /^[A-Za-z][A-Za-z._-]{0,31}$/;
const whatwgHost = (host: string): boolean => host !== "" && !/[@\s/?#\\]/.test(host) && URL.canParse(`http://${host}/`);
function releasable(text: string): string[] {
  const released: string[] = [];
  for (const match of text.matchAll(/([a-z][a-z0-9+.-]*:\/\/)([^\s/]+)@/gi)) {
    const region = match[2]!;
    const query = region.search(/[?#]/);
    if (query < 0) {
      if (!/[:@]/.test(region) && ONE_WORD_USER.test(region)) released.push(region);
      continue;
    }
    const authority = region.slice(0, query);
    const at = authority.lastIndexOf("@");
    const host = authority.slice(at + 1);
    const user = at < 0 ? undefined : authority.slice(0, at);
    // The ? or # that ends the authority is shown with it.
    if (whatwgHost(host) && (user === undefined || ONE_WORD_USER.test(user))) released.push(region.slice(0, query + 1));
  }
  return released;
}

// Made-up credential values: digits in each, so none is a word, and the @ ? # / : forms a password can hold, ending in
// ? or # too (283-S1-1).
const SECRETS = ["Zq9wX7vB3nM5kL2p", "Hunt3r-2024_xyz", "Kq7p9ss@w0rdQ7", "Qx7pw9?x9#z7qK", "Wv5Ab1:cd2:ef3", "9f86d081884c7d65", "Hunter2024#", "Zq9!secret?", "Zq9pa#ss7", "Wx7?Yz3mN"];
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
  const add = (text: string, canary: string): void => {
    for (const [before, after] of WRAPS) rows.push({ text: `${before}${text}${after}`, canary });
  };
  for (const secret of SECRETS) {
    for (const scheme of SCHEMES) for (const host of HOSTS) for (const tail of TAILS) {
      for (const user of ["app", "", "git", "Zq9user"]) add(`${scheme}://${user}:${secret}@${host}${tail}`, secret);
      add(`${scheme}://${secret}@${host}${tail}`, secret);
      add(`${scheme}://git@${secret}@${host}${tail}`, secret);
      // A query's or fragment's @: the planted value is in the query, which stays hidden.
      for (const mark of ["?", "#", "?k=", "#k=", ":8080?k=", ":8080#"]) add(`${scheme}://${host}${mark}${secret}@${host}${tail}`, secret);
      add(`${scheme}://user@${host}?k=${secret}@x${tail}`, secret);
      add(`${scheme}://${host}?a=1&t=${secret}`, secret);
      // Where the releases apply: a value in the host position, the query after it, a password then a query's @.
      add(`${scheme}://${secret}?ref=Qz8user@${host}${tail}`, secret);
      add(`${scheme}://user@${secret}#Qz8a@${host}`, secret);
      for (const user of ["app", "", "Zq9user"]) add(`${scheme}://${user}:${secret}@${host}?k=Qz8v@x${tail}`, secret);
      // 283-S1-1: an @ in the user part, then `:secret` (an email user, Azure's user@server): the secret sits where a
      // port would; and a password holding an @ and a later ? or # (the Q4 shape).
      for (const user of ["alerts@corp.com", "pgadmin@mydemoserver", "me@prod", "u@[::1]"]) add(`${scheme}://${user}:${secret}@${host}${tail}`, secret);
      add(`${scheme}://default:Zq9@${secret}?x@${host}`, secret);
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
      add(`${scheme}://${word}@example.com/x`, word);
      // A scheme inside another URL's userinfo or path, where the word may be a password (`//S`).
      for (const lead of ["http://u:/", "http://u://", "https://proxy.example/", "jdbc:", "a@", "\\"]) add(`${lead}${scheme}://${word}@example.com/x`, word);
      add(`http://u://${word}?q@example.com`, word);
    }
  }
  // 283-S1-1: hosts that are not hosts, in front of a query's @.
  for (const host of ["Zq9!sec$ret", "a b", "[::1]:Zq9pw", "corp.com:Hunter2024", "x%40y", "h:123456"]) {
    for (const scheme of ["https", "postgres", "smtp"]) add(`${scheme}://${host}?q=Qz8w@example.com`, host);
  }
  // 283-R1-1: every leading word and separator in front of every credential assignment; a match the redactor declines
  // must not take the assignment after it with it.
  for (const secret of ["Zq9wX7vB3nM5kL2p", "Wv5Ab1:cd2:ef3"]) {
    for (const lead of LEADING_WORDS) for (const gap of SEPARATORS) for (const word of CREDENTIAL_WORDS) for (const sep of SEPARATORS) {
      rows.push({ text: `${lead}${gap}${word}${sep}${secret}`, canary: secret });
    }
  }
  // 283-R2-1 / 283-S2-1: a declined secret* word, then credential words glued by commas, quotes and newlines (a
  // JSON-ish or shell-quoted dump). Main's declined match took its value and read on after it; the planted value must
  // stay hidden whatever the head's own passes do. Every word pair and separator, and the confirm pass's inputs.
  for (const lead of ["secrets", "secret_key", "secretary", "secret-scanning"]) {
    for (const gap of [" ", "\n", '"', "'"]) for (const filler of ["x,", ""]) for (const first of CREDENTIAL_WORDS) {
      for (const sep of ["='", '="', ": ", "="]) for (const between of ["abc,", "Zq9tokenvalue/"]) for (const second of CREDENTIAL_WORDS) for (const last of ["='", ": "]) {
        rows.push({ text: `${lead}${gap}${filler}${first}${sep}${between}${second}${last}Kx7RealSecret1'`, canary: "Kx7RealSecret1" });
      }
    }
  }
  for (const text of ["secrets a,token='xyz,password='Kp4Wm8Rt2Vb'", "secrets_dir note,api_key='1,client_secret='Tg5Hy7Ju9Ki2'", "secret_key\naws_secret_access_key: Zq9tokenvalue/secret: Kx7RealSecret1",
    "secrets x,token='abc,client_secret='Hunter2hunter'", "secret_ref \"api_key: Zq9abcdefghsecret= Kx7RealSecret1\"", "secretary Zq9wX7vB3nM5kL2p&apikey\n~/proj,token\nHunter2hunter"]) {
    for (const canary of ["Kp4Wm8Rt2Vb", "Tg5Hy7Ju9Ki2", "Kx7RealSecret1", "Hunter2hunter"]) if (text.includes(canary)) rows.push({ text, canary });
  }
  // 283-R3-1: a credential word glued by `,` `;` `",` or a newline to a URL whose query holds an @ (the released host
  // keeps the `?`, and the query rule takes the word), and glued to a vendor key's tail, in the `word <S>` and
  // `word: <S>` forms, over every credential word.
  for (const url of ["https://h?x=a@b", "GET https://app.example.com?invite=bob@corp.com", "https://token:1?x@h", "log url=\"https://h?x=a@b"]) {
    for (const glue of [",", ";", '",', "\n"]) for (const word of CREDENTIAL_WORDS) for (const sep of [" ", ": "]) {
      rows.push({ text: `${url}${glue}${word}${sep}Kx7RealSecret1`, canary: "Kx7RealSecret1" });
    }
  }
  for (const word of CREDENTIAL_WORDS) for (const sep of [" ", ": ", "=", "'"]) rows.push({ text: `sk_live_Mn4Bv8Cx2Zq7Lk9a${word}${sep}Kx7RealSecret1"`, canary: "Kx7RealSecret1" });
  // 283-S4-1, 283-R4-1: 64 glued decoys, then a symbol-dense value (a bound on carried pieces must fail closed); and glued
  // values that start with a vendor key this change rewrites, for every credential word.
  const decoys = Array.from({ length: 64 }, (_, i) => `sk_live_ABCDEFGHIJ1234password=Zq9decoy${i}x! `).join("");
  for (const value of ["Ab3!Cd4$Ef5%", "Kx7.Real/Secret1", "a1/b2/c3/Kd4"]) rows.push({ text: `${decoys}sk_live_ABCDEFGHIJ1234password=${value}`, canary: value });
  for (const word of CREDENTIAL_WORDS) for (const key of ["AIzaSyQwErTyUiOp1234567890AsDf", "glpat-ABCDEFGHIJKLMNOPQRST"]) {
    rows.push({ text: `GET https://api.example.com?invite=bob@corp.com,${word} ${key}.Kx7Real.2024!`, canary: "Kx7Real.2024!" });
  }
  const tokens = ["ghp_Ab12Cd34Ef56Gh78Ij90", "github_pat_Ab12Cd34Ef56Gh78Ij90Kl", "sk-Ab12Cd34Ef56Gh78Ij90", "AKIAQWERTYUIOP123456", "xoxb-123456789012-abcdef", "xapp-1-A0123456789-abc",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fw"];
  for (const token of tokens) for (const lead of ["", "key ", "%3D", "x_", "/"]) add(`${lead}${token}`, token);
  add("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretbody9\n-----END RSA PRIVATE KEY-----", "secretbody9");
  return rows;
}

describe("redactSecrets hides everything main hid (GitLab #1848, #1853)", () => {
  const rows = corpus();
  // A part of a planted value counts: four characters of it that this tree shows and main did not (`app:Qx7pw` shown
  // before a `?` is a leak even though the whole value is not). A part is released only when it lies inside text a
  // release predicate allows for that input.
  const windows = (value: string): string[] => Array.from({ length: value.length - 3 }, (_, i) => value.slice(i, i + 4));
  // Each text is redacted once by each redactor and read by the tests below, which share that
  // work out: over 20,000 texts redacted again in every test ran past the test timeout on a slow hosted runner.
  const once = (redact: (text: string) => string): ((text: string) => string) => {
    const known = new Map<string, string>();
    return (text) => {
      let output = known.get(text);
      if (output === undefined) known.set(text, output = redact(text));
      return output;
    };
  };
  const mainOf = once((text) => mainRedact(text)), headOf = once((text) => redactSecrets(text));
  const shownParts = (row: Input): { piece: string; released: boolean }[] => {
    const main = mainOf(row.text), head = headOf(row.text);
    const allowed = releasable(row.text);
    return windows(row.canary).filter((piece) => head.includes(piece) && !main.includes(piece)).map((piece) => ({ piece, released: allowed.some((text) => text.includes(piece)) }));
  };

  it("generates a corpus that main hides", () => {
    expect(rows.length).toBeGreaterThan(20_000);
    const hidden = rows.filter((row) => !mainOf(row.text).includes(row.canary));
    expect(hidden.length / rows.length).toBeGreaterThan(0.85);
  });

  it.each([0, 1, 2, 3])("shows no part of a planted value main hid, except where a release predicate allows it (quarter %i)", (quarter) => {
    const size = Math.ceil(rows.length / 4);
    const leaked = rows.slice(quarter * size, (quarter + 1) * size).filter((row) => shownParts(row).some((part) => !part.released));
    expect(leaked.length, leaked.slice(0, 10).map((row) => `${JSON.stringify(row.text)} -> ${JSON.stringify(redactSecrets(row.text))}`).join("\n")).toBe(0);
  });

  it("generates a corpus that exercises both releases", () => {
    const released = rows.filter((row) => shownParts(row).some((part) => part.released));
    expect(released.some((row) => /:\/\/[A-Za-z]+@/.test(row.text) && !/[?#]/.test(row.text.split("@")[0]!))).toBe(true);
    expect(released.some((row) => /[?#]/.test(row.text))).toBe(true);
    expect(released.length).toBeGreaterThan(500);
  });

  it("keeps hidden what main hid beside a release: the query up to its @, and any password", () => {
    for (const text of ["https://Zq9wX7vB3nM5kL2p?ref=Qz8user@example.com", "redis://user@Zq9pa#Qz8a@h", "smtp://alerts@corp.com:Hunter2024#@smtp.corp.com:587", "redis://default:Zq9@Spring2024Secret?x@cache"]) {
      const head = redactSecrets(text);
      for (const hiddenPart of ["Qz8user", "Qz8a", "Hunter2024", "Spring2024Secret"]) if (text.includes(hiddenPart)) expect(head, text).not.toContain(hiddenPart);
    }
  });

  // 283-R5-1, 283-S5-1: the windows above are 4 characters, longer than a piece of 1 to 3 characters. Here a
  // value main hid is keys this change hides with short fragments around and between them, or a fragment before a
  // credential word inside the value. Each fragment is text no other part of the input holds, so wherever main's
  // output does not show it, this tree's must not either.
  it("shows no fragment of 1 to 3 characters of a value main hid, cut short by this change's rules", () => {
    const keys = ["glpat-ABCDEFGHIJKLMNOPQRST", "AIzaSyQwErTyUiOp1234567890AsDf", "ghp_ABCDEFGHIJKLMNOPQRSTUx99", "sk_live_ABCDEFGHIJ5678", `whsec_${"A".repeat(18)}`];
    const leads = ["https://h?x=a@b,", "GET https://api.example.com?invite=bob@corp.com,", "https://h?x=a@b;", "sk_live_ABCDEFGHIJ1234", "log url=\"https://h?x=a@b\","];
    let mainHid = 0;
    const leaked: string[] = [];
    for (const lead of leads) for (const word of CREDENTIAL_WORDS) for (const sep of [" ", "=", ": "]) for (const fragment of ["~", "%Q~", "^k", ":~q"]) {
      const values = [...keys.flatMap((key) => [`${key}${fragment}`, `${fragment}${key}${fragment}${key}${fragment}`]), `${fragment},pwd=Kx7RealSecret1`];
      for (const value of values) {
        const text = `${lead}${word}${sep}${value}`;
        if (mainRedact(text).includes(fragment)) continue;
        mainHid++;
        const head = redactSecrets(text);
        if (head.includes(fragment)) leaked.push(`${JSON.stringify(text)} -> ${JSON.stringify(head)}`);
      }
    }
    expect(mainHid).toBeGreaterThan(1_000);
    expect(leaked.length, leaked.slice(0, 10).join("\n")).toBe(0);
  });

  // 283-S1-2: the line redactor holds a line's trailing credential label back for the value on the next line; the
  // label is now found by reading backwards. Over generated label lines and value lines, it hides what main's hid.
  it("the bounded line redactor hides every planted value main's hid, a label and its value on separate lines", () => {
    const linesOf = (make: typeof createBoundedLineRedactor, text: string): string => {
      let out = "";
      const redactor = make({ write: (chunk) => { out += chunk; } });
      redactor.write(text);
      redactor.end();
      return out;
    };
    const labels = [...LEADING_WORDS, "mytoken", "secret_secret_key", "my-api-key", "x"];
    const secret = "Zq9wX7vB3nM5kL2p";
    let compared = 0;
    let mainHid = 0;
    for (const label of labels) for (const sep of [...SEPARATORS, ":\n", "=\n\n", ": \n"]) for (const lead of ["", "log: ", "a "]) {
      const text = `${lead}${label}${sep}\n${secret}\nnext line\n`;
      const main = linesOf(mainLines, text), head = linesOf(createBoundedLineRedactor, text);
      compared++;
      if (!main.includes(secret)) {
        mainHid++;
        expect(head, JSON.stringify(text)).not.toContain(secret);
      }
    }
    expect(compared).toBeGreaterThan(500);
    expect(mainHid).toBeGreaterThan(100);
  });

  // GitLab #2176: the line redactor now carries an open private-key block across lines and prints nothing inside it. That
  // only adds hiding: around and between generated blocks (an END line with text after it, a block cut short, a label
  // before the BEGIN line and its value after the END), every planted value main's line redactor hid stays hidden, at
  // varied chunk sizes, except where a GitLab #1853 release predicate allows it.
  describe("the bounded line redactor hides every planted value main's hid around private-key blocks", () => {
    const linesOf = (make: typeof createBoundedLineRedactor, text: string, sizes: readonly number[]): string => {
      let out = "";
      const redactor = make({ write: (chunk) => { out += chunk; } });
      for (let at = 0, i = 0; at < text.length; i++) {
        const size = sizes[i % sizes.length]!;
        redactor.write(text.slice(at, at + size));
        at += size;
      }
      redactor.end();
      return out;
    };
    const rows = corpus().filter((_row, index) => index % 23 === 0);
    const blocks = [
      (row: Input) => `${row.text}\n-----BEGIN RSA PRIVATE KEY-----\nMIIEMadeUpBody0123\n-----END RSA PRIVATE KEY-----${row.text}\n${row.text}\n`,
      (row: Input) => `password:\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYMadeUpBody\n-----END PGP PRIVATE KEY BLOCK-----\n${row.text}\n`,
      (row: Input) => `${row.text}\ntoken: -----BEGIN EC PRIVATE KEY-----\nMHcMadeUpBody\n${row.text}\n`,
      (row: Input) => `-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY----- ${row.text}\n-----BEGIN OPENSSH PRIVATE KEY-----x\n${row.text}`,
    ];
    // One test a block shape, each text read once: all of them in one test came within two seconds of the test timeout on a
    // hosted runner.
    interface Read { compared: number; mainHid: number; leaked: string[] }
    const known = new Map<number, Read>();
    const readBlock = (index: number): Read => {
      const before = known.get(index);
      if (before !== undefined) return before;
      const read: Read = { compared: 0, mainHid: 0, leaked: [] };
      for (const [at, row] of rows.entries()) {
        const text = blocks[index]!(row);
        // The chunk sizes vary with the text's place among all of them.
        const sizes = [1 + (((at * blocks.length + index) * 7 + index) % 37), 3, 64];
        const main = linesOf(mainLines, text, sizes), head = linesOf(createBoundedLineRedactor, text, sizes);
        read.compared++;
        if (main.includes(row.canary)) continue;
        read.mainHid++;
        const released = releasable(row.text).some((region) => region.includes(row.canary));
        if (head.includes(row.canary) && !released) read.leaked.push(`${JSON.stringify(text)} -> ${JSON.stringify(head)}`);
      }
      known.set(index, read);
      return read;
    };
    it.each(blocks.map((_make, index) => index))("block shape %i", (index) => {
      const { leaked } = readBlock(index);
      expect(leaked.length, leaked.slice(0, 5).join("\n")).toBe(0);
    });
    it("compares enough texts, most of which main hides", () => {
      const reads = blocks.map((_make, index) => readBlock(index));
      expect(reads.reduce((sum, { compared }) => sum + compared, 0)).toBeGreaterThan(3_000);
      expect(reads.reduce((sum, { mainHid }) => sum + mainHid, 0)).toBeGreaterThan(2_000);
    });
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

// GitLab #2252: the line redactor (corpus-m8's CI log forwarder) is held to main 1a3353729's whole-text scrub, pinned byte
// for byte by blob id. Over generated streams of hiding contexts (key blocks in several shapes, Authorization headers on one
// line and across a line break, a credential word glued to a vendor key) with their planted values repeated on later lines
// in several surroundings, written in chunks of every size from 1 to 1,000 and at two line caps, no 8 characters of a
// planted value print that the whole-text scrub hid. A streaming redactor prints a line before it reads the next, so a
// value is planted before its repeats; a value printed before the text that hides it stays printed (GitLab #2274).
describe("the bounded line redactor shows nothing main's whole-text scrub hid (GitLab #2252)", () => {
  const PINNED = join(HERE, "__fixtures__", "secret-redact-main-1a3353729", "secret-redact.ts.pinned");
  let wholeMain: typeof redactSecrets;
  let linesMain: typeof createBoundedLineRedactor;
  let pinnedDir: string;
  beforeAll(async () => {
    const bytes = readFileSync(PINNED);
    expect(gitBlobId(bytes), "secret-redact.ts.pinned is not main 1a3353729's src/secret-redact.ts byte for byte").toBe("033bc9f9be7baa4062170e07dc0833ac4e79101e");
    pinnedDir = mkdtempSync(join(tmpdir(), "harvey-secret-redact-1a3353729-"));
    writeFileSync(join(pinnedDir, "secret-redact.ts"), bytes);
    const pinned = (await import(join(pinnedDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets; createBoundedLineRedactor: typeof createBoundedLineRedactor };
    wholeMain = pinned.redactSecrets;
    linesMain = pinned.createBoundedLineRedactor;
  });
  afterAll(() => {
    rmSync(pinnedDir, { recursive: true, force: true });
  });

  it("over generated streams, at every chunk size from 1 to 1,000", () => {
    let seed = 0x2252;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T,>(list: readonly T[]): T => list[Math.floor(rand() * list.length)]!;
    let serial = 0;
    const value = (): string => `Zq9${(serial++).toString(36).padStart(4, "0")}Pl${Math.floor(rand() * 1e6).toString(36)}x`;
    // A value of letters only, which this tree's URL rule releases as a one-word user name (353-R1-1).
    const letters = (): string => value().replace(/\d/g, (digit) => "qwertyuiop"[Number(digit)]!);
    type Unit = { kind: string; text: string; planted: string[] };
    const LABELS = ["RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "ENCRYPTED PRIVATE KEY"];
    const VENDOR_GLUE = "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1";
    const units: (() => Unit)[] = [
      () => {
        const label = pick(LABELS), body = [value(), value(), `MIIE${value()}`], eol = pick(["\n", "\r\n"]);
        return { kind: "key block", text: `-----BEGIN ${label}-----${eol}${body.join(eol)}${eol}-----END ${label}-----`, planted: body };
      },
      () => {
        const label = pick(LABELS), body = [value(), value()];
        return { kind: "escaped key block", text: `"key":"-----BEGIN ${label}-----\\n${body.join("\\n")}\\n-----END ${label}-----\\n"`, planted: body };
      },
      () => {
        const label = pick(LABELS), body = [value()];
        return { kind: "inline key block", text: `x -----BEGIN ${label}----- ${body[0]} -----END ${label}----- tail`, planted: body };
      },
      // An END naming another label, and an END line with a sixth dash, as the security review of !346 probed.
      () => {
        const body = [value(), value()];
        return { kind: "foreign END", text: `-----BEGIN RSA PRIVATE KEY-----\n${body[0]}\n-----END EC PRIVATE KEY-----\n${body[1]}\n-----END RSA PRIVATE KEY-----`, planted: body };
      },
      () => {
        const body = [value()];
        return { kind: "sixth-dash END", text: `-----BEGIN RSA PRIVATE KEY-----\n${body[0]}\n-----END RSA PRIVATE KEY------`, planted: body };
      },
      () => {
        const label = pick(LABELS), body = [value()];
        return { kind: "indented key block", text: `  key: |\n    -----BEGIN ${label}-----\n    ${body[0]}  "${value()}",x;\n    -----END ${label}----- after`, planted: body };
      },
      ...([
        ["scheme =", (v: string) => `Authorization: Bearer = ${v}`],
        ["scheme word", (v: string) => `authorization: Bearer token ${v}`],
        ["JSON headers", (v: string) => `{"authorization":"Bearer abc","x-request-id":"r-${Math.floor(rand() * 999)}","x-api-key":"${v}"}`],
        ["Basic on the next line", (v: string) => `Authorization: Basic\n ${v}`],
        ["scheme on the next line", (v: string) => `authorization:\n${"\n".repeat(Math.floor(rand() * 3))}Bearer = ${v}`],
        ["scheme CRLF", (v: string) => `Authorization: Bearer = ${v}\r`],
        ["inside value", (v: string) => `${VENDOR_GLUE} secret_key='abc,token='${v}'`],
        // A label ending a line longer than the line cap below, the value on the next line.
        ["label ends a long line", (v: string) => `${"y ".repeat(30)}password:\n${v}`],
        ["Authorization ends a long line", (v: string) => `${"y ".repeat(30)}authorization:\n\nBearer = ${v}`],
        // 353-R1-1, 353-S1-1: an inside value whose label ends the line before (a held label or hideNextValue).
        ["inside value, label on the line before", (v: string) => `${VENDOR_GLUE}\ntoken Zq9tokenvalue,password:\n${v}`],
        ["inside value after a quote, label on the line before", (v: string) => `${VENDOR_GLUE} secret_key='abc,token=\n'${v}'`],
        ["inside value, colon label on the line before", (v: string) => `${VENDOR_GLUE} secret_key='abc,token:\n${v}`],
      ] as const).map(([kind, shape]) => (): Unit => {
        const v = value();
        return { kind, text: shape(v), planted: [v] };
      }),
      // 353-S2-1, 353-R2-1: held values that start with dashes, `BEGIN` after them or not.
      ...([
        ["dash-led inside value after a quote", (v: string) => `${VENDOR_GLUE} secret_key='abc,token=\n'${v}'`],
        ["dash-led inside value, colon label", (v: string) => `${VENDOR_GLUE} secret_key='abc,token:\n${v}`],
        ["dash-led inside value, hidden label", (v: string) => `${VENDOR_GLUE}\ntoken Zq9tokenvalue,password:\n${v}`],
      ] as const).map(([kind, shape]) => (): Unit => {
        const v = `${pick(["-----", "------", "-----BEGIN"])}${value()}`;
        return { kind, text: shape(v), planted: [v] };
      }),
      // 353-R1-1: the carried path's lost piece, repeated later in a URL's user-name slot (`repeats` below).
      () => {
        const v = letters();
        return { kind: "lost piece", text: `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=${v}`, planted: [v] };
      },
    ];
    const repeats = [(v: string) => `retry with ${v}`, (v: string) => `"${v}"`, (v: string) => `x=${v}&y`, (v: string) => v, (v: string) => `\t${v}\r`, (v: string) => `prefix${v}suffix`, (v: string) => `${"y".repeat(500)} ${v}`,
      (v: string) => `clone ${pick(["https", "git+ssh", "npm"])}://${v}@example.com/acme/repo.git`];
    const filler = (): string => pick(["ordinary log line", "", "  at foo (bar.js:1:2)", "PASS src/a.test.ts", "token: short", "password reset ok"]);
    const linesOf = (make: typeof createBoundedLineRedactor, text: string, size: (i: number) => number, maxLineChars?: number): string => {
      let out = "";
      const redactor = make({ write: (chunk) => { out += chunk; }, maxLineChars });
      for (let at = 0, i = 0; at < text.length; i++) {
        redactor.write(text.slice(at, at + size(i)));
        at += size(i);
      }
      redactor.end();
      return out;
    };
    const windows = (v: string): string[] => Array.from({ length: v.length - 7 }, (_, i) => v.slice(i, i + 8));
    const byKind = new Map<string, { wholeHid: number; mainLinesShowed: number; leaked: number }>();
    let wholeHid = 0;
    let mainLinesShowed = 0;
    const sizes = new Set<number>();
    const leaked: string[] = [];
    const judge = (kind: string, planted: readonly string[], text: string, size: (i: number) => number, maxLineChars?: number): void => {
      const whole = wholeMain(text);
      const head = linesOf(createBoundedLineRedactor, text, size, maxLineChars);
      const mainLines = linesOf(linesMain, text, size, maxLineChars);
      for (const v of planted) {
        if (windows(v).some((part) => whole.includes(part))) continue;
        const row = byKind.get(kind) ?? { wholeHid: 0, mainLinesShowed: 0, leaked: 0 };
        byKind.set(kind, row);
        wholeHid++;
        row.wholeHid++;
        if (windows(v).some((part) => mainLines.includes(part))) {
          mainLinesShowed++;
          row.mainLinesShowed++;
        }
        if (windows(v).some((part) => head.includes(part))) {
          row.leaked++;
          leaked.push(`${kind}: ${JSON.stringify(text.slice(0, 600))} -> ${JSON.stringify(head.slice(0, 600))}`);
        }
      }
    };
    for (let run = 0; run < 2_000; run++) {
      const placed = Array.from({ length: 1 + Math.floor(rand() * 3) }, () => pick(units)());
      const parts = placed.flatMap((unit) => [filler(), unit.text]);
      for (const unit of placed) for (const v of unit.planted) if (rand() < 0.8) parts.push(filler(), pick(repeats)(v));
      parts.push("last line");
      const text = `${parts.join(pick(["\n", "\n", "\r\n"]))}\n`;
      const fixed = 1 + (run % 1_000);
      sizes.add(fixed);
      const size = run % 3 === 1 ? (i: number) => 1 + ((i * 7 + run) % 41) : () => fixed;
      for (const unit of placed) judge(unit.kind, unit.planted, text, size, run % 4 === 3 ? 40 : undefined);
    }
    // 353-S1-1: a label held from the line before, then a line longer than COVER_BUDGET (280,000 characters) whose first
    // value it reads: few runs, since each line is long.
    for (const [index, held] of ["Authorization: Bearer\n= ", "Authorization: Basic\n: ", "authorization:\n\nBearer = "].entries()) {
      for (const [chunk, maxLineChars] of [[997, undefined], [65_536, undefined], [7, 64]] as const) {
        const v = value();
        judge("held label before a line past the budget", [v], `${held}${v} ${"y ".repeat(140_000)}\nlater ${v}\nend\n`, () => chunk + index, maxLineChars);
      }
    }
    const kinds = JSON.stringify(Object.fromEntries(byKind));
    expect(sizes.size).toBe(1_000);
    expect(wholeHid).toBeGreaterThan(4_000);
    // The generator reaches the defect: main's own line redactor shows most of these values, and every shape added for
    // 353-R1-1 and 353-S1-1 is reached (main's line redactor shows its values).
    expect(mainLinesShowed).toBeGreaterThan(wholeHid / 2);
    for (const kind of ["lost piece", "inside value, label on the line before", "inside value after a quote, label on the line before", "inside value, colon label on the line before", "held label before a line past the budget",
      "dash-led inside value after a quote", "dash-led inside value, colon label", "dash-led inside value, hidden label"]) {
      expect(byKind.get(kind)?.mainLinesShowed ?? 0, `${kind}: ${kinds}`).toBeGreaterThan(0);
    }
    expect(leaked.length, `${kinds}\n${leaked.slice(0, 3).join("\n")}`).toBe(0);
  });

  // Review 353-R2-2, the other side of the invariant: the line redactor hides on a later line nothing main's whole-text
  // scrub shows there. Over generated streams of ordinary CI-log lines that end in a label word (vitest, pnpm, a password
  // prompt), short lost pieces, and the credential shapes whose values are carried, followed by prose that repeats their
  // words, every line the line redactor prints equals main's whole-text line, or main's own line redactor's line (its
  // in-place hiding of a value right after a label, and its rendering of a lost piece's own line). Nothing planted prints.
  // Key blocks and lines past the cap are left out: their lines are printed differently by design (GitLab #2176, the cap).
  it("hides on later lines nothing main's whole-text scrub shows, over generated CI-log streams", () => {
    let seed = 0x3532;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T,>(list: readonly T[]): T => list[Math.floor(rand() * list.length)]!;
    let serial = 0;
    const value = (): string => `Zq9${(serial++).toString(36).padStart(4, "0")}Ov${Math.floor(rand() * 1e6).toString(36)}x`;
    const glue = "sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1";
    const units: (() => { text: string; planted: string[] })[] = [
      () => ({ text: " ✓ src/auth.test.ts > rotates the refresh token\nIntegration suite for billing", planted: [] }),
      () => ({ text: "Fetching the registry auth token\nProgress: resolved 1, reused 0, downloaded 0, added 0", planted: [] }),
      () => ({ text: "Enter password:\nAuthentication succeeded", planted: [] }),
      () => ({ text: "Checking the secret store\nConnection established to vault", planted: [] }),
      () => ({ text: `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=${pick(["e,", "ab", ", t"])}ghp_ABCDEFGHIJKLMNOPQRSTUV`, planted: [] }),
      () => { const v = value(); return { text: `Authorization: Bearer = ${v}`, planted: [v] }; },
      () => { const v = value(); return { text: `token Zq9tokenvalue,password:\n${v}`, planted: [v] }; },
      () => { const v = value(); return { text: `${glue} secret_key='abc,token='${v}'`, planted: [v] }; },
      () => { const v = value().replace(/\d/g, (digit) => "qwertyuiop"[Number(digit)]!); return { text: `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=${v}`, planted: [v] }; },
      () => { const v = `-----${value()}`; return { text: `${glue} secret_key='abc,token=\n'${v}'`, planted: [v] }; },
    ];
    const prose = ["Progress: resolved 57, reused 50, downloaded 7, added 0", "Integration suite finished", "Authentication succeeded for the second host",
      "here, there, everywhere, more", "Connection established to vault again", " Test Files  2 passed (2)", "ordinary log line", "Successfully installed dependencies"];
    const repeats = [(v: string) => `retry with ${v}`, (v: string) => `clone https://${v}@example.com/acme/repo.git`, (v: string) => `x=${v}&y`];
    const linesOf = (make: typeof createBoundedLineRedactor, text: string, size: number): string => {
      let out = "";
      const redactor = make({ write: (chunk) => { out += chunk; } });
      for (let at = 0; at < text.length; at += size) redactor.write(text.slice(at, at + size));
      redactor.end();
      return out;
    };
    const windows = (v: string): string[] => Array.from({ length: v.length - 7 }, (_, i) => v.slice(i, i + 8));
    let compared = 0;
    let wholeHid = 0;
    const overHidden: string[] = [];
    const leaked: string[] = [];
    for (let run = 0; run < 1_500; run++) {
      const placed = Array.from({ length: 1 + Math.floor(rand() * 3) }, () => pick(units)());
      const parts = placed.flatMap((unit) => [pick(prose), unit.text]);
      for (const unit of placed) for (const v of unit.planted) if (rand() < 0.8) parts.push(pick(prose), pick(repeats)(v));
      parts.push(pick(prose), pick(prose), pick(prose));
      const text = `${parts.join("\n")}\n`;
      const size = 1 + ((run * 13) % 997);
      const whole = wholeMain(text), head = linesOf(createBoundedLineRedactor, text, size), mainLines = linesOf(linesMain, text, size);
      const w = whole.split("\n"), h = head.split("\n"), m = mainLines.split("\n");
      expect(h.length, JSON.stringify(text)).toBe(w.length);
      for (let i = 0; i < w.length; i++) {
        compared++;
        if (h[i] !== w[i] && h[i] !== m[i]) overHidden.push(`line ${i} of ${JSON.stringify(text)}: whole ${JSON.stringify(w[i])}, head ${JSON.stringify(h[i])}, main's lines ${JSON.stringify(m[i])}`);
      }
      for (const v of placed.flatMap((unit) => unit.planted)) {
        if (windows(v).some((part) => whole.includes(part))) continue;
        wholeHid++;
        if (windows(v).some((part) => head.includes(part))) leaked.push(`${JSON.stringify(text)} -> ${JSON.stringify(head)}`);
      }
    }
    expect(compared).toBeGreaterThan(10_000);
    expect(wholeHid).toBeGreaterThan(500);
    expect(leaked.length, leaked.slice(0, 3).join("\n")).toBe(0);
    expect(overHidden.length, overHidden.slice(0, 5).join("\n")).toBe(0);
  });

  // Review 353-R1-2: the line redactor withholds where the whole-text scrub hides everything (past COVER_BUDGET of its
  // distinct after-pass values), and not before: distinct key blocks and distinct scheme credential values, each a
  // stream of n units and then a canary line. MEASURED 2026-11-27 by binary search over n from 1 to 1,500: main's scrub
  // first hides the canary at 573 blocks and 1,155 scheme values, and so does the line redactor (99e34adc7: 651 blocks).
  // The pinned redactor makes those points fixed, so each side of each is checked here (a search ran past 30 s under
  // load). Each distinct value is counted once, as the scrub counts it, so a block printed again and again never withholds.
  it("withholds where main's whole-text scrub hides everything, and not before", () => {
    const linesOf = (text: string): string => {
      let out = "";
      const redactor = createBoundedLineRedactor({ write: (chunk) => { out += chunk; } });
      for (let at = 0; at < text.length; at += 4_096) redactor.write(text.slice(at, at + 4_096));
      redactor.end();
      return out;
    };
    const streams: [string, number, (n: number) => string][] = [
      ["distinct key blocks", 573, (n) => Array.from({ length: n }, (_, i) => ["-----BEGIN EC PRIVATE KEY-----", ...[0, 1, 2].map((k) => `MHc${i.toString(36).padStart(5, "0")}k${k}${"B".repeat(56)}`), "-----END EC PRIVATE KEY-----"].join("\n")).join("\nok\n")],
      ["distinct scheme values", 1_155, (n) => Array.from({ length: n }, (_, i) => `Authorization: Bearer = Zq9${i.toString(36).padStart(5, "0")}DistinctBearerValue${"C".repeat(200)}`).join("\n")],
    ];
    for (const [name, threshold, stream] of streams) {
      const text = (n: number): string => `${stream(n)}\nCANARY after the units\n`;
      for (const [n, shown] of [[threshold - 1, true], [threshold, false]] as const) {
        expect(wholeMain(text(n)).includes("CANARY"), `${name}: main's scrub at ${n}`).toBe(shown);
        expect(linesOf(text(n)).includes("CANARY"), `${name}: the line redactor at ${n}`).toBe(shown);
      }
    }
    const key = ["-----BEGIN RSA PRIVATE KEY-----", ...Array.from({ length: 25 }, (_, i) => `MIIEfixture${i.toString().padStart(2, "0")}${"A".repeat(53)}`), "-----END RSA PRIVATE KEY-----"].join("\n");
    const repeated = `${Array.from({ length: 400 }, () => key).join("\n")}\nCANARY after the units\n`;
    expect(wholeMain(repeated)).toContain("CANARY");
    expect(linesOf(repeated)).toContain("CANARY");
  });
});

// GitLab #2188 fix round 1: the fix pipeline's evidence tail on main 6b3e24eb1 was the whole capture redacted, then cut
// to 50 lines. redactSecretsTail reads at most the last 1 MiB. Over generated captures longer than that, with the
// window's nominal start placed inside a planted unit (a key block's BEGIN line, a credential and its label, a minified
// JSON run) and the planted values repeated unlabelled near the end, the head's tail shows no planted value, whole or in
// part, that main's tail hid. Main's redactor is pinned byte for byte, by blob id, as the f89ca6ef1 copy above is. The
// shapes GitLab #2237 names as not carried (a value the #2090 inside passes find on redactCredentialWords' carried path)
// are left out of the generator; src/fix/verify.test.ts pins that residual.
describe("redactSecretsTail hides everything main 6b3e24eb1's whole-capture tail hid (GitLab #2188)", () => {
  const PINNED = join(HERE, "__fixtures__", "secret-redact-main-6b3e24eb1", "secret-redact.ts.pinned");
  let tailMain: (text: string) => string;
  let pinnedDir: string;
  beforeAll(async () => {
    const bytes = readFileSync(PINNED);
    expect(gitBlobId(bytes), "secret-redact.ts.pinned is not main 6b3e24eb1's src/secret-redact.ts byte for byte").toBe("bde4727dd5ca3393596bb1ad18ad9eeb6d68f12b");
    pinnedDir = mkdtempSync(join(tmpdir(), "harvey-secret-redact-6b3e24eb1-"));
    writeFileSync(join(pinnedDir, "secret-redact.ts"), bytes);
    const pinned = (await import(join(pinnedDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets };
    tailMain = (text) => pinned.redactSecrets(text).split("\n").slice(-50).join("\n");
  });
  afterAll(() => {
    rmSync(pinnedDir, { recursive: true, force: true });
  });

  it("shows no planted value main's tail hid, over generated captures past the window", () => {
    const WINDOW = 1_048_576;
    let seed = 0x2188;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T,>(list: readonly T[]): T => list[Math.floor(rand() * list.length)]!;
    let serial = 0;
    const value = (): string => `Zq9${(serial++).toString(36).padStart(5, "0")}Plant${Math.floor(rand() * 1e6).toString(36)}`;
    // A unit is its text and the values it plants.
    type Unit = { text: string; planted: string[] };
    const keyUnit = (): Unit => {
      const label = pick(["RSA PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "ENCRYPTED PRIVATE KEY", "EC PRIVATE KEY"]);
      const body = Array.from({ length: 4 + Math.floor(rand() * 12) }, () => `MIIE${value()}${"Ab9".repeat(12)}`);
      const separator = rand() < 0.3 ? "\\n" : "\n";
      return { text: `-----BEGIN ${label}-----${separator}${body.join(separator)}${separator}-----END ${label}-----`, planted: body };
    };
    const units: (() => Unit)[] = [
      keyUnit,
      () => {
        const v = value();
        return { text: `Authorization: Bearer = ${v}`, planted: [v] };
      },
      () => {
        const v = value();
        return { text: `authorization: Bearer token ${v}`, planted: [v] };
      },
      () => {
        const v = value();
        return { text: pick([`password=${v}`, `token: ${v}`, `deploy secret_key = '${v}'`, `x,api_key\t=\n ${v} tail`, `token:\n\n   ${v}`, `Authorization: Basic\n ${v}`]), planted: [v] };
      },
      () => ({ text: `{"blob":"${"x1".repeat(5_000 + Math.floor(rand() * 40_000))}"}`, planted: [] }),
      // GitLab #2250: scheme tails that differ before their first credential value (a request id), read from that value.
      () => {
        const v = value();
        return { text: `{"authorization":"Bearer Zq9fixed-token","x-request-id":"r-${Math.floor(rand() * 1e6)}","x-api-key":"${v}"}`, planted: [v] };
      },
      () => {
        const v = value();
        return { text: `authorization: Bearer ${Math.floor(rand() * 1e6)}-x \${token} $pwd=${v} /etc/passwd=${v}Q secret_${v}: ${v}Z`, planted: [v] };
      },
    ];
    const filler = (length: number): string => {
      const shape = pick(["ordinary words of a passing test log line ", " ", "y", "a1b2c3d4"]);
      return shape.repeat(Math.ceil(length / shape.length)).slice(0, length);
    };
    let mainHid = 0;
    const leaked: string[] = [];
    for (let run = 0; run < 14; run++) {
      const early = Array.from({ length: 6 }, () => pick(units)());
      // Every third run puts the nominal start on the BEGIN line of a key block (342-R1-1).
      const onBegin = run % 3 === 0;
      const target = onBegin ? keyUnit() : pick(units)();
      const late = Array.from({ length: 4 }, () => pick(units)());
      const planted = [...early, target, ...late].flatMap((unit) => unit.planted);
      const repeats = planted.filter(() => rand() < 0.5).map((v) => pick(["retry with ", "expected ", "GOOGLE_KEY_B64 "]) + v);
      const tailText = `\n${[...late.map((unit) => unit.text), ...repeats].join("\n")}\nlast line\n`;
      const offset = Math.floor(rand() * ((onBegin ? target.text.indexOf("-----", 5) : target.text.length) + 1));
      // Ten long lines between the target and the late units, so the 50 lines kept reach back past the start.
      const padLength = WINDOW + offset - target.text.length - tailText.length - 1;
      const lineLength = Math.floor((padLength - 9) / 10);
      const pad = [filler(padLength - 9 - lineLength * 9), ...Array.from({ length: 9 }, () => filler(lineLength))].join("\n");
      const text = `${early.map((unit) => unit.text).join("\n")}\n${filler(80_000)}\n${target.text}\n${pad}${tailText}`;
      expect(text.length - WINDOW - text.lastIndexOf(target.text)).toBe(offset);
      const main = tailMain(text);
      const head = redactSecretsTail(text, 50);
      for (const v of planted) {
        const parts = [v, v.slice(0, 16), v.slice(-16)];
        if (parts.some((part) => main.includes(part))) continue;
        mainHid++;
        if (parts.some((part) => head.includes(part))) leaked.push(`run ${run} offset ${offset} in ${JSON.stringify(target.text.slice(0, 40))}: ${v}`);
      }
    }
    expect(mainHid).toBeGreaterThan(60);
    expect(leaked.length, leaked.slice(0, 5).join("\n")).toBe(0);
  });
});
