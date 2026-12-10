import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { postFindingsGithub, type GhApi } from "./review-threads-github.js";
import { parseVerdict } from "./review-threads.js";
import { redactedLines } from "./scan/source-excerpt.js";
import { createBoundedLineRedactor, hideQuotedValues, redactSecrets } from "./secret-redact.js";

// GitLab #2756: credential shapes main's redactor and GitHub egress check left readable (a suffixed name, a wrapped or
// annotated value, a setter's second argument, a positional credential, a heredoc, a value on the next line, a quoted
// value of several words after a compound name, and the rest the issue lists). The change only ADDS hidden ranges, so
// this tree must hide and refuse a superset of what main hides and refuses. Main's two files are pinned byte for byte
// (checked by git blob id against main 9f33cc921) and loaded from a temporary copy; the `.pinned` extension keeps them out
// of typecheck, lint, knip and the duplication check. Every planted value is built from pieces, so this file holds no
// whole credential-shaped literal.
const MAIN_BLOBS = { "secret-redact.ts": "af883891da807a5d9c6c354631833c83a35f9e2c", "review-threads-github.ts": "bbdcbede74fec9a6e2e7f2a136db8288b4742309" } as const;
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "__fixtures__", "secret-redact-main-9f33cc921");
const gitBlobId = (bytes: Buffer): string => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");

let mainRedact: typeof redactSecrets;
let mainPost: typeof postFindingsGithub;
let mainDir: string;
beforeAll(async () => {
  mainDir = mkdtempSync(join(tmpdir(), "harvey-wide-shapes-main-"));
  for (const [name, blob] of Object.entries(MAIN_BLOBS)) {
    const bytes = readFileSync(join(FIXTURE, `${name}.pinned`));
    expect(gitBlobId(bytes), `${name}.pinned is not main's ${name} byte for byte`).toBe(blob);
    writeFileSync(join(mainDir, name), bytes.toString("utf8").replace('from "./review-threads.js"', `from "${HERE}/review-threads.js"`));
  }
  mainRedact = ((await import(join(mainDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets }).redactSecrets;
  mainPost = ((await import(join(mainDir, "review-threads-github.ts"))) as { postFindingsGithub: typeof postFindingsGithub }).postFindingsGithub;
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

const NO_THREADS: GhApi = { graphql: (document) => (document === "threads" ? { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } } : {}) };
// Whether the egress check refuses `why` as one finding's text (a dry run, so nothing is written either way).
const refuses = (post: typeof postFindingsGithub, why: string): boolean => {
  const findings = parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why }] });
  try {
    post(NO_THREADS, { owner: "o", name: "n" }, 9, findings, true, []);
    return false;
  } catch (e) {
    if (!/refusing to publish/.test((e as Error).message)) throw e;
    return true;
  }
};

// Every visible piece of `head`'s output sits inside a visible piece of `main`'s, in order: a character main hides is not
// shown at head.
const shownInside = (head: string, main: string): boolean => {
  const mine = head.split("[REDACTED]");
  const theirs = main.split("[REDACTED]");
  let at = 0;
  let offset = 0;
  for (const piece of mine) {
    let found = theirs[at]!.indexOf(piece, offset);
    while (found < 0 && at < theirs.length - 1) {
      at++;
      offset = 0;
      found = theirs[at]!.indexOf(piece, offset);
    }
    if (found < 0) return false;
    offset = found + piece.length;
  }
  return true;
};

const V = "Zq9" + "wX7" + "vB3n";
const SPACED = "Zq9 " + "wX7 " + "vB3n";

describe("the shapes GitLab #2756 lists are hidden in the report and refused by the GitHub egress check", () => {
  const shapes: [string, string][] = [
    ["a name with a digit suffix", `password2 = "${V}"`],
    ["a bare value under a digit suffix", `password2=${V}`],
    ["a name with an environment suffix", `PASSWORD_PROD=${V}`],
    ["a quoted value of several words under a suffixed name", `PASSWORD_PROD="${SPACED}"`],
    ["a suffixed name and a colon", `db_password_2: ${V}`],
    ["a suffixed key name", `SECRET_KEY_2=${V}`],
    ["a value wrapped in a call", `password = String("${V}")`],
    ["a value wrapped in a decoder", `passphrase = decode("${V}")`],
    ["an angle-bracket cast", `passphrase = <string>"${V}"`],
    ["a parenthesised cast", `passphrase = (string) "${V}"`],
    ["a Python conversion of several words", `password = str("${SPACED}")`],
    ["a TypeScript annotation", `password: string = "${V}"`],
    ["a TypeScript annotation and several words", `const passphrase: string = "${SPACED}"`],
    ["an annotated compound name", `let apiToken: string = '${SPACED}'`],
    ["a setter's bare second argument", `.set("passphrase", ${V})`],
    ["a map put's bare second argument", `config.put("password", ${V})`],
    ["a positional credential", `connect("db.example", "admin", "${V}")`],
    ["a positional credential of several words", `client.login("svc", "${SPACED}")`],
    ["a heredoc after a credential name", `PASSWORD=$(cat <<EOF\n${V}\nEOF\n)`],
    ["a Ruby squiggly heredoc", `password = <<~PW\n  ${SPACED}\nPW`],
    ["a heredoc written to a credential file", `cat > secret.txt <<EOF\n${V}\nEOF`],
    ["a value on the line after its name", `passphrase:\n  ${V}`],
    ["a value on the line after a suffixed name", `password_prod =\n  ${V}`],
    ["several words after dbPassword", `dbPassword = "${SPACED}"`],
    ["several words after apiToken", `apiToken: '${SPACED}'`],
    ["several words under a quoted compound key", `{"dbPassword": "${SPACED}"}`],
    ["a bare value after =>", `passphrase => ${V}`],
    ["a bare value after => under a symbol key", `:api_token => ${V}`],
    ["a bare value after !", `passphrase = !${V}`],
    ["a bare value after @", `passphrase = @${V}`],
    ["a bare value after $", `passphrase = $${V}`],
    ["a value after @ behind a colon", `signingKey: @${V}`],
    ["await and a quoted value", `passphrase = await '${V}'`],
    ["await and several words", `password = await '${SPACED}'`],
    ["a string joined onto an empty string", `passphrase = "" + "${V}"`],
    ["several words joined onto an empty string", `password = '' + '${SPACED}'`],
    ["--secret-key and a value", `aws configure --secret-key ${V}`],
    ["--aws-secret-access-key and a value", `--aws-secret-access-key ${V}`],
    ["the Ocp-Apim-Subscription-Key header", `Ocp-Apim-Subscription-Key: ${V}`],
    ["the Ocp-Apim-Subscription-Key key quoted", `"Ocp-Apim-Subscription-Key": "${V}"`],
    ["a double-escaped JSON key", `{\\\\"password\\\\": \\\\"${SPACED}\\\\"}`],
    ["a double-escaped JSON key with no blank", `{\\\\"passphrase\\\\":\\\\"${V}\\\\"}`],
    ["the >>>= operator", `passphrase >>>= ${V}`],
    ["the -> operator and a quoted value", `passphrase -> "${V}"`],
    ["the -> operator and a bare value", `password -> ${V}`],
    ["a context-free -p and a value", `run it with -p ${V}`],
    ["a context-free attached -p", `start -p${V} now`],
    ["a ; inside double quotes before mysql's -p", `mysql -e "select 1; select 2" -p${V} db`],
    ["a ; inside single quotes before mysql's -p", `mysql --init-command='SET a=1;' -p${V}`],
    ["a letters-only password after a quoted ; and mysql's -p", `mysql -e "select 1;" -p${"lettersonly" + "pass"} db`],
  ];
  const hiddenValue = (shape: string): string => (shape.includes(V) ? V : shape.includes(SPACED) ? SPACED : "lettersonly" + "pass");
  const visible = (out: string, value: string): string[] => value.split(" ").filter((piece) => out.includes(piece));

  it.each(shapes)("%s: hidden in the report, refused on GitHub", (_name, shape) => {
    const out = redactSecrets(`the log held ${shape} and went on`);
    expect(visible(out, hiddenValue(shape)), out).toEqual([]);
    expect(out).toContain("[REDACTED]");
    expect(refuses(postFindingsGithub, `the log held ${shape} and went on`)).toBe(true);
  });

  // All the shapes in one text, in both orders: a verdict kept across shapes would clear a later one.
  it.each([false, true])("hides and refuses every shape of one text that holds them all (reversed: %s)", (reversed) => {
    const lines = shapes.map(([, shape]) => `see ${shape} here`);
    const text = (reversed ? [...lines].reverse() : lines).join("\n");
    const out = redactSecrets(text);
    expect(out).not.toContain(V);
    for (const piece of SPACED.split(" ")) expect(out).not.toContain(piece);
    expect(refuses(postFindingsGithub, text)).toBe(true);
  });

  // Main leaves these readable, and so does this tree: the same output, and the egress check still sends them.
  const neighbours = [
    "secrets.forEach(secret => rotate(secret))", "secrets.map(secret => secret)", "items.some(secret => !secret.rotated)",
    "users.filter(password => password.length > 12)", "const passphrase = await loadPassphrase(vault);", 'let passphrase = try keychain.get("backup")',
    "passphrase: Uint8Array;", "masterKey: CryptoKey", "def check(passphrase: Optional[bytes] = None)", "$pass .= $suffix;",
    "passphrase = passphrase or default_passphrase", "const accessKey = `${prefix}-${id}`;", "Tests pass: 1234/5678 ok",
    "mkdir -p build and mysql -p mydatabase", "gcc -O2 main.c -pthread -o app", "docker run --name db mysql:8 -p3306:3306", "ssh -p 2222 host",
    "patch -p1 < fix.diff", "The CLI accepts --password on the command line", "Use --api-key or --secret in CI", "--secret-key generation is described below",
    "the password field is rotated", "bypass = true", "compass = 'northwestern'", "cacheKey = lookupTable", "PWD=/home/app",
    '"newPassword": "New Password"', '"forgot-password": "Forgot your password?"', 'process.stderr.write("token=" + tok)',
    "console.log('Direct link token:', directLink.token);", "std::cout << KEY_SIZE << std::endl;", "cat <<EOF > README.md\nhello\nEOF",
    'client.login("svc")', "connect(host, port)", "build/pglink/lib/x-pool.js:3", "password2: string;", "token: ${v}",
  ];
  it.each(neighbours)("leaves %s as main leaves it", (body) => {
    expect(redactSecrets(body)).toBe(mainRedact(body));
    if (!refuses(mainPost, body)) expect(refuses(postFindingsGithub, body)).toBe(false);
  });

  // The two other seams that read these ranges: the line redactor (one line at a time) and hideQuotedValues (a line of a
  // larger context, as a source excerpt asks).
  it("hides the shapes in the line redactor's output, a value on the next line and a heredoc body included", () => {
    let printed = "";
    const lines = createBoundedLineRedactor({ write: (text) => { printed += text; } });
    lines.write(`start\nPASSWORD_PROD="${SPACED}"\nmysql -e "a; b" -p${V}\npassphrase:\n  ${V}\ncat > secret.txt <<'EOF'\n${V}\nline two ${V}\nEOF\nmid\n`);
    lines.write(`cat <<EOF > secret.txt\n${V}\nEOF\ndone\n`);
    lines.end();
    expect(printed).toMatch(/^start\n[\s\S]*\nEOF\nmid\n[\s\S]*\nEOF\ndone\n$/);
    for (const piece of [V, ...SPACED.split(" ")]) expect(printed).not.toContain(piece);
  });
  it("hides a heredoc body line that hideQuotedValues is asked about alone, read in its whole context", () => {
    const context = `PASSWORD=$(cat <<EOF\n${V}\nEOF\n)`;
    const at = context.indexOf(V);
    expect(hideQuotedValues(V, V, context, at)).toBe("[REDACTED]");
  });
  // A finding's source excerpt in the rendered report is read through redactedLines, one line of the file at a time.
  it("hides every shape in a source excerpt, line for line", () => {
    const file = shapes.map(([, shape]) => shape).join("\n");
    const lines = redactedLines(file);
    expect(lines).toBeDefined();
    expect(lines!.length).toBe(file.split("\n").length);
    const joined = lines!.join("\n");
    for (const piece of [V, ...SPACED.split(" "), "lettersonly" + "pass"]) expect(joined).not.toContain(piece);
  });
});

// The superset property over generated bodies: whatever main hides this tree hides, and whatever main's egress check
// refuses this tree's refuses. Seeded, at least 4,000 distinct bodies; a body joins up to three units on one line or
// several, in both orders, so a decision kept from one unit to the next would show.
function generatedBodies(count: number): string[] {
  let seed = 2_756;
  const rand = (n: number): number => {
    seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
    return seed % n;
  };
  const pick = <T,>(items: readonly T[]): T => items[rand(items.length)]!;
  const prefixes = ["", "", "const ", "let ", "export ", "  ", "cfg.", "env.", "1.", "$", "@", "{", "[", "(", '"', "'", '\\"', '\\\\"', ":", "-", "this.", "ENV['"];
  const names = ["password", "password2", "PASSWORD_PROD", "db_password_2", "dbPassword", "apiToken", "passphrase", "signingKey", "secret_key", "SECRET_KEY_2", "token", "pass", "pwd", "Ocp-Apim-Subscription-Key", "X-Api-Key", "cacheKey", "sortKey", "bypass", "compass", "label", "user", "PWD", "OLDPWD", "api_key", "client_secret", "auth"];
  const closers = ["", "", '"', "'", "]", "']", '\\"', '\\\\"', "}"];
  const annotations = ["", "", "", ": string", ": Optional[bytes]", ": Uint8Array", ": string | null"];
  const operators = ["=", " = ", ":", ": ", "=>", " => ", "->", " -> ", ">>>=", "??=", "+=", ":=", "==", " !== ", "\n  ", ":\n  ", " =\n  ", " ", "＝", "<-"];
  const wrappers = ["", "", "", "await ", "new ", "String(", "decode(", "(string) ", "<string>", "'' + ", '"" + ', "try ", "getValue("];
  const quotes = ["", "", '"', "'", "`", '\\"', '\\\\"'];
  const values = [V, SPACED, "ab cd efgh", "x", "abc12", "letters", "!" + V, "@" + V, "$" + V, "$suffix", "${HOME}", "getValue()", "process.env.X", "None", "true", "/home/app", "3306", "3306:3306", "secret", "a,b", "Zq9" + "!" + "wX7?vB"];
  const tails = ["", "", ")", ";", " and go on", '" + rest', ", other: 1 }", "\nEOF", "'", '"', "\n"];
  const commands = [`mysql -e "a; b" -p`, "mysql -p", "run -p ", "--secret-key ", "--password ", "sshpass -p ", "mkdir -p ", "docker run -p ", "gcc -p", "curl -H 'X-Api-Key: ", "cat <<EOF\n", "password = <<~PW\n", "cat > secret.txt <<'EOF'\n", "cout << KEY_SIZE; ", "connect(host, ", "client.login(\"svc\", ", ".set(\"passphrase\", ", ".set(\"user\", ", "fn(a, "];
  const unit = (): string => {
    if (rand(4) === 0) return `${pick(commands)}${pick(quotes)}${pick(values)}${pick(tails)}`;
    const quote = pick(quotes);
    return `${pick(prefixes)}${pick(names)}${pick(closers)}${pick(annotations)}${pick(operators)}${pick(wrappers)}${quote}${pick(values)}${quote}${pick(tails)}`;
  };
  const bodies = new Set<string>();
  while (bodies.size < count) {
    const units = Array.from({ length: 1 + rand(3) }, unit);
    const joiner = pick([" ", "\n", "; ", " && "]);
    bodies.add(`log: ${units.join(joiner)} end`);
    if (units.length > 1) bodies.add(`log: ${[...units].reverse().join(joiner)} end`);
  }
  return [...bodies].slice(0, count);
}

describe("this tree hides and refuses a superset of what main hides and refuses (seeded, 4,000 distinct bodies)", () => {
  const BODIES = generatedBodies(4_000);
  it("generates 4,000 distinct bodies, many of which main hides something in and many of which this tree hides more in", () => {
    expect(new Set(BODIES).size).toBe(4_000);
    expect(BODIES.filter((body) => mainRedact(body) !== body).length).toBeGreaterThan(800);
    expect(BODIES.filter((body) => redactSecrets(body) !== mainRedact(body)).length).toBeGreaterThan(500);
  });
  it.each([0, 1, 2, 3])("hides at head every character main hides (quarter %i)", (quarter) => {
    const shown = BODIES.slice(quarter * 1_000, (quarter + 1) * 1_000).filter((body) => !shownInside(redactSecrets(body), mainRedact(body)));
    expect(shown.slice(0, 5)).toEqual([]);
  });
  it.each([0, 1, 2, 3])("refuses at head every body main's egress check refuses (quarter %i)", (quarter) => {
    const sent = BODIES.slice(quarter * 1_000, (quarter + 1) * 1_000).filter((body) => refuses(mainPost, body) && !refuses(postFindingsGithub, body));
    expect(sent.slice(0, 5)).toEqual([]);
  });
  // The instrument's own failing direction: an output that shows a piece main hid is caught.
  it("counts a shown piece main hid as a failure (the comparison's own failing direction)", () => {
    expect(shownInside(`password = ${V}`, "password = [REDACTED]")).toBe(false);
    expect(shownInside("a [REDACTED] b", "a [REDACTED] b")).toBe(true);
    expect(shownInside("[REDACTED]", "a [REDACTED] b")).toBe(true);
  });
});

// Work, not wall time (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"): a stand-in for RegExp.prototype.exec
// and the string searches charges each call the characters it scanned; the work per input character may grow at most 1.5
// times from one size to the next (four times as long). A rule that scans the rest of the text again from each start grows
// it four times. MEASURED 2026-12-10 with a one-off probe on this branch: a 100 kB line of each shape below took at most
// 14 ms to redact on this Mac, against at most 9 ms on main.
describe("the shapes are read in time linear in the text (GitLab #2756)", () => {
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
  const fill = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  it.each([
    ["suffixed names and open quotes", (n: number) => fill("password2 = '", n)],
    ["suffixed names and bare values", (n: number) => fill("PASSWORD_PROD=Zq9x ", n)],
    ["annotations", (n: number) => fill("password: string = ", n)],
    ["an annotation run with no =", (n: number) => "password: " + fill("a b ", n)],
    ["wrappers", (n: number) => fill("passphrase = await new String(decode(", n)],
    ["empty strings joined on", (n: number) => "passphrase = " + fill("'' + ", n)],
    ["heredoc heads on a credential line, no terminator", (n: number) => fill("pass <<EOF ", n)],
    ["heredoc lines, no terminator", (n: number) => fill("key <<TAG\n", n)],
    ["output-stream lines", (n: number) => fill("cout << KEY_SIZE;\n", n)],
    ["names that end their line", (n: number) => fill("passphrase:\n", n)],
    ["YAML block scalars", (n: number) => fill("password: |\n", n)],
    ["keyed setters", (n: number) => fill(".set('password', ", n)],
    ["login calls", (n: number) => fill("login(a, '", n)],
    ["an unclosed login call", (n: number) => "login(" + fill("a, ", n)],
    ["a long call chain", (n: number) => fill("a.", n) + "login(x, 'y')"],
    ["long flags", (n: number) => fill("--secret-key ", n)],
    ["short flags", (n: number) => fill("x -p ", n)],
    ["short flags after quoted separators", (n: number) => "mysql " + fill("'a;' -p ", n)],
    ["a backslash run", (n: number) => "password = " + fill("\\", n) + '"'],
    ["doubly escaped quotes", (n: number) => fill('passphrase=\\\\"a ', n)],
    ["arrows", (n: number) => fill("passphrase => ", n)],
    ["sigils", (n: number) => fill("passphrase = $", n)],
    ["a long name", (n: number) => fill("a", n) + "_password2 = 'x'"],
    // Each name is the start of the value before it: one run of value characters, read from every start in it.
    ["names that are each other's values", (n: number) => fill("pwd=", n)],
    ["names and colons that are each other's values", (n: number) => fill("token:", n)],
    ["suffixed names that are each other's values", (n: number) => fill("password2=", n)],
  ])("does work in proportion to the text: %s", (_name, make) => {
    expect(growth(make, (text) => void redactSecrets(text))).toBeLessThan(1.5);
  });
  it("counts a rule that scans the rest of the text from each start as growing (the instrument's own failing direction)", () => {
    const rescanning = (text: string): void => {
      for (let i = 0; i < text.length; i += 50) text.indexOf("#", i);
    };
    expect(growth((n) => "a".repeat(n), rescanning)).toBeGreaterThan(3);
  });
  // The counter does not see the steps inside one expression, so each new expression either starts only at the start of a
  // run (a lookbehind on name characters, a literal `<<`, `(` or `-`) or is sticky, and holds no unbounded repeat that is
  // then followed by something it must match after the end of a line.
  it("anchors every new expression", () => {
    const source = readFileSync(new URL("./secret-redact.ts", import.meta.url), "utf8");
    const names = ["WIDE_HEAD", "WRAPPER", "TYPE_RUN", "HEREDOC_HEAD", "KEYED_SETTER_HEAD", "POSITIONAL_CALL_HEAD", "WIDE_LONG_FLAG_HEAD", "WIDE_SHORT_FLAG_HEAD"];
    for (const name of names) {
      const line = source.split("\n").find((l) => l.startsWith(`const ${name} = `));
      expect(line, name).toBeDefined();
      expect(/\(\?<!\[\\w\.-\]\)|\(\?<!\[\\w-\]\)|\(\?<!\[\\w\$\.\]\)|\(\?<!<\)<<|= \/\\\(|\/y;$/.test(line!), name).toBe(true);
    }
  });
});
