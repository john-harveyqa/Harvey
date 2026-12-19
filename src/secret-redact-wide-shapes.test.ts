import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { postFindingsGithub, type GhApi } from "./review-threads-github.js";
import { parseVerdict } from "./review-threads.js";
import { redactedLines } from "./scan/source-excerpt.js";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import { createBoundedLineRedactor, hideQuotedValues, redactSecrets, redactSecretsKeepingNames, redactSecretsTail } from "./secret-redact.js";

// GitLab #2756: credential shapes main's redactor and GitHub egress check left readable (a suffixed name, a wrapped or
// annotated value, a setter's second argument, a positional credential, a heredoc, a value on the next line, a quoted
// value of several words after a compound name, and the rest the issue lists). The change only ADDS hidden ranges, so
// this tree must hide and refuse a superset of what main hides and refuses. Main's two files are pinned byte for byte
// (checked by git blob id; the redactor and the excerpt are main 632be6b1e, the egress check is main 9f33cc921, before its GitLab#3029 exemption, which the GitLab#3039 rows measure) and loaded from a temporary copy; the `.pinned` extension keeps them out
// of typecheck, lint, knip and the duplication check. Every planted value is built from pieces, so this file holds no
// whole credential-shaped literal.
// The egress copy below is main 9f33cc921, which loads here against the base redactor copy: a pair that never existed on main,
// kept because the GitLab#3039 rows need an egress check from before its GitLab#3029 exemption. The folder is named for the base.
const MAIN_BLOBS = { "secret-redact.ts": "d0119683d6433c9b33863f3b36c005973432b855", "review-threads-github.ts": "bbdcbede74fec9a6e2e7f2a136db8288b4742309" } as const;
// The source excerpt is pinned the same way (main 632be6b1e, GitLab #2848): a time reference built from this tree's own
// source-excerpt.ts would slow with it, so the excerpt is timed against main's bytes.
const MAIN_EXCERPT_BLOB = "594682bf2164d5656c510c366eccd585285e321a";
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "__fixtures__", "secret-redact-main-632be6b1e");
const gitBlobId = (bytes: Buffer): string => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");

let mainRedact: typeof redactSecrets;
let mainTail: typeof redactSecretsTail;
let mainLines: typeof createBoundedLineRedactor;
let mainExcerpt: typeof redactedLines;
let mainPost: typeof postFindingsGithub;
let mainDir: string;
beforeAll(async () => {
  mainDir = mkdtempSync(join(tmpdir(), "harvey-wide-shapes-main-"));
  for (const [name, blob] of Object.entries(MAIN_BLOBS)) {
    const bytes = readFileSync(join(FIXTURE, `${name}.pinned`));
    expect(gitBlobId(bytes), `${name}.pinned is not main's ${name} byte for byte`).toBe(blob);
    writeFileSync(join(mainDir, name), bytes.toString("utf8").replace('from "./review-threads.js"', `from "${HERE}/review-threads.js"`));
  }
  const main = (await import(join(mainDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets; redactSecretsTail: typeof redactSecretsTail; createBoundedLineRedactor: typeof createBoundedLineRedactor };
  mainRedact = main.redactSecrets;
  mainTail = main.redactSecretsTail;
  mainLines = main.createBoundedLineRedactor;
  // Main's source excerpt over main's redactor; its other imports (findings, scan scope) are this tree's.
  const excerptBytes = readFileSync(join(FIXTURE, "source-excerpt.ts.pinned"));
  expect(gitBlobId(excerptBytes), "source-excerpt.ts.pinned is not main's source-excerpt.ts byte for byte").toBe(MAIN_EXCERPT_BLOB);
  const excerpt = excerptBytes.toString("utf8")
    .replace('from "../secret-redact.js"', `from "${join(mainDir, "secret-redact.ts")}"`)
    .replace(/from "\.\.\/([^"]+)"/g, (_m, path: string) => `from "${join(HERE, path)}"`)
    .replace(/from "\.\/([^"]+)"/g, (_m, path: string) => `from "${join(HERE, "scan", path)}"`);
  writeFileSync(join(mainDir, "source-excerpt.ts"), excerpt);
  mainExcerpt = ((await import(join(mainDir, "source-excerpt.ts"))) as { redactedLines: typeof redactedLines }).redactedLines;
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
    ["a Ruby squiggly heredoc", `password = <<~PW\n  ${SPACED}\nPW\n`],
    ["a heredoc written to a credential file", `cat > secret.txt <<EOF\n${V}\nEOF\n`],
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
    ["a shell ANSI-C quote, hidden with its sigil", `export TOKEN=$'${V}'`],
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
  // A stream has not printed a heredoc's terminator line when it prints the body, so the line redactor reads a heredoc as
  // main does (31-R1-1, round 2); the other shapes, a value on the next line included, are hidden there.
  it("hides the shapes in the line redactor's output, a value on the next line included", () => {
    let printed = "";
    const lines = createBoundedLineRedactor({ write: (text) => { printed += text; } });
    lines.write(`start\nPASSWORD_PROD="${SPACED}"\nmysql -e "a; b" -p${V}\npassphrase:\n  ${V}\nmid\n`);
    lines.write(`client.login("svc", "${SPACED}")\ndone\n`);
    lines.end();
    expect(printed).toMatch(/^start\n[\s\S]*\nmid\n[\s\S]*\ndone\n$/);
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

  // 31-R1-1: a shift or an append is not a heredoc, so the lines after it print as main prints them, in a whole text and
  // in a source excerpt.
  const shifts: [string, string][] = [
    ["a Ruby append", "def collect(keys)\n  out = []\n  keys.each do |key|\n    out << key\n  end\n  validate(out)\n  out\nend"],
    ["an append of a token", "tokens = []\ntokens << token\nputs tokens.size\nreturn tokens"],
    ["a shift that closes a parenthesis", "uint32_t hash(uint32_t key) {\n  uint32_t h = (key << SHIFT)\n  h ^= h >> 7;\n  return h;\n}"],
    // Round 2: a quoted string after `<<` is a quoted tag's shape.
    ["a C++ stream of a quoted string", 'void warn() {\n  std::cerr << "secret" << std::endl;\n  flush(out);\n  return;\n}'],
    ["a Ruby append of a quoted string", 'fields = []\nfields << "password"\nputs fields.size\nreturn fields'],
    // Round 3: after a blank a quoted tag must be upper case, so a quoted word with an `end` line after it is not one.
    ["a Ruby append of a quoted lower-case word", "def collect(tokens)\n  tokens << 'end'\n  validate(tokens)\n  tokens\nend"],
  ];
  it.each(shifts)("prints the lines after %s as main prints them", (_name, file) => {
    expect(mainRedact(file)).toBe(file);
    expect(redactSecrets(file)).toBe(file);
    expect(redactedLines(file)).toEqual(file.split("\n"));
    expect(printedBy(createBoundedLineRedactor, `${file}\n`)).toBe(printedBy(mainLines, `${file}\n`));
  });
  // A heredoc's tag is a delimiter, not a name of what its body is written to, so a tag that holds a credential word
  // (`<<ENDOFSECRETS`) does not make its body hidden: the text prints as main prints it.
  it("reads a heredoc whose only credential word is its tag as main reads it", () => {
    const file = "cat > f <<ENDOFSECRETS\npassword:\nENDOFSECRETS\nnode build.js";
    expect(redactSecrets(file)).toBe(mainRedact(file));
    expect(redactSecrets(file)).toContain("\npassword:\n");
  });
  // A real quoted heredoc with its terminator still hides its body in a whole text and in a source excerpt; the line
  // redactor prints it as main does.
  it.each([
    ["a quoted tag", `cat > secret.txt <<'EOF'\n${V}\nline two ${V}\nEOF\nafter\n`],
    ["a quoted tag in a subshell", `PASSWORD=$(cat <<"EOF"\n${V}\nEOF\n)\nafter`],
    ["a quoted tag after a blank", `cat << 'EOF' > token.txt\n${V}\nEOF\nafter\n`],
  ])("hides the body of a heredoc with %s and its terminator", (_name, file) => {
    for (const out of [redactSecrets(file), redactedLines(file)!.join("\n")]) {
      expect(out).not.toContain(V);
      expect(out).toContain("EOF\n");
      expect(out).toContain("after");
    }
    expect(printedBy(createBoundedLineRedactor, file)).toBe(printedBy(mainLines, file));
  });

  // 31-R1-2: a heredoc opener after a held label, in the line redactor: line breaks kept, the terminator met, the lines
  // after it printed.
  const printedBy = (create: typeof createBoundedLineRedactor, text: string): string => {
    let printed = "";
    const lines = create({ write: (chunk) => { printed += chunk; } });
    lines.write(text);
    lines.end();
    return printed;
  };
  it.each([
    "+ cat <<'EOF' > ./secret\nEOF\nstep 2 ok\nstep 3 ok\nDone in 4s\n",
    "<<'F'secret\nF\nafter\n",
    "export TOKEN=\ncat <<'EOF' > ./token\nEOF\nstep 2 ok\n",
  ])("keeps the line redactor's lines and the lines after a heredoc's terminator as main prints them: %j", (text) => {
    expect(printedBy(createBoundedLineRedactor, text)).toBe(printedBy(mainLines, text));
  });
});

// 31-S1-1: the rules main has read the original text, and so does this change; its ranges are hidden once on top of
// their output. A pass that reads text by value after the others (a private-key block that runs to the text's end, a
// scheme's tail) must still find its run whole, so the characters it hides stay hidden.
describe("every rule main has reads the original text, and what it hides stays hidden (31-S1-1)", () => {
  const begin = (label: string): string => "-----" + "BEGIN " + label + "-----";
  const end = (label: string): string => "-----" + "END " + label + "-----";
  const body = "b3Blbn" + "NzaC1r" + "ZXktdj" + "EAAAAA" + "BG5vbmU";
  const run = "Rk7Qp2" + "Lm9Xw4" + "Vb";
  it.each([
    ["a mismatched END label and a suffixed name", `${begin("OPENSSH PRIVATE KEY")}\n${body}\n${end("PRIVATE KEY")}\n${run}&password2=${V}`],
    ["a mismatched END label and an environment suffix", `${begin("OPENSSH PRIVATE KEY")}\n${body}\n${end("PRIVATE KEY")}\n${run}&PASSWORD_PROD=${V}`],
    ["a mismatched END label and an arrow", `${begin("OPENSSH PRIVATE KEY")}\n${body}\n${end("PRIVATE KEY")}\n${run} secretKey=>${V}`],
    ["a block cut short by another BEGIN", `${begin("RSA PRIVATE KEY")}\n${body}\n${begin("EC PRIVATE KEY")}\n${run}&password2=${V}`],
    ["a block with no END", `${begin("PRIVATE KEY")}\n${body}\n${run} db_password_2: ${V}`],
  ])("keeps hidden every run main hides after %s", (_name, text) => {
    const out = redactSecrets(text);
    expect(out).not.toContain(run);
    expect(out).not.toContain(V);
    expect(shownInside(out, mainRedact(text))).toBe(true);
  });
});

// The superset property over generated bodies: whatever main hides this tree hides, and whatever main's egress check
// refuses this tree's refuses. Seeded, at least 4,000 distinct bodies; a body joins up to three units on one line or
// several, in both orders, so a decision kept from one unit to the next would show.
function generatedBodies(count: number): string[] {
  let seed = 2_756;
  const rand = (n: number): number => {
    seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
    // The high bits: an LCG's low bits repeat with a short period, which tied one pick to the next.
    return Math.floor((seed / 4_294_967_296) * n);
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
  const commands = [`mysql -e "a; b" -p`, "mysql -p", "run -p ", "--secret-key ", "--password ", "sshpass -p ", "mkdir -p ", "docker run -p ", "gcc -p", "curl -H 'X-Api-Key: ", "cat <<EOF\n", "password = <<~PW\n", "cat > secret.txt <<'EOF'\n", "cout << KEY_SIZE; ", "connect(host, ", "client.login(\"svc\", ", ".set(\"passphrase\", ", ".set(\"user\", ", "fn(a, ", "out << key\n", "h = (key << SHIFT)\n", "cat <<'EOF' > ./secret\nEOF\n", "password <<EOF\n"];
  // 31-S1-1: the passes main runs by value after the others read a private-key block (closed, under another END label, cut
  // short by another BEGIN, or open to the end) and a scheme's tail; the runs after them are what main hides by value.
  const keyLabels = ["RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY", "PGP PRIVATE KEY BLOCK"];
  const keyBody = ["b3Blbn" + "NzaC1r" + "ZXktdj", "MIIEow" + "IBAAKC" + "AQEA", "abc def", "Rk7Qp2" + "Lm9Xw4" + "Vb"];
  const keyBlock = (): string => {
    const label = pick(keyLabels);
    const close = pick(["-----" + "END " + label + "-----", "-----" + "END " + pick(keyLabels) + "-----", "-----" + "BEGIN " + pick(keyLabels) + "-----", ""]);
    return `${"-----" + "BEGIN " + label + "-----"}\n${pick(keyBody)}\n${close}`;
  };
  const schemes = ["authorization: Bearer token ", "Authorization: Basic ", "authorization: Bearer = ", "https://user:", "https://h?x=a@b,token ", "Bearer "];
  const named = (): string => {
    const quote = pick(quotes);
    return `${pick(prefixes)}${pick(names)}${pick(closers)}${pick(annotations)}${pick(operators)}${pick(wrappers)}${quote}${pick(values)}${quote}${pick(tails)}`;
  };
  const unit = (): string => {
    const kind = rand(8);
    // A run after the block that holds a shape this change reads, so this change's range falls inside a run main hides whole.
    if (kind === 0) return `${keyBlock()}\n${pick(keyBody)}${pick(["&", " ", "\n", ""])}${named()}`;
    if (kind === 1) return `${pick(schemes)}${pick(values)}${pick(["&", " ", ""])}${named()}`;
    if (kind <= 3) return `${pick(commands)}${pick(quotes)}${pick(values)}${pick(tails)}`;
    return named();
  };
  const bodies = new Set<string>();
  while (bodies.size < count) {
    const units = Array.from({ length: 1 + rand(3) }, unit);
    const joiner = pick([" ", "\n", "; ", " && ", "\n\n"]);
    bodies.add(`log: ${units.join(joiner)} end`);
    if (units.length > 1) bodies.add(`log: ${[...units].reverse().join(joiner)} end`);
  }
  return [...bodies].slice(0, count);
}

describe("this tree hides and refuses a superset of what main hides and refuses (seeded, 4,000 distinct bodies)", () => {
  const BODIES = generatedBodies(4_000);
  it("generates 4,000 distinct bodies, many of which main hides something in", () => {
    expect(new Set(BODIES).size).toBe(4_000);
    expect(BODIES.filter((body) => mainRedact(body) !== body).length).toBeGreaterThan(800);
    // This tree changes nothing for a body with no invisible character (the redactor pinned here is the base's).
    expect(BODIES.filter((body) => redactSecrets(body) !== mainRedact(body))).toEqual([]);
  });
  it.each([0, 1, 2, 3])("hides at head every character main hides (quarter %i)", (quarter) => {
    const shown = BODIES.slice(quarter * 1_000, (quarter + 1) * 1_000).filter((body) => !shownInside(redactSecrets(body), mainRedact(body)));
    expect(shown.slice(0, 5)).toEqual([]);
  });
  it.each([0, 1, 2, 3])("refuses at head every body main's egress check refuses (quarter %i)", (quarter) => {
    const sent = BODIES.slice(quarter * 1_000, (quarter + 1) * 1_000).filter((body) => refuses(mainPost, body) && !refuses(postFindingsGithub, body));
    expect(sent.slice(0, 5)).toEqual([]);
  });
  // The two other ways main's rules print a text: its last lines, and one line at a time (where a line break this change
  // adds or loses would show as a different line count).
  it.each([0, 1, 2, 3])("hides in the last lines every character main's last lines hide (quarter %i)", (quarter) => {
    const shown = BODIES.slice(quarter * 1_000, (quarter + 1) * 1_000).filter((body) => !shownInside(redactSecretsTail(body, 2), mainTail(body, 2)));
    expect(shown.slice(0, 5)).toEqual([]);
  });
  const printed = (create: typeof createBoundedLineRedactor, text: string): string => {
    let out = "";
    const lines = create({ write: (chunk) => { out += chunk; } });
    lines.write(`${text}\n`);
    lines.end();
    return out;
  };
  it.each([0, 1, 2, 3])("hides in the line redactor every character main's hides, on as many lines (quarter %i)", (quarter) => {
    const wrong = BODIES.slice(quarter * 1_000, (quarter + 1) * 1_000).filter((body) => {
      const [head, main] = [printed(createBoundedLineRedactor, body), printed(mainLines, body)];
      return !shownInside(head, main) || head.split("\n").length !== main.split("\n").length;
    });
    expect(wrong.slice(0, 5)).toEqual([]);
  });
  // The instrument's own failing direction: an output that shows a piece main hid is caught.
  it("counts a shown piece main hid as a failure (the comparison's own failing direction)", () => {
    expect(shownInside(`password = ${V}`, "password = [REDACTED]")).toBe(false);
    expect(shownInside("a [REDACTED] b", "a [REDACTED] b")).toBe(true);
    expect(shownInside("[REDACTED]", "a [REDACTED] b")).toBe(true);
  });
});

// GitLab#3038: the redactor reads a credential through an invisible character between its name and operator, and prints a text
// whose invisible characters hide nothing as it was written.
describe("the redactor sees through invisible characters (GitLab#3038)", () => {
  const INVISIBLES = ["\u200B", "\u00AD", "\u2060", "\u200D", "\uFEFF", "\u034F", "\u061C", "\u202E", "\u0301", "\u{E0041}"];
  it.each(INVISIBLES.flatMap((c) => [[c, `password${c}=${V}`], [c, `password${c}: ${V}`], [c, `pass${c}word = ${V}`], [c, `api_key =${c} ${V}`]] as const))("hides the value: %j in %j", (_c, text) => {
    const out = redactSecrets(text);
    expect(out).not.toContain(V);
    expect(out).toContain("[REDACTED]");
  });
  it("prints a text unchanged when its invisible characters hide nothing", () => {
    const text = "the label\u200B reads caf\u00E9\u0301 and a soft\u00ADhyphen, password\u200B";
    expect(redactSecrets(text)).toBe(text);
  });
  it("leaves a control character as it was, because callers join text with one (the run-audit boundary line's field join)", () => {
    const text = `code\u0001message ${"hunter" + "xx9"}`;
    expect(redactSecrets(text)).toBe(text);
  });
  // 154-R1-1, 154-S1-1: the reading with the characters taken out only ever ADDS hidden runs, on the text as written. Seeded
  // texts with invisible characters, marks, emoji joined with ZWJ or VS16, Thai and Devanagari values and held values that
  // hold such characters, several units to a text in both orders: head hides every character main hides, and every visible
  // piece of head's output is the text's own, in order (no mark is removed outside a hidden run).
  const MARKS = ["\u200B", "\u00AD", "\u2060", "\uFEFF", "\u200D", "\uFE0F", "\u0301", "\u0E31", "\u093F", "\u034F", "\u{E0041}"];
  const HELD = ["ab\u2764\uFE0F cd", "cafe\u0301ine9", "\u0E23\u0E2B\u0E31\u0E2A\u0E1C\u0E48\u0E32\u0E19x", "\u092A\u093E\u0938\u0935\u0930\u094D\u0921", "\u{1F468}\u200D\u{1F469}\u200D\u{1F467}x", "Zq9\u200Bw" + "X7vB"];
  const invisibleTexts = (count: number): { text: string; held: string[] }[] => {
    let seed = 154_001;
    const rand = (n: number): number => {
      seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
      return Math.floor((seed / 4_294_967_296) * n);
    };
    const pick = <T,>(items: readonly T[]): T => items[rand(items.length)]!;
    const names = ["password", "api_key", "token", "client_secret"];
    const values = [V, "caf\u00E9ine9", "e\u0301e\u0301e\u0301e\u0301e\u0301e\u0301e\u0301", "\u0E23\u0E2B\u0E31\u0E2A\u0E1C\u0E48\u0E32\u0E19", "\u092A\u093E\u0938\u0935\u0930\u094D\u0921", "ab\u2764\uFE0F", "\u{1F468}\u200D\u{1F469}"];
    const vendor = "ghp" + "_" + "Zq9wX7vB3nKd5M2pQrStUvWxYz0123456789";
    const keyBlock = ["-----" + "BEGIN RSA PRIVATE KEY-----", "MIIEow" + "IBAAKC" + "AQEA", "-----" + "END RSA PRIVATE KEY-----"].join("\n");
    const placeholderKey = ["-----" + "BEGIN RSA PRIVATE KEY-----", "REDACTED", "-----" + "END RSA PRIVATE KEY-----"].join("\n");
    const accessIds = ["AKIA" + "ZQ9WX7VB3NKD5M2P", "AKIA" + "ZQ9WX7VB3NKD5M2Q"];
    const unit = (held: string[]): string => {
      const kind = rand(10);
      // 154-R2-1: two hidden runs side by side, a key block after a value on the line before it, and markers typed into the text.
      if (kind === 5) return `${pick(["a ", ""])}${accessIds[0]}${accessIds[1]}${pick([" ", "\n"])}${pick(names)}${pick(MARKS)}=${V}`;
      if (kind === 6) return `${pick(names)}${pick(MARKS)}=${V}${pick(["\n", " "])}${keyBlock}`;
      if (kind === 7) return `[REDACTED][REDACTED] ${pick(names)}${pick(MARKS)}: ${V}`;
      // 154-S3-1: a sample key whose body is the placeholder word, with code around it.
      if (kind === 9) return `function a() {}${pick(MARKS)}\nconst k = \`${placeholderKey}\`;\nfunction b() {}`;
      if (kind === 8) return `${keyBlock}\n${pick(names)}${pick(MARKS)}=${V}`;
      if (kind === 0) return `${pick(names)}${rand(2) ? pick(MARKS) : ""}${pick(["=", ": ", " = "])}${rand(2) ? pick(MARKS) : ""}${pick(values)}`;
      if (kind === 1) { const h = pick(HELD); held.push(h); return `see ${h} here`; }
      if (kind === 2) return `${pick(["a", "x1", "_"])}${pick(MARKS)}${vendor}`;
      if (kind === 3) return `${pick(["\u0E23\u0E2B\u0E31\u0E2A", "\u092A\u093E\u0938", "caf\u00E9", "ok"])} ${pick(MARKS)}end`;
      return `${pick(names)}${pick(MARKS)}=${V} and ${pick(names)}=${V}`;
    };
    return Array.from({ length: count }, () => {
      const held: string[] = [];
      const units = Array.from({ length: 1 + rand(3) }, () => unit(held));
      const joiner = pick([" ", "\n", "; "]);
      return { text: (rand(2) ? units : [...units].reverse()).join(joiner), held };
    });
  };
  it.each([0, 1])("hides at head every character main hides, and shows only the text's own characters, over invisible characters and marks (half %i)", (half) => {
    const all = invisibleTexts(1_000);
    const slice = all.slice(half * 500, (half + 1) * 500);
    expect(all.filter((t) => redactSecrets(t.text, t.held) !== mainRedact(t.text, t.held)).length).toBeGreaterThan(150);
    // (A text main hid whole, as one marker, only because a placeholder-bodied key made its held-value line-up fail, is not compared:
    // head prints the code around that key, which is what 154-S3-1 asks for.)
    const lost = slice.filter((t) => mainRedact(t.text, t.held) !== "[REDACTED]" && !shownInside(redactSecrets(t.text, t.held), mainRedact(t.text, t.held)));
    expect(lost.slice(0, 3).map((t) => "lost " + JSON.stringify(t))).toEqual([]);
    const rewritten = slice.filter((t) => !shownInside(redactSecrets(t.text, t.held), t.text));
    expect(rewritten.slice(0, 3).map((t) => "rewritten " + JSON.stringify(t))).toEqual([]);
    // Reading what was already read again hides nothing more: every visible piece of the first output is still visible in the
    // second (main's own rules rewrite a `;` after a marker, so only the hiding is compared).
    const again = slice.filter((t) => { const out = redactSecrets(t.text, t.held); return !shownInside(out.replaceAll(";", ""), redactSecrets(out, t.held).replaceAll(";", "")); });
    expect(again.slice(0, 3).map((t) => "again " + JSON.stringify(t))).toEqual([]);
    // A text of these shapes is never withheld whole: the line-up places every one of them.
    const withheld = slice.filter((t) => { const out = redactSecrets(t.text, t.held); return out.startsWith("[REDACTED: text withheld") || (out === "[REDACTED]" && mainRedact(t.text, t.held) !== "[REDACTED]"); });
    expect(withheld.slice(0, 3).map((t) => "withheld " + JSON.stringify(t))).toEqual([]);
    const printed = slice.filter((t) => redactSecrets(t.text, t.held).includes(V));
    expect(printed.slice(0, 3).map((t) => "printed " + JSON.stringify(t))).toEqual([]);
  });
  // 154-R2-1: where the second reading's hidden runs have more than one possible place, every place they could be is hidden.
  const KEY = ["-----" + "BEGIN RSA PRIVATE KEY-----", "MIIEow" + "IBAAKC" + "AQEA", "-----" + "END RSA PRIVATE KEY-----"].join("\n");
  const IDS = "AKIA" + "ZQ9WX7VB3NKD5M2P" + "AKIA" + "ZQ9WX7VB3NKD5M2Q";
  const HIDDEN_BEHIND_MARK = `password\u200B=${V}`;
  const SHAPES: [string, string][] = [
    ["two hidden runs side by side before it", `${IDS} ${HIDDEN_BEHIND_MARK}`],
    ["two hidden runs side by side after it", `${HIDDEN_BEHIND_MARK} ${IDS}`],
    ["a private key block on the next line", `${HIDDEN_BEHIND_MARK}\n${KEY}`],
    ["a private key block after a space", `${HIDDEN_BEHIND_MARK} ${KEY}`],
    ["a private key block before it", `${KEY}\n${HIDDEN_BEHIND_MARK}`],
    ["markers typed into the text", `[REDACTED][REDACTED] ${HIDDEN_BEHIND_MARK}`],
    ["markers typed after it", `${HIDDEN_BEHIND_MARK} [REDACTED][REDACTED] more`],
  ];
  it.each(SHAPES)("hides the value behind an invisible character with %s, in redactSecrets and the keeping-names path", (_name, text) => {
    expect(redactSecrets(text)).not.toContain(V);
    expect(redactSecretsKeepingNames(text, [], () => false)).not.toContain(V);
    expect(shownInside(redactSecrets(text), mainRedact(text))).toBe(true);
  });
  it.each(SHAPES)("hides the value behind an invisible character with %s, in a tail over the window", (_name, text) => {
    const tail = `${"caf\u00E9 ok\n".repeat(200_000)}${text}\nlast line`;
    expect(tail.length).toBeGreaterThan(1_048_576);
    const out = redactSecretsTail(tail, 12);
    expect(out).not.toContain(V);
    expect(out).toContain("last line");
  });
  // 154-S3-1: a sample key whose body is the placeholder word, and an invisible character anywhere in the text, printed one bare
  // marker for the whole text; the surrounding code prints as main prints it, in the redactor, the keeping-names path and a
  // tail over the window, with and without a held value.
  const PLACEHOLDER_KEY = ["-----" + "BEGIN RSA PRIVATE KEY-----", "REDACTED", "-----" + "END RSA PRIVATE KEY-----"].join("\n");
  const CODE = `function a() {}\nconst x = '\u2764\uFE0F';\nconst k = \`${PLACEHOLDER_KEY}\`;\nfunction b() {}\n`;
  it.each([[[]], [["Zq9wX7vB3nKd5M"]]] as [string[]][])("prints the code around a placeholder-bodied key when the text holds an invisible character (held %j)", (held) => {
    for (const out of [redactSecrets(CODE, held), redactSecretsKeepingNames(CODE, held, () => false), redactSecretsTail(`${"ok\n".repeat(400_000)}${CODE}`, 8, held)]) {
      expect(out).toContain("function a() {}");
      expect(out).toContain("function b() {}");
      expect(out).not.toContain("BEGIN RSA");
      expect(out).not.toContain("[[REDACTED]]");
    }
  });
  // Input whose hidden runs have no placement at all is withheld whole and says so, not one bare marker (GitLab #2241's rule).
  const UNPLACEABLE = `ok \u200Bauthorization: Bearer = abcdefghijklmnop${"AKIA" + "ZQ9WX7VB3NKD5M2P"}authorization: Bearer = abcdefghijklmnop[ tail`;
  it("withholds, with a notice, a text whose hidden runs have no placement", () => {
    expect(redactSecrets(UNPLACEABLE)).toMatch(/^\[REDACTED: text withheld because .* could not be placed/);
    expect(redactSecretsTail(`${"ok\n".repeat(400_000)}${UNPLACEABLE}\nlast`, 4)).toMatch(/^\[REDACTED: output tail withheld because .* could not be placed/);
    expect(redactSecrets(UNPLACEABLE.replace("\u200B", ""))).toContain("ok ");
  });
  it.each([
    ["Thai", `password\u200B=\u0E23\u0E2B\u0E31\u0E2A\u0E1C\u0E48\u0E32\u0E19\u0E01\u0E32\u0E23\u0E48`, /[\u0E48\u0E31]/],
    ["Devanagari", `api_key\u200B: \u092A\u093E\u0938\u0935\u0930\u094D\u0921\u0915\u0930\u0928\u093F`, /[\u093F\u094D]/],
  ])("hides the trailing marks of a %s value with it", (_name, text, marks) => {
    const out = redactSecrets(`${text} end`);
    expect(out).not.toMatch(marks);
    expect(out).toContain("[REDACTED]");
    expect(out.endsWith(" end")).toBe(true);
  });
  it("hides a held value that holds a variation selector, a joiner or a mark, as main does", () => {
    for (const held of HELD) {
      const text = `the log says ${held} and more`;
      expect(redactSecrets(text, [held])).toBe(mainRedact(text, [held]));
      expect(redactSecrets(text, [held])).not.toContain(held);
    }
  });
  it("prints a vendor key after a letter and an invisible character hidden, and the letter and its mark as written", () => {
    const text = "x\u200B" + "ghp" + "_" + "Zq9wX7vB3nKd5M2pQrStUvWxYz0123456789" + " and \u0E23\u0E2B\u0E31\u0E2A";
    const out = redactSecrets(text);
    expect(out).toContain("\u0E23\u0E2B\u0E31\u0E2A");
    expect(out).not.toContain("Zq9wX7vB3nKd5M2p");
    expect(out).toContain("x\u200B");
  });
  it("hides a value behind an invisible character on the last line of a tail over the window, and keeps the marks of the other lines", () => {
    const filler = "caf\u00E9 \u0E23\u0E2B\u0E31\u0E2A ok\n".repeat(90_000);
    const tail = `${filler}password\u200B=${V}\nfinal \u0301line`;
    expect(tail.length).toBeGreaterThan(1_048_576);
    const out = redactSecretsTail(tail, 2);
    expect(out).not.toContain(V);
    expect(out).toContain("final \u0301line");
    const small = redactSecretsTail(`ok\npassword\u200B=${V}`, 2);
    expect(small).not.toContain(V);
  });
  it("hides every value when several units share one text, in both orders", () => {
    const units = [`password\u200B=${V}`, `token: ${V}`, `api\u2060_key = ${V}`, `note\u200B plain`];
    for (const order of [units, [...units].reverse()]) {
      const out = redactSecrets(order.join("\n"));
      expect(out).not.toContain(V);
      expect(out).toContain("note");
    }
  });
});

// GitLab#3039: the generated bodies above hold no file-named key, so they do not reach the file-and-line exemption (GitLab#3029)
// or a widening of it. Here every unit is a file-named key: a bare citation (a credential word in a file name, with or without
// an extension, under a directory, a colon and a line) or a shape that is not one (a bare name, an equals sign, `:=` or `:` and a
// word after the line, a credential word as the extension, a leading slash). Main refuses all of them; this tree may send exactly
// the bare citations. A body takes up to four units on one line or several, in both orders. The oracle is built from the units,
// not from the code: the body with its bare citations replaced by prose must be refused here whenever main refuses it, and
// every body main refuses and this tree sends must be refused by main only for its bare citations.
function fileNamedBodies(count: number): { body: string; neutral: string }[] {
  let seed = 3_039;
  const rand = (n: number): number => {
    seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
    return Math.floor((seed / 4_294_967_296) * n);
  };
  const pick = <T,>(items: readonly T[]): T => items[rand(items.length)]!;
  const words = ["auth", "token", "secret", "password", "api-key", "auth-attack", "token-probe", "secret-loader", "PasswordStore", "client_secret"];
  const dirs = ["", "src/", "src/pentest/", "ios/Auth/", "Services/", "__fixtures__/positive/lib/", "a/b/c/"];
  const extensions = [".ts", ".py", ".cs", ".swift", ".ts.txt", ".pinned", ".md", ".mjs"];
  const lines = ["1", "12", "400", "300-310", "7:3", "999999", "12:4"];
  const closers = ["", "", ")", ".", "]"];
  const value = "hunter" + "xx9";
  // A bare citation: with an extension, or extensionless under a directory.
  const bare = (): string => {
    const word = pick(words);
    const withExtension = rand(3) > 0;
    const dir = withExtension ? pick(dirs) : pick(dirs.filter((d) => d !== ""));
    return `${dir}${word}${withExtension ? pick(extensions) : ""}:${pick(lines)}${pick(closers)}`;
  };
  // Not a bare citation, and refused by main.
  const other = (): string => {
    const word = pick(words);
    const ref = `${pick(dirs)}${word}${pick(extensions)}:${pick(lines)}`;
    return pick([
      () => `${word}:${pick(lines)}`,
      () => `${ref} = ${value}`,
      () => `${ref}=${value}`,
      () => `${ref} := ${value}`,
      () => `${ref}: ${value}`,
      () => `${ref} : ${value}`,
      () => `${word}.password:${pick(lines)}`,
      () => `/${word}:${pick(lines)}`,
      () => `//${word}:${pick(lines)}`,
      () => `${ref}] = ${value}`,
      () => `${ref}, = ${value}`,
      () => `${word}.ts: ${pick(lines)}`,
      () => `${word}${pick(extensions)}=${pick(lines)}`,
      () => `${word}${pick(extensions)}:${value}`,
      () => `${pick(dirs)}${word}${pick(extensions)}:1234567`,
    ])();
  };
  const out: { body: string; neutral: string }[] = [];
  const seen = new Set<string>();
  while (out.length < count) {
    const units = Array.from({ length: 1 + rand(4) }, () => (rand(2) === 0 ? { text: bare(), bare: true } : { text: other(), bare: false }));
    const joiner = pick([" ", "\n", "; ", ", ", " and ", "\n\n"]);
    for (const order of units.length > 1 ? [units, [...units].reverse()] : [units]) {
      const body = `see ${order.map((u) => u.text).join(joiner)} end`;
      if (seen.has(body)) continue;
      seen.add(body);
      out.push({ body, neutral: `see ${order.map((u) => (u.bare ? "the call site" : u.text)).join(joiner)} end` });
    }
  }
  return out.slice(0, count);
}

describe("the egress check sends, of what main refuses, only bare file-and-line citations (GitLab#3039)", () => {
  const BODIES = fileNamedBodies(2_000);
  it("generates 2,000 distinct bodies, most of which main refuses and several of which hold only citations", () => {
    expect(new Set(BODIES.map((b) => b.body)).size).toBe(2_000);
    expect(BODIES.filter((b) => refuses(mainPost, b.body)).length).toBeGreaterThan(1_500);
    expect(BODIES.filter((b) => b.body === b.neutral).length).toBeLessThan(500);
    expect(BODIES.filter((b) => b.body !== b.neutral && !refuses(mainPost, b.neutral)).length).toBeGreaterThan(100);
  });
  it.each([0, 1])("sends nothing main refuses except bare citations, and refuses everything else main refuses (half %i)", (half) => {
    const slice = BODIES.slice(half * 1_000, (half + 1) * 1_000);
    // Sent here, refused by main, though main still refuses the body once its bare citations are put in prose: a widening.
    const widened = slice.filter((b) => refuses(mainPost, b.body) && !refuses(postFindingsGithub, b.body) && refuses(mainPost, b.neutral));
    expect(widened.slice(0, 5).map((b) => b.body)).toEqual([]);
    // A body main refuses for something other than a bare citation is refused here too.
    const sent = slice.filter((b) => refuses(mainPost, b.neutral) && !refuses(postFindingsGithub, b.body));
    expect(sent.slice(0, 5).map((b) => b.body)).toEqual([]);
  });
  it("sends some body main refuses (the exemption is exercised), and only a body of bare citations", () => {
    const exempt = BODIES.filter((b) => refuses(mainPost, b.body) && !refuses(postFindingsGithub, b.body));
    expect(exempt.length).toBeGreaterThan(100);
    for (const b of exempt) expect(refuses(mainPost, b.neutral), b.body).toBe(false);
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
  // 31-R1-3, 31-S1-2: the loops whose work is a character loop or a copied array, which the counter above does not see,
  // timed. Doubling the input may at most about double the time (growth exponent under 1.5 from 25 kB to 100 kB), and a
  // 100 kB text takes no more than six times main's time plus 10 ms, in the redactor and in a source excerpt. That is
  // GitLab #2756's third criterion (a 100 kB line in under 100 ms) held to a reference measured beside it: a fixed 100 ms
  // failed a loaded hosted run at 126 ms (GitLab #2848). Six, not three: MEASURED in the hosted run 48978222174 (2.2 times the
  // runner's cores) head read 3.44 times main on the long-flags row while the idle ratio is about two; the regressions this
  // row is for read 23 to 6,000 times main (probe of the three redactors PR 31 fixed, 2026-12-12). The docs/runbooks/flaky-test-policy.md rule is to count work, not
  // time, and the counter rows do that where a counter sees the work; these rows time what the counter misses (a character loop,
  // a copied array), so they take the machine out of the measure instead: the CPU time of this thread (a spinning
  // neighbour does not add to it), read through src/cli/thread-cpu-test-support.ts, which repeats whole passes until the thread
  // clock has advanced a hundred of its ticks (on Linux it advances in whole milliseconds, so a 0.4 ms pass of the
  // 25 kB backslash shapes reads 0 on one pass) and reports CPU per pass with no floor; head and main taken alternately,
  // the least of ATTEMPTS readings of each side, so a burst of load covers both sides.
  const ATTEMPTS = 3;
  const leastOf = (runs: (() => void)[]): number[] => {
    const least = runs.map(() => Infinity);
    for (let attempt = 0; attempt < ATTEMPTS; attempt++) runs.forEach((run, i) => void (least[i] = Math.min(least[i]!, cpuMsPerPass(run))));
    return least;
  };
  const GROWTH_LIMIT = 1.5;
  const GROWTH_READINGS = 3;
  const leastExponent = (reading: () => number): number => {
    let least = Infinity;
    for (let taken = 0; taken < GROWTH_READINGS && !(least < GROWTH_LIMIT); taken++) least = Math.min(least, reading());
    return least;
  };
  const loops: [string, (n: number) => string][] = [
    ["a login call and a backslash run", (n) => "login(a, " + "\\".repeat(n)],
    ["a closed login call and a backslash run", (n) => "connect(host, " + "\\".repeat(n) + ")"],
    ["-p and attached -p runs", (n) => "x -p" + fill(".-p", n)],
    ["a credential heredoc and identical word-only lines", (n) => "password=$(cat <<EOF\n" + fill("end\n", n) + "EOF\n)"],
    ["an unterminated credential heredoc and identical word-only lines", (n) => "password <<EOF\n" + fill("x\n", n)],
    ["long flags that are each other's values", (n) => fill("--secret-key=", n)],
  ];
  // The excerpt is held to main's excerpt (src/scan/source-excerpt.ts over main's pinned redactor), the redactor to main's
  // redactor. Only a one-line text also has its excerpt timed for growth: on many lines main's own excerpt grows faster
  // than its text (GitLab #2791).
  it.each(loops)("does work in proportion to the text, by the clock: %s", (_name, make) => {
    const sizes = [25_000, 50_000, 100_000];
    const oneLine = !make(100).includes("\n");
    const whole = make(100_000);
    for (const [mine, theirs] of [[() => void redactedLines(whole), () => void mainExcerpt(whole)], [() => void redactSecrets(whole), () => void mainRedact(whole)]]) {
      const [head, main] = leastOf([mine!, theirs!]) as [number, number];
      expect(head, `${head.toFixed(2)} ms against main's ${main.toFixed(2)} ms of CPU`).toBeLessThan(6 * main + 10);
    }
    for (const run of [(text: string) => void redactSecrets(text), ...(oneLine ? [(text: string) => void redactedLines(text)] : [])]) {
      const readings: string[] = [];
      const exponent = leastExponent(() => {
        const times = sizes.map((n) => {
          const text = make(n);
          return leastOf([() => run(text)])[0]!;
        });
        readings.push(`${times.map((t) => t.toFixed(2)).join(" ms, ")} ms at 25, 50 and 100 kB`);
        return Math.log(times[2]! / times[0]!) / Math.log(4);
      });
      expect(exponent, readings.join("; ")).toBeLessThan(GROWTH_LIMIT);
    }
  });
  // GitLab #2394: a hosted run read 1.5077 here on a head that touches no redaction code, while the counter rows passed and
  // this machine reads 0.92 to 1.08 on the same rows. A quadratic loop reads 2 on every reading, a linear one 1 on most, so a
  // reading at or over the limit is taken again, up to GROWTH_READINGS times, and the least of them is held to the limit.
  it("takes a growth reading over the limit again, and fails only when every reading is over it", () => {
    const sequence = (...exponents: number[]) => {
      let next = 0;
      return () => exponents[next++]!;
    };
    expect(leastExponent(sequence(1.51, 1.2))).toBe(1.2);
    expect(leastExponent(sequence(1.2))).toBe(1.2);
    expect(leastExponent(sequence(1.6, 1.7, 1.55))).toBeGreaterThanOrEqual(GROWTH_LIMIT);
  });
  // The clock rows' own failing direction: a character loop that reads the text up to each of its positions in strides of
  // 64 is quadratic in the text and does not touch the instrumented searches, which is what these rows exist for.
  it("reads a character loop that is quadratic in the text as growing, by the clock", () => {
    const quadratic = (text: string): void => {
      let sink = 0;
      for (let i = 0; i < text.length; i++) for (let j = 0; j < i; j += 64) sink += text.charCodeAt(j);
      if (sink < 0) throw new Error("unreachable");
    };
    const exponent = leastExponent(() => {
      const times = [25_000, 50_000, 100_000].map((n) => {
        const text = "a".repeat(n);
        return leastOf([() => quadratic(text)])[0]!;
      });
      return Math.log(times[2]! / times[0]!) / Math.log(4);
    });
    expect(exponent).toBeGreaterThan(1.8);
  });
  it.each(loops)("does work in proportion to the text, by the counter: %s", (_name, make) => {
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
  // GitLab#3038 (and the review's P3: the egress check had no linear-time test of its own): the work the egress check and the
  // redactor do per character stays flat on text full of invisible characters, citations and credential names.
  it.each([
    ["names with an invisible character before the operator", (n: number) => fill("password\u200B= x ", n)],
    ["an invisible character before every character", (n: number) => fill("\u00ADa", n)],
    ["invisible characters in a name", (n: number) => "pass" + fill("\u2060", n) + "word = x"],
    ["credential assignments on one long line", (n: number) => fill("password= x ", n)],
    ["file citations", (n: number) => fill("src/auth-attack.ts:400 ", n)],
    ["file citations with an invisible character", (n: number) => fill("src/auth-attack.ts:4\u200B00 ", n)],
    ["citations followed by closers", (n: number) => fill("auth.ts:12] , ", n)],
    ["a long run of closers after a line", (n: number) => "auth.ts:12" + fill(") ", n) + "x"],
  ])("does work in proportion to the text, in the egress check and the redactor: %s", (_name, make) => {
    expect(growth(make, (text) => void refuses(postFindingsGithub, text))).toBeLessThan(1.5);
    expect(growth(make, (text) => void redactSecrets(text))).toBeLessThan(1.5);
  });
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
