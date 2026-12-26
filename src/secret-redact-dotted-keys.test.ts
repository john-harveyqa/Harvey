import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { redactedLines } from "./scan/source-excerpt.js";
import { relativizeRunPaths } from "./terminal-text.js";
import { createBoundedLineRedactor, hideQuotedValues, redactSecrets, redactSecretsKeepingNames, redactSecretsTail, redactSecretsThen } from "./secret-redact.js";

// GitLab #2100: a value assigned to a dotted key that ends in `passwd` or `pwd` is hidden, by the shape the bare word is held
// to, and a line that names a file or a command stays as main prints it. Every planted value is made up and built from pieces.
const V = ["Zq9Dotted", "Value2100"].join("");
const LETTERS = ["quietly", "marching", "otters"].join("");
const WORDS = ["quiet", "marching", "otters"].join(" ");
const H = "[REDACTED]";

const throughLines = (make: typeof createBoundedLineRedactor, text: string, chunk = 7): string => {
  let out = "";
  const redactor = make({ write: (piece) => { out += piece; } });
  for (let i = 0; i < text.length; i += chunk) redactor.write(text.slice(i, i + chunk));
  redactor.end();
  return out;
};
// Each way text reaches a report or a log.
const ROUTES: [string, (text: string) => string][] = [
  ["redactSecrets", (text) => redactSecrets(text)],
  ["redactSecretsThen", (text) => redactSecretsThen(text, [], (shown) => shown)],
  ["redactSecretsKeepingNames", (text) => redactSecretsKeepingNames(text, [], () => false)],
  ["redactSecretsTail", (text) => redactSecretsTail(text, 1_000)],
  ["the line redactor", (text) => throughLines(createBoundedLineRedactor, text)],
  ["hideQuotedValues, line by line", (text) => {
    let at = 0;
    return text.split("\n").map((line) => {
      const shown = hideQuotedValues(line, line, text, at);
      at += line.length + 1;
      return shown;
    }).join("\n");
  }],
  ["a source excerpt", (text) => redactedLines(text)!.join("\n")],
];

// Main 632be6b1e's redactor, pinned byte for byte (src/secret-redact-wide-shapes.test.ts says how the copy is held). It is main
// before the cookie-header rule, which no row here reaches: none holds a cookie.
const MAIN_BLOB = "d0119683d6433c9b33863f3b36c005973432b855";
let mainRedact: typeof redactSecrets;
let mainLines: typeof createBoundedLineRedactor;
const mainDir = mkdtempSync(join(tmpdir(), "harvey-dotted-keys-main-"));
beforeAll(async () => {
  const bytes = readFileSync(fileURLToPath(new URL("./__fixtures__/secret-redact-main-632be6b1e/secret-redact.ts.pinned", import.meta.url)));
  expect(createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex")).toBe(MAIN_BLOB);
  writeFileSync(join(mainDir, "secret-redact.ts"), bytes);
  const main = (await import(join(mainDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets; createBoundedLineRedactor: typeof createBoundedLineRedactor };
  mainRedact = main.redactSecrets;
  mainLines = main.createBoundedLineRedactor;
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

// The text main prints as it stands, and what every route prints now.
const widened: [string, string, string][] = [
  ["db.passwd and =", `db.passwd=${V}`, `db.passwd=${H}`],
  ["spring.datasource.passwd and a colon", `spring.datasource.passwd: ${V}`, `spring.datasource.passwd: ${H}`],
  ["a.b.pwd and a colon", `a.b.pwd: ${V}`, `a.b.pwd: ${H}`],
  ["blanks around =", `db.pwd = ${V}`, `db.pwd = ${H}`],
  [":=", `cfg.passwd := ${V}`, `cfg.passwd := ${H}`],
  ["upper case", `DB.PASSWD=${V}`, `DB.PASSWD=${H}`],
  ["a longer last word", `db.userpasswd=${V}`, `db.userpasswd=${H}`],
  ["a camel-case last word", `db.adminPwd: ${V}`, `db.adminPwd: ${H}`],
  ["a Java system property", `java -Ddb.passwd=${V} -jar app.jar`, `java -Ddb.passwd=${H} -jar app.jar`],
  ["a list index before the dot", `db[0].passwd=${V}`, `db[0].passwd=${H}`],
  ["a numbered key", `0.passwd=${V}`, `0.passwd=${H}`],
  ["a quoted key and a bare value", `{"db.passwd": ${V} }`, `{"db.passwd": ${H} }`],
  ["digits only", "db.passwd=4829137755", `db.passwd=${H}`],
  ["letters and a symbol", `db.passwd=${LETTERS}!`, `db.passwd=${H}`],
  ["a value to its next blank, punctuation included", `db.passwd=${V},x;(y)}z tail`, `db.passwd=${H} tail`],
  ["a value behind an encoder's name", `db.passwd={noop}${V}`, `db.passwd=${H}`],
  ["a default inside a reference", `db.passwd=\${DB_PW:${V}}`, `db.passwd=${H}`],
  ["a value that starts with /", `db.passwd=/${V}`, `db.passwd=${H}`],
  ["dotted words with no blank before them", "db.passwd=quiet.marching.otters", `db.passwd=${H}`],
  ["several quoted words after a colon", `db.passwd: "${WORDS}"`, `db.passwd: "${H}"`],
  ["several single-quoted words after a colon", `a.b.pwd: '${WORDS}'`, `a.b.pwd: '${H}'`],
  ["several words in escaped quotes", `{\\"db.passwd\\":\\"${WORDS}\\",\\"k\\":1}`, `{\\"db.passwd\\":\\"${H}\\",\\"k\\":1}`],
  ["words with no closing quote", `db.passwd: "${WORDS}\nkept`, `db.passwd: "${H}\nkept`],
  ["a value on an indented next line", `db.passwd:\n  ${V}\nkept`, `db.passwd:\n  ${H}\nkept`],
  ["three double quotes", `db.passwd="""${V}"""`, `db.passwd="""${H}"""`],
  ["three single quotes around words", `a.b.pwd: '''${WORDS}'''`, `a.b.pwd: '''${H}'''`],
  ["three quotes that close on a later line", `db.passwd = """${V}\nkept`, `db.passwd = """${H}\nkept`],
  ["three quotes around a value on its own line", `db.passwd = """\n${V}\n"""\nkept`, `db.passwd = """\n${H}\n"""\nkept`],
  ["three escaped quotes", `db.passwd=\\"\\"\\"${V}\\"\\"\\"`, `db.passwd=\\"\\"\\"${H}\\"\\"\\"`],
  ...["+", ",", ";", ")", "]", "}"].flatMap((lead): [string, string, string][] => [
    [`a double-quoted value that starts with ${lead}`, `db.passwd="${lead}${V}" kept`, `db.passwd="${H}" kept`],
    [`a single-quoted value that starts with ${lead}`, `a.b.pwd: '${lead}${V}'`, `a.b.pwd: '${H}'`],
    [`an escaped JSON value that starts with ${lead}`, `"{\\"db.passwd\\":\\"${lead}${V}\\",\\"k\\":1}"`, `"{\\"db.passwd\\":\\"${H}\\",\\"k\\":1}"`],
  ]),
  ["a padded base64 value on an indented next line", "db.passwd:\n  Zq9wX7vB3nab12==\nkept", `db.passwd:\n  ${H}\nkept`],
  ["two keys on one line", `db.passwd=${V} and a.pwd=${V}`, `db.passwd=${H} and a.pwd=${H}`],
];
// Quoted values main hides already, and this change leaves so.
const quotedOnMain = [`db.passwd="${V}"`, `a.b.pwd: '${V}'`, `db.passwd="${LETTERS}"`, `"db.passwd":"${V}"`, `db.passwd="${WORDS}"`];
// Printed as they stand by main and by every route.
const readable = [
  "cat: /etc/passwd: Permission denied", "open /etc/passwd: permission denied", "bash: pwd: unrecognized option",
  "config.passwd: No such file or directory", "cat: ./config.passwd: Permission denied.", "chmod: conf/db.passwd: Read-only file system",
  "grep -H root /etc/passwd: /etc/passwd: root:x:0:0:root:/root:/bin/bash", "~/.passwd: 2024-01-01T00:00:00", `/etc/passwd=${V}`,
  "process.env.PWD=/home/app/work_1", "env.OLDPWD=build_1/work_2", "shell.pwd: ~/src/app_1",
  "conn.pwd = process.env.DB_PWD;", "self.passwd = get_passwd(self.user_name)", "opts.pwd = argv[2];", "user.passwd = row.pw_hash,",
  "if (user.passwd == stored_hash_2) return;", "if (user.pwd === other.pwd_hash) return;", "db.passwd=${DB_PASSWD}", "db.passwd=$DB_PASSWD", "db.passwd={{vault_passwd}}", "db.passwd=<your-passwd>",
  "log('a.passwd:', link.value_1)", "log('a.passwd:',link.value_1)", 'f("a.passwd=")+g("x_12345678")', 'say("form.passwd: " + first_name + " and so on")',
  "The db.passwd key is read at startup; set a.b.pwd only in tests.", `db.passwd=${LETTERS}`, "db.pwd=Ab1!",
];

describe("a value assigned to a dotted key that ends in passwd or pwd is hidden (GitLab #2100)", () => {
  it.each(widened)("%s", (_name, text, expected) => {
    expect(mainRedact(text)).toBe(text);
    for (const [route, run] of ROUTES) expect(run(text), route).toBe(expected);
    expect(redactSecrets(expected), "a second reading").toBe(expected);
  });
  it.each(quotedOnMain)("still hides the quoted value of %s", (text) => {
    expect(mainRedact(text)).toContain(H);
    for (const [route, run] of ROUTES) expect(run(text), route).toBe(mainRedact(text));
  });
  it.each(readable)("leaves %j as main prints it", (text) => {
    expect(mainRedact(text)).toBe(text);
    for (const [route, run] of ROUTES) expect(run(text), route).toBe(text);
  });
  // The line redactor holds a line that ends in `passwd:` and hides the next line's first word, as main's does.
  it("does not take another key on the next line for the value", () => {
    const text = "db.passwd:\n  min_length: 12";
    for (const next of ["db.passwd:\n  other_key=", "db.passwd:\n  min_len=12"]) expect(redactSecrets(next)).toBe(next);
    expect(redactSecrets(text)).toBe(text);
    expect(redactedLines(text)!.join("\n")).toBe(text);
    expect(throughLines(createBoundedLineRedactor, text)).toBe(throughLines(mainLines, text));
  });
  // The line redactor hides the first line only, as it does after an undotted key.
  it("hides each line of a triple-quoted value up to its close", () => {
    expect(redactSecrets(`db.passwd="""${V}\n  ${WORDS}\n"""\nkept ${WORDS}`)).toBe(`db.passwd="""${H}\n  ${H}\n"""\nkept ${WORDS}`);
  });
  it("hides the value behind an invisible character in the key", () => {
    expect(redactSecrets(`db.pass\u200Bwd=${V}`)).toBe(`db.pass\u200Bwd=${H}`);
  });
});

// The declared widening over generated texts: up to four units share one text, in both orders. A unit is a dotted key and a
// value this rule hides, or text it has no say in. This tree prints what main prints of the second kind, hides every planted
// value of the first, and shows nothing main hid.
describe("the dotted keys widen what main hides and change nothing else (GitLab #2100)", () => {
  let seed = 2_100;
  const rand = (n: number): number => {
    seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
    return Math.floor((seed / 4_294_967_296) * n);
  };
  const pick = <T,>(items: readonly T[]): T => items[rand(items.length)]!;
  let serial = 0;
  const value = (): string => `${pick(["Zq9", "/x7", "!k", "{noop}", "a.b-", "9", "~"])}${(serial++).toString(36).padStart(4, "0")}Dk${rand(1e6).toString(36)}${pick(["", "!", ",z", ";q=1", ")", "$", "="])}`;
  interface Unit { text: string; planted?: string }
  const dotted = (): Unit => {
    const key = `${pick(["db.", "spring.datasource.", "a.b.", "x-y.", "users[3].", "-Dapp.", "$cfg.", "1."])}${pick(["passwd", "PASSWD", "dbpasswd", "db_passwd", "pwd", "userPwd"])}`;
    const planted = value();
    // `pwd` keeps an absolute path or a home path, the working directory.
    const hidden = /pwd$/i.test(key) ? planted.replace(/^[/~]/, "K") : planted;
    return { text: `${pick(["", "log: ", "export ", "("])}${key}${pick(["=", ": ", " = ", ":", " := ", "= "])}${hidden}`, planted: hidden };
  };
  const other = (): Unit => ({ text: pick([
    ...readable.filter((text) => !text.includes("\n")), `password=${V}`, `token: ${V}`, `MYSQL_PWD=${V}`, `"db.passwd":"${V}"`, `xpwd=${V}`, `postgres://app:${V}@h/x`, "ordinary words of a log line", "-----BEGIN PRIVATE KEY-----", "secrets password reset", "a.b=c_1",
  ]) });
  const texts = Array.from({ length: 3_000 }, () => {
    const units = Array.from({ length: 1 + rand(4) }, () => (rand(2) === 0 ? dotted() : other()));
    return [units, [...units].reverse()];
  }).flat();

  it.each([["redactSecrets", (text: string) => redactSecrets(text), (text: string) => mainRedact(text)],
    ["the line redactor", (text: string) => throughLines(createBoundedLineRedactor, text), (text: string) => throughLines(mainLines, text)]] as const)("in %s", (_route, head, main) => {
    let plantedShownByMain = 0;
    const wrong: string[] = [];
    for (const units of texts) {
      const text = units.map((unit) => unit.text).join("\n");
      const now = head(text).split("\n"), before = main(text).split("\n");
      if (now.length !== before.length) wrong.push(`lines of ${JSON.stringify(text)}`);
      // A line of a text whose lines main joined (a key block to the text's end) has no unit to compare by position.
      before.forEach((line, i) => {
        const planted = units[i]!.planted;
        if (planted === undefined || !line.includes(planted)) {
          if (planted === undefined ? now[i] !== line : now[i]!.includes(planted)) wrong.push(`${JSON.stringify(text)}: ${JSON.stringify(line)} -> ${JSON.stringify(now[i])}`);
          return;
        }
        plantedShownByMain++;
        if (now[i] !== line.replace(planted, () => H)) wrong.push(`${JSON.stringify(units[i]!.text)} -> ${JSON.stringify(now[i])}`);
      });
    }
    expect(plantedShownByMain).toBeGreaterThan(3_000);
    expect(wrong.length, wrong.slice(0, 5).join("\n")).toBe(0);
  });
});

// A parent process rewrites its folders in text a child already redacted, so a path whose names can hold a blank keeps its place.
describe("a folder path after a dotted key is left for the path rewrite (GitLab #2100)", () => {
  it.each(["/Users/x/Quill Orchard/app", "/data7/Quill Orchard/app", "~/Quill Orchard/app", "file:///home/x/Quill Orchard/app", "file:///data7/Quill Orchard/app"])("%s", (path) => {
    for (const key of ["nginx.htpasswd: ", "db.passwd="]) expect(redactSecrets(`cannot read ${key}${path}/users`)).toBe(`cannot read ${key}${path}/users`);
  });
  it("a value with a path in it is hidden to the end of its line", () => {
    expect(redactSecrets(`db.passwd=${V},/Users/x/Quill Orchard/app\nkept`)).toBe(`db.passwd=${H}\nkept`);
    expect(redactSecrets(`db.passwd=${V},/Users/x/Quill Orchard/app | kept`)).toBe(`db.passwd=${H} | kept`);
    expect(redactSecrets(`db.passwd=/${V} next`)).toBe(`db.passwd=${H}`);
  });
  it.each(["", "`", "(", "[", "{", "<", "&", "|", "*", "%", "^", "?", "#", "@", "+", "!"])("joined to its key by %j, on one pass and on two", (join) => {
    const folders = ["/data7/Quill Orchard/Maple", "/Quillford Orchard/Maple", "/Donn\u00e9es7/Quill Orchard/Maple", "/a+b77/Quill Orchard/Maple", "/home/user7/Quill Orchard/Maple"];
    for (const folder of folders) for (const key of ["nginx.htpasswd", "db.passwd", "a.b.pwd"]) for (const sep of [":", ": ", "="]) for (const value of ["", `${V},`]) {
      const once = redactSecrets(`cannot read ${key}${sep}${value}${join}${folder}/users now`);
      for (const text of [once, redactSecrets(once)]) {
        const shown = relativizeRunPaths(text, folder);
        for (const name of ["Quill", "Orchard", "Maple", "user7", V]) expect(shown, `${key}${sep}${folder}`).not.toContain(name);
      }
    }
  });
  it("a value that is last on its line and starts like a path is hidden", () => {
    for (const value of [`/q7/${V}`, `/q7/r/${V}`]) for (const [before, after] of [["", ""], ["", "\r\nkept"], ["'", "'"], ["\"", "\","], ["log(\"", "\");"]] as const) {
      expect(redactSecrets(`${before}db.passwd=${value}${after}`)).toBe(`${before}db.passwd=${H}${after}`);
    }
  });
});

describe("a hidden value keeps the credential labels in it, so a second redaction reads them (GitLab #2100)", () => {
  it("a label after a value that opens with a separator", () => {
    const text = `a.userPwd:";,${V} at token=";,Harborfog lantern quayside`;
    const once = redactSecrets(text);
    expect(once).toBe(`a.userPwd:"${H} token="${H} lantern quayside`);
    expect(redactSecrets(once)).toBe(`a.userPwd:"${H} token="${H}`);
  });
  it("the blank before the label, and a dotted passwd from its last dot on", () => {
    expect(redactSecrets(`db.passwd=(/Quillford ${V} x.password: ${LETTERS}`)).toBe(`db.passwd=${H} ${H}.password: ${H}`);
    expect(redactSecrets(`x.passwd=${V}(db.passwd="${V}"`)).toBe(`x.passwd=${H}.passwd="${H}"`);
  });
  it("the marker of a dotted key does not end a quoted value read over it", () => {
    expect(redactSecrets(`(db_passwd\\": \\"Kjhzcf2 open db.passwd:${H}`)).toBe(`(db_passwd\\": \\"${H}`);
  });
});
