import { describe, expect, it } from "vitest";
import { gridCases } from "./__fixtures__/clone-evidence/adversarial-grid.js";
import { AUTH_FLOW_CORPUS } from "./__fixtures__/clone-evidence/auth-flow-corpus.js";
import { quoteCodeClone } from "./clone-evidence.js";
import { jscpdToFindings } from "./quality-scan.js";

// GitLab #2330, the quoted text of an M4 code clone (383-S3-1, 383-R4-1). Every row goes through jscpdToFindings, the
// function both CLIs build the finding with; src/quality-scan.test.ts runs a sample of the same shapes through real
// jscpd. Every value is made up.
const WITHHELD = /^The cloned text is not quoted/;
const NOTE_NAMED = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential.)";
const NOTE_HEADLESS = "(Hidden as [REDACTED] in this quote: each string and number in the statement the copy opens partway through, whose name is outside the copied text.)";
const NOTE_BOTH = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential; and each string and number in the statement the copy opens partway through, whose name is outside the copied text.)";

function evidenceOf(format: string, fragment: string): string {
  const [finding] = jscpdToFindings({
    statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 } },
    duplicates: [{ format, lines: 12, tokens: 90, fragment, firstFile: { name: "a.x", start: 1, end: 12 }, secondFile: { name: "b.x", start: 1, end: 12 } }],
  });
  return finding!.evidence;
}

const V = "q7Zx9LmP2vR8tY4wK6nB3cD5fG1hJ0sA";
const HEX = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const PEM = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun";

describe("the reviewers' shapes: a value tied to a credential name is hidden wherever its line breaks (383-S3-1)", () => {
  // [label, format, fragment]. Rounds 3 and 4 of the security review, and the acceptance verifier's three probes.
  const SHAPES: Array<[string, string, string]> = [
    ["r4 a function named for a credential, TypeScript", "typescript", `export function getSigningKey(): string {\n  return "${V}";\n}`],
    ["r4 a function named for a credential, Python", "python", `def get_secret_key():\n    return "${V}"`],
    ["r4 a function named for a credential, Go", "go", `func signingKey() string {\n\treturn "${V}"\n}`],
    ["r4 a concatenation split over lines, Java", "java", `private static final String PRIVATE_KEY = "MIIEvQIBADANBgkqhkiG9w0" +\n    "${V}";`],
    ["r4 a wrapped call default, Python", "python", `SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY',\n                            'django-insecure-${V}')`],
    ["r4 a default after ||", "typescript", `const signingKey = env("SIGNING_KEY")\n  || "${V}";`],
    ["r4 a typed field whose = wraps", "typescript", `  private readonly signingKey: string\n    = "${V}";`],
    ["r4 a keyless first line that continues", "java", ` = "MIIEvQIBADANBgkqhkiG9w0" +\n    "${V}";`],
    ["r4 control: a default parameter", "typescript", `function checkPassword(p = "${V}") {`],
    ["r4 control: optional chaining", "typescript", `const u = credentials?.user ?? "admin:${V}";`],
    ["r4 control: destructuring", "typescript", `const { password = "${V}" } = opts;`],
    ["r4 control: Clojure", "clojure", `(def signing-key "${V}")`],
    ["r4 control: a Prettier-wrapped concatenation", "typescript", `const privateKey =\n  "MIIEvQIBADANBgkqhkiG9w0" +\n  "${V}";`],
    ["r3 the same line", "typescript", `export const signingKey = "${V}";`],
    ["r3 a break after =", "typescript", `export const signingKey =\n  "${V}";`],
    ["r3 a passphrase wrapped", "typescript", `const webhookPassphrase =\n  "${V}";`],
    ["r3 an object key wrapped", "typescript", `const cfg = {\n  privateKey:\n    "${V}",\n};`],
    ["r3 a short value after auth", "typescript", `const auth = "abc12";`],
    ["r3 a short value wrapped", "typescript", `const password =\n  "abc12";`],
    ["r3 a template body", "typescript", `const password = \`\n${V}\n\`;`],
    ["r3 a triple-quoted body", "python", `PASSWORD = """\n${V}\n"""`],
    ["r3 a comment", "typescript", `// signing key: ${V}`],
    ["r3 an api key wrapped", "typescript", `export const apiKey =\n  "${V}";`],
    ["verifier: a member of a credential-named object, wrapped", "typescript", `secrets.stripe =\n  "${V}";`],
    ["verifier: the same member on one line", "typescript", `secrets.stripe = "${V}";`],
    ["verifier: a deeper member, wrapped", "typescript", `config.secrets.webhook =\n  "${HEX}";`],
    ["verifier: a concatenation continued twice", "typescript", `const privateKey = "-----BEGIN KEY-----" +\n  "${V}" +\n  "${V}2";`],
    ["verifier: a key body in four lines", "typescript", `const privateKey =\n  "-----BEGIN RSA PRIVATE KEY-----\\n" +\n  "${PEM}\\n" +\n  "${PEM}\\n" +\n  "-----END RSA PRIVATE KEY-----";`],
    ["verifier: a member of a credential-named class", "typescript", `class Secrets {\n  static webhook = "${HEX}";\n}`],
    ["verifier: a member of a credential-named Python class", "python", `class Credentials:\n    stripe = "${V}"`],
    ["verifier: a member of a credential-named enum", "typescript", `enum Secret {\n  Stripe = "${V}",\n}`],
    ["verifier: a trailing comment", "typescript", `foo(); // password: ${V}`],
    ["verifier: an array of tokens", "typescript", `const tokens = [\n  "${V}",\n];`],
    ["verifier: a wrapped call argument", "typescript", `setPassword(\n  "${V}",\n);`],
  ];
  it.each(SHAPES)("%s", (_label, format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    for (const value of [V, HEX, PEM, "abc12"]) expect(evidence).not.toContain(value);
    // A preview with the value hidden, not a withheld quote.
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).toContain("[REDACTED]");
  });

  it("keeps the two shapes the rulings leave to the general redactor: no credential name governs the value", () => {
    // `interface X { password?: string }` and `import { token }` are statements of their own; the value's statement names nothing.
    expect(evidenceOf("typescript", `interface X { password?: string; }\nconst x = {\n  stripe: "${V}",\n};`)).toContain(V);
    expect(evidenceOf("typescript", `import { token } from "./t"; const t2 =\n  "${V}";`)).toContain(V);
  });
});

describe("(a) the lexer reads whole literals and comments across lines, in each language family", () => {
  // [format, fragment]: the value sits in a statement that names a credential; `KEPT` sits in a later statement that
  // names none. A lexer that loses its place prints the value or hides KEPT.
  const LEXED: Array<[string, string]> = [
    ["typescript", `const password = "a\\"b // ${V}";\nconst k = "KEPT";`],
    ["typescript", `const re = /"/; const password = "${V}";\nconst k = "KEPT";`],
    ["typescript", `const password = \`a \${ \`b \${c}\` } ${V}\`;\nconst k = "KEPT";`],
    ["typescript", `const password =\r\n  "${V}";\r\nconst k = "KEPT";`],
    ["typescript", `const password = '${V}'; /* a "quote' in a comment */\nconst k = "KEPT";`],
    ["tsx", `const [token, setToken] = useState<string>("${V}");\nconst k = "KEPT";`],
    ["tsx", `const f = <T extends object>(password: T) => "${V}";\nconst k = "KEPT";`],
    ["python", `password = f"{d["k"]}${V}"\nk = "KEPT"`],
    ["python", `password = rb'\\'${V}'  # it's a "comment"\nk = "KEPT"`],
    ["python", `PASSWORD = '''\n"""${V}\n'''\nk = "KEPT"`],
    ["go", `var password = \`a "quoted" \\\n${V}\`\nvar q = '"'\nvar k = "KEPT"`],
    ["java", `String password = """\n    a "quoted" ${V}\n    """;\nchar q = '"';\nString k = "KEPT";`],
    ["kotlin", `val password = "\${if (a) "x" else "y"}${V}";\nval k = "KEPT"`],
    ["kotlin", `val password = """\n"a" \${map["k"]} ${V}\n""";\nval k = "KEPT"`],
    ["csharp", `var password = @"a""b\\${V}";\nvar p2 = "KEPT";`],
    ["csharp", `var password = $@"x{y["k"]}${V}";\nvar p2 = "KEPT";`],
    ["csharp", `var password = """"\n  a """ ${V}\n  """";\nvar p2 = "KEPT";`],
    ["rust", `let api_key = r##"a "# ${V}"##; let q = b'\\''; let l: &'static str = "KEPT";`],
    ["rust", `fn password<'a>() -> &'a str {\n    "${V}"\n}\nconst K: &str = "KEPT";`],
    ["cpp", `const char* password = R"key(a )" ${V})key"; int n = 1'000; char q = '"';\nconst char* k = "KEPT";`],
    ["cpp", `#define API_KEY "${V}"\nconst char* k = "KEPT";`],
    ["clojure", `(def c \\") (def signing-key "a \\" ${V}") ; it's "a comment\n(def k "KEPT")`],
  ];
  it.each(LEXED)("%s: %j", (format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    expect(evidence).toContain("KEPT");
  });
});

describe("(b) the statement that names a credential owns every literal in it", () => {
  // [format, fragment]: `KEPT`, where present, is in a statement that names no credential.
  const OWNED: Array<[string, string]> = [
    ["typescript", `const getSigningKey = () => {\n  return "${V}";\n};\nconst k = "KEPT";`],
    ["typescript", `export const getSigningKey = () =>\n  "${V}";\nconst k = "KEPT";`],
    ["typescript", `class A {\n  getPassword() {\n    return "${V}";\n  }\n  other() { return "KEPT"; }\n}`],
    ["typescript", `class A {\n  get signingKey() {\n    const stage = load();\n    return "${V}";\n  }\n}\nconst k = "KEPT";`],
    ["typescript", `switch (kind) {\n  case "password":\n    log(kind);\n    return "${V}";\n  case "user":\n    return "KEPT";\n}`],
    ["typescript", `client\n  .setApiKey("${V}")\n  .setRegion("eu");\nconst k = "KEPT";`],
    ["typescript", `const user = "u", password = "${V}";\nconst k = "KEPT";`],
    ["typescript", `process.env.SECRET_KEY ||= "${V}";\nconst k = "KEPT";`],
    ["typescript", `const pairs = [["password", "${V}"], ["user", "u"]];\nconst k = "KEPT";`],
    ["typescript", `export default {\n  secret:\n    "${V}",\n  name: "KEPT",\n};`],
    ["typescript", `if ("${V}" === password) ok();\nconst k = "KEPT";`],
    ["typescript", `if (!apiKey) {\n  return "${V}";\n}\nconst k = "KEPT";`],
    ["typescript", `@Secret("${V}")\nclass X {}\nconst k = "KEPT";`],
    ["typescript", `// production password below\nconst x =\n  "${V}";\nconst k = "KEPT";`],
    ["typescript", `const x = "${V}"; // the api key\nconst k = "KEPT";`],
    ["typescript", `const signingKeys: Record<string, string> = { a: "${V}" };\nconst k = "KEPT";`],
    ["tsx", `<Input type="password" defaultValue="${V}" />;\nconst k = "KEPT";`],
    ["tsx", `<input\n  name="apiKey"\n  defaultValue="${V}"\n/>`],
    ["python", `class Config:\n    SECRET_KEY = "${V}"\n    NAME = "KEPT"`],
    ["python", `def get_secret():\n    def inner():\n        return "${V}"\n    return inner\n\nk = "KEPT"`],
    ["python", `def get_secret_key(): return "${V}"\nk = "KEPT"`],
    ["python", `connect(user="app",\n        password="${V}")\nk = "KEPT"`],
    ["python", `if not SECRET_KEY:\n    SECRET_KEY = "${V}"\nk = "KEPT"`],
    ["python", `PASSWORDS = [\n    "${V}",\n]\nk = "KEPT"`],
    ["python", `x = {"password":\n     "${V}", "name": "KEPT"}`],
    ["python", `class Credentials:\n\tstripe = "${V}"\n\ndef other():\n\treturn "KEPT"`],
    ["go", `func (c *Config) Password() string {\n\treturn "${V}"\n}\n\nvar k = "KEPT"`],
    ["go", `var (\n\tname = "n"\n\tsigningKey = "${V}"\n)\nvar k = "KEPT"`],
    ["go", `os.Setenv("API_KEY", "${V}")\nk := "KEPT"`],
    ["go", `m := map[string]string{\n\t"password": "${V}",\n\t"user": "KEPT",\n}`],
    ["go", `switch kind {\ncase "password":\n\tlog(kind)\n\treturn "${V}"\ncase "user":\n\treturn "KEPT"\n}`],
    ["java", `@Value("\${jwt.secret:${V}}")\nprivate String x;\nString k = "KEPT";`],
    ["java", `String v = "${V}".equals(password) ? "a" : "b";\nString k = "KEPT";`],
    ["csharp", `public string ApiKey { get; set; }\n    = "${V}";\nstring k = "KEPT";`],
    ["csharp", `var d = new Dictionary<string, string> { { "ApiKey", "${V}" }, { "User", "KEPT" } };`],
    ["rust", `impl Secrets {\n    const KEY: &'static str = "${V}";\n}\nconst K: &str = "KEPT";`],
    ["kotlin", `val signingKey: String\n    get() = "${V}"`],
    ["clojure", `(def config {:password "${V}" :user "u"})\n(def k "KEPT")`],
    ["cpp", `std::string password{"${V}"};\nconst char* k = "KEPT";`],
    // A credential label beside its value: a name/value pair, and an object in the same argument list.
    ["typescript", `const header = { name: "Authorization", value: "${V}" };\nconst k = "KEPT";`],
    ["typescript", `const env = [\n  { name: "API_KEY", value: "${V}" },\n  { name: "REGION", value: "eu" },\n];\nconst k = "KEPT";`],
    ["typescript", `client.login({ password }, "${V}");\nconst k = "KEPT";`],
    ["python", `HEADER = {"name": "Authorization", "value": "${V}"}\nk = "KEPT"`],
    ["go", `h := Header{Name: "Authorization", Value: "${V}"}\nk := "KEPT"`],
    ["csharp", `var h = new Header { Name = "Authorization", Value = "${V}" };\nvar k = "KEPT";`],
    ["rust", `let h = Header { name: "Authorization", value: "${V}" };\nlet k = "KEPT";`],
  ];
  it.each(OWNED)("%s: %j", (format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    if (fragment.includes("KEPT")) expect(evidence).toContain("KEPT");
    expect(evidence.endsWith(NOTE_NAMED)).toBe(true);
  });

  it("reads markup text between tags as a literal of the element tree it sits in", () => {
    for (const fragment of [`<td>password: ${V}</td>`, `<div>\n  <label>API key</label>\n  <code>${V}</code>\n</div>`, `<Password>${V}</Password>`, `Your API key is ${V}</p>\n<p>next</p>`]) {
      const evidence = evidenceOf("tsx", fragment);
      expect(evidence).not.toMatch(WITHHELD);
      expect(evidence).not.toContain(V);
    }
    // A tree that names no credential is quoted as written, text included.
    expect(evidenceOf("tsx", `<div className="card">\n  <h2>Sign up today</h2>\n</div>`)).toBe(`<div className="card"> /   <h2>Sign up today</h2> / </div>`);
  });
});

describe("(d) the opening statement of a copy whose name is outside the copied text", () => {
  const OPENING: Array<[string, string]> = [
    ["typescript", `= "${V}";\nconst k = "KEPT";`],
    ["typescript", `=\n  "pre-" +\n  "${V}";\nconst k = "KEPT";`],
    ["typescript", `"${V}";\nconst k = "KEPT";`],
    ["typescript", `("${V}"));\nconst k = "KEPT";`],
    ["typescript", `mode, "${V}");\nconst k = "KEPT";`],
    ["typescript", `return "${V}";\n}\nconst k = "KEPT";`],
    ["typescript", `= () => {\n  return "${V}";\n};\nconst k = "KEPT";`],
    ["typescript", `= {\n  stripe: "${V}",\n};\nconst k = "KEPT";`],
    ["tsx", `value="${V}" />;\nconst k = "KEPT";`],
    ["python", `():\n    stage = load()\n    return "${V}"\n\nk = "KEPT"`],
    ["python", `'STAGE_VALUE',\n    '${V}',\n    strict)\nk = "KEPT"`],
    ["python", `"""\n${V}\n"""\nk = "KEPT"`],
    ["go", `string = "${V}"\nvar k = "KEPT"`],
    ["go", `time.Duration = "${V}"\nvar k = "KEPT"`],
    ["kotlin", `by lazy { "${V}" }`],
    ["clojure", `other "${V}"))\n(def k "KEPT")`],
    ["cpp", `"${V}";\nconst char* k = "KEPT";`],
  ];
  it.each(OPENING)("%s: %j", (format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    if (fragment.includes("KEPT")) expect(evidence).toContain("KEPT");
    expect(evidence.endsWith(NOTE_HEADLESS)).toBe(true);
  });

  it("does not read a statement that starts with its own word, a directive, an element or an annotation as opened partway", () => {
    for (const [format, fragment] of [
      ["tsx", `"use client";\n\nimport { useState } from "react";`],
      ["typescript", `'use strict'\nconst label = "Sign in";`],
      ["typescript", `const label = "Sign in";`],
      ["tsx", `<div className="card">\n  <Avatar size="lg" />\n</div>`],
      ["java", `@GetMapping("/orders")\npublic List<Order> orders() {\n  return service.all("open");\n}`],
      ["python", `LOGIN_URL = "login"\nPAGE_SIZE = 20`],
      ["cpp", `#include "orders.h"\nint n = 3;`],
      ["clojure", `(defn handler [req]\n  (respond "ok"))`],
    ] as const) expect(evidenceOf(format, fragment)).toBe(fragment.replace(/\n/g, " / "));
  });
});

describe("(e) a credential-named word with no literal in its statement is quoted as written (383-R4-1)", () => {
  it.each([
    `if (!token) return null;`,
    `const { user } = useAuth();`,
    `<AuthProvider>`,
    `const session = await auth();`,
    `return verifyPassword(input, hash);`,
    `export const authOptions: NextAuthOptions = {`,
    `"use client";`,
    `export class AuthService {\n  constructor(private readonly users: UserStore) {}\n}`,
    `import { authMiddleware } from "./middleware";\napp.use(authMiddleware);`,
  ])("%j", (fragment) => {
    // `return …` opens the copy partway, which matters only when it holds a literal: here it holds none.
    expect(evidenceOf("tsx", fragment)).toBe(fragment.replace(/\n/g, " / "));
  });

  // The floor a later change has to keep. MEASURED 2026-11-29 on the corpus below: every fragment keeps a preview and 23
  // of them are quoted with no placeholder at all; at b06df5c2 (the line rule) 17 kept a preview and 14 were verbatim.
  it("keeps a preview for every fragment of the auth-flow corpus", () => {
    expect(AUTH_FLOW_CORPUS.length).toBeGreaterThanOrEqual(40);
    const quoted = AUTH_FLOW_CORPUS.map(([format, fragment]) => evidenceOf(format, fragment));
    expect(quoted.filter((evidence) => WITHHELD.test(evidence))).toEqual([]);
    expect(quoted.filter((evidence) => !evidence.includes("[REDACTED]")).length).toBeGreaterThanOrEqual(23);
    // What survives is the code: words, keywords and structure are never replaced.
    for (const [index, [, fragment]] of AUTH_FLOW_CORPUS.entries()) {
      const words = (text: string): string[] => text.replace(/\(Hidden as.*$/, "").replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, " ").match(/[A-Za-z_$][\w$]*/g) ?? [];
      const shown = new Set(words(quoted[index]!));
      const first = words(fragment.slice(0, 60))[0]!;
      expect(shown.has(first) || quoted[index]!.startsWith("[REDACTED]")).toBe(true);
    }
  });
});

describe("(f) the sentence of a withheld quote states what happened to this clone, and nothing else", () => {
  const INCOMPLETE = "The cloned text is not quoted (format: tsx): a string or comment in the copied text is not complete (the copy starts or ends partway through one, or a quote mark has no partner), so the check that hides credential values had no sure way to tell this copy's strings from its code, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  const UNPAIRED = "The cloned text is not quoted (format: tsx): the brackets in the copied text do not pair up (a closing bracket does not match the bracket open before it), so the check that hides credential values had no sure way to tell where this copy's statements begin and end, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  it.each([
    ["a quote mark with no partner in markup text", `<p>Don't share ${V}</p>`],
    ["a copy that starts inside a template", `path}/x\`;\nconst password = "${V}";`],
    ["a copy that starts inside a template, before its interpolation", `/users/\${id}?key=${V}\`;\nconst k = 1;`],
    ["a copy that starts inside a block comment", `the password is ${V} */\nconst k = 1;`],
    ["a copy that ends inside a block comment", `const k = 1; /* password ${V}`],
    ["a copy that ends inside a string", `const password = "${V}`],
    ["a regular expression read as a division", `if (x) /"/.test(y); password = "${V}"`],
  ])("incomplete literal: %s", (_label, fragment) => {
    expect(evidenceOf("tsx", fragment)).toBe(INCOMPLETE);
  });
  it.each([
    ["a square bracket closing a round one", `const a = (b];\nconst password = "${V}";`],
    ["a brace closing a round bracket", `call(a, { b: 1 );\nconst password = "${V}";`],
  ])("unpaired brackets: %s", (_label, fragment) => {
    expect(evidenceOf("tsx", fragment)).toBe(UNPAIRED);
  });
  // MEASURED 2026-11-29 with real jscpd: a clone starts at the `}` of an interpolation that differs between the files.
  const UNCERTAIN = "The cloned text is not quoted (format: tsx): the copy starts at a closing brace and also holds a multi-line string that can carry code inside it, so the check that hides credential values had no sure way to tell whether this copy starts inside such a string, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  it("uncertain start: a copy that may start inside a template and end inside another", () => {
    // Read as code, both backticks pair up and the first template's text (`signing key …`) is words, not a literal.
    expect(evidenceOf("tsx", `}\n  signing key ${V}\n\`;\nexport const n = 1;\nexport const last = \`\n  tail`)).toBe(UNCERTAIN);
    expect(evidenceOf("python", `} signing key ${V}\n"""\nn = 1\nlast = f"""\ntail`)).toBe(UNCERTAIN.replace("tsx", "python"));
    expect(evidenceOf("kotlin", `} signing key ${V}\n"""\nval n = 1\nval last = """\ntail`)).toBe(UNCERTAIN.replace("tsx", "kotlin"));
    // A copy that starts at a closing brace and holds no such string is ordinary code.
    expect(evidenceOf("tsx", `}</span>\n<p className="lead">{title}</p>`)).not.toMatch(WITHHELD);
    expect(evidenceOf("go", "}\nvar label = `plain`")).toBe("} / var label = `plain`");
  });

  it("gives neither sentence to a clone that only starts or ends inside a bracket, and never claims a credential", () => {
    expect(evidenceOf("tsx", `a, b);\n}\nfoo({ c: [1,`)).toBe(`a, b); / } / foo({ c: [1,`);
    for (const sentence of [INCOMPLETE, UNPAIRED, UNCERTAIN]) expect(sentence).not.toMatch(/names a credential/);
    // A format this module does not read keeps the data-file sentence.
    expect(evidenceOf("ruby", `signing_key = "${V}"`)).toMatch(/^The cloned text is not quoted for this kind of file \(format: ruby\)\./);
  });

  it("says what a placeholder stands for, for each kind the quote shows and no other", () => {
    expect(evidenceOf("typescript", `const signingKey = "${V}";`)).toBe(`const signingKey = [REDACTED]; ${NOTE_NAMED}`);
    expect(evidenceOf("typescript", `= compute("${V}");`)).toBe(`= compute([REDACTED]); ${NOTE_HEADLESS}`);
    expect(evidenceOf("typescript", `= compute("${V}");\nconst signingKey = "${V}";`)).toBe(`= compute([REDACTED]); / const signingKey = [REDACTED]; ${NOTE_BOTH}`);
    // No placeholder, no note; and a placeholder past the 240-character cut is not explained in a quote that lacks it.
    expect(evidenceOf("typescript", `const label = "Sign in";`)).toBe(`const label = "Sign in";`);
    const long = `${Array.from({ length: 12 }, (_, i) => `const label${i} = "ordinary text ${i}";`).join("\n")}\nconst password = "${V}";`;
    expect(evidenceOf("typescript", long)).not.toContain("Hidden as");
    expect(evidenceOf("typescript", long).endsWith("…")).toBe(true);
  });
});

describe("the allowlist", () => {
  it("reads fifteen jscpd formats as code and nothing else", () => {
    const read = ["javascript", "jsx", "typescript", "tsx", "python", "go", "java", "kotlin", "csharp", "rust", "c", "cpp", "c-header", "cpp-header", "clojure"];
    for (const format of read) expect(quoteCodeClone(`const label = 1;`, format)).toBeDefined();
    // Quoted at b06df5c2, removed here: their literals or statements are not delimited by anything this lexer reads.
    for (const format of ["ruby", "perl", "lua", "elixir", "erlang", "haskell", "scala", "swift", "groovy", "dart", "r", "nim", "zig", "coffeescript", "fsharp", "vbnet", "ocaml", "julia", "crystal", "objectivec", "solidity", "yaml", "json", "markup", "sql", "toString", "constructor", "", undefined]) {
      expect(quoteCodeClone(`signing_key = "${V}"`, format)).toBeUndefined();
    }
    expect(evidenceOf("ruby", `signing_key = "${V}"\nputs "neighbour_7"`)).not.toMatch(/neighbour_7|q7Zx/);
  });

  it("holds a data file that jscpd files under a code format to the data rule", () => {
    const edn = { format: "clojure", lines: 12, tokens: 90, fragment: `{:db {:user "neighbour_7" :token ${V}}}`, firstFile: { name: "config/a.edn", start: 1, end: 12 }, secondFile: { name: "config/b.clj", start: 1, end: 12 } };
    for (const dup of [edn, { ...edn, firstFile: edn.secondFile, secondFile: edn.firstFile }, { ...edn, format: "c", firstFile: { ...edn.firstFile, name: "rom/a.Z80" } }]) {
      const [finding] = jscpdToFindings({ statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 } }, duplicates: [dup] });
      expect(finding!.evidence).toMatch(/^The cloned text is not quoted for this kind of file \(format: (clojure|c)\)\. /);
    }
  });
});

describe("the generated grid: names x value shapes x layouts x languages (383-S3-1)", () => {
  const cases = gridCases();
  const formats = [...new Set(cases.map((row) => row.format))];

  it("covers ten formats of six families and several thousand cases", () => {
    expect(formats).toEqual(["typescript", "tsx", "python", "go", "java", "kotlin", "csharp", "rust", "clojure", "cpp"]);
    expect(cases.length).toBe(3360);
    expect(new Set(cases.map((row) => row.id)).size).toBe(cases.length);
  });

  it.each(formats)("%s: no case prints its value, every case keeps a preview, and the neighbouring statement is quoted", (format) => {
    const rows = cases.filter((row) => row.format === format);
    expect(rows.length).toBeGreaterThan(200);
    const printed: string[] = [], withheld: string[] = [], neighbourLost: string[] = [];
    for (const row of rows) {
      expect(row.fragment).toContain(row.value);
      const evidence = evidenceOf(row.format, row.fragment);
      if (evidence.includes(row.value)) printed.push(row.id);
      if (WITHHELD.test(evidence)) withheld.push(row.id);
      // The cut at 240 characters can end the quote before the neighbour; only a whole quote is held to it.
      else if (row.neighbourKept && !evidence.includes("…") && !evidence.includes(`"neighbour_7"`)) neighbourLost.push(row.id);
    }
    expect(printed).toEqual([]);
    expect(withheld).toEqual([]);
    expect(neighbourLost).toEqual([]);
  });
});

describe("(g) the work grows in step with the input, on text built to make a lexer re-read", () => {
  // Counted steps, not seconds: each character and each token is visited a bounded number of times.
  const UNITS: Array<[string, string]> = [
    ["tsx", '"'], ["tsx", "'"], ["tsx", "`"], ["tsx", "`${"], ["tsx", "${"], ["tsx", "("], ["tsx", "{"], ["tsx", "[{("], ["tsx", ")"], ["tsx", "}"],
    ["tsx", "/*"], ["tsx", "*/"], ["tsx", "//"], ["tsx", "<a "], ["tsx", "<a x={"], ["tsx", "<a>"], ["tsx", "</a>"], ["tsx", "a,"], ["tsx", "{a:1,"],
    ["tsx", "password = 1;\n"], ["tsx", "/ "], ["tsx", "= /"], ["tsx", "};\n"], ["tsx", "a: b<c, "], ["tsx", "{1;"], ["tsx", "x = {a: 1, "],
    ["python", '"""'], ["python", "x:\n "], ["python", "def f():\n"], ["python", "f'{"], ["python", "(\n"],
    ["csharp", '$"{'], ["csharp", '@"'], ["csharp", '"'], ["rust", "r#"], ["rust", "'a "], ["cpp", 'R"('], ["cpp", "1'0"],
    ["clojure", '(def a \\" '], ["go", "x := 1\n"], ["kotlin", '"${'], ["java", '"""'],
  ];
  it.each(UNITS)("%s: %j repeated", (format, unit) => {
    const steps = (length: number): number => {
      const meter = { steps: 0 };
      quoteCodeClone(unit.repeat(Math.ceil(length / unit.length)), format, meter);
      return meter.steps;
    };
    const small = steps(60_000), large = steps(120_000);
    expect(large).toBeLessThanOrEqual(6 * 120_000);
    expect(large).toBeLessThanOrEqual(2 * small + 64);
  });

  it("hides a value at the end of a megabyte of nested brackets and quotes", () => {
    const filler = `call(["a", { b: 'c' }], \`d \${e}\`);\n`;
    const fragment = `${filler.repeat(Math.ceil(1_000_000 / filler.length))}const password = "${V}";`;
    const quote = quoteCodeClone(fragment, "typescript")!;
    expect(quote.text!.endsWith("const password = [REDACTED];")).toBe(true);
    expect(quote.text!.length).toBe(fragment.length - V.length - 2 + "[REDACTED]".length);
  });
});
