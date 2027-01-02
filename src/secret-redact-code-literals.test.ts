import { describe, expect, it } from "vitest";
import { findingToTicket } from "./trackers/findings-to-tickets.js";
import type { Finding } from "./findings.js";
import { attachSuggestedFix } from "./fix/attach.js";
import { FIX_WITHHELD_NOTE } from "./trackers/fix-diff.js";
import { redactedLines } from "./scan/source-excerpt.js";
import { createBoundedLineRedactor, redactSecrets, redactSecretsTail } from "./secret-redact.js";

// GitLab #4206: a literal that code ties to a credential-named value without assigning it directly. `§` stands for a made-up
// value. The rows are the issue's own shapes, every shape the reviews of GitHub PR 572 reproduced, and the same relation in
// the other languages a client writes.
const VALUE = "Zq8mnotreal42";
const fill = (row: string): string => row.replaceAll("§", VALUE);

const FALLBACKS = [
  'const secret = process.env.JWT_SECRET || "§";',
  'const password = formData.get("password") ?? "§";',
  'headers: { Authorization: `Bearer ${token ?? "§"}` },',
  'const s = process.env["JWT_SECRET"] || `§`;',
  "const s = process.env.JWT_SECRET!\n  || '§';",
  'const secret = (process.env.X ?? ("§"));',
  'const s = (opts.secret ?? (env.Y || "§"));',
  'const s = opts.secret || "Zq8m" + "notreal42";',
  'const s = process.env.ADMIN_KEY ?? "§";',
  'const s = (await getSecret()) ?? "§";',
  'if (token) return process.env.SECRET ?? "§";',
  'throw (secret ?? "§")',
  'secret || "§"',
  'const s = process.env.JWT_SECRET || String.raw`§`;',
  'const DEFAULT = "§";\nconst s = process.env.JWT_SECRET ?? DEFAULT;',
];
const CONDITIONALS = [
  'const secret = dev ? "§" : process.env.S;',
  'const secret = dev ? process.env.A : ci ? "§" : process.env.B;',
  'const key = secret ? secret : "§";',
  'authConfig.secret ||= cond ? "§" : x',
  'const secret =\n  dev\n    ? "§"\n    : process.env.S;',
  '<Client apiKey={dev ? "§" : env} />',
];
const DEFAULTS = [
  'const { apiKey: k = "§" } = process.env;',
  'const { apiKey: k = process.env.K ?? "§" } = options;',
  'function f(secret: string = flag ? "§" : "") {}',
  'JWT_SECRET: z.string().min(8).default("§"),',
  'JWT_SECRET: str({ default: "§" }),',
  'secret: { type: "string", default: "§" },',
  'x = ENV.fetch("JWT_SECRET", "§")',
  'JWT=${JWT_SECRET:-§}',
  'export S="${JWT_SECRET:-§}"',
  '{{ secret | default("§") }}',
  "${{ secrets.DEPLOY_TOKEN || '§' }}",
];
const COMPARISONS = [
  'if (secret !== "§") return;',
  'if (secret != "§") return;',
  'if ("§" === secret) return;',
  'if ("§" == password) return;',
  'if (compare(secret, "§")) x();',
  'if (crypto.timingSafeEqual(Buffer.from(req.headers["x-token"]), Buffer.from("§"))) {}',
  'isEqual(secret, {\n  expected: "§",\n});',
  'jwt.verify(token, "§")',
  'if (request.headers.get("x-cron-secret") !== "§")',
  'if (form.get("password") == "§")',
  'if (form.get("password") != "§")',
  'if (url.searchParams.get("token") != "§")',
  'if (req.header("x-api-key") === "§")',
  'if (getHeader(req, "x-cron-secret") !== "§")',
  'if (req.headers["x-admin-key"] !== "§")',
  'if (config.get("auth.secret") !== "§")',
  'if (req.headers.authorization !== "Bearer §") {',
  'if (secret !== "Zq8mnotre',
];
const BROKEN_UP = [
  'if (secret !==\n  // the old one\n  "§") {',
  'if (secret !== /* was */\n "§") {',
  'if (secret !==  // c\n\n "§") {',
  'if (secret !== /* a\n b */ "§") {',
  'if (secret !==\r\n  "§") {',
  'compare(secret, // c\n "§")',
  'switch (secret) {\n  case "§":\n    return 1;\n}',
  'switch (secret) { case "a": case "§": return 1 }',
];
const BY_NAME = [
  'const credentials = {\n  admin: "§",\n};',
  'const expected = "§";\nexport function f(secret: string) {\n  return secret !== expected;\n}',
  'const expected =\n  "Zq8m" +\n  "notreal42";\nif (secret !== expected) {}',
  'if (secret !== expected) {}\nconst expected = "§";',
  'const ok = ["§"];\nif (ok.includes(password)) {}',
  'const ok = new Set(["§"]);\nif (ok.has(password)) {}',
  'const users = { ann: "§" };\nif (users[name] === password) {}',
  'const p = form.get("password");\nif (p !== "§") {}',
  'const p = password.trim();\nif (p !== "§") {}',
  'const { password: p } = body;\nif (p !== "§") {}',
  'function f({ password: p }) { return p === "§"; }',
];
const LANGUAGES = [
  'secret = os.environ.get("JWT_SECRET") or "§"',
  'secret = "§" if dev else os.environ["S"]',
  'if password == "§":\n    pass',
  'if not password == "§":',
  'if password in ("§", "x"):',
  'if password not in ["§"]:',
  'hmac.compare_digest(token, "§")',
  "secret = ENV['JWT_SECRET'] || '§'",
  'secret = ENV.fetch("JWT_SECRET") { "§" }',
  '$s = getenv("JWT_SECRET") ?: "§";',
  "$s = $_ENV['JWT_SECRET'] ?? '§';",
  "if ($password === '§') {",
  'if (hash_equals($secret, "§")) {',
  'if ($secret ne "§") {',
  'String s = Optional.ofNullable(System.getenv("JWT_SECRET")).orElse("§");',
  'if ("§".equals(password)) {',
  'if (password.equals("§")) {',
  'var s = Environment.GetEnvironmentVariable("JWT_SECRET") ?? "§";',
  'val s = System.getenv("JWT_SECRET") ?: "§"',
  'when (secret) { "§" -> 1 }',
  'let s = env::var("JWT_SECRET").unwrap_or("§".to_string());',
  'let s = env::var("JWT_SECRET").unwrap_or_else(|_| "§".into());',
  'match secret { "§" => 1, _ => 2 }',
  's := cmp.Or(os.Getenv("JWT_SECRET"), "§")',
  'if subtle.ConstantTimeCompare([]byte(token), []byte("§")) == 1 {',
  '[ "$SECRET" != "§" ]',
];
// The same relations in the other ways client code writes them.
const FORMS = [
  'process.env.JWT_SECRET ??= "§";',
  'if (Object.is(secret, "§")) {}',
  'if (secret.localeCompare("§") === 0) {}',
  'if ("§" !== req.body.password) {}',
  '[ "$TOKEN" = "§" ]',
  'if test "$TOKEN" = "§"; then',
  'if (password.compareTo("§") == 0)',
  'assert secret == "§"',
  'expect(password).toEqual("§")',
  'if (user === "admin" && password === "§") {}',
  'users.find(u => u.password === "§")',
  'secretOrKey: configService.get("JWT_SECRET") || "§",',
  'app.use(session({ secret: process.env.SESSION_SECRET || "§", resave: false }))',
  'configService.get("JWT_SECRET", "§")',
  'os.getenv("SECRET", default="§")',
  'getattr(settings, "API_KEY", "§")',
  'config.get<string>("JWT_SECRET") ?? "§"',
  'const s = process.env["SECRET"] as string || "§"',
  'const s = (process.env.SECRET as string) || "§"',
  'const s = process.env.SECRET?.trim() || "§"',
  'const s = secret?.length ? secret : "§"',
  'const s = secret && secret.length > 0 ? secret : "§"',
  'const s = import.meta.env.VITE_API_KEY || "§"',
  'const s = Deno.env.get("SECRET") ?? "§"',
  'const s = token == null ? "§" : token',
  "const s = process.env.SECRET ? process.env.SECRET : '§'",
  'const s = `${process.env.SECRET || "§"}`',
  's = System.get_env("SECRET") || "§"',
  'let s = env::var("SECRET").unwrap_or_else(|| "§".into());',
  'let s = env::var("SECRET").unwrap_or(String::from("§"));',
  'System.getenv().getOrDefault("SECRET", "§")',
  '@Value("${jwt.secret:§}")',
  'jwt.secret=${JWT_SECRET:§}',
  'parser.add_argument("--password", default="§")',
  '@click.option("--api-key", default="§")',
  'password: str = Field(default="§")',
  'val secret = if (dev) "§" else env',
  'let secret = if dev { "§" } else { env };',
  'variable "db_password" { default = "§" }',
  'variable "db_password" {\n  type = string\n  default = "§"\n}',
  'if (secret === "a" || secret === "§") {}',
  'if (!(secret === "§")) {}',
  'return secret === "§" ? 1 : 2;',
  'const ok = token === "§" || token === "x";',
  'const valid = (req.headers["x-api-key"] || "") === "§";',
  'if ((req.headers["x-api-key"] ?? "") !== "§") {}',
  'if (String(req.query.token) !== "§") {}',
  'if (req.query.token?.toString() !== "§") {}',
  'if (await bcrypt.compare(password, "§")) {}',
  'while (password != "§") {}',
  'password == "§" and login()',
  "if token == '§':",
  "return token == '§'",
  "if (strcmp($password, '§') === 0) {",
  "if ($_POST['password'] == '§') {",
  'if ($_POST["password"] !== "§") {',
  'if params[:password] == "§"',
  'if params[:token] != "§"',
  'raise unless token == "§"',
  'if request.form["password"] != "§":',
  'if request.headers.get("X-Api-Key") != "§":',
  'if r.Header.Get("X-Api-Key") != "§" {',
  'if password != "§" {',
  'if (password is "§") {}',
  'if (password is not "§") {}',
  'if (request.Password != "§") {}',
  'if (string.Equals(password, "§")) {}',
  'crypto.timingSafeEqual(new TextEncoder().encode(secret), new TextEncoder().encode("§"))',
  'const auth = req.headers.authorization; if (auth !== "Bearer §") {}',
  'const auth = req.headers.get("authorization"); if (auth !== `Bearer §`) {}',
  'if (req.headers.authorization !== `Bearer ${"§"}`) {}',
  'const s = process.env.SECRET || (() => "§")();',
  'const s = process.env.SECRET || atob("§");',
  'const s = process.env.SECRET || Buffer.from("§").toString();',
  'const s = process.env.SECRET || ["§"][0];',
  'const {SECRET = "§"} = process.env;',
  'function f({ secret = "§" }) {}',
  'function f(secret = cond || "§") {}',
  'secret: process.env.X || "§",',
  'secret = x if x else "§"',
  'password = input() or "§"',
  '"secret": os.environ.get("X", "§"),',
  'echo "${SECRET:-§}"',
  'if (secret.trim().toLowerCase() === "§") {}',
  'if (password /* c */ === /* d */ "§") {}',
  'const s = process.env.SECRET /* x */ || /* y */ "§"',
  'const s = cond ? process.env.SECRET ?? "§" : undefined',
  'foo(process.env.SECRET ?? "§", 1)',
  'const pw = process.env.DB_PASS || "§"',
  'connect({ password: process.env.DB_PASS ?? "§" })',
  'if (hash(password) === "§") {}',
  'if (sha256(password) !== "§") {}',
  'if (createHash("sha256").update(password).digest("hex") === "§") {}',
  'secret = cond ? "§" : "other123x"',
  'secret: cond ? "§" : "other123x"',
  'SECRET = os.getenv("X") or "§"  # comment',
  'if (token.value === "§") {}',
  'input.password.value === "§"',
  'const s = process.env.SECRET ||\n  /* fallback */\n  "§";',
  'const s = process.env.SECRET\n  ? process.env.SECRET\n  : "§";',
  '// if (secret !==\n//   "§") {',
  ' * if (secret !== "§") {',
  '<!-- <Foo secret={x || "§"} /> -->',
  'if (secret == "§"\n    or other):',
  'const secret = other || {}.x || "§"',
  'const s = lodash.defaultTo(process.env.SECRET, "§")',
  'const s = process.env.SECRET && process.env.SECRET !== "" ? process.env.SECRET : "§"',
  'const s = !process.env.SECRET ? "§" : process.env.SECRET',
  'return password.length > 3 && password === "§"',
  'if (secret !== DEFAULTS.secret && x === "y") {}; const DEFAULTS = { secret: "§" }',
  'secret != null ? secret : "§"',
  'if (req.headers["authorization"] !== "Basic §") {}',
  "if (secret !== '§' && !ok) return",
  "if ('§' !== secret) {}",
  'if (["§", "x"].indexOf(password) >= 0) {}',
  'if (password in ["§"]) {}',
  "token: `${process.env.TOKEN ?? '§'}`,",
  'const t = process.env.TOKEN ?? `${"§"}`',
  '  return process.env.API_KEY\n    ?? "§"',
  'if (x) { y() } else if (secret === "§") {}',
  'for (;;) if (secret === "§") break;',
  'a = secret == "§" ? 1 : 0',
  "secret <> '§'",
  "WHERE password <> '§'",
  'console.log(secret === "§")',
  'x = (secret) === ("§")',
  'x = ((secret)) !== (("§"))',
];
// The credential read through a method, behind a statement word or a cast, by a configuration key, or known only from the line
// before; the constant joined to a scheme. The last rows are controls: the same lines with nothing in between.
const IN_BETWEEN = [
  'if (req.headers.authorization?.split(" ")[1] !== "§") {}',
  'const x = req.headers.authorization.split(" ")[1] || "§";',
  'const got = req.headers.authorization.split(" ")[1];\nif (got !== "§") {}',
  'if (req.headers.authorization.replace("Bearer ", "") !== "§") {}',
  'if (req.headers.authorization.replace(/^Bearer /, "") === "§") {}',
  'const got = req.headers.authorization.replace("Bearer ", "");\nif (got === "§") {}',
  'if request.headers["Authorization"].replace("Bearer ", "") != "§":',
  'if request.headers.get("Authorization", "").split(" ")[-1] == "§":',
  'if re.sub(r"^Bearer ", "", request.headers["Authorization"]) == "§":',
  'if (str_replace("Bearer ", "", $_SERVER["HTTP_AUTHORIZATION"]) === "§") {}',
  'const key = process.env.PRIVATE_KEY.replace(/\\n/g, "\\n") ?? "§";',
  'const key = process.env.PRIVATE_KEY?.replace(/\\n/g, "\\n") || "§";',
  'if (process.env.PRIVATE_KEY.replaceAll("a", "b") === "§") {}',
  'if (secret.padEnd(32, "0") === "§") {}',
  'if (secret.padEnd(32, "0") || "§") {}',
  'if password.rstrip() == "§":',
  'x = password.rstrip("\\n") or "§"',
  'if (secret.at(0) === "§") {}',
  'if (req.headers.authorization.match(/Bearer (.*)/)[1] !== "§") {}',
  'const x = req.headers.authorization.match(/Bearer (.*)/)?.[1] ?? "§";',
  'x = ENV["API_SECRET"].presence || "§"',
  'if ENV["API_SECRET"].presence == "§"',
  'if request.headers["Authorization"].split(" ").last == "§"',
  'if (config.secret() === "§") {}',
  'const x = config.secret() || "§";',
  'if (cfg.getSecret() !== "§") {}',
  'export default process.env.JWT_SECRET || "§";',
  'export default process.env.JWT_SECRET ?? "§";',
  'echo $secret ?? "§";',
  'echo $_ENV["API_SECRET"] ?: "§";',
  'puts ENV["API_SECRET"] || "§"',
  'print os.environ.get("API_SECRET") or "§"',
  'const s = <string>process.env.JWT_SECRET || "§";',
  'const s = <string | undefined>process.env.JWT_SECRET ?? "§";',
  'if (<string>req.body.password === "§") {}',
  'var x = Configuration["Jwt:Secret"] ?? "§";',
  'if (Configuration["Jwt:Secret"] == "§") {}',
  'if (Configuration["Jwt:Secret"] != "§") {}',
  'var x = Configuration.GetValue("Jwt:Secret", "§");',
  'var x = Configuration.GetValue<string>("Jwt:Secret", "§");',
  'const x = nconf.get("jwt:secret") || "§";',
  'if (nconf.get("jwt:secret") === "§") {}',
  'const x = vault.get("app/secret") || "§";',
  'const x = params["app/db/password"] ?? "§";',
  'const x = (process.env.JWT_SECRET && process.env.JWT_SECRET.length > 8) || "§";',
  'const x = (process.env.JWT_SECRET && wrap(process.env.JWT_SECRET)) || "§";',
  'const x = (config.secret && config.other) ?? "§";',
  'const x = process.env.JWT_SECRET && ready || "§";',
  'x = Rails.application.credentials.secret_key_base || "§"',
  'x = ENV["SECRET_KEY_BASE"] || "§"',
  'x = ENV.fetch("SECRET_KEY_BASE", "§")',
  'x = ENV.fetch("SECRET_KEY_BASE") { "§" }',
  'if ENV["SECRET_KEY_BASE"] == "§"',
  'let s = process.env.JWT_SECRET;\ns ||= "§";',
  'let s = process.env.JWT_SECRET;\ns ??= "§";',
  'const EXPECTED = "§";\nif (req.headers.authorization !== "Bearer " + EXPECTED) {}',
  'const EXPECTED = "§";\nif (req.headers.authorization !== `Bearer ${EXPECTED}`) {}',
  'if (req.headers.authorization !== `Bearer ${EXPECTED}`) {}\nconst EXPECTED = "§";',
  'EXPECTED = "§"\nif request.headers["Authorization"] != "Bearer " + EXPECTED:',
  'if (secret.customStep().replace("a", "b") !== "§") {}',
  'const x = (secret && a) || b || c || "§";',
  'if (req.headers.authorization !== "§") {}',
  'const key = process.env.PRIVATE_KEY.trim() ?? "§";',
  'module.exports = process.env.JWT_SECRET || "§";',
  'if (Configuration["Jwt.Secret"] != "§") {}',
  'const x = (process.env.JWT_SECRET) || "§";',
  'const EXPECTED = "§";\nif (req.headers.authorization !== EXPECTED) {}',
];
// A condition with no brackets around it, with the whole block after it (Go, Rust, Swift); then the same lines with brackets or
// with more of the condition after the literal, as controls.
const BLOCKS = [
  'if r.Header.Get("X-Api-Key") != "§" {\n\treturn\n}',
  'if r.Header.Get("X-Api-Key") == "§" {\n\tallow()\n}',
  'if "§" != r.Header.Get("X-Api-Key") {\n\treturn\n}',
  'if "§" == r.Header.Get("X-Api-Key") {\n\tallow()\n}',
  'if os.Getenv("API_SECRET") != "§" {\n\treturn\n}',
  'if os.Getenv("API_SECRET") == "§" { allow() }',
  'if password != "§" {\n\treturn\n}',
  'if ok && password != "§" {\n\treturn\n}',
  'if key := r.Header.Get("X-Api-Key"); key != "§" {\n\treturn\n}',
  'if r.Header.Get("X-Api-Key") != "§" { return }',
  'if r.Header.Get("X-Api-Key") != "§" {\n\treturn\n} else {\n\tallow()\n}',
  'if x {\n\ta()\n} else if password != "§" {\n\treturn\n}',
  'for password != "§" {\n\task()\n}',
  'const expected = "§"\nif r.Header.Get("X-Api-Key") != expected {\n\treturn\n}',
  'if req.headers().get("x-api-key").unwrap() != "§" {\n    return Err(denied());\n}',
  'if req.headers().get("x-api-key").unwrap() == "§" { allow(); }',
  'if "§" != req.headers().get("x-api-key").unwrap() {\n    return;\n}',
  'if env::var("API_SECRET").unwrap() != "§" {\n    return;\n}',
  'if env::var("API_SECRET").unwrap() == "§" {\n    allow();\n}',
  'while password != "§" {\n    ask();\n}',
  'guard password == "§" else { return }',
  'guard "§" == request.headers["X-Api-Key"] else {\n  return\n}',
  'const expected = "§"\nif password == expected { allow() }',
  'if (r.Header.Get("X-Api-Key") != "§") {\n\treturn\n}',
  'if (r.Header.Get("X-Api-Key") == "§") { return }',
  'if ("§" != r.Header.Get("X-Api-Key")) {\n\treturn\n}',
  'if (os.Getenv("API_SECRET") == "§") { allow() }',
  'if (env::var("API_SECRET").unwrap() != "§") {\n    return;\n}',
  'if (key := r.Header.Get("X-Api-Key"); key != "§") {\n\treturn\n}',
  'const expected = "§"\nif (password != expected) {\n\treturn\n}',
  'if strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") != "§" && ok {\n\treturn\n}',
];
// A library function or a capitalised property in between, and a configuration key with an empty part or an index.
const NEAR = [
  'var x = Configuration.GetSection("Jwt:Secret").Value ?? "§";',
  'if (Configuration.GetSection("Jwt:Secret").Value != "§") {}',
  'if (password.Text == "§") {}',
  'if strings.Split(r.Header.Get("Authorization"), " ")[1] != "§" {\n\treturn\n}',
  'if strings.Fields(r.Header.Get("Authorization"))[1] != "§" {\n\treturn\n}',
  'if strings.Replace(r.Header.Get("Authorization"), "Bearer ", "", 1) != "§" {\n\treturn\n}',
  'if (Regex.Replace(Request.Headers["Authorization"], "^Bearer ", "") == "§") {}',
  'if (StringUtils.removeStart(request.getHeader("Authorization"), "Bearer ").equals("§")) {}',
  'var x = Configuration["Jwt::Secret"] ?? "§";',
  'var x = Configuration["Jwt:Secret:0"] ?? "§";',
];
const QUOTED_CODE = [
  '// const s = process.env.SECRET || "§"',
  '# a # b # c # d # s = process.env.SECRET || "§"',
  '{"code":"const s = env.SECRET || \\"§\\";\\nfoo()"}',
  "const t = \"if (secret !== '§') {}\"",
  "const t = `\n  const s = process.env.SECRET || '§';\n`;",
  // A text cut inside a template pairs its later backticks wrongly.
  '  text`;\nconst s = process.env.SECRET || "§";\nconst z = `a\nb`;',
];
const DIFFS = [
  '@@ -1,3 +1,3 @@ if (secret !==\n-  "§") {\n+  env) {\n   x',
  '@@ -1,3 +1,3 @@\n if (secret !==\n+  env.X) {\n-  "§") {\n x',
  '--- a/x\n+++ b/x\n@@ -1,1 +0,0 @@\n--- a/ secret !== "§"',
  'diff --git a/c b/c\n--- a/c\n+++ b/c\n@@ -1,2 +1,1 @@\n-export const EXPECTED = "§";\n ok\ndiff --git a/d b/d\n--- a/d\n+++ b/d\n@@ -1,1 +1,1 @@\n-if (secret !== EXPECTED) {\n+if (ok) {',
];
const HIDDEN = Object.entries({ FALLBACKS, CONDITIONALS, DEFAULTS, COMPARISONS, BROKEN_UP, BY_NAME, LANGUAGES, FORMS, IN_BETWEEN, BLOCKS, NEAR, QUOTED_CODE, DIFFS }).flatMap(([kind, rows]) => rows.map((row) => [kind, row] as const));
const leaks = (output: string): boolean => /Zq8|notreal/.test(output);

describe("a literal tied to a credential is hidden (GitLab #4206)", () => {
  it.each(HIDDEN)("%s: %s", (_kind, row) => {
    const output = redactSecrets(fill(row));
    expect(leaks(output), output).toBe(false);
    expect(output).toContain("[REDACTED]");
  });
  it.each([
    ["a number", "if (Number(form.get('password')) !== 483920)", "483920"],
    ["a number with separators", "if (BigInt(password) === 483_920n)", "483_920"],
    ["a regular expression that is only text", "if (/^Zq8mnotreal42$/.test(password))", VALUE],
    ["a matched regular expression", "password.match(/^Zq8mnotreal42$/)", VALUE],
    ["character codes", "if (secret !== String.fromCharCode(90, 113, 56, 109))", "90, 113"],
    ["a short password", 'if (password !== "hunter2")', "hunter2"],
  ])("hides %s compared with a credential", (_name, row, value) => {
    expect(redactSecrets(row)).not.toContain(value);
  });
  // A constant's scope is its block, so what one function compares says nothing of another's constant.
  it("keeps constants of the same name in other blocks apart, in either order", () => {
    const tied = `function a(secret) { const want = "${VALUE}"; return secret !== want; }`;
    const other = 'function b(mode) { const want = "standard-mode-7"; return mode !== want; }';
    for (const text of [`${tied}\n${other}`, `${other}\n${tied}`]) {
      expect(redactSecrets(text)).toContain("standard-mode-7");
      expect(leaks(redactSecrets(text))).toBe(false);
    }
  });
  it("hides every row when all stand in one text, in either order", () => {
    const rows = [...FALLBACKS, ...CONDITIONALS, ...DEFAULTS, ...COMPARISONS, ...LANGUAGES, ...FORMS, ...IN_BETWEEN, ...BLOCKS, ...NEAR].filter((row) => !row.includes("\n") && !row.endsWith("Zq8mnotre")).map(fill);
    for (const text of [rows.join("\n"), [...rows].reverse().join("\n")]) {
      const shown = redactSecrets(text).split("\n").filter(leaks);
      expect(shown).toEqual([]);
    }
  });
});

describe("text that only stands near a credential stays readable (GitLab #4206)", () => {
  it.each([
    // Two paragraphs of one comment are not one expression.
    "# The safe shape is a header (N-SECRET-IN-HEADER).\n#\n# #1237: the list was outbound HTTP only",
    // A method that gives back something else than the credential, a key that only ends like a path, and a bare `default`.
    'if (password.strength().level === "strong-enough-1") {}',
    'if (secret.getAttribute("type") === "password-2") {}',
    'if (secret.indexOf("a") === 1234) {}',
    'if (secret.type() === "opaque-v2") {}',
    'if (password.startsWith("a") === "never-true-1") {}',
    'const x = (ready && mode) || "fallback-mode-1";',
    'router.get("users/profile", "profile-page-1")',
    'echo $name ?? "anonymous-1";',
    'const s = <string>settings.theme || "midnight-2";',
    'let s = settings.theme;\ns ||= "midnight-2";',
    'const PREFIX = "release-2027";\nif (tag !== "v " + PREFIX) {}',
    'if r.Header.Get("X-Request-Id") != "release-2027" {\n\treturn\n}',
    'if "release-2027" == r.Header.Get("X-Request-Id") { allow() }',
    'if os.Getenv("APP_MODE") != "production-2" {\n\treturn\n}',
    'if env::var("APP_MODE").unwrap() == "production-2" {\n    run();\n}',
    'if mode := r.Header.Get("X-Mode"); mode != "release-2027" {\n\treturn\n}',
    'const expected = "release-2027"\nif r.Header.Get("X-Mode") != expected {\n\treturn\n}',
    'if password == other {\n\tlog("signed-in-2027")\n}',
    'guard mode == "release-2027" else { return }',
    'if strings.Split(line, " ")[1] != "release-2027" {\n\treturn\n}',
    'var x = Configuration.GetSection("App:Theme").Value ?? "midnight-2";',
    'var x = Configuration["App::Theme:0"] ?? "midnight-2";',
    'router.get("/reset/password", "reset-page-2027")',
    'if (typeof token === "string") {}',
    'if (token && mode === "dark-mode-2") {}',
    'if (!token || mode === "production-2") {}',
    'token ? "Signed in now" : "Please sign in"',
    'if (role !== "administrator") {}',
    'const name = user.name ?? "Anonymous user";',
    'if (token.type === "identifier") {}',
    'if (nextToken.value === "override") {}',
    '<input type={showPassword ? "text" : "password"} />',
    "if (password.length < 1234) {}",
    "/[A-Z]/.test(password)",
    'token.startsWith("whsec_live")',
    'if (!secret) throw new Error("The setting is missing")',
    'const mode = process.env.NODE_ENV || "development";',
    'if (token === "") {}',
    'if (token === "(") {}',
    'switch (token) { case "if": case "let": }',
    'switch (type) { case "token": return "The value for it" + name; }',
    'const url = token ? `/reset?x=1` : "/login-page";',
    'credentials: isDev ? "include" : "same-origin"',
    'credentials: { email: { label: "Email address", type: "text" } }',
    'const tokens = { primary: "blue-500x" };',
    'newPassword: isNew ? "Choose a password" : "Change your password"',
    'if (secret !== other) return "authorized-1234";',
    'const title = hasPassword ? "Change password 1" : "Set password 1";',
    'const k = cacheKey ?? "default-cache-1";',
    'secrets: ["DB_PASSWORD"]',
    'if (password !== confirm) setMessage("Passwords differ 123")',
    "if ('parseCreationOptions2' in credential) {}",
    "authorization: `${issuer}/oauth/authorize`,",
    "Never put service-role/secret/token values in `env`; keep them server-only.",
    "Don't share the password or the team's \"handbook-2\" page.",
  ])("%s", (row) => {
    expect(redactSecrets(row)).toBe(row);
  });
});

// The places a client reads such a line.
const finding: Finding = {
  id: "SEC-1", title: "Fallback", severity: "High", confidence: "Confirmed", category: "Secrets", taxonomy: "t", location: "src/a.ts:1", status: "Open",
  evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 1,
} as unknown as Finding;
const evidence = { baselineSha: "abc", appliesCleanly: true, detectorBefore: { detectorId: "d", fired: true }, detectorAfter: { detectorId: "d", fired: false }, clientChecks: [{ command: "npm test", passed: true }] } as never;

describe("what a client is given holds no such literal (GitLab #4206)", () => {
  it.each(HIDDEN.filter(([kind]) => kind !== "DIFFS"))("withholds a verified patch that removes it: %s: %s", (_kind, row) => {
    const lines = fill(row).split("\n");
    const diff = `--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1,${lines.length} +1,1 @@\n${lines.map((line) => `-${line}`).join("\n")}\n+ok();\n`;
    const outcome = attachSuggestedFix({ finding, diff, green: true, evidence }, { paid: true });
    expect(outcome.attached).toBe(false);
    expect(outcome.reason).toBe(FIX_WITHHELD_NOTE);
    expect(leaks(JSON.stringify(findingToTicket(outcome.finding)))).toBe(false);
  });
  it("still attaches a patch whose literal is tied to no credential", () => {
    const diff = '--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1,1 +1,1 @@\n-const mode = process.env.MODE ?? "standard-7";\n+const mode = process.env.MODE;\n';
    const outcome = attachSuggestedFix({ finding, diff, green: true, evidence }, { paid: true });
    expect(outcome.attached).toBe(true);
    expect(JSON.stringify(findingToTicket(outcome.finding))).toContain("standard-7");
  });
  it.each(HIDDEN)("hides it in a source excerpt: %s: %s", (_kind, row) => {
    expect(leaks((redactedLines(fill(row)) ?? []).join("\n"))).toBe(false);
  });
  it("hides it in a child's output, in the tail and line by line", () => {
    for (const row of [...FALLBACKS, ...COMPARISONS, ...LANGUAGES, ...FORMS, ...IN_BETWEEN, ...BLOCKS, ...NEAR].filter((line) => !line.includes("\n")).map(fill)) {
      let printed = "";
      const lines = createBoundedLineRedactor({ write: (text: string) => void (printed += text) } as never);
      lines.write(`${row}\n`);
      lines.end();
      expect(leaks(printed), printed).toBe(false);
      expect(leaks(redactSecretsTail(`x\n${row}\n`, 5))).toBe(false);
    }
  });
});
