// GitLab #1881 (a CSP nonce that is a constant) and #1882 (an App Router Route Handler that revalidates a
// request-derived path or tag with no caller check). The nonce rule is a regex rule, so its regex runs here
// against each spelling and its generated-nonce twin on every light run. Both rules also run through the real
// binary when HARVEY_SEMGREP_LIVE_TESTS=1 (the gate semgrep.test.ts uses for its live controls); that half
// is the only one that reads the route rule's taint and guard patterns.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { execSemgrep } from "./semgrep.js";

const HEADERS = fileURLToPath(new URL("./rules/semgrep/headers.yml", import.meta.url));
const NONCE_RULE = "harvey-csp-nonce-constant";
const ROUTE_RULE = "harvey-route-revalidate-no-caller-check";

interface YamlRule {
  id: string;
  "pattern-regex"?: string;
}

const rules = (parse(readFileSync(HEADERS, "utf8")) as { rules: YamlRule[] }).rules;
const nonceRegex = (() => {
  const source = rules.find((r) => r.id === NONCE_RULE)?.["pattern-regex"];
  if (!source) throw new Error(`${NONCE_RULE} has no pattern-regex in ${HEADERS}`);
  // Semgrep reads PCRE; the only construct here that JS spells differently is the leading (?s).
  return new RegExp(source.replace(/^\(\?s\)/, ""), "s");
})();

const POLICY = "default-src 'self'; script-src 'self' 'nonce-";
// [description, file text, whether the nonce rule reports it]
const NONCE_CASES: [string, string, boolean][] = [
  ["a module constant interpolated into the policy", `const nonce = "Zm9v";\nexport const csp = \`${POLICY}\${nonce}'\`;\n`, true],
  ["an exported constant", `export const n = 'abc123';\nexport const csp = \`${POLICY}\${n}'\`;\n`, true],
  ["a constant concatenated into the policy", `const nonce = "Zm9v";\nexport const csp = "${POLICY}" + nonce + "'";\n`, true],
  ["a nonce generated per call", `import { randomUUID } from "node:crypto";\nexport function csp() {\n  const nonce = Buffer.from(randomUUID()).toString("base64");\n  return \`${POLICY}\${nonce}'\`;\n}\n`, false],
  ["a nonce from getRandomValues", `export function csp() {\n  const nonce = crypto.getRandomValues(new Uint8Array(16)).join("");\n  return \`${POLICY}\${nonce}'\`;\n}\n`, false],
  ["a nonce from randomBytes", `import { randomBytes } from "node:crypto";\nexport function csp() {\n  const nonce = randomBytes(16).toString("base64");\n  return "${POLICY}" + nonce + "'";\n}\n`, false],
  ["a constant that is not the interpolated name", `const other = "abc";\nexport function csp(nonce: string) {\n  return \`${POLICY}\${nonce}' \${other}\`;\n}\n`, false],
  ["the name rebound to a call between the constant and the use", `const nonce = "x";\nfunction f() {\n  const nonce = makeNonce();\n  return \`${POLICY}\${nonce}'\`;\n}\n`, false],
  ["a constant with no nonce source anywhere", `const nonce = "Zm9v";\nexport const header = "x-nonce";\n`, false],
  ["a constant more than 1,200 characters before its use is out of scope", `const nonce = "Zm9v";\n${"// filler\n".repeat(200)}export const csp = \`${POLICY}\${nonce}'\`;\n`, false],
];

describe("harvey-csp-nonce-constant regex (GitLab #1881)", () => {
  for (const [name, text, reported] of NONCE_CASES) {
    it(`${reported ? "reports" : "stays silent on"}: ${name}`, () => {
      expect(nonceRegex.test(text)).toBe(reported);
    });
  }
});

const ROUTE = (body: string, imports = 'import { revalidatePath, revalidateTag } from "next/cache";\n') => `${imports}${body}`;
const MODULE = (body: string) => ROUTE(`const SECRET = process.env.REVALIDATE_SECRET;\n${body}`);
const handler = (...lines: string[]) => `export async function POST(request: Request) {\n${lines.map((line) => `  ${line}`).join("\n")}\n}\n`;
// [file, text, whether the route rule reports it]
const ROUTE_CASES: [string, string, boolean][] = [
  ["open-query-path", ROUTE('export async function POST(request: Request) {\n  const { searchParams } = new URL(request.url);\n  revalidatePath(searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), true],
  ["open-arrow-tag", ROUTE('export const POST = async (req: Request) => {\n  const t = new URL(req.url).searchParams.get("tag");\n  revalidateTag(t!);\n  return Response.json({ ok: true });\n};\n'), true],
  ["open-json-body", ROUTE("export async function POST(request: Request) {\n  const { path } = await request.json();\n  revalidatePath(path);\n  return Response.json({ ok: true });\n}\n"), true],
  ["fixed-target", ROUTE('export async function POST(request: Request) {\n  const { searchParams } = new URL(request.url);\n  console.log(searchParams.get("note"));\n  revalidatePath("/dashboard");\n  return Response.json({ ok: true });\n}\n'), false],
  ["session-guard", ROUTE('import { auth } from "@/auth";\nexport async function POST(request: Request) {\n  const session = await auth();\n  if (!session) return new Response("no", { status: 401 });\n  revalidatePath(new URL(request.url).searchParams.get("path") ?? "/");\n  return Response.json({ ok: true });\n}\n'), false],
  ["secret-header-guard", ROUTE('export async function POST(request: Request) {\n  if (request.headers.get("x-secret") !== "k") return new Response("no", { status: 401 });\n  revalidateTag(new URL(request.url).searchParams.get("tag")!);\n  return Response.json({ ok: true });\n}\n'), false],
  ["pattern-guard", ROUTE('const OK = /^\\/blog\\/[a-z-]+$/;\nexport async function POST(request: Request) {\n  const path = new URL(request.url).searchParams.get("path") ?? "";\n  if (!OK.test(path)) return new Response("bad", { status: 400 });\n  revalidatePath(path);\n  return Response.json({ ok: true });\n}\n'), false],
  ["member-timingsafeequal-guard", ROUTE("import crypto from \"node:crypto\";\nexport async function POST(request: Request) {\n  const given = Buffer.from(new URL(request.url).searchParams.get(\"k\") ?? \"\");\n  if (!crypto.timingSafeEqual(given, Buffer.from(\"k\"))) return new Response(\"no\", { status: 401 });\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), false],
  ["supabase-getuser-guard", ROUTE("import { createClient } from \"@/lib/supabase\";\nexport async function POST(request: Request) {\n  const supabase = createClient();\n  const { data } = await supabase.auth.getUser();\n  if (!data.user) return new Response(\"no\", { status: 401 });\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), false],
  ["jwt-verify-guard", ROUTE("import jwt from \"jsonwebtoken\";\nexport async function POST(request: Request) {\n  jwt.verify(String(new URL(request.url).searchParams.get(\"t\")), \"k\");\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), false],
  ["auth-api-getsession-guard", ROUTE("import { auth } from \"@/lib/auth\";\nexport async function POST(request: Request) {\n  const session = await auth.api.getSession({ headers: new Headers() });\n  if (!session) return new Response(\"no\", { status: 401 });\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), false],
  ["module-env-secret-guard", ROUTE("const SECRET = process.env.REVALIDATE_SECRET;\nexport async function POST(request: Request) {\n  if (new URL(request.url).searchParams.get(\"secret\") !== SECRET) return new Response(\"no\", { status: 401 });\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), false],
  ["open-with-module-supabase-client", ROUTE("import { createClient } from \"@supabase/supabase-js\";\nconst supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);\nexport async function POST(request: Request) {\n  await supabase.from(\"log\").insert({ at: Date.now() });\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), true],
  ["open-with-node-env-flag", ROUTE("const IS_PROD = process.env.NODE_ENV === \"production\";\nexport async function POST(request: Request) {\n  console.log(IS_PROD);\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), true],
  ["open-with-site-url-constant", ROUTE("const SITE = process.env.NEXT_PUBLIC_SITE_URL;\nexport async function POST(request: Request) {\n  console.log(SITE);\n  revalidatePath(new URL(request.url).searchParams.get(\"path\")!);\n  return Response.json({ ok: true });\n}\n"), true],
  ["env-secret-guard", ROUTE('export async function POST(request: Request) {\n  const { searchParams } = new URL(request.url);\n  if (searchParams.get("secret") !== process.env.REVALIDATE_SECRET) return new Response("no", { status: 401 });\n  revalidatePath(searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), false],
  // GitLab #2160: an env read is a caller check only when the handler compares it with a request value before the
  // call. A deployment flag or a client bound from process.env compares no caller input.
  ["open-if-inline-node-env", ROUTE('export async function POST(request: Request) {\n  if (process.env.NODE_ENV === "production") console.log("prod");\n  revalidatePath(new URL(request.url).searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), true],
  ["open-if-module-flag", ROUTE('const IS_PROD = process.env.NODE_ENV === "production";\nexport async function POST(request: Request) {\n  if (IS_PROD) console.log("prod");\n  revalidatePath(new URL(request.url).searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), true],
  ["open-if-module-client", ROUTE('import { createClient } from "@supabase/supabase-js";\nconst supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);\nexport async function POST(request: Request) {\n  if (!supabase) return new Response("no client", { status: 500 });\n  revalidatePath(new URL(request.url).searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), true],
  ["open-env-compared-after-call", ROUTE('export async function POST(request: Request) {\n  const { searchParams } = new URL(request.url);\n  revalidatePath(searchParams.get("path")!);\n  if (searchParams.get("secret") !== process.env.REVALIDATE_SECRET) console.log("unsigned");\n  return Response.json({ ok: true });\n}\n'), true],
  ["env-secret-local-query-guard", ROUTE('export async function POST(request: Request) {\n  const { searchParams } = new URL(request.url);\n  const secret = searchParams.get("secret");\n  if (secret !== process.env.REVALIDATE_SECRET) return new Response("no", { status: 401 });\n  revalidatePath(searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), false],
  ["env-secret-json-destructured-guard", ROUTE("export async function POST(request: Request) {\n  const { secret, path } = await request.json();\n  if (secret !== process.env.REVALIDATE_SECRET) return new Response(\"no\", { status: 401 });\n  revalidatePath(path);\n  return Response.json({ ok: true });\n}\n"), false],
  ["env-secret-json-member-guard", ROUTE("export async function POST(request: Request) {\n  const body = await request.json();\n  if (process.env.REVALIDATE_SECRET != body.secret) return new Response(\"no\", { status: 401 });\n  revalidatePath(body.path);\n  return Response.json({ ok: true });\n}\n"), false],
  ["module-secret-local-query-guard", ROUTE('const SECRET = process.env.REVALIDATE_SECRET;\nexport async function POST(request: Request) {\n  const given = new URL(request.url).searchParams.get("secret");\n  if (given !== SECRET) return new Response("no", { status: 401 });\n  revalidatePath(new URL(request.url).searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), false],
  ["env-secret-bound-comparison-guard", ROUTE('export async function POST(request: Request) {\n  const { searchParams } = new URL(request.url);\n  const ok = searchParams.get("secret") === process.env.REVALIDATE_SECRET;\n  if (!ok) return new Response("no", { status: 401 });\n  revalidatePath(searchParams.get("path")!);\n  return Response.json({ ok: true });\n}\n'), false],
  // !343 fix round 1. 343-S1-1: a comparison bound to a name counts only when an `if` ahead of the call tests that
  // name; bound and never tested, tested only after the call, or used for a label, the endpoint is open.
  ["open-env-bound-never-tested", ROUTE(handler('const { searchParams } = new URL(request.url);', 'const matched = searchParams.get("secret") === process.env.REVALIDATE_SECRET;', 'revalidatePath(searchParams.get("path")!);', "return Response.json({ matched });")), true],
  ["open-module-secret-bound-never-tested", MODULE(handler('const { searchParams } = new URL(request.url);', 'const matched = searchParams.get("secret") === SECRET;', 'revalidatePath(searchParams.get("path")!);', "return Response.json({ matched });")), true],
  ["open-module-secret-local-bound-never-tested", MODULE(handler('const { searchParams } = new URL(request.url);', 'const given = searchParams.get("secret");', "const matched = given === SECRET;", 'revalidatePath(searchParams.get("path")!);', "return Response.json({ matched });")), true],
  ["open-module-secret-ternary-label", MODULE(handler('const { searchParams } = new URL(request.url);', 'const label = searchParams.get("secret") === SECRET ? "signed" : "anonymous";', 'revalidatePath(searchParams.get("path")!);', "return Response.json({ label });")), true],
  ["open-env-bound-tested-after-call", ROUTE(handler('const { searchParams } = new URL(request.url);', 'const ok = searchParams.get("secret") === process.env.REVALIDATE_SECRET;', 'revalidatePath(searchParams.get("path")!);', 'if (!ok) console.warn("unsigned");', "return Response.json({ ok });")), true],
  ["open-env-compared-in-other-function", ROUTE('function signed(s: string | null) { if (s === process.env.REVALIDATE_SECRET) return true; return false; }\n' + handler('revalidatePath(new URL(request.url).searchParams.get("path")!);', "return Response.json({ ok: signed(null) });")), true],
  ["module-secret-bound-guard", MODULE(handler('const { searchParams } = new URL(request.url);', 'const ok = searchParams.get("secret") === SECRET;', 'if (!ok) return new Response("no", { status: 401 });', 'revalidatePath(searchParams.get("path")!);', "return Response.json({ ok });")), false],
  // 343-R1-1: how the compared value came from the request is not followed, so a second hop still counts.
  ["env-secret-two-hop-body-guard", ROUTE(handler("const body = await request.json();", "const secret = body.secret;", 'if (secret !== process.env.REVALIDATE_SECRET) return new Response("no", { status: 401 });', 'revalidatePath(new URL(request.url).searchParams.get("path")!);', "return Response.json({ ok: true });")), false],
  ["env-secret-two-hop-destructure-guard", ROUTE(handler("const payload = await request.json();", "const { secret } = payload;", 'if (secret !== process.env.REVALIDATE_SECRET) return new Response("no", { status: 401 });', 'revalidatePath(new URL(request.url).searchParams.get("path")!);', "return Response.json({ ok: true });")), false],
  ["env-secret-form-local-guard", ROUTE(handler("const form = await request.formData();", 'const secret = form.get("secret");', 'if (secret !== process.env.REVALIDATE_SECRET) return new Response("no", { status: 401 });', 'revalidateTag(String(form.get("tag")));', "return Response.json({ ok: true });")), false],
  ["env-secret-nexturl-params-local-guard", ROUTE(handler("const params = request.nextUrl.searchParams;", 'if (params.get("secret") !== process.env.REVALIDATE_SECRET) return new Response("no", { status: 401 });', 'revalidatePath(request.nextUrl.searchParams.get("path")!);', "return Response.json({ ok: true });")), false],
  ["env-secret-passed-to-verifier-guard", ROUTE(handler("const { isValidSignature } = await parseBody(request, process.env.SANITY_REVALIDATE_SECRET);", 'if (!isValidSignature) return new Response("Invalid signature", { status: 401 });', 'revalidatePath(new URL(request.url).searchParams.get("path")!);', "return Response.json({ ok: true });")), false],
  // 343-R1-2: a member chain split across lines is still the member call (`supabase.auth\n.getUser()`).
  ["split-chain-getuser-guard", ROUTE(handler("const { data } = await supabase.auth", "  .getUser();", 'if (!data.user) return new Response("no", { status: 401 });', 'revalidatePath(new URL(request.url).searchParams.get("path")!);', "return Response.json({ ok: true });")), false],
  ["env-secret-arrow-guard",ROUTE('export const POST = async (req: Request) => {\n  const url = new URL(req.url);\n  if (url.searchParams.get("secret") !== process.env.REVALIDATE_SECRET) return new Response("no", { status: 401 });\n  revalidateTag(url.searchParams.get("tag")!);\n  return Response.json({ ok: true });\n};\n'), false],
];

const LIVE = process.env.HARVEY_SEMGREP_LIVE_TESTS === "1";

describe.runIf(LIVE)("the CSP nonce and Route Handler revalidation rules through the real Semgrep binary (GitLab #1881, #1882)", () => {
  it("reports each open spelling at review tier and stays silent on the twins", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-nonce-route-"));
    try {
      const files: Record<string, string> = {};
      NONCE_CASES.forEach(([, text], index) => (files[`nonce/${index}/csp.ts`] = text));
      for (const [name, text] of ROUTE_CASES) files[`route/${name}/route.ts`] = text;
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, rel)), { recursive: true });
        writeFileSync(join(dir, rel), text);
      }
      const run = execSemgrep(["--config", HEADERS, "--metrics", "off", "--disable-version-check", "--disable-nosem", "--json", "--exclude", "node_modules", dir]);
      if (!("out" in run)) throw new Error(`semgrep did not run: ${run.failure}`);
      const results = (JSON.parse(run.out) as { results: { check_id: string; path: string; extra: { metadata: { confidence: string } } }[] }).results.filter(
        (r) => r.check_id.endsWith(NONCE_RULE) || r.check_id.endsWith(ROUTE_RULE),
      );
      const reportedBy = (rule: string) => new Set(results.filter((r) => r.check_id.endsWith(rule)).map((r) => r.path.slice(dir.length + 1)));
      const expectedNonce = NONCE_CASES.flatMap(([, , reported], index) => (reported ? [`nonce/${index}/csp.ts`] : []));
      const expectedRoute = ROUTE_CASES.flatMap(([name, , reported]) => (reported ? [`route/${name}/route.ts`] : []));
      expect([...reportedBy(NONCE_RULE)].sort()).toEqual(expectedNonce.sort());
      expect([...reportedBy(ROUTE_RULE)].sort()).toEqual(expectedRoute.sort());
      expect(new Set(results.map((r) => r.extra.metadata.confidence))).toEqual(new Set(["MEDIUM"]));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
