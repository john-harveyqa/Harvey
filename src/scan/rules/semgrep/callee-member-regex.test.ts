// GitLab #2156: Semgrep binds a callee metavariable (`$FN` in `$FN(...)`) to the WHOLE callee text, so
// `db.updateUser` is tested as a whole. A name regex anchored `^name$` therefore never matches the method
// spelling of the call. The light half discovers every callee-name regex in every rule pack and requires
// it to read the callee's last member (`^(?:.*\.)?...`) or to carry a reason it stays whole-callee here.
// The live half (HARVEY_SEMGREP_LIVE_TESTS=1) runs the three rules #2156 widened through the real binary,
// with the shipped regex and with the pre-#2156 regex, over the member spellings.
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { execSemgrep } from "../../semgrep.js";

const RULE_DIR = dirname(fileURLToPath(import.meta.url));

interface CalleeRegex { file: string; rule: string; metavariable: string; regex: string }

function metavariableRegexes(node: unknown, out: { metavariable: string; regex: string }[] = []): { metavariable: string; regex: string }[] {
  if (Array.isArray(node)) node.forEach((child) => metavariableRegexes(child, out));
  else if (node && typeof node === "object") {
    const record = node as Record<string, unknown>;
    const mr = record["metavariable-regex"] as { metavariable?: string; regex?: string } | undefined;
    if (mr?.metavariable && typeof mr.regex === "string") out.push({ metavariable: mr.metavariable, regex: mr.regex });
    Object.values(record).forEach((child) => metavariableRegexes(child, out));
  }
  return out;
}

function patternTexts(node: unknown, out: string[] = []): string[] {
  if (typeof node === "string") out.push(node);
  else if (Array.isArray(node)) node.forEach((child) => patternTexts(child, out));
  else if (node && typeof node === "object") Object.values(node).forEach((child) => patternTexts(child, out));
  return out;
}

// A metavariable used as a callee: `$FN(` not preceded by a member dot, `function` or `new`.
function calleeRegexes(): CalleeRegex[] {
  const found: CalleeRegex[] = [];
  for (const file of readdirSync(RULE_DIR).filter((name) => name.endsWith(".yml")).sort()) {
    const doc = parse(readFileSync(join(RULE_DIR, file), "utf8")) as { rules?: Record<string, unknown>[] };
    for (const rule of doc.rules ?? []) {
      const texts = patternTexts({ ...rule, message: "", metadata: {} });
      for (const { metavariable, regex } of metavariableRegexes(rule)) {
        const callee = new RegExp(`(?<![.\\w$])(?<!function\\*?\\s+)(?<!new\\s+)${metavariable.replace("$", "\\$")}\\s*\\(`);
        if (texts.some((text) => callee.test(text))) found.push({ file, rule: String(rule.id), metavariable, regex });
      }
    }
  }
  return found;
}

// Read on the last member, or not anchored at the start at all (so it already sees the whole callee).
const readsLastMember = (regex: string) => /^(\(\?i\))?\^\(\?:\.\*\\\.\)\?/.test(regex) || !/^(\(\?i\))?\^/.test(regex);

// The callee-name regexes that stay anchored on the whole callee, each with why.
const WHOLE_CALLEE: Record<string, string> = {
  "library-taint.yml harvey-lib-command-injection $EXEC":
    "bound to a child_process import; the member spelling has its own `$CP.$EXEC` arm, and reading the last member would make `CODE_PATTERN.exec(...)` OS execution again",
  "xss.yml harvey-jsx-prop-allowlist-admits-type $F":
    "a negative list of whole dotted callees (`Array.from`, `JSON.stringify`, `console.*`); reading the last member would exempt `anything.from(...)`",
  "headers.yml harvey-serveractions-origin-wild $F":
    "a negative test for `cors` anywhere in the callee; it already matches every member spelling that does not name cors",
};

describe("callee-name regexes read the callee's last member (GitLab #2156)", () => {
  const found = calleeRegexes();
  const key = (entry: CalleeRegex) => `${entry.file} ${entry.rule} ${entry.metavariable}`;

  it("finds the callee-name regexes the sweep measured", () => {
    expect(found.map(key)).toEqual(expect.arrayContaining([
      "auth.yml harvey-pg-mass-assignment $FN",
      "auth.yml harvey-authed-no-role-check $AUTHFN",
      "base.yml harvey-ssrf-fetch $FN",
      "headers.yml harvey-route-revalidate-no-caller-check $CHECK",
    ]));
  });

  it("anchors every one on the last member, or names why it stays whole-callee", () => {
    const bare = [...new Set(found.filter((entry) => !readsLastMember(entry.regex)).map(key))].sort();
    expect(bare).toEqual(Object.keys(WHOLE_CALLEE).sort());
  });

  it("keeps the exemption list to rules that still exist", () => {
    for (const exempt of Object.keys(WHOLE_CALLEE)) expect(found.map(key)).toContain(exempt);
  });
});

// [rule, shipped regex text, pre-#2156 regex text]
const WIDENED: [string, string, string][] = [
  ["harvey-pg-mass-assignment", "(?i)^(?:.*\\.)?(update|insert|create|save|set)[A-Za-z0-9_]*$", "(?i)^(update|insert|create|save|set)[A-Za-z0-9_]*$"],
  ["harvey-ssrf-fetch", "(?i)^(?:.*\\.)?(fetchRemote|fetchUrl|fetchExternal|proxyFetch)$", "(?i)^(fetchRemote|fetchUrl|fetchExternal|proxyFetch)$"],
  ["harvey-authed-no-role-check",
    "^(?:.*\\.)?(jwtVerify|verifyJwt|verifyJWT|verifyToken|verifyAccessToken|verifySession|verifyAuth|requireAuth|decodeToken)$",
    "^(jwtVerify|verifyJwt|verifyJWT|verifyToken|verifyAccessToken|verifySession|verifyAuth|requireAuth|decodeToken)$"],
];

const PROBES: Record<string, string> = {
  "mass.js": [
    'app.put("/users/:id", async (req, res) => {',
    "  await updateUser(req.params.id, req.body);",
    "  await db.updateUser(req.params.id, req.body);",
    "  await this.repo.saveProfile(req.params.id, req.body);",
    "  await validateUser(req.params.id, req.body);",
    "  await db.validate(req.params.id, req.body);",
    "  await updater.run(req.params.id, req.body);",
    "  res.json({ ok: true });",
    "});",
  ].join("\n"),
  "ssrf.js": [
    "export default async function handler(req, res) {",
    "  const a = await fetchRemote(req.query.url);",
    "  const b = await client.fetchRemote(req.query.url);",
    "  const c = await this.http.proxyFetch(req.query.url);",
    "  const d = await client.fetchRemoteConfig(req.query.url);",
    "  const e = await prefetchUrl(req.query.url);",
    "  res.json({ a, b, c, d, e });",
    "}",
  ].join("\n"),
  "app/api/admin/member-verify/route.ts": [
    'import { auth } from "@/lib/auth";',
    "export async function GET(req: Request) {",
    '  const claims = await auth.verifyToken(req.headers.get("authorization"));',
    "  return Response.json({ rows: await listAllUsers(), claims });",
    "}",
  ].join("\n"),
  "app/api/admin/bare-verify/route.ts": [
    'import { verifyToken } from "@/lib/auth";',
    "export async function GET(req: Request) {",
    '  const claims = await verifyToken(req.headers.get("authorization"));',
    "  return Response.json({ rows: await listAllUsers(), claims });",
    "}",
  ].join("\n"),
  "app/api/admin/no-auth/route.ts": [
    "export async function GET(req: Request) {",
    '  const claims = await auth.check(req.headers.get("authorization"));',
    "  return Response.json({ rows: await listAllUsers(), claims });",
    "}",
  ].join("\n"),
};

// Member spellings fire under the shipped regex only; bare spellings fire under both; the twins never.
const MEMBER = ["harvey-pg-mass-assignment mass.js:3", "harvey-pg-mass-assignment mass.js:4", "harvey-ssrf-fetch ssrf.js:3",
  "harvey-ssrf-fetch ssrf.js:4", "harvey-authed-no-role-check app/api/admin/member-verify/route.ts:2"];
const BARE = ["harvey-pg-mass-assignment mass.js:2", "harvey-ssrf-fetch ssrf.js:2", "harvey-authed-no-role-check app/api/admin/bare-verify/route.ts:2"];

describe.runIf(process.env.HARVEY_SEMGREP_LIVE_TESTS === "1")("member-call spellings through the real Semgrep binary (GitLab #2156)", () => {
  function run(regexOf: (shipped: string, old: string) => string): string[] {
    const dir = mkdtempSync(join(tmpdir(), "harvey-callee-member-"));
    try {
      for (const [rel, text] of Object.entries(PROBES)) {
        mkdirSync(dirname(join(dir, "probe", rel)), { recursive: true });
        writeFileSync(join(dir, "probe", rel), `${text}\n`);
      }
      const configs: string[] = [];
      for (const file of ["auth.yml", "base.yml"]) {
        let text = readFileSync(join(RULE_DIR, file), "utf8");
        for (const [, shipped, old] of WIDENED) {
          if (text.includes(`regex: ${shipped}\n`)) text = text.replace(`regex: ${shipped}\n`, `regex: ${regexOf(shipped, old)}\n`);
        }
        writeFileSync(join(dir, file), text);
        configs.push("--config", join(dir, file));
      }
      const exec = execSemgrep([...configs, "--metrics", "off", "--disable-version-check", "--disable-nosem", "--json", join(dir, "probe")]);
      if (!("out" in exec)) throw new Error(`semgrep did not run: ${exec.failure}`);
      const wanted = new Set(WIDENED.map(([rule]) => rule));
      return (JSON.parse(exec.out) as { results: { check_id: string; path: string; start: { line: number } }[] }).results
        .map((r) => ({ rule: r.check_id.split(".").pop() ?? "", where: `${r.path.slice(join(dir, "probe").length + 1)}:${r.start.line}` }))
        .filter((r) => wanted.has(r.rule))
        .map((r) => `${r.rule} ${r.where}`)
        .sort();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("reports the member spellings with the shipped regex", () => {
    for (const [, shipped] of WIDENED) {
      const text = ["auth.yml", "base.yml"].map((file) => readFileSync(join(RULE_DIR, file), "utf8")).join("");
      expect(text).toContain(`regex: ${shipped}\n`);
    }
    expect(run((shipped) => shipped)).toEqual([...MEMBER, ...BARE].sort());
  });

  it("misses every member spelling with the pre-#2156 regex", () => {
    expect(run((_, old) => old)).toEqual([...BARE].sort());
  });
});
