import { describe, expect, it, vi } from "vitest";
import { detectAppRouterFindings, GateResolver } from "./app-router.js";
import type { SourceInput } from "./common.js";
import { EXPORT_FORMS } from "../cli/export-forms-test-support.js";
import { supabaseSessionReads } from "./unverified-session.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #2355: the ruling on GitLab #2283 (Supabase `auth.getSession()` returns what the request's cookie
// holds without asking Supabase Auth, so it checks no one) held to the Server Action write check, the cache-purge check and
// the render-only check. Every getSession row has a twin that differs only in the method.
const SSR = `import { createServerClient } from "@supabase/ssr";`;
const CLIENT = `const supabase = createServerClient("u", "k", { cookies: {} });`;
const FACTORY = { "lib/supabase.ts": `${SSR}\nexport async function createClient() { return createServerClient("u", "k", { cookies: {} }); }` };
const FIMP = `import { createClient } from "../lib/supabase";`;
type Method = "getSession" | "getUser" | "getClaims";
const read = (m: Method, on = "supabase.auth") =>
  m === "getClaims" ? `const { data } = await ${on}.getClaims();\n  if (!data) throw new Error("no");` : `const { data: { ${m === "getUser" ? "user" : "session"}: who } } = await ${on}.${m}();\n  if (!who) throw new Error("no");`;
const helperRead = (m: Method, on = "supabase.auth") => `const { data } = await ${on}.${m}();\n  if (!data) throw new Error("no");\n  return data;`;

const WRITE = `await db.from("rows").delete().eq("id", id);`;
const PURGE = "revalidateTag(id);";
const action = (body: string, effect: string, imports = SSR) => ({ "app/actions.ts": `"use server";\n${imports}\nimport { revalidateTag } from "next/cache";\nimport { db } from "../lib/db";\nexport async function act(id: string) {\n  ${body}\n  ${effect}\n}` });
const files = (f: Record<string, string>): SourceInput[] => Object.entries(f).map(([path, text]) => ({ path, text }));
const authz = (f: Record<string, string>) => detectAppRouterFindings(files(f)).filter((x) => /missing authorization check/.test(x.taxonomy));

// Each shape the call takes, given the method: the files, with the action's effect.
const SHAPES: Record<string, (m: Method, effect: string) => Record<string, string>> = {
  "a client built in the action": (m, e) => action(`${CLIENT}\n  ${read(m)}`, e),
  "a client from an application factory": (m, e) => ({ ...FACTORY, ...action(`const supabase = await createClient();\n  ${read(m)}`, e, FIMP) }),
  "an alias of .auth": (m, e) => action(`${CLIENT}\n  const auth = supabase.auth;\n  ${read(m, "auth")}`, e),
  "a helper with a house name": (m, e) => ({ "lib/guard.ts": `${SSR}\nexport async function mustBeSignedIn() {\n  ${CLIENT}\n  ${helperRead(m)}\n}`, ...action("await mustBeSignedIn();", e, `import { mustBeSignedIn } from "../lib/guard";`) }),
  "a helper named like a check": (m, e) => ({ "lib/guard.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  ${helperRead(m)}\n}`, ...action("await requireUser();", e, `import { requireUser } from "../lib/guard";`) }),
  "a check-named helper over a second helper": (m, e) => ({ "lib/session.ts": `${SSR}\nexport async function load() {\n  ${CLIENT}\n  ${helperRead(m)}\n}`, "lib/guard.ts": `import { load } from "./session";\nexport async function getCurrentUser() { return load(); }`, ...action(`const me = await getCurrentUser();\n  if (!me) throw new Error("no");`, e, `import { getCurrentUser } from "../lib/guard";`) }),
  "a helper every caller passes the client": (m, e) => ({ "lib/guard.ts": `export async function requireUser(sb) {\n  ${helperRead(m, "sb.auth")}\n}`, ...action(`${CLIENT}\n  await requireUser(supabase);`, e, `${SSR}\nimport { requireUser } from "../lib/guard";`) }),
  "a helper whose parameter is typed SupabaseClient": (m, e) => ({ "lib/guard.ts": `import type { SupabaseClient } from "@supabase/supabase-js";\nexport async function requireUser(sb: SupabaseClient) {\n  ${helperRead(m, "sb.auth")}\n}`, ...action("await requireUser(client);", e, `import { client } from "elsewhere";\nimport { requireUser } from "../lib/guard";`) }),
};

describe("Supabase auth.getSession() is no caller check in a Server Action (GitLab #2355)", () => {
  for (const [effect, title] of [[WRITE, "mutates data with no visible auth check"], [PURGE, "purges a cache tag the client supplies, with no caller check"]] as const) {
    it(`reports a getSession-only action that ${effect === WRITE ? "writes" : "purges"}, and clears its getUser and getClaims twins`, () => {
      for (const [name, shape] of Object.entries(SHAPES)) {
        const found = authz(shape("getSession", effect));
        expect.soft(found.map((f) => f.title), name).toEqual([expect.stringContaining(title)]);
        expect.soft(found[0]?.evidence, name).toMatch(/reads the session with Supabase `[\w.]+\(\)` at \S+:\d+, which this pass does not count as a check: .*forged or stale cookie passes/);
        for (const m of ["getUser", "getClaims"] as const) expect.soft(authz(shape(m, effect)), `${name}, ${m}`).toEqual([]);
      }
    });
  }

  it("judges each action on its own when several share a scan, in either file order", () => {
    // One scan: a getSession helper, a getUser helper, and a helper given a client by both.
    const tree = {
      "lib/a.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  ${helperRead("getSession")}\n}`,
      "lib/b.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  ${helperRead("getUser")}\n}`,
      "app/one.ts": `"use server";\nimport { requireUser } from "../lib/a";\nimport { db } from "../lib/db";\nexport async function one(id: string) {\n  await requireUser();\n  ${WRITE}\n}`,
      "app/two.ts": `"use server";\nimport { requireUser } from "../lib/b";\nimport { db } from "../lib/db";\nexport async function two(id: string) {\n  await requireUser();\n  ${WRITE}\n}\nexport async function three(id: string) {\n  ${WRITE}\n}`,
    };
    const verdict = (f: SourceInput[]) => detectAppRouterFindings(f).filter((x) => /missing authorization check/.test(x.taxonomy)).map((x) => [/`(\w+)`/.exec(x.title)?.[1], x.evidence.includes("getSession")]).sort();
    expect(verdict(files(tree))).toEqual([["one", true], ["three", false]]);
    expect(verdict(files(tree).reverse())).toEqual([["one", true], ["three", false]]);
  });

  it("answers the same from either end of a pair of helpers that call each other", () => {
    const tree = (m: Method) => ({ "lib/g.ts": `${SSR}\nexport async function requireUser(n) {\n  if (n) return requireSession(0);\n  ${CLIENT}\n  ${helperRead("getSession")}\n}\nexport async function requireSession(n) {\n  if (n) return requireUser(0);\n  ${CLIENT}\n  ${helperRead(m)}\n}` });
    const act = (name: string, helper: string) => `export async function ${name}(id: string) {\n  await ${helper}(0);\n  ${WRITE}\n}`;
    const head = `"use server";\nimport { requireUser, requireSession } from "../lib/g";\nimport { db } from "../lib/db";\n`;
    const names = (m: Method, ...order: string[]) => authz({ ...tree(m), "app/a.ts": head + order.join("\n") }).map((f) => /`(\w+)`/.exec(f.title)?.[1]).sort();
    const [one, two] = [act("one", "requireUser"), act("two", "requireSession")];
    for (const order of [[one, two], [two, one]]) {
      expect(names("getSession", ...order)).toEqual(["one", "two"]);
      expect(names("getUser", ...order)).toEqual([]);
    }
  });

  it("keeps the credit where another check runs, the token is verified, or the client is not traced to Supabase", () => {
    const kept: Record<string, Record<string, string>> = {
      "getSession, then getUser": action(`${CLIENT}\n  const { data: { session } } = await supabase.auth.getSession();\n  ${read("getUser")}`, WRITE),
      "getSession, then a verified token": action(`${CLIENT}\n  const { data: { session } } = await supabase.auth.getSession();\n  if (!session) throw new Error("no");\n  await jwtVerify(session.access_token, key);`, WRITE, `${SSR}\nimport { jwtVerify } from "jose";`),
      "a client from a module the scan does not hold": action(`const supabase = createClient();\n  ${read("getSession")}`, WRITE, `import { createClient } from "../lib/missing";`),
      "an application object with an auth member": action(`const s = await repo.auth.getSession();\n  if (!s.data.session) throw new Error("no");`, WRITE, `import { repo } from "../lib/repo";`),
      "a check-named helper that also calls getUser": { "lib/guard.ts": `${SSR}\nexport async function requireUser() {\n  ${CLIENT}\n  await supabase.auth.getSession();\n  ${helperRead("getUser")}\n}`, ...action("await requireUser();", WRITE, `import { requireUser } from "../lib/guard";`) },
      "a helper one caller hands something else": { "lib/guard.ts": `export async function requireUser(sb) {\n  ${helperRead("getSession", "sb.auth")}\n}`, "lib/other.ts": `import { requireUser } from "./guard";\nexport const x = (repo) => requireUser(repo);`, ...action(`${CLIENT}\n  await requireUser(supabase);`, WRITE, `${SSR}\nimport { requireUser } from "../lib/guard";`) },
    };
    for (const [name, f] of Object.entries(kept)) expect.soft(authz(f).map((x) => x.title), name).toEqual([]);
  });

  // A verifier earns the credit only for the session read its argument comes from, and only where it runs.
  const SESSION = `${CLIENT}\n  const { data: { session } } = await supabase.auth.getSession();`;
  const DENY = `if (!session) throw new Error("no");`;
  const JOSE = `${SSR}\nimport { jwtVerify } from "jose";`;
  const VERIFY = "await jwtVerify(session.access_token, key);";
  const CAPTCHA = `${SSR}\nimport { verifyToken } from "captcha";`;
  const KEY = "const key = new TextEncoder().encode(process.env.JWT_SECRET);";
  const TOKENS = {
    "lib/token.ts": `import { jwtVerify } from "jose";
${KEY}
export async function readClaims(t) { const { payload } = await jwtVerify(t, key); return payload; }
export async function verifySupabaseJwt(t) { return (await jwtVerify(t, key)).payload; }
export async function claimsOf(s) { return readClaims(s.access_token); }
export async function tryRead({ token }) { try { return (await jwtVerify(token, key)).payload; } catch { return null; } }`,
  };
  const TIMP = `${SSR}\nimport { readClaims, readClaims as rc, verifySupabaseJwt, claimsOf, tryRead } from "../lib/token";`;
  const guardWith = (body: string) => ({ ...TOKENS, "lib/guard.ts": `${TIMP.replace("../lib/token", "./token")}\nexport async function requireUser() {\n  ${body}\n}` });
  const GIMP = `import { requireUser } from "../lib/guard";`;
  const LOAD = { "lib/session.ts": `${SSR}\nexport async function loadSession() {\n  ${SESSION}\n  ${DENY}\n  return session;\n}` };
  const LIMP = `import { jwtVerify } from "jose";\nimport { loadSession } from "../lib/session";`;

  it.each([["writes", WRITE], ["purges", PURGE]])("reports an action that %s first, whatever verifier runs after it", (_, effect) => {
    const first = (rest: string, imports: string) => action(effect, rest, imports);
    const rows: Record<string, Record<string, string>> = {
      "the session's token": first(`${SESSION}\n  ${DENY}\n  ${VERIFY}`, JOSE),
      "a captcha answer": first(`${SESSION}\n  ${DENY}\n  await verifyToken(captcha);`, CAPTCHA),
      "a check-named helper, then a captcha answer": { ...guardWith(`${SESSION}\n  ${DENY}`), ...first("await requireUser();\n  await verifyToken(captcha);", `${GIMP}\nimport { verifyToken } from "captcha";`) },
      "a check-named helper that verifies the token": { ...guardWith(`${SESSION}\n  ${DENY}\n  await readClaims(session.access_token);`), ...first("await requireUser();", GIMP) },
      "a session a helper loads": { ...LOAD, ...first("const s = await loadSession();\n  await jwtVerify(s.access_token, key);", LIMP) },
      "a read on an alias, verified by a helper": { ...TOKENS, ...first(`${CLIENT}\n  const sb = supabase.auth;\n  const { data: { session } } = await sb.getSession();\n  ${DENY}\n  await readClaims(session.access_token);`, TIMP) },
      "a guard passed as a value beside the read": first(`${SESSION}\n  ${DENY}\n  await run(requireUser);`, `${SSR}\nimport { requireUser, run } from "elsewhere";`),
    };
    for (const [name, f] of Object.entries(rows)) expect.soft(authz(f), name).toHaveLength(1);
  });

  it.each([["write", WRITE], ["purge", PURGE]])("reports a %s between the session read and the call that verifies its token", (_, effect) => {
    const [f, ...rest] = authz(action(`${SESSION}\n  ${DENY}\n  ${effect}`, VERIFY, JOSE));
    expect(rest).toEqual([]);
    expect(f?.title).toContain("before its caller check runs");
    expect(f?.evidence).toContain("`jwtVerify` is called after");
  });

  it("does not credit a verifier given something other than the session's token", () => {
    const rows: Record<string, Record<string, string>> = {
      "a captcha answer": action(`${SESSION}\n  ${DENY}\n  await verifyToken(captcha);`, WRITE, CAPTCHA),
      "another member of the session": action(`${SESSION}\n  ${DENY}\n  await verifyToken(session.user.id);`, WRITE, CAPTCHA),
      "a token that is only decoded": action(`${SESSION}\n  ${DENY}\n  jwtDecode(session.access_token);`, WRITE, `${SSR}\nimport { jwtDecode } from "jwt-decode";`),
      "a helper that swallows the failure, its answer unread": { ...TOKENS, ...action(`${SESSION}\n  await tryRead({ token: session?.access_token });`, WRITE, TIMP) },
      "a loaded session only another caller verifies": { ...LOAD, "lib/other.ts": `import { jwtVerify } from "jose";\nimport { loadSession } from "./session";\nexport const other = async () => jwtVerify((await loadSession()).access_token, key);`, ...action("const s = await loadSession();\n  use(s);", WRITE, `import { loadSession } from "../lib/session";`) },
    };
    for (const [name, f] of Object.entries(rows)) expect.soft(authz(f), name).toHaveLength(1);
  });

  it("follows the token to its verifier through a variable, an application helper or a named library import", () => {
    const inline: Record<string, [string, string]> = {
      "a variable given to a helper": ["const token = session.access_token;\n  await verifySupabaseJwt(token);", TIMP],
      "a neutral-named helper": ["await readClaims(session.access_token);", TIMP],
      "a helper under another name": ["await rc(session.access_token);", TIMP],
      "a helper given the whole session": ["await claimsOf(session);", TIMP],
      "a helper whose answer is denied on": ["const c = await tryRead({ token: session.access_token });\n  if (!c) throw new Error();", TIMP],
      "a named verify import": ["const token = session.access_token;\n  verify(token, key);", `${SSR}\nimport { verify } from "jsonwebtoken";`],
      "a renamed verify import and a destructured token": ["const { access_token: t } = session;\n  check(t, key);", `${SSR}\nimport { verify as check } from "jsonwebtoken";`],
      "a variable assigned later": [`let token = "";\n  token = session.access_token;\n  await jwtVerify(token, key);`, JOSE],
    };
    for (const [name, [body, imports]] of Object.entries(inline)) {
      expect.soft(authz({ ...TOKENS, ...action(`${SESSION}\n  ${DENY}\n  ${body}`, WRITE, imports) }), name).toEqual([]);
      const guard = { ...TOKENS, "lib/guard.ts": `${imports.replace("../lib/token", "./token")}\nexport async function requireUser() {\n  ${SESSION}\n  ${DENY}\n  ${body}\n}` };
      expect.soft(authz({ ...guard, ...action("await requireUser();", WRITE, GIMP) }), `${name}, in requireUser()`).toEqual([]);
    }
    expect.soft(authz({ ...LOAD, ...action("const s = await loadSession();\n  await jwtVerify(s.access_token, key);", WRITE, LIMP) }), "a session a helper loads").toEqual([]);
    expect.soft(authz({ ...TOKENS, ...action(`${CLIENT}\n  const sb = supabase.auth;\n  const { data: { session } } = await sb.getSession();\n  ${DENY}\n  await readClaims(session.access_token);`, WRITE, TIMP) }), "a read on an alias").toEqual([]);
    expect.soft(authz(action(`${CLIENT}\n  const s = await supabase.auth.getSession().then(({ data }) => data.session);\n  if (!s) throw new Error();\n  await jwtVerify(s.access_token, key);`, WRITE, JOSE)), "a .then() handler").toEqual([]);
    expect.soft(authz(action(`${CLIENT}\n  const [{ data: { session } }] = await Promise.all([supabase.auth.getSession(), load()]);\n  ${DENY}\n  ${VERIFY}`, WRITE, JOSE)), "Promise.all").toEqual([]);
  });

  // A mention is no check: beside a helper that only reads the session, whatever the helper is called, it leaves the action reported.
  it.each([["writes", WRITE], ["purges", PURGE]])("reports an action that %s and is credited only by a name it mentions, when its helper only reads the session", (_, effect) => {
    const helper = (m: Method) => ({ "lib/guard.ts": `${SSR}\nexport async function signedIn() {\n  ${CLIENT}\n  ${helperRead(m)}\n}` });
    const far = (m: Method) => ({ ...helper(m), "lib/far.ts": `import { signedIn } from "./guard";\nexport const c = () => signedIn();\nexport const b = () => c();\nexport const a = () => b();\nexport const both = async () => { await a(); await c(); };` });
    const imports = `import { signedIn } from "../lib/guard";\nimport { both } from "../lib/far";\nimport { requireUser, run, load, requireAuthMessage } from "elsewhere";`;
    const mentions: Record<string, string> = { "a guard passed as a value": "await run(requireUser);", "an identifier": "log(requireAuthMessage);", "an option": "await load({ requireAuth: true });", "a type": "const me: ReturnType<typeof getCurrentUser> = null;" };
    for (const [name, mention] of Object.entries(mentions)) {
      const orders = (call: string) => ({ "effect first": `${effect}\n  ${call}\n  ${mention}`, "mention, effect, helper": `${mention}\n  ${effect}\n  ${call}`, "effect last": `${mention}\n  ${call}\n  ${effect}` });
      for (const [order, body] of Object.entries(orders("await signedIn();"))) expect.soft(authz({ ...far("getSession"), ...action(body, "", imports) }), `${name}, ${order}`).toHaveLength(1);
      expect.soft(authz({ ...far("getSession"), ...action(orders("if (id) await signedIn();")["effect first"], "", imports) }), `${name}, in a branch`).toHaveLength(1);
      expect.soft(authz({ ...far("getSession"), ...action(orders("await both();")["effect first"], "", imports) }), `${name}, through two chains to one helper`).toHaveLength(1);
      expect.soft(authz({ ...far("getUser"), ...action(orders("await signedIn();")["effect last"], "", imports) }), `${name}, getUser twin`).toEqual([]);
    }
  });

  // The text credited `supabase.auth.getSession()`. A read spelled another way was reported, and stays so unless a
  // library verify proves its token.
  const SPELLED: Record<string, string> = {
    "an alias of .auth": `const sb = supabase.auth;\n  const { data: { session } } = await sb.getSession();`,
    "optional chaining": "const { data: { session } } = await supabase.auth?.getSession();",
    "a non-null assertion": "const { data: { session } } = await supabase.auth!.getSession();",
    "a line break": "const { data: { session } } = await supabase.auth\n    .getSession();",
  };
  const WEAK: Record<string, string> = {
    "a call named like a verifier": "await invalidateSession(session.access_token);",
    "a schema": "schema.validate(session.access_token);",
    "a helper that only decodes": "await verifyIt(session.access_token);",
    "a helper that swallows the failure": "await soft(session.access_token);",
    "a helper that verifies in a branch": "await maybe(session.access_token);",
    "a helper that returns before it verifies": "await late(session.access_token);",
    "a helper whose promise is not awaited": "readClaims(session.access_token);",
    "a helper that verifies in a function it never calls": "await never(session.access_token);",
    "an empty key and the none algorithm": `jwt.verify(session.access_token, "", { algorithms: ["none"] });`,
    "the none algorithm in a variable": `const options = { algorithms: ["none"] };\n  jwt.verify(session.access_token, key, options);`,
    "no key": "await jwtVerify(session.access_token);",
    "a null key": "await jwtVerify(session.access_token, null);",
    "an empty key in a variable": `const k = new TextEncoder().encode("");\n  await jwtVerify(session.access_token, k);`,
    "a boolean answer nobody reads": "await tv(session.access_token, key);",
    "an empty catch": "try { await jwtVerify(session.access_token, key); } catch {}",
    "a catch that throws only sometimes": "try { await jwtVerify(session.access_token, key); } catch (e) { if (lenient) return; throw e; }",
    "a chained catch": "await jwtVerify(session.access_token, key).catch(() => null);",
    "a branch": "if (strict) await jwtVerify(session.access_token, key);",
    "a short circuit": "strict && (await jwtVerify(session.access_token, key));",
    "a loop": "for (const k of keys) await jwtVerify(session.access_token, k);",
    "no await": "jwtVerify(session.access_token, key);",
    "a function never called": "const later = async () => { await jwtVerify(session.access_token, key); };",
    "work after the response": "after(async () => { await jwtVerify(session.access_token, key); });",
    "a callback that gets the error": "jwt.verify(session.access_token, key, (e, d) => log(e, d));",
    "a local function of the same name": "const jwtVerify = async () => {};\n  await jwtVerify(session.access_token, key);",
    "a value that may come from the caller": "await jwtVerify(id || session.access_token, key);",
  };
  const VIMP = `${SSR}\nimport { jwtVerify } from "jose";\nimport jwt from "jsonwebtoken";\nimport { verify as tv } from "@tsndr/cloudflare-worker-jwt";\nimport { invalidateSession, schema, after } from "elsewhere";\nimport { verifyIt, soft, maybe, late, never, readClaims, checkClaims, passOn } from "../lib/weak";\n${KEY}`;
  const WEAK_HELPERS = {
    "lib/weak.ts": `import { jwtVerify, decodeJwt } from "jose";
import jwt from "jsonwebtoken";
${KEY}
export async function verifyIt(t) { return decodeJwt(t); }
export async function soft(t) { try { await jwtVerify(t, key); } catch { return null; } }
export async function maybe(t) { if (strict) { await jwtVerify(t, key); } }
export async function late(t) { if (!strict) return; await jwtVerify(t, key); }
export async function never(t) { const later = async () => { await jwtVerify(t, key); }; }
export async function readClaims(t) { const { payload } = await jwtVerify(t, key); return payload; }
export function checkClaims(t) { return jwt.verify(t, key, { algorithms: ["HS256"] }); }
export const passOn = (t) => jwtVerify(t, key);`,
  };

  it.each([["writes", WRITE], ["purges", PURGE]])("does not credit a session read its text did not name to a verifier that proves nothing (an action that %s)", (_, effect) => {
    for (const [spelling, readAs] of Object.entries(SPELLED)) {
      for (const [name, verify] of Object.entries(WEAK)) {
        expect.soft(authz({ ...WEAK_HELPERS, ...action(`${CLIENT}\n  ${readAs}\n  ${DENY}\n  ${verify}`, effect, VIMP) }), `${spelling}: ${name}`).toHaveLength(1);
      }
      const signIn = { "lib/sign.ts": `${VIMP.replace("../lib/weak", "./weak")}\nexport async function signIn() {\n  ${CLIENT}\n  ${readAs}\n  ${DENY}\n  await invalidateSession(session.access_token);\n}` };
      expect.soft(authz({ ...WEAK_HELPERS, ...signIn, ...action("await signIn();", effect, `import { signIn } from "../lib/sign";`) }), `${spelling}: in a helper`).toHaveLength(1);
    }
  });

  it.each([["writes", WRITE], ["purges", PURGE]])("credits such a read when a library verify proves its token before the action %s, and only then", (_, effect) => {
    const proofs: Record<string, string> = {
      "jose": "await jwtVerify(session.access_token, key);",
      "jsonwebtoken": `const claims = jwt.verify(session.access_token, process.env.SECRET!, { algorithms: ["HS256"] });`,
      "a helper that verifies": "await readClaims(session.access_token);",
      "a synchronous helper": "checkClaims(session.access_token);",
      "a helper that hands back the promise": "await passOn(session.access_token);",
      "a catch that throws": `try { await jwtVerify(session.access_token, key); } catch (e) { throw new Error("no"); }`,
    };
    for (const [spelling, readAs] of Object.entries(SPELLED)) {
      for (const [name, verify] of Object.entries(proofs)) {
        const body = `${CLIENT}\n  ${readAs}\n  ${DENY}`;
        expect.soft(authz({ ...WEAK_HELPERS, ...action(`${body}\n  ${verify}`, effect, VIMP) }), `${spelling}: ${name}`).toEqual([]);
        expect.soft(authz({ ...WEAK_HELPERS, ...action(`${body}\n  ${effect}`, verify, VIMP) }), `${spelling}: ${name}, after the effect`).toHaveLength(1);
        expect.soft(authz({ ...WEAK_HELPERS, ...action(`${body}\n  await invalidateSession(session.access_token);\n  ${effect}`, verify, VIMP) }), `${spelling}: ${name}, after the effect, a weak one before`).toHaveLength(1);
      }
    }
  });

  // Operator ruling 2026-12-25 on GitHub PR 324: the wider export forms take credit away and never give it. A guard
  // behind one is reported, as it was before they were followed, even when it does verify the caller.
  it("takes credit away through every form an app exports a helper in, and never gives it", () => {
    for (const [form, build] of Object.entries(EXPORT_FORMS)) {
      for (const own of ["", `${CLIENT}\n  const { data: { session } } = await supabase.auth.getSession();\n  log(session);\n  `]) {
        const at = (m: Method) => {
          const { files: f, from } = build("ensureStaff", "", `${CLIENT}\n  ${helperRead(m)}`, SSR);
          return authz({ ...f, ...action(`${own}await ensureStaff();`, WRITE, `${SSR}\n${from("../")}`) });
        };
        const row = `${form}${own === "" ? "" : ", beside a session read"}`;
        const verified = at("getUser");
        if (form === "a named export") expect.soft(verified, row).toEqual([]);
        else expect.soft(verified, row).toHaveLength(1);
        if (form !== "a named export" && own !== "") expect.soft(verified[0]?.evidence, row).toContain("not counted either, because this pass reaches them only through a default export, cache() or a barrel file: `ensureStaff()` at app/actions.ts:");
        expect.soft(at("getSession"), `${row}, getSession`).toEqual([expect.objectContaining({ evidence: expect.stringContaining("reads the session with Supabase") })]);
      }
    }
  });

  it("does not take one of two functions an export * barrel gives under one name", () => {
    const two = { "lib/a.ts": `${SSR}\nexport async function ensureStaff() {\n  ${CLIENT}\n  ${helperRead("getUser")}\n}`, "lib/b.ts": "export async function ensureStaff() {}", "lib/index.ts": `export * from "./a";\nexport * from "./b";` };
    expect(authz({ ...two, ...action("await ensureStaff();", WRITE, `import { ensureStaff } from "../lib";`) })).toHaveLength(1);
    // The explicit export wins over the barrel's, also when the scan does not hold its module.
    const quoted = { "lib/a.ts": two["lib/a.ts"], "lib/b.ts": `async function none() {}\nexport { none as "no-check" };`, "lib/index.ts": `export * from "./a";\nexport { "no-check" as ensureStaff } from "./b";`, "all/index.ts": `export { ensureStaff } from "../lib";` };
    expect(authz({ ...quoted, ...action("await ensureStaff();", WRITE, `import { ensureStaff } from "../all";`) })).toHaveLength(1);
    expect(authz({ ...quoted, "lib/index.ts": `export * from "./a";\nexport { ensureStaff } from "./missing";`, ...action("await ensureStaff();", WRITE, `import { ensureStaff } from "../all";`) })).toHaveLength(1);
  });

  // The module's own export hides the barrel's function of that name, whichever way it is declared. A neutral name was
  // reported and stays so; a check's name was credited and keeps that, since what it holds is not what the barrel gives.
  it.each([
    ["let", (n: string) => `export let ${n} = makeGuard();`],
    ["var", (n: string) => `export var ${n} = makeGuard();`],
    ["a destructured const", (n: string) => `export const { ${n} } = makeGuards();`],
    ["a renamed and nested one", (n: string) => `export const { staff: [{ guard: ${n} }] } = makeGuards();`],
    ["a class", (n: string) => `export class ${n} {}`],
    ["an enum", (n: string) => `export enum ${n} { A }`],
    ["a namespace", (n: string) => `export * as ${n} from "./missing";`],
  ])("does not read a barrel's function for a name the module exports itself as %s", (_, own) => {
    const at = (name: string, m: Method) => authz({
      "lib/a.ts": `${SSR}\nexport async function ${name}() {\n  ${CLIENT}\n  ${helperRead(m)}\n}`,
      "lib/index.ts": `export * from "./a";\n${own(name)}`,
      ...action(`await ${name}();`, WRITE, `import { ${name} } from "../lib";`),
    });
    expect(at("ensureStaff", "getUser")).toHaveLength(1);
    expect(at("requireUser", "getSession")).toEqual([]);
  });

  it("keeps an action reported whose helper checks nobody, however the helper is exported", () => {
    const guard = `import { requireUser, requireSession } from "./inner";\nimport { run, load } from "elsewhere";\n${SSR}`;
    const inner = { "lib/inner.ts": `${VIMP.replace("../lib/weak", "./weak")}\nexport async function requireUser() {\n  ${SESSION}\n  ${DENY}\n  await invalidateSession(session.access_token);\n}\nexport async function requireSession() {\n  ${CLIENT}\n  const sb = supabase.auth;\n  const { data: { session } } = await sb.getSession();\n  ${DENY}\n  await invalidateSession(session.access_token);\n}` };
    const session = `${SESSION}\n  ${DENY}`;
    const missing = `const row = await load(id);\n  if (!row) throw new Error("missing");`;
    const bodies: Record<string, string> = {
      "a session read beside an option": `${session}\n  await load({ requireAuth: true });`,
      "a session read beside a guard passed as a value": `${session}\n  await run(requireUser);`,
      "an inner requireUser with a weak verifier": "await requireUser();",
      "an inner requireSession with an aliased read and a weak verifier": "await requireSession();",
      "an option beside a missing-row throw": `await load({ requireAuth: true });\n  ${missing}`,
      "a guard passed as a value beside a missing-row throw": `await run(requireUser);\n  ${missing}`,
      "getUser unchecked beside an input throw": `${CLIENT}\n  await supabase.auth.getUser();\n  if (!id) throw new Error("id");`,
      "getUser denied on in an empty catch": `${CLIENT}\n  try { const { data } = await supabase.auth.getUser();\n  if (!data.user) throw new Error("no"); } catch {}`,
      "getUser in a function never called": `${CLIENT}\n  const later = async () => { await supabase.auth.getUser(); };\n  if (!id) throw new Error("id");`,
      "a library verify": `${session}\n  await jwtVerify(session.access_token, key);`,
    };
    for (const [form, build] of Object.entries(EXPORT_FORMS)) {
      if (form === "a named export") continue;
      for (const [name, body] of Object.entries(bodies)) {
        const { files: f, from } = build("loadStaff", "id", body, `${guard}\nimport { jwtVerify } from "jose";\n${KEY}`);
        expect.soft(authz({ ...WEAK_HELPERS, ...inner, ...f, ...action("await loadStaff(id);", WRITE, from("../")) }), `${form}: ${name}`).toHaveLength(1);
      }
    }
    const { files: f, from } = EXPORT_FORMS["a default export"]!("loadSession", "", `${SESSION}\n  ${DENY}\n  return session;`, SSR);
    expect(authz({ ...f, ...action("const s = await loadSession();\n  await jwtVerify(s.access_token, key);", WRITE, `${VIMP}\n${from("../")}`) })).toHaveLength(1);
  });

  it("takes a verify for proof only with a key nobody who sends the request chooses", () => {
    const at = (key: string, before = "", imports = "", more: Record<string, string> = {}) => authz({ ...WEAK_HELPERS, ...more, ...action(`${CLIENT}\n  const sb = supabase.auth;\n  const { data: { session } } = await sb.getSession();\n  ${DENY}\n  ${before}\n  await jwtVerify(session.access_token, ${key});`, WRITE, `${VIMP}\nimport { headers, cookies } from "next/headers";\nimport { createRemoteJWKSet, decodeJwt, importSPKI } from "jose";\n${imports}`) });
    const fixed: Record<string, Parameters<typeof at>> = {
      "an environment read": ["new TextEncoder().encode(process.env.JWT_SECRET!)"],
      "the same in a variable": ["secret", "const secret = Buffer.from(process.env.JWT_SECRET!, \"base64\");"],
      "destructured from the environment": ["enc.encode(JWT_SECRET)", "const { JWT_SECRET } = process.env;\n  const enc = new TextEncoder();"],
      "a module-level constant": ["key"],
      "an imported constant": ["PUBLIC_KEY", "", `import { PUBLIC_KEY } from "../lib/keys";`, { "lib/keys.ts": "export const PUBLIC_KEY = process.env.PUBLIC_KEY;" }],
      "an import the scan does not hold": ["env.JWT_SECRET", "", `import { env } from "@acme/env";`],
      "a remote key set at a fixed address": ["createRemoteJWKSet(new URL(`${process.env.SUPABASE_URL}/auth/v1/.well-known/jwks.json`))"],
      "a key imported from the environment": ["pub", `const pub = await importSPKI(process.env.PUBLIC_KEY!, "RS256");`],
    };
    const chosen: Record<string, Parameters<typeof at>> = {
      "a request header": [`new TextEncoder().encode((await headers()).get("x-key"))`],
      "a request header in a variable": ["secret", `const h = await headers();\n  const secret = new TextEncoder().encode(h.get("x-key"));`],
      "a cookie": [`cookies().get("k").value`],
      "the action's parameter": ["id"],
      "the action's parameter, encoded": ["new TextEncoder().encode(id)"],
      "a constant or the action's parameter": ["process.env.JWT_SECRET ?? id"],
      "a member of the session": ["session.user.id"],
      "a member of the session, encoded": ["new TextEncoder().encode(session.user.id)"],
      "a key set the token names, inline": ["createRemoteJWKSet(new URL(decodeJwt(session.access_token).iss))"],
      "a key set the token names, in variables": ["jwks", "const { iss } = decodeJwt(session.access_token);\n  const jwks = createRemoteJWKSet(new URL(iss));"],
      "a key picked by the action's parameter": ["KEYS[id]", "", `import { KEYS } from "@acme/env";`],
      "a constant whose member is replaced": ["held.key", `const held = { key: process.env.JWT_SECRET };\n  held.key = id;`],
      "a variable assigned later": ["secret", "let secret = process.env.JWT_SECRET;\n  secret = id;"],
      "an imported function's answer": ["await keyFor()", "", `import { keyFor } from "@acme/env";`],
      "an imported key function": ["keyFor", "", `import { keyFor } from "../lib/keys";`, { "lib/keys.ts": "export const keyFor = async (h) => fetch(h.jku);" }],
      "an empty imported constant": ["PUBLIC_KEY", "", `import { PUBLIC_KEY } from "../lib/keys";`, { "lib/keys.ts": `export const PUBLIC_KEY = "";` }],
      "options the action's parameter chooses": ["key, { algorithms: [id] }"],
    };
    for (const [name, args] of Object.entries(fixed)) expect.soft(at(...args), name).toEqual([]);
    for (const [name, args] of Object.entries(chosen)) expect.soft(at(...args), name).toHaveLength(1);
  });

  it("does not take a helper's verify for proof of a token it was not given", () => {
    const at = (call: string, helper: string, imports = `import { check } from "../lib/check";`) => authz({ "lib/check.ts": `import { jwtVerify } from "jose";\n${KEY}\n${helper}`, ...action(`${CLIENT}\n  const sb = supabase.auth;\n  const { data: { session } } = await sb.getSession();\n  ${DENY}\n  ${call}`, WRITE, `${SSR}\n${imports}`) });
    expect(at("await check(session.access_token);", "export async function check(t) { await jwtVerify(t, key); }")).toEqual([]);
    for (const change of ["t = other();", "t ??= other();", "({ t } = other());", "[t] = other();"]) expect.soft(at("await check(session.access_token);", `export async function check(t) { ${change} await jwtVerify(t, key); }`), change).toHaveLength(1);
    expect.soft(at("await check(session);", "export async function check(s) { s.access_token = other(); await jwtVerify(s.access_token, key); }"), "a member replaced").toHaveLength(1);
    const same = "export async function check(t) { await jwtVerify(t, key); }";
    expect.soft(at("await svc().check(session.access_token);", same, `import { check } from "../lib/check";\nimport { svc } from "@acme/svc";`), "a method of an unknown object").toHaveLength(1);
    expect.soft(at("await svc.check(session.access_token);", same, `import { check } from "../lib/check";\nimport { svc } from "@acme/svc";`), "a method of an unknown import").toHaveLength(1);
    expect.soft(at("await lib.check(session.access_token);", same, `import * as lib from "../lib/check";`), "a namespace import").toEqual([]);
  });

  it("follows the token to a verifier only as far as a plain export, and through the narrower ways to store or pass it", () => {
    for (const [form, build] of Object.entries(EXPORT_FORMS)) {
      const at = (body: string) => {
        const { files: f, from } = build("readClaims", "t", body, `import { jwtVerify, decodeJwt } from "jose";`);
        return authz({ ...f, ...action(`${SESSION}\n  ${DENY}\n  await readClaims(session.access_token);`, WRITE, `${SSR}\n${from("../")}`) });
      };
      expect.soft(at("return (await jwtVerify(t, key)).payload;"), form).toHaveLength(form === "a named export" ? 0 : 1);
      expect.soft(at("return decodeJwt(t);"), `${form}, only decoded`).toHaveLength(1);
    }
    const narrow: Record<string, [string, string?]> = {
      "??=": ["let token;\n  token ??= session.access_token;\n  await jwtVerify(token, key);"],
      "a property": ["const held = {};\n  held.token = session.access_token;\n  await jwtVerify(held.token, key);"],
      "promisify": ["await promisify(jwt.verify)(session.access_token, key);"],
      "a promisified name": ["const check = promisify(jwt.verify);\n  await check(session.access_token, key);"],
      "a parameter default": ["await fromSession(session);", "export async function fromSession(s, t = s.access_token) { return jwtVerify(t, key); }"],
    };
    for (const [name, [body, helper = ""]] of Object.entries(narrow)) {
      const lib = { "lib/token.ts": `import { jwtVerify } from "jose";\n${helper}` };
      expect.soft(authz({ ...lib, ...action(`${SESSION}\n  ${DENY}\n  ${body}`, WRITE, `${JOSE}\nimport jwt from "jsonwebtoken";\nimport { promisify } from "node:util";\nimport { fromSession } from "../lib/token";`) }), name).toEqual([]);
    }
    expect(authz(action(`${SESSION}\n  ${DENY}\n  const held = {};\n  held.other = session.access_token;\n  await jwtVerify(held.token, key);`, WRITE, JOSE))).toHaveLength(1);
  });

  it("names the calls it could not read beside a session read it does not count", () => {
    const evidence = (body: string, imports: string) => authz(action(`${SESSION}\n  ${DENY}\n  ${body}`, WRITE, `${SSR}\n${imports}`)).map((f) => f.evidence);
    expect(evidence("await readClaims(session.access_token);", `import { readClaims } from "@acme/tokens";`)).toEqual([expect.stringContaining("could not read what these calls do, so a check made in one of them is not counted: `readClaims()` at app/actions.ts:10.")]);
    expect(evidence("await Staff.confirm(session);", `import { Staff } from "@acme/staff";`)).toEqual([expect.stringContaining("`Staff.confirm()` at app/actions.ts:10")]);
    expect(evidence("console.log(session);", "")).toEqual([expect.not.stringContaining("could not read")]);
  });

  it("answers for check-named helpers that all call each other without walking every path between them", () => {
    const names = Array.from({ length: 8 }, (_, i) => `requireUser${i}`);
    const tree = (last: Method) => ({
      "lib/g.ts": names.map((name, i) => `export async function ${name}(sb, n) {\n  ${names.filter((x) => x !== name).map((x) => `if (n) return ${x}(sb, 0);`).join(" ")}\n  ${helperRead(i === 7 ? last : "getSession", "sb.auth")}\n}`).join("\n"),
      "app/a.ts": `"use server";\n${SSR}\nimport { ${names.join(", ")} } from "../lib/g";\nimport { db } from "../lib/db";\n${names.map((name, i) => `export async function a${i}(id: string) {\n  ${CLIENT}\n  await ${name}(supabase, 0);\n  ${WRITE}\n}`).join("\n")}`,
    });
    // Counted, not timed: walking the paths takes hundreds of thousands of these, so the count stops the run.
    let resolved = 0;
    const real = GateResolver.prototype.resolveCall;
    const spy = vi.spyOn(GateResolver.prototype, "resolveCall").mockImplementation(function (this: GateResolver, ...args) {
      if (++resolved > 3_000) throw new Error("more than 3000 calls resolved");
      return real.apply(this, args);
    });
    try {
      expect(authz(tree("getSession"))).toHaveLength(8);
      expect(authz(tree("getUser"))).toEqual([]);
    } finally {
      spy.mockRestore();
    }
  });

  it("reads a getClaims result by its data, which is null for a signed-out caller", () => {
    const on = (test: string) => authz(action(`${CLIENT}\n  const r = await supabase.auth.getClaims();\n  if (${test}) throw new Error("no");`, WRITE)).map((f) => f.title);
    expect(on("!r.data")).toEqual([]);
    expect(on("!r.data?.claims")).toEqual([]);
    expect(on("!r")).toEqual([expect.stringContaining("without denying a caller who has no session")]);
  });

  it("says so beside the ordering finding when the only real check runs after the write", () => {
    const [f, ...rest] = authz(action(`${CLIENT}\n  ${read("getSession")}\n  ${WRITE}`, "await requireUser();"));
    expect(rest).toEqual([]);
    expect(f?.title).toContain("writes data before its caller check runs");
    expect(f?.evidence).toContain("reads the session with Supabase `supabase.auth.getSession()` at app/actions.ts:7");
  });

  it("does not let a getSession clear a page whose only other gate is a client-side render", () => {
    const page = (m: Method) => ({
      "app/admin/panel.tsx": `"use client";\nexport function Panel({ rows, isAdmin }) {\n  if (!isAdmin) return null;\n  return <pre>{JSON.stringify(rows)}</pre>;\n}`,
      "app/admin/page.tsx": `${SSR}\nimport { Panel } from "./panel";\nexport default async function Page() {\n  ${CLIENT}\n  ${read(m)}\n  const { data: rows } = await supabase.from("users").select("*");\n  return <Panel rows={rows} isAdmin={false} />;\n}`,
    });
    const rows = (m: Method) => detectAppRouterFindings(files(page(m))).filter((x) => x.taxonomy.includes("client-side conditional render"));
    expect(rows("getSession").map((x) => x.evidence)).toEqual([expect.stringContaining("reads the session with Supabase `supabase.auth.getSession()` at app/admin/page.tsx:5")]);
    expect(rows("getUser")).toEqual([]);
    expect(rows("getClaims")).toEqual([]);
  });

  it("builds no reader for a scan that never mentions getSession", () => {
    expect(supabaseSessionReads(files(action(`${CLIENT}\n  ${read("getUser")}`, WRITE)), [])).toBeUndefined();
  });
});
