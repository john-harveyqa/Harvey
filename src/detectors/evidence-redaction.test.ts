// GitLab #1959: detector evidence that quoted the scanned project's source printed a credential written in
// the quoted span. Each check below now quotes through the shared step in src/scan/evidence-label.ts. Each
// test plants a credential-shaped literal inside the span the evidence quotes, runs the detector through
// its exported entry point, asserts the finding still fires, that no title, evidence or impact carries any
// part of the literal, and that the code the finding means is still named.
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { EVIDENCE_PLACEHOLDER } from "../scan/evidence-label.js";
import { detectAppRouterFindings } from "./app-router.js";
import type { SourceInput } from "./common.js";
import { detectHandrolledFindings } from "./handrolled.js";
import { detectM5ExceptionFlowFindings } from "./m5-exception-flow.js";
import { detectM5TypeEscapeFindings } from "./m5-type-escape.js";
import { detectM8VacuousAssertionFindings } from "./m8-vacuous-assertion.js";
import { detectPerfCodeFindings } from "./perf-code.js";
import { detectSlopFindings } from "./slop.js";
import { detectTestIntentFindings } from "./test-intent.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// Two shapes, each with the part of it no finding text may carry: one the shared credential patterns
// recognise, and one with no recognisable shape. In a code span both print as the placeholder. In a name
// position (a cache key, a compared constant) a literal prints when it is a plain name the patterns leave
// alone, so there only the recognised shape is hidden.
const PLANTED: { secret: string; fragment: string; recognised: boolean }[] = [
  { secret: "sk_live_PLANTED0000aaaaBBBBccccDDDD", fragment: "PLANTED0000", recognised: true },
  { secret: "MyPlantedSigningKey0000", fragment: "PlantedSigningKey", recognised: false },
];

function hidden(findings: Finding[], fragment: string): void {
  for (const f of findings) for (const field of [f.title, f.evidence, f.impact]) expect(field).not.toContain(fragment);
}

const files = (entries: Record<string, string>): SourceInput[] => Object.entries(entries).map(([path, text]) => ({ path, text }));
const route = (body: string) => files({ "app/api/probe/route.ts": `export async function GET(req: Request) {\n${body}\n}\n` });

describe.each(PLANTED)("detector evidence hides a planted literal $secret (GitLab #1959)", ({ secret, fragment, recognised }) => {
  const expectHidden = (findings: Finding[], taxonomy: string, named: string): Finding[] => {
    const rows = findings.filter((f) => f.taxonomy === taxonomy);
    expect(rows.length, `${taxonomy} still fires`).toBeGreaterThan(0);
    hidden(rows, fragment);
    expect(rows.map((f) => f.evidence).join("\n")).toContain(named);
    return rows;
  };

  it("app-router: the never-terminating loop", () => {
    expectHidden(detectAppRouterFindings(route(`  while (true) { const k = "${secret}"; await work(k); }`)), "M9 — Unbounded/self-calling route or edge fn", "while (true) { const k = [");
  });

  it("app-router: the handler that fetches its own URL", () => {
    expectHidden(detectAppRouterFindings(route(`  return fetch(req.url, { headers: { a: "${secret}" } });`)), "M9 — Unbounded/self-calling route or edge fn", `fetch(req.url, { headers: { a: ${EVIDENCE_PLACEHOLDER} } })`);
  });

  it("app-router: the uncapped retry loop and its header", () => {
    const rows = expectHidden(
      detectAppRouterFindings(route(`  let ok = false;\n  while (!ok && "${secret}") { try { await fetch("https://x/${secret}"); ok = true; } catch {} }\n  return new Response("");`)),
      "M9 — Uncapped retry/fan-out",
      "while (!ok &&",
    );
    expect(rows[0]!.evidence).toContain(`the loop header is \`!ok && ${EVIDENCE_PLACEHOLDER}\``);
  });

  it("app-router: the request-sized fan-out", () => {
    expectHidden(
      detectAppRouterFindings(route(`  const { ids } = await req.json();\n  await Promise.all(ids.map((id: string) => fetch("https://x/${secret}/" + id)));\n  return new Response("");`)),
      "M9 — Uncapped retry/fan-out",
      "Promise.all(ids.map(",
    );
  });

  it("app-router: a raw cookie read as a cache key keeps the cookie name and hides an extra argument or a receiver literal", () => {
    const cached = (key: string) => detectAppRouterFindings(files({ "lib/data.ts": `import { unstable_cache } from "next/cache";\nimport { cookies } from "next/headers";\nexport async function f() {\n  return unstable_cache(async () => load(), ["orders", ${key}], {})();\n}\n` }));
    expectHidden(cached(`(await cookies()).get("session", "${secret}")?.value`), "M9 — Cross-user cache bleed", `.get("session", ${EVIDENCE_PLACEHOLDER})`);
    expectHidden(cached(`(await pick("${secret}").cookies).get("session")?.value`), "M9 — Cross-user cache bleed", `(await pick(${EVIDENCE_PLACEHOLDER}).cookies).get("session")`);
  });

  it("app-router: the shared cache key keeps a plain key name and hides a credential-shaped one", () => {
    const page = `import { unstable_cache } from "next/cache";\nimport { auth } from "../auth";\nexport default async function Page() {\n  const load = unstable_cache(async () => { const s = await auth(); return db.orders.findMany({ where: { userId: s.user.id } }); }, ["orders", "${secret}"]);\n  return <div>{(await load()).length}</div>;\n}\n`;
    const rows = detectAppRouterFindings(files({ "app/page.tsx": page })).filter((f) => f.title === "Per-user data cached under a shared cache key");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`"orders"`);
    if (recognised) hidden(rows, fragment);
    else expect(rows[0]!.evidence).toContain(`"${secret}"`);
  });

  it("app-router: the secret read in a module a client component imports", () => {
    const admin = `const serviceRoleKey = (process.env.SUPABASE_SERVICE_ROLE_KEY ?? "${secret}").trim;\nexport function createAdminClient() {\n  return { key: serviceRoleKey };\n}\n`;
    const widget = `"use client";\nimport { createAdminClient } from "../lib/admin-client";\nexport function AdminWidget() {\n  const client = createAdminClient();\n  return <div>{client.key}</div>;\n}\n`;
    expectHidden(detectAppRouterFindings(files({ "lib/admin-client.ts": admin, "components/admin-widget.tsx": widget })), "M9 — Missing server-only guard", "process.env.SUPABASE_SERVICE_ROLE_KEY");
  });

  it("app-router: the browser global read on the SSR render path", () => {
    expectHidden(detectAppRouterFindings(files({ "app/page.tsx": `export default function HomePage() {\n  const width = window["${secret}"];\n  return <div>Viewport: {width}px</div>;\n}\n` })), "M9 — SSR-only API misuse", `window[${EVIDENCE_PLACEHOLDER}]`);
  });

  it("app-router: the client component's render-only gate", () => {
    const entries = {
      "lib/supabaseAdmin.js": `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n`,
      "app/admin/page.tsx": `import { admin } from "../../lib/supabaseAdmin";\nimport { AdminDashboardClient } from "../../components/AdminDashboardClient";\nexport default async function AdminPage({ isAdmin }: { isAdmin: boolean }) {\n  const { data } = await admin.from("admin_metrics").select("*");\n  return <AdminDashboardClient isAdmin={isAdmin} metrics={data} />;\n}\n`,
      "components/AdminDashboardClient.jsx": `"use client";\nexport function AdminDashboardClient({ isAdmin, metrics }) {\n  if (!isAdmin || metrics.key === "${secret}") return null;\n  return <MetricsTable metrics={metrics} />;\n}\n`,
    };
    expectHidden(detectAppRouterFindings(files(entries)), "M1 — Authorization enforced only by a client-side conditional render", "if (!isAdmin || metrics.key ===");
  });

  it("m5-type-escape: the asserted expression and the line under an unexplained @ts-ignore", () => {
    expectHidden(detectM5TypeEscapeFindings(files({ "src/lib/x.ts": `export const v = (sign("${secret}") as any).value;\n` })), "M5 — Type escape (`as any`)", "sign(");
    expectHidden(detectM5TypeEscapeFindings(files({ "src/lib/y.ts": `// @ts-ignore\nexport const v: number = "${secret}"; // ${secret}\n` })), "M5 — Unexplained @ts-ignore", "export const v: number =");
  });

  it("m5-exception-flow: the ambiguous-success return and a destructured catch binding", () => {
    expectHidden(
      detectM5ExceptionFlowFindings(files({ "src/lib/z.ts": `export async function f() {\n  try { await g(); } catch ({ code = "${secret}" }) { return { ok: true, key: "${secret}" }; }\n}\n` })),
      "M5 — Ambiguous exception success",
      "return { ok: true, key:",
    );
  });

  it("handrolled: the JSON-equality comparison", () => {
    expectHidden(detectHandrolledFindings(files({ "src/lib/eq.ts": `export const same = (a: unknown) => JSON.stringify(a) === JSON.stringify({ k: "${secret}" });\n` })), "M6 — Indicator: JSON deep-equal", "JSON.stringify(a) === JSON.stringify(");
  });

  it("perf-code: the client fetch keeps a plain path and hides a key in a query string", () => {
    const panel = (url: string) => files({ "components/panel.tsx": `"use client";\nimport { useEffect, useState } from "react";\nexport function Panel() {\n  const [rows, setRows] = useState([]);\n  useEffect(() => {\n    fetch("${url}").then((r) => r.json()).then(setRows);\n  }, []);\n  return <ul>{rows.length}</ul>;\n}\n` });
    expectHidden(detectPerfCodeFindings(panel(`https://api.example.com/v1/rows?key=${secret}`)), "M7 — Client fetch in useEffect", `fetch(${EVIDENCE_PLACEHOLDER})`);
    expect(detectPerfCodeFindings(panel("/api/orders")).map((f) => f.evidence).join("\n")).toContain(`fetch("/api/orders")`);
  });

  // 475-S1-1 / 475-R1-2: only the literal a finding is about is a name. A key in a header value, a body
  // field, a filter argument, another attribute, a nested call or a tag is the placeholder whatever its shape.
  it("perf-code: a fetch keeps its path and hides a key in a header value or a body field", () => {
    const panel = (init: string) => files({ "components/panel.tsx": `"use client";\nimport { useEffect, useState } from "react";\nexport function Panel() {\n  const [rows, setRows] = useState([]);\n  useEffect(() => {\n    fetch("/api/orders", ${init}).then((r) => r.json()).then(setRows);\n  }, []);\n  return <ul>{rows.length}</ul>;\n}\n` });
    expectHidden(detectPerfCodeFindings(panel(`{ headers: { "x-api-key": "${secret}" } }`)), "M7 — Client fetch in useEffect", `fetch("/api/orders", { headers: { [`);
    expectHidden(detectPerfCodeFindings(panel(`{ method: "POST", body: JSON.stringify({ token: "${secret}" }) }`)), "M7 — Client fetch in useEffect", `fetch("/api/orders", { method: [`);
  });

  it("perf-code: a middleware fetch keeps its URL and hides an authorization value", () => {
    const mw = `import { NextResponse, type NextRequest } from "next/server";\nexport async function middleware(req: NextRequest) {\n  const res = await fetch("https://auth.example.com/introspect", { headers: { authorization: "${secret}" } });\n  if (!res.ok) return NextResponse.redirect(new URL("/login", req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: "/((?!_next/static).*)" };\n`;
    expectHidden(detectPerfCodeFindings(files({ "middleware.ts": mw })), "M7 — Fetch in middleware hot path", `fetch("https://auth.example.com/introspect"`);
  });

  it("perf-code: an unbounded select keeps its table and hides a filter value", () => {
    const lib = `import { supabase } from "./db";\nexport async function listMessages() {\n  const { data } = await supabase.from("messages").select("*").eq("api_key", "${secret}");\n  return data ?? [];\n}\n`;
    expectHidden(detectPerfCodeFindings(files({ "lib/messages.ts": lib })), "M7 — Unbounded select", `supabase.from("messages")`);
  });

  it("perf-code: a raw <img> keeps its src and hides another attribute", () => {
    const page = `export default function HomePage() {\n  return (\n    <main>\n      <img src="/hero.png" data-key="${secret}" />\n    </main>\n  );\n}\n`;
    expectHidden(detectPerfCodeFindings(files({ "app/page.tsx": page })), "M7 — Raw <img> instead of next/image", `src="/hero.png"`);
  });

  it("app-router: the shared cache key hides a key inside a nested call and in the tags", () => {
    const page = `import { unstable_cache } from "next/cache";\nimport { auth } from "../auth";\nexport default async function Page() {\n  const load = unstable_cache(async () => { const s = await auth(); return db.orders.findMany({ where: { userId: s.user.id } }); }, ["orders", sign("${secret}")], { tags: ["${secret}"] });\n  return <div>{(await load()).length}</div>;\n}\n`;
    const rows = detectAppRouterFindings(files({ "app/page.tsx": page })).filter((f) => f.title === "Per-user data cached under a shared cache key");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`"orders"`);
    hidden(rows, fragment);
  });

  it("m8-vacuous-assertion: a literal inside a fixed operand is not a name", () => {
    const rows = detectM8VacuousAssertionFindings(files({ "src/lib/b.test.ts": `import { expect, it } from "vitest";\nit("fixed", () => {\n  expect("ok" + "${secret}").toBe("ok" + "${secret}");\n});\n` }));
    expect(rows).toHaveLength(1);
    hidden(rows, fragment);
  });

  it("test-intent: a literal inside a tautological operand is not a name", () => {
    const lib = { path: "src/lib/cfg.ts", text: `export const cfg = (k: string) => ({ v: k });\n` };
    const spec = { path: "src/lib/cfg.test.ts", text: `import { it, expect } from "vitest";\nimport { cfg } from "./cfg";\nit("reads config", () => {\n  expect(cfg("${secret}").v).toBe(cfg("${secret}").v);\n});\n` };
    const rows = detectTestIntentFindings([lib, spec]).filter((f) => f.taxonomy === "M8 — Tautological assertion");
    expect(rows).toHaveLength(1);
    hidden(rows, fragment);
    expect(rows[0]!.title).toContain("cfg(");
  });

  it("slop: the unreachable branch keeps a plain constant and hides a credential-shaped one", () => {
    const rows = detectSlopFindings(files({ "src/lib/dead.ts": `export function f() {\n  if ("${secret}" === "dev") return 1;\n  return 2;\n}\n` })).filter((f) => f.taxonomy === "M5 — Unreachable branch");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`"dev"`);
    if (recognised) hidden(rows, fragment);
    else expect(rows[0]!.evidence).toContain(`"${secret}"`);
  });

  it("m8-vacuous-assertion: the fixed operands", () => {
    const rows = detectM8VacuousAssertionFindings(files({ "src/lib/a.test.ts": `import { expect, it } from "vitest";\nit("fixed", () => {\n  expect("ok").toBe("ok");\n  expect("${secret}").toBe("${secret}");\n});\n` }));
    expect(rows).toHaveLength(2);
    expect(rows.map((f) => f.evidence).join("\n")).toContain(`"ok"`);
    if (recognised) hidden(rows, fragment);
    else expect(rows.map((f) => f.evidence).join("\n")).toContain(`"${secret}"`);
  });
});

// 475-S1-2: a name prints only when its source text is the plain name in quotes, and the names a quote
// prints are read again by the shared credential patterns, alone and joined across a `+`.
describe("a name written with an escape or split across a + is not printed (GitLab #1959)", () => {
  const cached = (key: string) => detectAppRouterFindings(files({ "app/page.tsx": `import { unstable_cache } from "next/cache";\nimport { auth } from "../auth";\nexport default async function Page() {\n  const load = unstable_cache(async () => { const s = await auth(); return db.orders.findMany({ where: { userId: s.user.id } }); }, ["orders", ${key}]);\n  return <div>{(await load()).length}</div>;\n}\n` })).filter((f) => f.title === "Per-user data cached under a shared cache key");
  it.each([
    ["a hex escape", `"\\x73k_live_PLANTED0000aaaaBBBBccccDDDD"`],
    ["a unicode escape", `"\\u0073k_live_PLANTED0000aaaaBBBBccccDDDD"`],
    ["a plain recognised key", `"sk_live_PLANTED0000aaaaBBBBccccDDDD"`],
    ["a split Stripe key", `"sk_live_" + "PLANTED0000aaaaBBBBccccDDDD"`],
    ["a split GitHub token", `"ghp_" + "PLANTED0000aaaaBBBBccccDDDDeeeeFFFF11"`],
  ])("in a cache key: %s", (_label, key) => {
    const rows = cached(key);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`"orders"`);
    hidden(rows, "PLANTED0000");
  });

  it("in a compared constant", () => {
    const rows = detectSlopFindings(files({ "src/lib/dead.ts": `export function f() {\n  if ("\\x73k_live_PLANTED0000aaaaBBBBccccDDDD" === "dev") return 1;\n  return 2;\n}\n` })).filter((f) => f.taxonomy === "M5 — Unreachable branch");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`"dev"`);
    hidden(rows, "PLANTED0000");
  });
});

// 475-R1-1: redaction is for printing only. Template titles still classify the tests as written: a file
// that mocks the database client and has a tenant-isolation test and a denial test, both with template
// titles, draws one High tenant-isolation row per tenant test and no happy-path-only row (the findings
// main c76f6a070 gives; head 76c6ae0b5 gave one false happy-path-only row instead).
describe("test-intent classifies a template title as written (GitLab #1959)", () => {
  const lib = { path: "src/lib/tenant-auth.ts", text: `export function canRead(user: { tenant: string }, row: { tenant: string }) { return user.tenant === row.tenant; }\n` };
  const spec = { path: "src/lib/tenant-auth.test.ts", text: `import { vi, it, expect } from "vitest";\nimport { canRead } from "./tenant-auth";\nvi.mock("@supabase/supabase-js");\nfor (const role of ["admin", "member"]) {\n  it(\`enforces tenant isolation for \${role}\`, () => {\n    expect(canRead({ tenant: "a" }, { tenant: "a" })).toBe(true);\n  });\n  it(\`rejects \${role} from another tenant\`, () => {\n    expect(canRead({ tenant: "a" }, { tenant: "a" })).toBe(true);\n  });\n}\n` };

  it("draws the High tenant-isolation rows and no happy-path-only row", () => {
    const rows = detectTestIntentFindings([lib, spec]);
    expect(rows.map((f) => `${f.taxonomy} | ${f.severity}`).sort()).toEqual([
      "M8 — Tenant-isolation test mocks the DB client | High",
      "M8 — Tenant-isolation test mocks the DB client | High",
    ]);
    expect(rows.map((f) => f.title).join("\n")).toContain(`${EVIDENCE_PLACEHOLDER}role${EVIDENCE_PLACEHOLDER}`);
  });
});
