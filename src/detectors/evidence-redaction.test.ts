// GitLab #1959: detector evidence that quoted the scanned project's source printed a credential written in
// the quoted span. Each check below now quotes through the shared step in src/scan/evidence-label.ts. Each
// test plants a credential-shaped literal inside the span the evidence quotes, runs the detector through
// its exported entry point, asserts the finding still fires, that no title, evidence or impact carries any
// part of the literal, and that the code the finding means is still named.
import { describe, expect, it } from "vitest";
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
