// GitLab #2063 places 1 to 7: each check below quoted a span of the scanned project's source in its
// evidence, so a credential-shaped literal in that span reached the client report. Each now prints the
// span through redactedSourceText (src/scan/evidence-label.ts): identifiers, punctuation and numbers as
// written, every string, template part, regular expression and JSX text as the placeholder. Each test
// plants the literal in the quoted span, asserts the finding still fires, and asserts its title,
// evidence and impact carry neither the literal nor any part of it.
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { parseFresh } from "../detectors/common.js";
import { detectCacheTenantScopeFindings } from "./cache-tenant-scope.js";
import { detectEmitterUnhandledErrorFindings } from "./emitter-error.js";
import { EVIDENCE_PLACEHOLDER, ownLiterals, redactedSourceLine, redactedSourceText } from "./evidence-label.js";
import { detectIdempotencyFindings } from "./idempotency.js";
import { detectMiddlewareSoleAuthzFindings } from "./mw-sole-authz.js";
import { detectRawBodyNoLimitFindings } from "./raw-body-limit.js";
import { detectSsrfWrapperFindings } from "./ssrf-wrapper.js";
import { detectStaleQuotaReadFindings } from "./stale-quota-read.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const PLANTED = "sk_live_PLANTED0000";

function expectClean(findings: Finding[], fragment: string): void {
  expect(findings.length).toBeGreaterThan(0);
  for (const f of findings) {
    for (const field of [f.title, f.evidence, f.impact]) {
      expect(field).not.toContain(PLANTED);
      expect(field).not.toContain("PLANTED0000");
    }
  }
  // The span is still quoted, by its identifiers.
  expect(findings.map((f) => f.evidence).join("\n")).toContain(fragment);
}

describe("redactedSourceText (GitLab #2063)", () => {
  it("prints identifiers, punctuation and numbers, and a placeholder for every written text", () => {
    const sf = parseFresh("a.ts", `emitter.emit("error", new Error(\`bad \${key} ${PLANTED}\`), /* ${PLANTED} */ 42, /${PLANTED}/g, k["${PLANTED}"]);\n`);
    const call = (sf.statements[0] as ts.ExpressionStatement).expression;
    expect(redactedSourceText(call, sf, 500)).toBe(`emitter.emit(${EVIDENCE_PLACEHOLDER}, new Error(${EVIDENCE_PLACEHOLDER}key${EVIDENCE_PLACEHOLDER}), 42, ${EVIDENCE_PLACEHOLDER}, k[${EVIDENCE_PLACEHOLDER}])`);
    expect(redactedSourceText(call, sf, 10)).toBe("emitter.em…");
  });

  it("prints a named literal only when it is a plain name the shared credential patterns leave alone (GitLab #1959)", () => {
    const sf = parseFresh("a.ts", `cookies().get("session", "${PLANTED}"); cookies().get("${PLANTED}"); cookies().get("a b");\n`);
    const [plain, shaped, spaced] = sf.statements.map((s) => (s as ts.ExpressionStatement).expression as ts.CallExpression);
    expect(redactedSourceText(plain!, sf, 200, new Set([plain!.arguments[0]!]))).toBe(`cookies().get("session", ${EVIDENCE_PLACEHOLDER})`);
    expect(redactedSourceText(shaped!, sf, 200, new Set([shaped!.arguments[0]!]))).toBe(`cookies().get(${EVIDENCE_PLACEHOLDER})`);
    expect(redactedSourceText(spaced!, sf, 200, new Set([spaced!.arguments[0]!]))).toBe(`cookies().get(${EVIDENCE_PLACEHOLDER})`);
    expect(redactedSourceText(plain!, sf, 200, ownLiterals(...plain!.arguments))).toBe(`cookies().get("session", ${EVIDENCE_PLACEHOLDER})`);
    expect(ownLiterals(plain!).size).toBe(0);
  });

  it("prints a name only as the plain name in quotes, and reads joined names again (GitLab #1959, 475-S1-2)", () => {
    const quote = (source: string): string => {
      const sf = parseFresh("a.ts", `${source};\n`);
      const expression = (sf.statements[0] as ts.ExpressionStatement).expression;
      const literals = new Set<ts.Node>();
      const visit = (node: ts.Node): void => {
        if (ts.isStringLiteral(node)) literals.add(node);
        ts.forEachChild(node, visit);
      };
      visit(expression);
      return redactedSourceText(expression, sf, 200, literals);
    };
    expect(quote(`k("orders", "dev")`)).toBe(`k("orders", "dev")`);
    expect(quote(`k("\\x73k_live_PLANTED0000aaaaBBBBccccDDDD")`)).toBe(`k(${EVIDENCE_PLACEHOLDER})`);
    expect(quote(`k("sk_live_PLANTED0000aaaaBBBBccccDDDD")`)).toBe(`k(${EVIDENCE_PLACEHOLDER})`);
    expect(quote(`k("sk_live_" + "PLANTED0000aaaaBBBBccccDDDD")`)).toBe(`k(${EVIDENCE_PLACEHOLDER} + ${EVIDENCE_PLACEHOLDER})`);
    expect(quote(`k("ghp_" + "PLANTED0000aaaaBBBBccccDDDDeeeeFFFF11")`)).toBe(`k(${EVIDENCE_PLACEHOLDER} + ${EVIDENCE_PLACEHOLDER})`);
    expect(quote(`k("orders" + "dev")`)).toBe(`k("orders" + "dev")`);
    // A plain name written with an escape prints as the placeholder too: only the written form prints.
    expect(quote(`k("sessi\\x6fn")`)).toBe(`k(${EVIDENCE_PLACEHOLDER})`);
    expect(quote(`k('session')`)).toBe(`k('session')`);
  });

  it("redactedSourceLine prints the tokens that start on one line, by the same rule (GitLab #1959)", () => {
    const sf = parseFresh("a.ts", `// @ts-ignore\nconst v: number = f(\`a\${k}${PLANTED}\`, "${PLANTED}"); // ${PLANTED}\nconst w = \`x\n${PLANTED}\`;\n`);
    expect(redactedSourceLine(sf, 1, 200)).toBe(`const v: number = f(${EVIDENCE_PLACEHOLDER}k${EVIDENCE_PLACEHOLDER}, ${EVIDENCE_PLACEHOLDER});`);
    expect(redactedSourceLine(sf, 0, 200)).toBe("");
    expect(redactedSourceLine(sf, 3, 200)).toBe(";");
    expect(redactedSourceLine(sf, 1, 12)).toBe("const v: num…");
    expect(redactedSourceLine(sf, 99, 200)).toBe("");
  });
});

describe("evidence quotes no target literal at places 1 to 7 (GitLab #2063)", () => {
  it("1. emitter-error: the emit call", () => {
    const text = `import { EventEmitter } from "node:events";\nexport const jobs = new EventEmitter();\nexport function startJob() {\n  jobs.emit("error", new Error("${PLANTED}"));\n}\n`;
    expectClean(detectEmitterUnhandledErrorFindings([{ path: "src/jobs.ts", text }]), "jobs.emit(");
  });

  it("2. raw-body-limit: the req.on(\"data\", …) call", () => {
    const text = `import express from "express";\nconst app = express();\napp.post("/ingest", (req, res) => {\n  const chunks: Buffer[] = [];\n  req.on("data", (c: Buffer) => chunks.push(c, Buffer.from("${PLANTED}")));\n  req.on("end", () => res.json({ n: chunks.length }));\n});\nexport default app;\n`;
    expectClean(detectRawBodyNoLimitFindings([{ path: "src/ingest.ts", text }]), "req.on(");
  });

  it("3. stale-quota-read: the allowance binding's initializer", () => {
    const text = `export async function run(tenantId: string, batches: string[]) {\n  const { data: budget } = await supabase.from("budgets").select("${PLANTED}").eq("tenant_id", tenantId).single();\n  for (const batch of batches) {\n    if ((budget?.remaining_cents ?? 0) < 100) break;\n    await runBatch(batch);\n  }\n}\n`;
    expectClean(detectStaleQuotaReadFindings([{ path: "src/lib/cron/batches.ts", text }]), "supabase.from(");
  });

  it("4. cache-tenant-scope: the cache key expression", () => {
    const text = `export async function getDashboard(tenantId: string, boardId: string) {\n  const cached = await cache.get(\`${PLANTED}:\${boardId}\`);\n  if (cached) return JSON.parse(cached);\n  const fresh = await loadDashboard(tenantId, boardId);\n  await cache.set(\`${PLANTED}:\${boardId}\`, JSON.stringify(fresh));\n  return fresh;\n}\n`;
    const rows = detectCacheTenantScopeFindings([{ path: "src/lib/dashboard.ts", text }]).filter((f) => f.id !== "CACHE-SCOPE-00");
    expectClean(rows, "boardId");
  });

  it("5. ssrf-wrapper: the wrapper's argument through its one-hop initializer", () => {
    const wrapper = { path: "lib/dl-fetch.ts", text: `export async function downloadRemote(target: string): Promise<string> {\n  const res = await fetch(target, { redirect: "follow" });\n  return await res.text();\n}\n` };
    const route = { path: "app/api/proxy/route.ts", text: `import { downloadRemote } from "../../../lib/dl-fetch";\nexport async function GET(req: Request) {\n  const url = new URL(req.url).searchParams.get("${PLANTED}") || "";\n  const body = await downloadRemote(url);\n  return new Response(body);\n}\n` };
    expectClean(detectSsrfWrapperFindings([wrapper, route]), "searchParams.get(");
  });

  it("6. idempotency: the key expression, a helper callee and literal key parts in the classification detail", () => {
    const send = (key: string) => `export const charge = (stripe: Stripe, bookingId: string) =>\n  stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: ${key} });\n`;
    const scan = (key: string) => detectIdempotencyFindings([{ path: "src/lib/jobs/reminders.ts", text: send(key) }]);
    expectClean(scan(`\`${PLANTED}:\${bookingId}:\${Date.now()}\``), "Date.now()");
    expectClean(scan(`"${PLANTED}"`), EVIDENCE_PLACEHOLDER);
    expectClean(scan(`makeKey("${PLANTED}", bookingId)`), "makeKey");
    expectClean(scan(`keys["${PLANTED}"](bookingId)`), "keys[");
  });

  it("7. mw-sole-authz: the deny the middleware returns", () => {
    const pkg = JSON.stringify({ dependencies: { next: "^16.2.10", "next-auth": "^4.24.11" } });
    const mw = `import { NextResponse } from "next/server";\nimport { getToken } from "next-auth/jwt";\nexport async function middleware(req) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL("/login?k=${PLANTED}", req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ["/((?!api|_next/static|favicon.ico).*)"] };\n`;
    const admin = `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);`;
    const page = `import { admin } from "../../lib/admin";\nexport default async function Page() {\n  const { data } = await admin.from("admin_metrics").select("metric");\n  return <pre>{JSON.stringify(data)}</pre>;\n}`;
    const files = Object.entries({ "middleware.ts": mw, "lib/admin.ts": admin, "package.json": pkg, "app/admin/page.tsx": page }).map(([path, text]) => ({ path, text }));
    const rows = detectMiddlewareSoleAuthzFindings(files).filter((f) => f.id.startsWith("AUTH-mw-sole-authz-"));
    expectClean(rows, "NextResponse.redirect(new URL(");
  });
});
