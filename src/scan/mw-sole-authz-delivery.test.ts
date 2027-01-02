import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderReport } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import type { ReportMeta } from "../findings.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { MECHANICAL_DETECTORS } from "./mechanical-detector-registry.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #2283 (366-R1-1, 366-R1-2), followed from the registry's mw-sole-authz pass to the rendered
// client report: a route whose only session read is Supabase auth.getSession() is reported with that
// call named, why it is no check and what to call instead; a route with no check keeps its text; and
// the scope row says which getSession calls are traced and that a listed one is no check either.
const META: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-11-28", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};
const GATE = `import { NextResponse } from "next/server";\nimport { getToken } from "next-auth/jwt";\nexport async function middleware(req) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL("/login", req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ["/((?!_next/static|favicon.ico).*)"] };\n`;
const page = (imports: string, body: string) => `import { admin } from "../../../lib/admin";\n${imports}\nimport { notFound } from "next/navigation";\nexport default async function Page() {\n  ${body}\n  const { data } = await admin.from("audit").select("id");\n  return <pre>{JSON.stringify(data)}</pre>;\n}\n`;
const SSR = `import { createServerClient } from "@supabase/ssr";`;
const FILES: Record<string, string> = {
  "package.json": JSON.stringify({ dependencies: { next: "^16.2.10", "next-auth": "^4.24.11", "@supabase/ssr": "^0.5.2", "@supabase/supabase-js": "^2.45.0" } }),
  "middleware.ts": GATE,
  "lib/admin.ts": `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n`,
  // getSession through a destructured alias: main cleared it by name.
  "app/admin/session/page.tsx": page(SSR, `const supabase = createServerClient("u", "k", { cookies: {} });\n  const { auth } = supabase;\n  const { data: { session } } = await auth.getSession();\n  if (!session) notFound();`),
  "app/admin/open/page.tsx": page("", ""),
};
const CALL = "`auth.getSession()` at app/admin/session/page.tsx:7";
// The delivered texts, verbatim (src/scan/mw-sole-authz.ts: the finding's evidence and fix, and
// UNVERIFIED_SESSION_APIS_TEXT in M1-MWSOLE-SCOPE-00).
const EVIDENCE = `and the code a request runs here reads the session with Supabase ${CALL}: auth.getSession() returns the session stored in the request's cookie without verifying it with Supabase Auth, so a forged or stale cookie passes it, and this pass does not count it as a check (GitLab #2283). It makes no other session/auth check whose outcome it uses, no throwing verifier call and no shared-secret comparison against request input, in its own body or in any helper this pass resolved`;
const FIX = `Verify the caller in the route (or in a data-access function every caller goes through) before the service-role query runs: replace Supabase ${CALL} with auth.getUser() or auth.getClaims(), which verify the session with Supabase Auth, and check the role on the verified user. Keep the middleware as the first layer, not the only one.`;
const NO_CHECK = "and the code a request runs here makes no session/auth check whose outcome it uses, no throwing verifier call and no shared-secret comparison against request input, in its own body or in any helper this pass resolved";
const SCOPE = "A getSession call this pass does not trace that way (on a client built in a module it does not read, through a let alias, or from a factory that can return another object, for example) clears a route only by its name and is listed in this row like any other such call; a Supabase auth.getSession listed there is not a check either, so confirm by hand that each such route verifies its caller with auth.getUser or auth.getClaims.";
// The rendered HTML escapes text (report-template/sections.mjs `esc`): compare against the same escaping.
const html = (s: string) => s.replace(/[&<>]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[m]!);

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("a Supabase getSession-only route reaches the client report with its reason (GitLab #2283)", () => {
  it("names the call, why it is no check and what to call instead, in the finding and the rendered HTML", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-mw-getsession-delivery-"));
    dirs.push(dir);
    for (const [rel, text] of Object.entries(FILES)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
    const detector = MECHANICAL_DETECTORS.find((d) => d.id === "mw-sole-authz")!;
    const context = new MechanicalScanContext(dir);
    let findings;
    try {
      findings = detector.invoke(context, detector.applicableFiles.select(context));
    } finally {
      context.dispose();
    }
    const session = findings.find((f) => f.id === "AUTH-mw-sole-authz-app-admin-session-page-tsx");
    const open = findings.find((f) => f.id === "AUTH-mw-sole-authz-app-admin-open-page-tsx");
    expect(session?.evidence).toContain(EVIDENCE);
    expect(session?.fix).toBe(FIX);
    expect(open?.evidence).toContain(NO_CHECK);
    expect(open?.evidence).not.toContain("getSession");
    expect(findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence).toContain(SCOPE);

    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
    const htmlPath = join(dir, "report.html");
    await renderReport(document, { htmlPath });
    const rendered = readFileSync(htmlPath, "utf8");
    for (const text of [EVIDENCE, FIX, NO_CHECK, SCOPE]) expect(rendered).toContain(html(text));
    expect(rendered).not.toContain(dir);
  });

  // GitLab #2355: the same ruling in leftover-auth and the Server Action checks, to the same report.
  it("carries the call and the reason from leftover-auth and the Server Action checks to the rendered HTML", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-getsession-delivery-"));
    dirs.push(dir);
    const session = `const supabase = createServerClient("u", "k", { cookies: {} });\n  const { data: { session } } = await supabase.auth.getSession();\n  if (!session) throw new Error("no");`;
    const tree: Record<string, string> = {
      "app/api/admin/route.ts": `${SSR}\nexport async function GET() {\n  ${session}\n  return Response.json({ ok: true });\n}\n`,
      "app/actions.ts": `"use server";\n${SSR}\nexport async function deleteRow(id: string) {\n  ${session}\n  await supabase.from("rows").delete().eq("id", id);\n}\n`,
    };
    for (const [rel, text] of Object.entries(tree)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
    const detector = MECHANICAL_DETECTORS.find((d) => d.id === "leftover-auth")!;
    const context = new MechanicalScanContext(dir);
    let findings;
    try {
      findings = [...detector.invoke(context, detector.applicableFiles.select(context)), ...detectAppRouterFindings([...context.sourceFiles])];
    } finally {
      context.dispose();
    }
    const htmlPath = join(dir, "report.html");
    await renderReport(assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META), { htmlPath });
    const rendered = readFileSync(htmlPath, "utf8");
    for (const at of ["app/api/admin/route.ts:4", "app/actions.ts:5"]) {
      expect(rendered).toContain(html(`It reads the session with Supabase \`supabase.auth.getSession()\` at ${at}, which this pass does not count as a check: on the server auth.getSession() returns the session stored in the request's cookie without verifying it with Supabase Auth, so a forged or stale cookie passes. auth.getUser() and auth.getClaims() verify it (GitLab #2283, GitLab #2355).`));
    }
  });
});
