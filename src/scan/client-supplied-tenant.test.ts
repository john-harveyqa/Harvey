// #1194 — the tenant predicate is present, names the right column, and is fed from the request.
// The tests that matter here are the SILENCE ones: a rule for this class that cannot tell
// `session.user.tenantId` from `body.tenantId` would flag every tenant-scoped query in every
// multi-tenant codebase, so each negative below is a shipping condition, not a nicety.

import { describe, expect, it, vi } from "vitest";
import { detectClientSuppliedTenantFindings } from "./client-supplied-tenant.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const scan = (text: string, path = "src/api/route.ts") => detectClientSuppliedTenantFindings([{ path, text }]);

describe("client-supplied-tenant — fires when the tenant value comes from the request", () => {
  it("catches an awaited JSON body reaching a Prisma where clause", () => {
    const out = scan(`
      export async function GET(req: Request) {
        const body = (await req.json()) as { tenantId: string };
        return prisma.invoice.findMany({ where: { tenantId: body.tenantId } });
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.severity).toBe("High");
    expect(out[0]!.precisionTier).toBe("high");
    expect(out[0]!.evidence).toContain("req.json()");
    expect(out[0]!.taxonomy).toContain("populated from the request");
  });

  it("catches a query-string value, through a ?? default", () => {
    const out = scan(`
      export async function GET(searchParams: URLSearchParams) {
        const tenant = searchParams.get("org") ?? "";
        return prisma.ledgerEntry.findMany({ where: { tenantId: tenant } });
      }
    `);
    expect(out).toHaveLength(1);
    // GitLab #2006: the key is source text, so it prints as the placeholder.
    expect(out[0]!.evidence).toContain("searchParams.get([…])");
    expect(out[0]!.evidence).not.toContain('"org"');
  });

  it("catches req.body without any intermediate binding", () => {
    const out = scan(`
      export async function handler(req, res) {
        const rows = await prisma.doc.findMany({ where: { organizationId: req.body.orgId } });
        res.json(rows);
      }
    `);
    expect(out).toHaveLength(1);
  });

  it("catches a destructured body binding", () => {
    const out = scan(`
      export async function POST(request: Request) {
        const { workspaceId } = await request.json();
        return prisma.page.findMany({ where: { workspaceId } });
      }
    `);
    expect(out).toHaveLength(1);
  });

  it("catches the Drizzle builder idiom", () => {
    const out = scan(`
      export async function GET(req: Request) {
        const body = await req.json();
        return db.select().from(invoices).where(eq(invoices.tenantId, body.tenantId));
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("eq");
  });

  it("sees taint through a nested callback in the same handler", () => {
    const out = scan(`
      export async function GET(req: Request) {
        const body = await req.json();
        return Promise.all(ids.map((id) => prisma.item.findFirst({ where: { id, tenantId: body.tenantId } })));
      }
    `);
    expect(out).toHaveLength(1);
  });

  // The #989 lesson: a guard model has to be justified by an adversarial POSITIVE, not only by the
  // negatives it quiets. Membership in a list is existence, not ownership by THIS caller, so it
  // must NOT clear — a rule that accepted it would silently drop the real bug below.
  it("catches the Supabase .eq() builder idiom", () => {
    const out = scan(`
      export async function GET(req: Request) {
        const body = await req.json();
        return supabase.from("invoices").select("*").eq("tenant_id", body.tenant_id);
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain('.eq("tenant_id"');
  });

  it("catches the Supabase .match() builder idiom", () => {
    const out = scan(`
      export async function GET(req: Request) {
        const body = await req.json();
        return supabase.from("invoices").select("*").match({ tenant_id: body.tenant_id });
      }
    `);
    expect(out).toHaveLength(1);
  });

  it("still fires when the request value is merely checked for existence in a list", () => {
    const out = scan(`
      export async function GET(req: Request) {
        const body = await req.json();
        if (!allTenants.includes(body.tenantId)) throw new Error("unknown tenant");
        return prisma.invoice.findMany({ where: { tenantId: body.tenantId } });
      }
    `);
    expect(out).toHaveLength(1);
  });
});

describe("client-supplied-tenant — silent on the correct forms", () => {
  it("is silent when the tenant comes off the verified session", () => {
    expect(
      scan(`
        export async function GET() {
          const session = await auth();
          return prisma.invoice.findMany({ where: { tenantId: session.user.tenantId } });
        }
      `),
    ).toHaveLength(0);
  });

  // GitLab #1983, operator ruling of 2026-11-19 (GitLab #2002, Option A): the check has no clearing
  // step any more, so this correct comparison is REPORTED, an accepted false positive. It clears
  // again only when an identity-source issue for its login library is built (GitLab #2021 to #2028).
  it("reports a caller-supplied tenant compared against the session first: an accepted false positive (GitLab #1983)", () => {
    expect(
      scan(`
        export async function GET(req: Request) {
          const session = await auth();
          const body = await req.json();
          if (body.tenantId !== session.user.tenantId) throw new Error("rejected");
          return prisma.ledgerEntry.findMany({ where: { tenantId: body.tenantId } });
        }
      `),
    ).toHaveLength(1);
  });

  it("does not report a primary key taken from the request — that is the IDOR class other detectors own", () => {
    expect(
      scan(`
        export async function GET(req: Request) {
          const body = await req.json();
          return prisma.invoice.findUnique({ where: { id: body.id } });
        }
      `),
    ).toHaveLength(0);
  });

  it("is silent on the Supabase .eq() builder when the value comes off the session", () => {
    expect(
      scan(`
        export async function GET() {
          const session = await auth();
          return supabase.from("invoices").select("*").eq("tenant_id", session.user.tenantId);
        }
      `),
    ).toHaveLength(0);
  });

  it("does not treat an .eq() call unrelated to a .from(...) chain as a sink", () => {
    expect(
      scan(`
        export async function GET(req: Request) {
          const body = await req.json();
          return someMap.eq("tenant_id", body.tenant_id);
        }
      `),
    ).toHaveLength(0);
  });

  it("does not treat a request read in an unrelated function as taint", () => {
    expect(
      scan(`
        export async function logIt(req: Request) {
          const body = await req.json();
          console.log(body);
        }
        export async function listInvoices(tenantId: string) {
          return prisma.invoice.findMany({ where: { tenantId } });
        }
      `),
    ).toHaveLength(0);
  });

  it("is silent on non-shipping paths", () => {
    const text = `
      export async function GET(req: Request) {
        const body = await req.json();
        return prisma.invoice.findMany({ where: { tenantId: body.tenantId } });
      }
    `;
    expect(scan(text, "src/api/__tests__/route.ts")).toHaveLength(0);
    expect(scan(text, "src/api/route.test.ts")).toHaveLength(0);
  });
});

// GitLab #1714 admitted `project` to the shared tenant vocabulary for the absence passes. This pass
// keeps it out until it can clear a post-fetch ownership check (3 of 3 Langfuse rows were false).
describe("client-supplied-tenant — project-keyed predicates stay out of this pass (#1714)", () => {
  const route = (column: string) => `
    export async function handler(req, res) {
      const id = req.query.id;
      const row = await prisma.blobStorageIntegration.findUnique({ where: { ${column}: id } });
      if (!row || row.project.orgId !== scope.orgId) throw new NotFound();
    }
  `;
  it("does not report projectId / project_id from the request", () => {
    expect(scan(route("projectId"))).toHaveLength(0);
    expect(scan(route("project_id"))).toHaveLength(0);
  });
  it("still reports the same shape on a tenant column it does own", () => {
    expect(scan(route("organizationId"))).toHaveLength(1);
  });
});

// GitLab #1983: the session-word clearing is gone. A word in a comment, or an equality anywhere in
// the handler, used to clear a request-fed tenant read.
describe("client-supplied-tenant — no comparison clears a row (GitLab #1983)", () => {
  const repro = (comparison: string) => `
    export default async function h(req, res) {
      const orgId = req.body.orgId;
      if (${comparison}) return res.status(403).end();
      return res.json(await prisma.doc.findMany({ where: { orgId } }));
    }
  `;
  it("reports the issue's reproduction with and without the comment", () => {
    expect(scan(repro("orgId !== req.body /* session */ .other"), "src/pages/api/x.ts")).toHaveLength(1);
    expect(scan(repro("orgId !== req.body.other"), "src/pages/api/x.ts")).toHaveLength(1);
  });

  it("reports the 2026-11-19 comment's shape: an equality after the query that rejects nothing", () => {
    const out = scan(`
      export default async function h(req, res) {
        const session = await getServerSession(req, res, authOptions);
        const orgId = req.body.orgId;
        const rows = await prisma.doc.findMany({ where: { orgId } });
        if (orgId === session.user.orgId) console.log("same org");
        return res.json(rows);
      }
    `, "src/pages/api/x.ts");
    expect(out.map((f) => f.location)).toEqual(["src/pages/api/x.ts:5"]);
  });

  it("reports a correct NextAuth guard before the query: an accepted false positive (operator ruling 2026-11-19, GitLab #2002 Option A)", () => {
    expect(scan(repro("orgId !== session.user.orgId"), "src/pages/api/x.ts")).toHaveLength(1);
  });
});

// GitLab #2006 / 257-S1-1: the request-source label is built from syntax and printed in the client
// report, so it may carry identifiers and the placeholder only, never source text.
describe("client-supplied-tenant — evidence prints no literal from the target's source (GitLab #2006)", () => {
  const leaks = (out: { title: string; evidence: string }[], literal: string) => out.some((f) => f.title.includes(literal) || f.evidence.includes(literal));

  it("prints a string element key as the placeholder (the issue's reproduction)", () => {
    const out = scan(`
      export default async function h(req, res) {
        return res.json(await prisma.doc.findMany({ where: { orgId: req.headers["x-sk_live_FAKE0000"] } }));
      }
    `, "src/pages/api/x.ts");
    expect(out).toHaveLength(1);
    expect(leaks(out, "sk_live_FAKE0000")).toBe(false);
    expect(out[0]!.evidence).toContain("`req.headers.[…]`");
  });

  it("prints a .get() key and a comment inside the chain as nothing but the placeholder", () => {
    const get = scan(`
      export async function POST(request: Request) {
        const { searchParams } = new URL(request.url);
        return Response.json(await prisma.doc.findMany({ where: { orgId: searchParams.get("sk_live_FAKE1111") } }));
      }
    `);
    const comment = scan(`
      export default async function h(req, res) {
        return res.json(await prisma.doc.findMany({ where: { orgId: req.body /* sk_live_FAKE2222 */ .orgId } }));
      }
    `, "src/pages/api/x.ts");
    expect([get.length, comment.length]).toEqual([1, 1]);
    expect(leaks(get, "sk_live_FAKE1111")).toBe(false);
    expect(get[0]!.evidence).toContain("`searchParams.get([…])`");
    expect(leaks(comment, "sk_live_FAKE2222")).toBe(false);
    expect(comment[0]!.evidence).toContain("`req.body.orgId`");
  });

  it("still reads a string element key as the member it names when deciding", () => {
    const out = scan(`
      export default async function h(req, res) {
        return res.json(await prisma.doc.findMany({ where: { orgId: req["body"].orgId } }));
      }
    `, "src/pages/api/x.ts");
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("`req.[…].orgId`");
  });
});
