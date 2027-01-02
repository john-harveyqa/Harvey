// #1198 — a Supabase storage path built from the caller-supplied filename alone, with no tenant
// prefix. The negative is the shipping condition: a path prefixed with a session-derived tenant id
// must stay silent, and it must not be confused with AUTH-upload-no-limit's unrelated defect.

import { describe, expect, it, vi } from "vitest";
import { detectStorageTenantScopeFindings } from "./storage-tenant-scope.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const scan = (text: string, path = "src/lib/attachments.ts") => detectStorageTenantScopeFindings([{ path, text }]);

describe("storage-tenant-scope — fires on an unprefixed object path", () => {
  it("catches an upload keyed on the caller-supplied filename alone", () => {
    const out = scan(`
      export async function uploadAttachment(file: File, filename: string) {
        return supabase.storage.from("attachments").upload(filename, file);
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toContain("Storage object path without a tenant prefix");
    expect(out[0]!.precisionTier).toBe("review");
  });

  it("catches a download keyed on the caller-supplied filename alone", () => {
    const out = scan(`
      export async function downloadAttachment(filename: string) {
        return supabase.storage.from("attachments").download(filename);
      }
    `);
    expect(out).toHaveLength(1);
  });
});

describe("storage-tenant-scope — silent on the correct forms", () => {
  it("is silent when the path is prefixed with a session-derived tenant id", () => {
    expect(
      scan(`
        export async function uploadAttachment(file: File, filename: string) {
          const session = await auth();
          const path = \`\${session.user.tenantId}/\${filename}\`;
          return supabase.storage.from("attachments").upload(path, file);
        }
      `),
    ).toHaveLength(0);
  });

  it("is silent on a fixed string-literal path (not caller-supplied)", () => {
    expect(
      scan(`
        export async function uploadLogo(file: File) {
          return supabase.storage.from("public").upload("logo.png", file);
        }
      `),
    ).toHaveLength(0);
  });

  it("is silent on a .from(...) chain that isn't storage", () => {
    expect(
      scan(`
        export async function insertRow(filename: string) {
          return supabase.from("attachments").upload(filename);
        }
      `),
    ).toHaveLength(0);
  });

  it("is silent when the tenant prefix is a parameter named for the tenant", () => {
    expect(
      scan(`
        export async function archive(tenantId: string, key: string) {
          return supabase.storage.from("private").download(\`\${tenantId}/exports/\${key}\`);
        }
      `),
    ).toHaveLength(0);
  });

  it("is silent on non-shipping paths", () => {
    const text = `
      export async function uploadAttachment(file: File, filename: string) {
        return supabase.storage.from("attachments").upload(filename, file);
      }
    `;
    expect(scan(text, "src/lib/__tests__/attachments.ts")).toHaveLength(0);
  });
});

// GitLab #2009: the path used to be judged by a regex over its printed source, so a comment or a
// request key spelled like a tenant cleared the finding, and the evidence quoted the source.
describe("storage-tenant-scope — spelling never clears a request-chosen path (GitLab #2009)", () => {
  const route = (pathExpr: string, extra = "") => `
    export async function GET(req: Request) {
      const q = new URL(req.url).searchParams;
      const p = q.get("p");
      ${extra}
      return supabase.storage.from("docs").download(${pathExpr});
    }
  `;
  const scanRoute = (pathExpr: string, extra = "") => scan(route(pathExpr, extra), "app/api/files/route.ts");

  it("reports the request value with a comment inside the path expression", () => {
    expect(scanRoute(`p + /* auth */ ""`)).toHaveLength(1);
  });

  it("reports the request value with a comment beside the path expression", () => {
    expect(scanRoute(`/* session.user.tenantId */ p // org`)).toHaveLength(1);
  });

  it("keeps a session-scoped path clear when a comment sits inside it", () => {
    expect(scanRoute("path", "const session = await auth(); const path = `${session.user.tenantId /* x */}/${p}`;")).toHaveLength(0);
  });

  it("reports a path whose parts are both chosen by the request, one under the key org", () => {
    expect(scanRoute(`q.get("org") + "/" + q.get("p")`)).toHaveLength(1);
  });

  it("reports a request value held in a local named for the org", () => {
    expect(scanRoute("`${org}/${p}`", `const org = q.get("org");`)).toHaveLength(1);
  });

  it("reports a request body field named for the tenant", () => {
    const text = `
      export default async function handler(req, res) {
        await supabase.storage.from("docs").upload(\`\${req.body.tenantId}/\${req.body.name}\`, req.body.file);
      }
    `;
    expect(scan(text, "pages/api/upload.ts")).toHaveLength(1);
  });

  it("reports a tenant destructured from the parsed request body", () => {
    expect(scanRoute("`${tenantId}/${p}`", "const { tenantId } = await req.json();")).toHaveLength(1);
  });

  it("keeps a session-derived prefix clear in the same route", () => {
    expect(scanRoute("`${session.user.orgId}/${p}`", "const session = await getServerSession(authOptions);")).toHaveLength(0);
  });

  it("prints no string literal from the target in the evidence", () => {
    const out = scanRoute(`p + "?token=sk_live_PLANTEDSECRET123"`);
    expect(out).toHaveLength(1);
    expect(JSON.stringify(out[0])).not.toContain("sk_live_PLANTEDSECRET123");
    expect(out[0]!.evidence).toContain("download([…], …)");
  });

  it("prints an identifier path by its name", () => {
    expect(scanRoute("p")[0]!.evidence).toContain("download(p, …)");
  });
});
