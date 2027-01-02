import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { detectJobTenantScopeFindings } from "./job-tenant-scope.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredMechanicalDetectors } from "./mechanical-detector-registry.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// #681 — a service-role query in a background-job path with NO tenant predicate. Each negative
// differs from the positive by exactly one gate (a tenant .eq, the allow annotation, the job
// path), so a single-gate regression fails a specific test rather than only the whole count.

const positive = `import { admin } from "../../lib/supabaseAdmin";
export const importInbound = inngest.createFunction({ id: "import-inbound" }, { event: "gmail/received" }, async ({ event }) => {
  const { data } = await admin.from("gmail_inbound_messages").select("*");
  return data;
});
`;

const run = (text: string, path = "src/inngest/import-inbound.ts") => detectJobTenantScopeFindings([{ path, text }]);
const TAX = "Service-role query in a background-job path with no tenant predicate";

describe("job-tenant-scope (#681 — unscoped service-role query in a background-job path)", () => {
  it("flags the unfiltered service-role read at review/High, naming the table", () => {
    const findings = run(positive);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "High", precisionTier: "review", taxonomy: TAX });
    expect(findings[0]?.evidence).toContain("job-tenant-scope");
    expect(findings[0]?.evidence).toContain("gmail_inbound_messages");
  });

  it("stays silent when the query carries a tenant .eq predicate", () => {
    const scoped = positive.replace(`.select("*")`, `.select("*").eq("tenant_id", event.data.tenantId)`);
    expect(run(scoped)).toHaveLength(0);
  });

  it("stays silent when a tenant filter is expressed via .match", () => {
    const matched = positive.replace(`.select("*")`, `.select("*").match({ tenant_id: event.data.tenantId })`);
    expect(run(matched)).toHaveLength(0);
  });

  it("stays silent when the site carries the d091-allow annotation", () => {
    const annotated = positive.replace(
      "  const { data }",
      "  // d091-allow:service-role-tenant — scoped by the job wrapper\n  const { data }",
    );
    expect(run(annotated)).toHaveLength(0);
  });

  it("stays silent on the plain (non-service) client — RLS still gates the read", () => {
    expect(run(positive.replaceAll("admin", "supabase"))).toHaveLength(0);
  });

  it("stays silent for the same unfiltered read OUTSIDE a background-job path", () => {
    expect(run(positive, "src/app/dashboard/page.tsx")).toHaveLength(0);
  });

  it("flags an unscoped service-role update in a cron path", () => {
    const cron = `import { admin } from "../../../lib/supabaseAdmin";
export async function GET() {
  await admin.from("subscriptions").update({ status: "expired" });
}
`;
    const findings = detectJobTenantScopeFindings([{ path: "app/api/cron/expire/route.ts", text: cron }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("update");
  });

  it("does not flag an insert (the payload names the tenant, it doesn't select whose rows)", () => {
    const insert = positive.replace(`.select("*")`, `.insert({ subject: event.data.subject })`);
    expect(run(insert)).toHaveLength(0);
  });

  it("flags an unscoped service-role delete", () => {
    const del = positive.replace(`.select("*")`, `.delete()`);
    const findings = run(del);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain(".delete()");
  });

  it("still flags the read when the .eq column is not a tenant/owner column — an arbitrary filter is not a scoping predicate", () => {
    const statusFiltered = positive.replace(`.select("*")`, `.select("*").eq("status", "pending")`);
    expect(run(statusFiltered)).toHaveLength(1);
  });

  it("dedupes two unscoped sites on the SAME table in one file down to a single finding", () => {
    const twoSitesSameTable = `import { admin } from "../../lib/supabaseAdmin";
export const importInbound = inngest.createFunction({ id: "import-inbound" }, { event: "gmail/received" }, async ({ event }) => {
  const { data } = await admin.from("gmail_inbound_messages").select("*");
  await admin.from("gmail_inbound_messages").delete();
  return data;
});
`;
    expect(run(twoSitesSameTable)).toHaveLength(1);
  });

  // #1081: the dedup key (one finding per file+table) is correct — this only checks the collapsed
  // count and every dropped call site's location survive into the finding, instead of only the
  // first site's location the way the finding used to read.
  it("discloses the collapsed occurrence count and every call site's location for a repeated unscoped table", () => {
    const twoSitesSameTable = `import { admin } from "../../lib/supabaseAdmin";
export const importInbound = inngest.createFunction({ id: "import-inbound" }, { event: "gmail/received" }, async ({ event }) => {
  const { data } = await admin.from("gmail_inbound_messages").select("*");
  await admin.from("gmail_inbound_messages").delete();
  return data;
});
`;
    const findings = run(twoSitesSameTable);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("2 call site(s)");
    expect(findings[0]?.evidence).toContain("src/inngest/import-inbound.ts:3");
    expect(findings[0]?.evidence).toContain("src/inngest/import-inbound.ts:4");
    expect(findings[0]?.impact).toContain("Every one of the 2 call sites");
  });

  it("flags each unscoped site separately when they hit DIFFERENT tables", () => {
    const twoTables = `import { admin } from "../../lib/supabaseAdmin";
export const importInbound = inngest.createFunction({ id: "import-inbound" }, { event: "gmail/received" }, async ({ event }) => {
  const { data: a } = await admin.from("gmail_inbound_messages").select("*");
  const { data: b } = await admin.from("sms_inbound_messages").select("*");
  return [a, b];
});
`;
    const findings = run(twoTables);
    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.evidence).join(" ")).toContain("gmail_inbound_messages");
    expect(findings.map((f) => f.evidence).join(" ")).toContain("sms_inbound_messages");
  });

  it("does not double-count a chain that continues past the scoped verb with a further method call", () => {
    const chained = positive.replace(`.select("*")`, `.select("*").order("created_at")`);
    expect(run(chained)).toHaveLength(1);
  });

  it.each(["src/jobs/reconcile.ts", "src/queues/worker.ts", "src/workers/sync.ts"])(
    "flags the same unscoped read under the %s background-job path",
    (path) => {
      expect(run(positive, path)).toHaveLength(1);
    },
  );

  it("stays silent when the d091-allow annotation is a TRAILING comment on the statement", () => {
    const trailingAnnotated = positive.replace(
      `const { data } = await admin.from("gmail_inbound_messages").select("*");`,
      `const { data } = await admin.from("gmail_inbound_messages").select("*"); // ${"d091-allow:service-role-tenant"} — scoped by the job wrapper`,
    );
    expect(run(trailingAnnotated)).toHaveLength(0);
  });

  // #1269 — `tests/jobs/…` and `examples/inngest/…` both match JOB_PATH, and measured 2026-07-31
  // the detector fired on the planted shape at each of them exactly as at `src/inngest/`.
  it.each(["tests/jobs/import.test.ts", "e2e/jobs/import.ts", "examples/inngest/import.ts", "docs/samples/workers/sync.ts"])(
    "stays silent for the same shape in the non-shipping path %s",
    (path) => {
      expect(run(positive, path)).toHaveLength(0);
    },
  );
});

// #1281 — the detector reads only conventional job locations, so a target whose jobs live under
// `src/tasks/` got no finding AND no row. The row's candidate set is derived from a background-job
// runtime IMPORT, not from a directory name, so "we didn't look here" is evidence, not a hunch.
describe("job-tenant-scope M1-JOBPATH-00 (#1281 — job code outside the path convention)", () => {
  const unconventional = `import { Inngest } from "inngest";
import { admin } from "../lib/supabaseAdmin";
const inngest = new Inngest({ id: "app" });
export const importInbound = inngest.createFunction({ id: "import-inbound" }, { event: "gmail/received" }, async () => {
  const { data } = await admin.from("gmail_inbound_messages").select("*");
  return data;
});
`;

  it("emits a counted not-assessed row naming the unmatched directory", () => {
    const findings = detectJobTenantScopeFindings([{ path: "src/tasks/import-inbound.ts", text: unconventional }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ id: "M1-JOBPATH-00", severity: "Info", confidence: "N/A", category: "Coverage" });
    expect(findings[0]?.title).toContain("1 file(s) in 1 directory");
    expect(findings[0]?.evidence).toContain("src/tasks/ (1 file: import-inbound.ts)");
    expect(findings[0]?.evidence).toContain("Matched and assessed: none");
  });

  it("names the matched directories alongside the unmatched ones", () => {
    const findings = detectJobTenantScopeFindings([
      { path: "src/tasks/import-inbound.ts", text: unconventional },
      { path: "src/jobs/reconcile.ts", text: positive },
    ]);
    const row = findings.find((f) => f.id === "M1-JOBPATH-00");
    expect(row?.evidence).toContain("Matched and assessed: src/jobs/ (1 file)");
    expect(row?.evidence).toContain("NOT assessed");
    expect(row?.evidence).toContain("src/tasks/ (1 file: import-inbound.ts)");
  });

  it("emits NO row when every job-runtime file is already inside a conventional job path", () => {
    const findings = detectJobTenantScopeFindings([{ path: "src/inngest/import-inbound.ts", text: unconventional }]);
    expect(findings.filter((f) => f.id === "M1-JOBPATH-00")).toHaveLength(0);
    expect(findings).toHaveLength(1); // the real JOB-TENANT-SCOPE finding, not the row
  });

  it("emits NO row for an app file that merely happens to sit outside a job path", () => {
    const plain = `import { admin } from "../lib/supabaseAdmin";\nexport const load = async () => admin.from("invoices").select("*");\n`;
    expect(detectJobTenantScopeFindings([{ path: "src/tasks/report.ts", text: plain }])).toHaveLength(0);
  });

  it("does not count a non-shipping copy of job code as an unassessed directory", () => {
    expect(detectJobTenantScopeFindings([{ path: "tests/tasks/import.test.ts", text: unconventional }])).toHaveLength(0);
  });

  it("names every file up to the cap and states how many names it left out", () => {
    const names = ["g", "b", "a", "f", "c", "e", "d"];
    const findings = detectJobTenantScopeFindings(names.map((name) => ({ path: `src/tasks/${name}.ts`, text: unconventional })));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toContain("7 file(s) in 1 directory");
    expect(findings[0]?.evidence).toContain("src/tasks/ (7 files: a.ts, b.ts, c.ts, d.ts, e.ts, +2 more)");
  });

  // GitLab #3704. The registry handed the detector only the files its selector admitted, so the
  // row above was computed from a list that held no outside file, and no audit carried it. These
  // rows run the shipping registry over a tree on disk, where the rows above call the detector.
  describe("through the detector registry (GitLab #3704)", () => {
    const reportMeta: ReportMeta = {
      client: "job-path control", subtitle: "delivery control", date: "2026-12-26", commit: "test", auditor: "Harvey", confidential: true,
      overallHealth: 100, tenantIsolation: "not relevant", authModel: "not relevant", headline: "delivery control", scope: "fixture",
      methodology: "mechanical registry", outOfScope: "none",
    };
    const plain = "export const value = 1;\n";

    function audit<T>(files: Record<string, string>, read: (run: ReturnType<typeof runRegisteredMechanicalDetectors>) => T): T {
      const dir = mkdtempSync(join(tmpdir(), "harvey-job-path-"));
      let context: MechanicalScanContext | undefined;
      try {
        for (const [path, text] of Object.entries(files)) {
          mkdirSync(dirname(join(dir, path)), { recursive: true });
          writeFileSync(join(dir, path), text);
        }
        context = new MechanicalScanContext(dir);
        return read(runRegisteredMechanicalDetectors(context));
      } finally {
        context?.dispose();
        rmSync(dir, { recursive: true, force: true });
      }
    }
    const jobRows = (run: ReturnType<typeof runRegisteredMechanicalDetectors>) =>
      run.findings.filter((f) => f.id === "M1-JOBPATH-00" || f.id === "M1-PATHSCOPE-JOB-00" || f.taxonomy === TAX).map((f) => f.id);
    const examined = (run: ReturnType<typeof runRegisteredMechanicalDetectors>) => run.records.find((record) => record.detector === "job-tenant-scope")?.unitsExamined;

    it("names the job file outside the convention when another job file sits inside it, and the client reads it", () => {
      audit({ "src/jobs/reconcile.ts": positive, "src/tasks/import-inbound.ts": unconventional, "src/lib/plain.ts": plain }, (run) => {
        expect(jobRows(run)).toEqual(["AUTH-job-tenant-scope-gmail_inbound_messages-src-jobs-reconcile-ts", "M1-JOBPATH-00"]);
        const row = run.findings.find((f) => f.id === "M1-JOBPATH-00")!;
        expect(row.title).toContain("1 file(s) in 1 directory");
        expect(row.evidence).toContain("Matched and assessed: src/jobs/ (1 file)");
        expect(row.evidence).toContain("src/tasks/ (1 file: import-inbound.ts)");
        // The outside file is disclosed, not examined: the examined units stay the admitted files.
        expect(examined(run)).toBe(1);
        const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: false, dynamic: false, llm: false }, run.findings, reportMeta, undefined, {});
        expect(document.findings.filter((f) => f.id === "M1-JOBPATH-00")).toHaveLength(1);
        const html = buildHtml(document);
        expect(html).toContain(esc("src/tasks/ (1 file: import-inbound.ts)"));
        expect(html).toContain(esc(row.evidence));
      });
    });

    it("counts several outside files across directories in one run, beside several inside", () => {
      const files = {
        "src/jobs/reconcile.ts": positive, "src/inngest/sync.ts": unconventional,
        "src/tasks/import-inbound.ts": unconventional, "src/tasks/export.ts": unconventional, "lib/mailer.ts": unconventional,
      };
      for (const entries of [Object.entries(files), Object.entries(files).reverse()]) {
        audit(Object.fromEntries(entries), (run) => {
          const row = run.findings.find((f) => f.id === "M1-JOBPATH-00");
          expect(row?.title).toContain("3 file(s) in 2 directories");
          expect(row?.evidence).toContain("these directories import a background-job runtime but do not match that convention: src/tasks/ (2 files: export.ts, import-inbound.ts); lib/ (1 file: mailer.ts).");
          expect(run.findings.filter((f) => f.taxonomy === TAX).map((f) => f.location.split(":")[0]).sort()).toEqual(["src/inngest/sync.ts", "src/jobs/reconcile.ts"]);
          expect(examined(run)).toBe(2);
        });
      }
    });

    it("writes both rows when no file sits inside the convention and a job file sits outside it", () => {
      audit({ "src/tasks/import-inbound.ts": unconventional }, (run) => {
        expect(jobRows(run).sort()).toEqual(["M1-JOBPATH-00", "M1-PATHSCOPE-JOB-00"]);
        expect(run.findings.find((f) => f.id === "M1-JOBPATH-00")?.evidence).toContain("Matched and assessed: none");
        expect(examined(run)).toBe(0);
      });
    });

    // GitLab #3755. MEASURED 2026-12-26 on main at b2728b186: every shape of the first list was a candidate, and so
    // were the words of an import inside a comment or a string.
    const TYPE_ONLY: Record<string, string> = {
      "import type": 'import type { Job } from "bull";\nexport const a: Job | undefined = undefined;\n',
      "every name marked type": 'import { type Job, type JobOptions } from "bull";\nexport const a: Job | JobOptions | undefined = undefined;\n',
      "a default type import": 'import type Bull from "bull";\nexport type Q = Bull.Queue;\n',
      "export type from": 'export type { Job } from "bull";\n',
      "every exported name marked type": 'export { type Job, type JobOptions } from "bull";\n',
      "import type = require": 'import type Bull = require("bull");\nexport type Q = Bull.Queue;\n',
      "the words in a comment": '// moved away from "bull"\nexport const a = 1;\n',
      "the words in a string": 'export const hint = `import { Queue } from "bullmq"`;\n',
    };
    const KEPT: Record<string, string> = {
      "one value beside a type": 'import { type Job, Queue } from "bullmq";\nexport const q = new Queue("x");\nexport type J = Job;\n',
      "a default beside types": 'import Bull, { type Job } from "bull";\nexport const q = new Bull("x");\nexport type J = Job;\n',
      "a default import": 'import cron from "node-cron";\ncron.schedule("* * * * *", () => {});\n',
      "a namespace import": 'import * as Bull from "bull";\nexport type S = Bull.JobStatus;\n',
      "a value re-export": 'export { Queue } from "bullmq";\n',
      "a star re-export": 'export * from "bullmq";\n',
      "require": 'const { Queue } = require("bullmq");\nexport const q = new Queue("x");\n',
      "import = require": 'import Bull = require("bull");\nexport const q = new Bull("x");\n',
      // Counted on purpose, and the row says so: a Nest class takes its queue as the type of a constructor parameter.
      "a plain import used only as a type": 'import { JobStatus } from "bull";\nexport interface Row { status: JobStatus }\n',
      "a type import beside a value import of the same runtime": 'import type { Job } from "bullmq";\nimport { Worker } from "bullmq";\nexport const w = new Worker("x", async (job: Job) => job.id);\n',
      "a type import of one runtime beside a value import of another": 'import type { Job } from "bull";\nimport { Inngest } from "inngest";\nexport const i = new Inngest({ id: "a" });\nexport type J = Job;\n',
    };

    it.each(Object.entries(TYPE_ONLY))("leaves out a file whose only import from a job runtime is %s (GitLab #3755)", (_name, text) => {
      audit({ "src/lib/types.ts": text, "src/tasks/import-inbound.ts": unconventional }, (run) => {
        const row = run.findings.find((f) => f.id === "M1-JOBPATH-00")!;
        expect(row.title).toContain("1 file(s) in 1 directory");
        expect(row.evidence).toContain("do not match that convention: src/tasks/ (1 file: import-inbound.ts).");
        expect(row.evidence).not.toContain("src/lib/");
      });
      // Alone in the tree, it leaves no outside-file row at all.
      audit({ "src/lib/types.ts": text }, (run) => expect(run.findings.filter((f) => f.id === "M1-JOBPATH-00")).toEqual([]));
    });

    it.each(Object.entries(KEPT))("keeps a file with %s (GitLab #3755)", (_name, text) => {
      audit({ "src/lib/queue.ts": text }, (run) => {
        const row = run.findings.find((f) => f.id === "M1-JOBPATH-00");
        expect(row?.title).toContain("1 file(s) in 1 directory");
        expect(row?.evidence).toContain("src/lib/ (1 file: queue.ts)");
      });
    });

    it("counts each file once in one run, type-only files beside kept ones in either order, and the client reads the rule (GitLab #3755)", () => {
      const files = { ...Object.fromEntries(Object.values(TYPE_ONLY).map((text, i) => [`src/types/t${i}.ts`, text])), ...Object.fromEntries(Object.values(KEPT).map((text, i) => [`src/queues-v2/k${i}.ts`, text])) };
      for (const entries of [Object.entries(files), Object.entries(files).reverse()]) {
        audit(Object.fromEntries(entries), (run) => {
          const row = run.findings.find((f) => f.id === "M1-JOBPATH-00")!;
          expect(row.title).toContain(`${Object.keys(KEPT).length} file(s) in 1 directory`);
          expect(row.evidence).not.toContain("src/types/");
          expect(row.evidence).toContain("an import written `import type`, or with every name marked `type`, is not counted, and a plain import is counted even where the file uses the name only as a type.");
          expect(buildHtml(assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: false, dynamic: false, llm: false }, run.findings, reportMeta, undefined, {}))).toContain(esc(row.evidence));
        });
      }
    });

    it("writes no outside-file row when every job file sits inside the convention", () => {
      audit({ "src/jobs/reconcile.ts": positive, "src/lib/plain.ts": plain }, (run) => {
        expect(jobRows(run)).toEqual(["AUTH-job-tenant-scope-gmail_inbound_messages-src-jobs-reconcile-ts"]);
        expect(examined(run)).toBe(1);
      });
    });
  });
});
