// GitLab #3532: the M1, M4, M8 and M10 client text of one run over a target whose linked files and folders are named like
// credentials: the four real probes and their real CLIs, read from the findings document, the SARIF and the rendered report.
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { Finding, ReportMeta } from "./findings.js";
import { probeExec } from "./probe-exec.js";
import { toSarif } from "./sarif.js";
import { CREDENTIAL_SHAPED_NAME } from "./withheld-names.js";
import { renderReport } from "../report-template/render.mjs";

const VALUE = "Zq9fakeValue1234";
const SECRET = ["password", VALUE].join("=");
const WITHHELD = CREDENTIAL_SHAPED_NAME.slice(0, -1);

const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-withheld-run-")));
const target = join(base, "target");
const outside = join(base, "outside");
const put = (path: string, text: string): void => { mkdirSync(join(path, ".."), { recursive: true }); writeFileSync(path, text); };

interface Delivered { document: ReturnType<typeof assembleEngagementDocument>; raw: string; sarif: string; html: string }
let delivered: Delivered;

const root = fileURLToPath(new URL("..", import.meta.url));
const SCRIPTS: Record<string, string> = {
  "quick-scan": "src/cli/quick-scan.ts", "quality-scan": "src/cli/quality-scan.ts", "detect-static": "src/cli/static-detect.ts",
  "mutation-scan": "src/cli/mutation-scan.ts", "pii-classify": "tools/pii-classify.mjs",
};
const probed = new Set(["M1", "M4", "M8", "M10"]);
const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-25", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};

beforeAll(async () => {
  put(join(target, "package.json"), JSON.stringify({ name: "t", version: "1.0.0", dependencies: { next: "15.0.0", "@supabase/supabase-js": "2.0.0" } }));
  put(join(target, "src", "a.ts"), "export const a = 1;\n");
  put(join(target, "supabase", "migrations", "0001.sql"), "create table public.users(id int, email text);\n");
  put(join(target, `${SECRET}-dir`, `${SECRET}.sql`), "create table public.z(id int, phone text);\n");
  put(join(outside, "s.sql"), "create table public.t2(id int, ssn text);\n");
  symlinkSync(outside, join(target, SECRET));
  symlinkSync(join(outside, "s.sql"), join(target, "src", `${SECRET}.ts`));
  symlinkSync(join(outside, "s.sql"), join(target, "src", `${SECRET}9.ts`));
  symlinkSync(join(outside, "s.sql"), join(target, "supabase", "migrations", `${SECRET}.sql`));
  const captureDir = join(base, "capture");
  mkdirSync(captureDir);
  const ctx: RunContext = {
    targetDir: target,
    env: { connected: false, dynamic: false, llm: false },
    exec: (command, argv, options) => {
      const [name, ...rest] = argv[0] === "--silent" ? argv.slice(1) : argv;
      const script = command === "pnpm" ? SCRIPTS[name!] : undefined;
      return script ? probeExec(join(root, "tools", "harvey-tsx"), [join(root, script), ...rest], options) : Promise.resolve({ ok: false, output: "not run by this test" });
    },
    exists: (path) => { try { readFileSync(path); return true; } catch (error) { return (error as NodeJS.ErrnoException).code === "EISDIR"; } },
    captureDir,
    readFindings: (path) => { try { return JSON.parse(readFileSync(path, "utf8")) as Finding[]; } catch { return []; } },
    readArtifact: (path) => { try { return JSON.parse(readFileSync(path, "utf8")) as unknown; } catch { return undefined; } },
  };
  const runners = AUDIT_MODULES.map((module): ModuleRunner => (probed.has(module)
    ? AUDIT_RUNNERS.find((r) => r.module === module)!
    : { module, producers: [], run: () => ({ status: "ran" as const, detail: `ran ${module}` }) }));
  const result = await runAudit(runners, ctx);
  const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, meta);
  const htmlPath = join(base, "report.html");
  await renderReport(document, { htmlPath });
  delivered = { document, raw: JSON.stringify(document), sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })), html: readFileSync(htmlPath, "utf8") };
});
afterAll(() => rmSync(base, { recursive: true, force: true }));

const evidence = (id: string): string => delivered.document.findings.find((f) => f.id === id)?.evidence ?? "";
const reason = (module: string): string => delivered.document.coverage!.find((r) => r.module === module)?.reason ?? "";

describe("a linked name that looks like a credential reaches no client document (GitLab #3532)", () => {
  it.each(["M1-ALIAS-00", "M1-SQL-SCOPE-00", "M10-ALIAS-00"])("%s still says there is one, without the name", (id) => {
    expect(evidence(id)).toContain(WITHHELD);
    expect(evidence(id)).not.toContain(VALUE);
  });

  it.each(["M4", "M8", "M10"])("the %s coverage row", (module) => {
    expect(reason(module)).toContain(WITHHELD);
    expect(reason(module)).not.toContain(VALUE);
  });

  it("the findings document, the SARIF and the rendered report hold the value nowhere", () => {
    for (const text of [delivered.raw, delivered.sarif, delivered.html]) expect(text).not.toContain(VALUE);
  });

  it("two such links in one folder stay two entries", () => {
    expect(evidence("M1-ALIAS-00")).toContain(`src/${WITHHELD}, number 1 of 2 such names`);
    expect(evidence("M1-ALIAS-00")).toContain(`src/${WITHHELD}, number 2 of 2 such names`);
  });
});
