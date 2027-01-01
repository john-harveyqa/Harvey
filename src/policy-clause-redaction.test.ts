// GitLab #3865: a policy clause of a committed migration is quoted in two findings. The parser blanks `--` runs first, and
// a key's BEGIN line or a connection string can hold one, so the clause has to reach the redaction as the file writes it.
// Each row is read where the client reads it: the findings file, the SARIF file and the rendered report.
import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import type { Finding, ReportMeta } from "./findings.js";
import { parseLivePolicies } from "./migration-sql-parse.js";
import { policyReviewFindings } from "./rls-policy-review.js";
import { toSarif } from "./sarif.js";
import type { AdmittedFiles } from "./scan/mechanical-context.js";
import { checkMigrationPolicySemantics, checkMigrationStorageBuckets } from "./scan/supabase-static.js";

const meta: ReportMeta = {
  client: "Acme", subtitle: "s", date: "2027-01-01", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "a", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
const table = "create table public.docs (id uuid, tenant_id uuid, created_by uuid);\n";
const REVIEW = "SB-RLS-POLICY-public.docs.docs_all";
const STORAGE = "SB-STORAGE-ANON-READ-exports";

// The checks as a scan calls them: one committed migration among the files it admitted.
function committed(sql: string): AdmittedFiles {
  const path = "supabase/migrations/0001_policies.sql";
  return { paths: [path], readAdmittedText: (file) => (file === path ? sql : undefined), admittedFileSize: (file) => (file === path ? sql.length : undefined) };
}

// The three files the client receives, and the one finding with this id.
function delivered(findings: Finding[], id: string): { finding: Finding; files: [string, string][] } {
  const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "d", reason: "r" }], { connected: false, dynamic: false, llm: false }, findings, meta);
  const rows = document.findings.filter((f) => f.id === id);
  expect(rows, `${id} is delivered once`).toHaveLength(1);
  const files: [string, string][] = [
    ["findings file", JSON.stringify(document)],
    ["SARIF", JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }))],
    ["HTML", buildHtml(document)],
  ];
  return { finding: rows[0]!, files };
}

const keyLines = ["madeUpKeyLineOne0000AAAAbbbbCCCC", "madeUpKeyLineTwo1111DDDDeeeeFFFF"];
const key = ["-----BEGIN PRIVATE", "KEY-----\n"].join(" ") + keyLines.join("\n") + ["\n-----END PRIVATE", "KEY-----\n"].join(" ");
// What stands before the statement, the call its clause makes up to the value and whole, and the values no file may hold.
const shapes: [string, string, string, string, string[]][] = [
  ["a private key in dollar quotes", "", "private.sign($k$", `${key}$k$)`, keyLines],
  ["a quoted private key after a block comment holding an apostrophe", "/* the client's key */\n", "private.sign('", `${key}')`, keyLines],
  ["a dollar-quoted connection string whose value holds a double hyphen", "", "private.dial($c$", "postgres://app:madeUpFirst--madeUpSecond@db.example/app\n$c$)", ["madeUpFirst", "madeUpSecond"]],
];

describe("a credential in a committed policy's clause (GitLab #3865)", () => {
  for (const [name, before, call, rest, planted] of shapes) {
    const hidden = (files: [string, string][]): void => {
      expect(files.flatMap(([file, text]) => planted.filter((value) => text.includes(value)).map((value) => `${file}: ${value}`)), "values printed").toEqual([]);
      for (const [file, text] of files) expect(text, `the ${file} holds the quoted clause`).toContain("[REDACTED]");
    };
    const scoped = "created_by = auth.uid()";

    for (const clause of ["USING", "WITH CHECK"]) {
      it(`hides ${name} in the policy review, quoted from ${clause}`, () => {
        const holding = `${scoped} and ${call}${rest}`;
        const clauses = clause === "USING" ? `using (${holding}) with check (${scoped})` : `using (${scoped}) with check (${holding})`;
        const { finding, files } = delivered(checkMigrationPolicySemantics(committed(`${table}${before}create policy docs_all on public.docs for all ${clauses};\n`)), REVIEW);
        hidden(files);
        expect(finding.evidence).toContain(`${clause}: ${scoped} and ${call}`);
      });
    }

    it(`hides ${name} in the storage read finding`, () => {
      const { finding, files } = delivered(checkMigrationStorageBuckets(committed(`${before}create policy exports on storage.objects for select to anon using (bucket_id = 'exports' and ${call}${rest});\n`)), STORAGE);
      hidden(files);
      expect(finding.evidence).toContain(`bucket_id = 'exports' and ${call}`);
    });

    it(`hides ${name} on the live-database feed`, () => {
      const clause = `${scoped} and ${before}${call}${rest}`;
      const { finding, files } = delivered(policyReviewFindings([{ schema: "public", table: "docs", name: "docs_all", cmd: "ALL", qual: clause, withCheck: clause }], { tenantKey: "tenant_id" }), "M1-RLS-01");
      hidden(files);
      expect(finding.evidence.split(`${scoped} and ${before}${call}`)).toHaveLength(3);
    });
  }

  it("prints no text of a line comment, with or without a credential in the clause", () => {
    for (const call of ["true", `private.sign($k$${key}$k$)`]) {
      const rows = checkMigrationStorageBuckets(committed(`create policy exports on storage.objects for select to anon using (bucket_id = 'exports' -- madeUpNote0000, auth.uid() is checked elsewhere\n and ${call});\n`));
      expect(rows.map((f) => f.id), "a comment naming auth.uid() does not clear the policy").toEqual([STORAGE]);
      expect(rows[0]!.evidence).not.toContain("madeUpNote0000");
      expect(rows[0]!.evidence).toContain("bucket_id = 'exports'");
    }
  });

  // Several policies share one file, so a quote one of them leaves open changes how the next is read. A review without the
  // clause as written is the review before this change: the findings have to match it, and no planted value may print.
  it("prints no planted value and loses no finding over generated policies", () => {
    let seed = 3865;
    const pick = <T>(from: readonly T[]): T => { seed = (seed * 1103515245 + 12345) % 2147483648; return from[Math.floor((seed / 2147483648) * from.length)]!; };
    const between = ["", "", "-- it's a note\n", "/* the client's */\n", "/* plain */\n", "select $n$it's$n$;\n", "select 'it''s';\n"];
    const inside = ["", "", " ", "/* plain */", "/* it's, isn't */", " -- it's a note\n"];
    const quoted: ((text: string) => string)[] = [(text) => `$q$${text}$q$`, (text) => `'${text}'`, (text) => `$$${text}$$`];
    let compared = 0;
    let changed = 0;
    for (let file = 0; file < 150; file++) {
      const values: string[] = [];
      let sql = table;
      const call = (): string => {
        const value = `zq${values.length}x${file}MadeUpValue0000`;
        values.push(value);
        return pick([
          () => `private.sign(${pick(quoted)(key.replaceAll("madeUpKeyLine", value))})`,
          () => `private.dial(${pick(quoted)(`postgres://app:ab--${value}@db.example/app\n`)})`,
          () => `private.dial(${pick(quoted)(`postgres://app:${value}@db.example/app`)})`,
          () => `metadata->>'api_key' = '${value}'`,
        ])();
      };
      for (let i = 0; i < 4; i++) {
        const clause = (): string => `created_by = auth.uid() and ${pick(inside)}${call()}${pick(inside)}`;
        sql += `${pick(between)}create policy p${i} on public.docs for all using (${clause()}) with check (${clause()});\n`;
      }
      const { policies } = parseLivePolicies([{ file: "m.sql", sql }]);
      const now = policyReviewFindings(policies, { tenantKey: "tenant_id" });
      const before = policyReviewFindings(policies.map((p) => ({ ...p, qualSource: undefined, withCheckSource: undefined })), { tenantKey: "tenant_id" });
      expect(now.map((f) => [f.id, f.location])).toEqual(before.map((f) => [f.id, f.location]));
      now.forEach((f, i) => {
        compared++;
        if (f.evidence !== before[i]!.evidence) changed++;
        expect(f.evidence).toContain("USING: created_by = auth.uid() and ");
        for (const value of values) expect(f.evidence.includes(value), `${value} printed from\n${sql}`).toBe(false);
      });
    }
    expect(compared, "the generator makes policies that are read").toBeGreaterThan(200);
    expect(changed, "and clauses the blanked text alone would print").toBeGreaterThan(50);
  });
});
