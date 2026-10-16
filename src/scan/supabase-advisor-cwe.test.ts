import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { enrichFindingsCwe } from "../cwe-map.js";
import type { Finding, ReportMeta } from "../findings.js";
import { toSarif } from "../sarif.js";
import { supabaseAdvisorCweDecision } from "./supabase-advisor-cwe.js";
import { parseAdvisorFindings, type AdvisorLint } from "./supabase-advisors.js";

// #1364: every advisor row gets a decision from the adapter's policy, never from the shared
// taxonomy map. The controls are real adapter output carried through the normal consumers.

const lint = (name: string, level: AdvisorLint["level"], categories = ["SECURITY"]): AdvisorLint => ({
  name, title: name.replaceAll("_", " "), level, categories,
  metadata: { name: `t_${name}`, type: "table", schema: "public" }, cache_key: `${name}_public_t`,
});

// The nineteen names the #1364 census fed through the adapter, plus one name no policy has seen.
const CONTROLS: AdvisorLint[] = [
  lint("rls_disabled_in_public", "ERROR"),
  lint("rls_enabled_no_policy", "INFO"),
  lint("anon_security_definer_function_executable", "WARN"),
  lint("authenticated_security_definer_function_executable", "WARN"),
  lint("policy_exists_rls_disabled", "ERROR"),
  lint("rls_policy_always_true", "WARN"),
  lint("rls_references_user_metadata", "ERROR"),
  lint("sensitive_columns_exposed", "ERROR"),
  lint("security_definer_view", "ERROR"),
  lint("auth_users_exposed", "ERROR"),
  lint("materialized_view_in_api", "WARN"),
  lint("foreign_table_in_api", "WARN"),
  lint("insecure_queue_exposed_in_api", "ERROR"),
  lint("public_bucket_allows_listing", "WARN"),
  lint("function_search_path_mutable", "WARN"),
  lint("auth_leaked_password_protection", "WARN"),
  lint("auth_otp_long_expiry", "WARN"),
  lint("auth_otp_short", "WARN"),
  lint("unindexed_foreign_keys", "INFO", ["PERFORMANCE"]),
  lint("some_future_upstream_lint", "ERROR"),
];

// What each control must deliver. `null` = no CWE reaches any consumer.
const EXPECTED_CWE: Record<string, string | null> = {
  function_search_path_mutable: "CWE-426: Untrusted Search Path",
  auth_leaked_password_protection: "CWE-521: Weak Password Requirements",
  auth_otp_long_expiry: "CWE-613: Insufficient Session Expiration",
};

const meta: ReportMeta = {
  client: "Owned advisor fixture", subtitle: "Advisor CWE policy", date: "2026-10-16",
  commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 7,
  tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Advisor rows",
  scope: "Owned advisor responses", methodology: "Offline adapter fixture",
  outOfScope: "Live projects",
};

function delivered() {
  const produced = parseAdvisorFindings({ lints: CONTROLS });
  const before = structuredClone(produced);
  const findings = enrichFindingsCwe(produced);
  const document = assembleEngagementDocument([
    { module: "M1", status: "partial", detail: "Owned advisor responses examined", reason: "Fixture" },
  ], { connected: true, dynamic: false, llm: false }, findings, meta);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
  const sarif = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as any;
  return { before, findings, document, html: buildHtml(document), sarif };
}

function sarifTags(sarif: { runs: { tool: { driver: { rules: { id: string; properties?: { tags?: string[] } }[] } }; results: { ruleId: string; properties?: { harveyFindingId?: string } }[] }[] }, finding: Finding): string[] {
  const run = sarif.runs[0]!;
  const ruleIds = new Set(run.results.filter((r) => JSON.stringify(r).includes(finding.id)).map((r) => r.ruleId));
  expect(ruleIds.size, `${finding.id} reached SARIF`).toBe(1);
  return run.tool.driver.rules.filter((rule) => ruleIds.has(rule.id)).flatMap((rule) => rule.properties?.tags ?? []);
}

describe("#1364: Supabase Advisor CWE decisions through enrichment, delivery and SARIF", () => {
  const { before, findings, document, html, sarif } = delivered();

  it("preserves count, ids, severity, disposition and review boundary", () => {
    expect(findings).toHaveLength(CONTROLS.length);
    for (const [i, f] of findings.entries()) {
      // toEqual treats an undefined property as absent: only the CWE/OWASP annotations may differ.
      expect({ ...f, cwe: undefined, owasp: undefined }).toEqual(before[i]);
    }
    // The assembled document adds its own disclosure rows (M10-ESCALATION-00); every advisor row arrives once.
    expect(document.findings.filter((f) => f.id.startsWith("SB-ADV-")).map((f) => f.id).sort()).toEqual(before.map((f) => f.id).sort());
  });

  it.each(CONTROLS.map((c) => c.name))("%s delivers exactly its policy decision", (name) => {
    const f = findings.find((row) => row.taxonomy === name)!;
    const expected = EXPECTED_CWE[name] ?? null;
    expect(f.cwe ?? null).toEqual(expected === null ? null : [expected]);
    const card = html.match(new RegExp(`<article class="finding"[^>]*data-finding-id="${f.id}"[\\s\\S]*?</article>`))?.[0];
    expect(card, `${f.id} rendered`).toBeDefined();
    const tags = sarifTags(sarif, f);
    if (expected === null) {
      expect(card).not.toMatch(/CWE-\d+/);
      expect(tags.filter((t) => t.startsWith("external/cwe/"))).toEqual([]);
    } else {
      expect(card).toContain(expected);
      expect(tags).toContain(`external/cwe/${expected.split(":")[0]!.toLowerCase()}`);
    }
  });

  it("keeps the RLS inventory row as Info/review inventory, not CWE-862", () => {
    const f = findings.find((row) => row.taxonomy === "rls_disabled_in_public")!;
    expect(f).toMatchObject({ severity: "Info", precisionTier: "review" });
    expect(f.title).toContain("authorization inventory");
    expect(f.cwe).toBeUndefined();
    expect(html).not.toContain("CWE-862");
  });
});

describe("#1364: the policy decides every name explicitly", () => {
  it.each(CONTROLS.map((c) => c.name))("%s has a decision with its reason or CWE", (name) => {
    const f = parseAdvisorFindings({ lints: [CONTROLS.find((c) => c.name === name)!] })[0]!;
    const decision = supabaseAdvisorCweDecision(f);
    if (decision.kind === "cwe") expect(decision.cwe[0]).toMatch(/^CWE-\d+: /);
    else expect(decision.reason.length).toBeGreaterThan(20);
  });

  it("an unknown upstream name is explicitly unassessed, whatever its taxonomy string collides with", () => {
    expect(supabaseAdvisorCweDecision({ taxonomy: "some_future_upstream_lint", category: "Supabase advisor" }).kind).toBe("unassessed");
    // A future lint literally named like a Harvey security taxonomy still gets no CWE from the map.
    const [f] = enrichFindingsCwe(parseAdvisorFindings({ lints: [lint("SQL injection", "ERROR")] }));
    expect(f!.cwe).toBeUndefined();
  });

  // Every lint in the vendored Splinter source must carry a REVIEWED decision: a lint added to the
  // vendored set fails here until someone decides it, instead of shipping as "unassessed".
  it("every vendored Splinter lint has a reviewed decision", () => {
    const sql = readFileSync(new URL("./rules/splinter.sql", import.meta.url), "utf8");
    const lints = [...sql.matchAll(/'([a-z0-9_]+)' as name,[^']*'[^']*' as title,\s*'(ERROR|WARN|INFO)' as level,[\s\S]*?array\['([A-Z]+)'\] as categories/g)]
      .map(([, name, level, category]) => ({ name: name!, level: level as AdvisorLint["level"], category: category! }));
    // Every `as name` row parsed with its level and category, so none is skipped by the pattern.
    expect(lints).toHaveLength(sql.match(/' as name,/g)!.length);
    const unreviewed = lints.filter(({ name, level, category }) => {
      const f = parseAdvisorFindings({ lints: [lint(name, level, [category])] })[0]!;
      return supabaseAdvisorCweDecision(f).kind === "unassessed";
    }).map((l) => l.name);
    expect(unreviewed).toEqual([]);
  });
});
