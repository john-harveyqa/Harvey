import { readFileSync } from "node:fs";
import type { SourceInput } from "../detectors/common.js";
import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { runSupabaseScan } from "./supabase.js";
import {
  AUTH_CONFIG_FIELDS,
  checkAuthConfig,
  checkAutoExposedTables,
  checkColumnGrantsToClientRoles,
  checkCronJobs,
  checkDangerousExtensions,
  checkDefaultPrivilegesToClientRoles,
  checkEdgeFunctionSecrets,
  checkExposedSchemas,
  checkGotrueVersion,
  checkGraphqlIntrospection,
  checkPublicBucketsWithNoPolicies,
  checkRealtimeAuthorization,
  checkRealtimePublicationRls,
  checkUnsignedWebhookHandlers,
  compareVersions,
  type CronJob,
} from "./supabase-config.js";

describe("checkPublicBucketsWithNoPolicies", () => {
  it("flags a public bucket with zero policies", () => {
    const findings = checkPublicBucketsWithNoPolicies([{ id: "b1", name: "avatars", public: true }], {});
    expect(findings).toHaveLength(1);
    expect(findings[0]?.precisionTier).toBe("review");
    expect(findings[0]?.impact).toContain("establishes no write/delete access");
  });

  it("does not flag a public bucket that has policies", () => {
    expect(checkPublicBucketsWithNoPolicies([{ id: "b1", name: "avatars", public: true }], { b1: 2 })).toEqual([]);
  });

  it("does not flag a private bucket regardless of policy count", () => {
    expect(checkPublicBucketsWithNoPolicies([{ id: "b1", name: "invoices", public: false }], {})).toEqual([]);
  });
});

describe("checkAutoExposedTables", () => {
  it("flags a public-schema table with RLS disabled", () => {
    const findings = checkAutoExposedTables([{ schema: "public", name: "orders", rlsEnabled: false }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("Info");
    expect(findings[0]?.impact).toContain("does not establish current client access");
  });

  it("does not flag a public table with RLS enabled", () => {
    expect(checkAutoExposedTables([{ schema: "public", name: "orders", rlsEnabled: true }])).toEqual([]);
  });

  it("does not flag a non-public schema table even without RLS", () => {
    expect(checkAutoExposedTables([{ schema: "internal", name: "audit_log", rlsEnabled: false }])).toEqual([]);
  });
});

describe("checkAuthConfig", () => {
  it("flags disabled email confirmation, disabled leaked-password protection, and wildcard redirects", () => {
    const findings = checkAuthConfig({ mailer_autoconfirm: true, password_hibp_enabled: false, uri_allow_list: "https://app.example.com/*,*" });
    const taxonomies = findings.map((f) => f.taxonomy);
    expect(taxonomies).toContain("Auth config: email confirmation disabled");
    expect(taxonomies).toContain("Auth config: leaked-password protection off");
    expect(taxonomies).toContain("Auth config: wildcard redirect allowlist");
  });

  it("flags an email OTP expiry over the 1-hour baseline", () => {
    const findings = checkAuthConfig({ mailer_otp_exp: 7200 });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.taxonomy).toBe("Auth config: long OTP expiry");
    expect(findings[0]?.id).toBe("SB-AUTH-OTP-EXPIRY-EMAIL");
  });

  it("flags a long SMS OTP expiry separately from the email one", () => {
    const findings = checkAuthConfig({ mailer_otp_exp: 7200, sms_otp_exp: 86400 });
    expect(findings.map((f) => f.id)).toEqual(["SB-AUTH-OTP-EXPIRY-EMAIL", "SB-AUTH-OTP-EXPIRY-SMS"]);
    expect(findings[1]?.evidence).toContain("sms_otp_exp=86400");
  });

  it("returns no findings for a hardened config", () => {
    const findings = checkAuthConfig({ mailer_autoconfirm: false, password_hibp_enabled: true, mailer_otp_exp: 600, sms_otp_exp: 600, uri_allow_list: "https://app.example.com/callback" });
    expect(findings).toEqual([]);
  });
});

describe("checkAuthConfig — #671 auth-method gating", () => {
  const hibp = (findings: ReturnType<typeof checkAuthConfig>) => findings.find((f) => f.taxonomy === "Auth config: leaked-password protection off")!;

  it("keeps the leaked-password finding asserted when password (email) auth IS enabled", () => {
    const f = hibp(checkAuthConfig({ password_hibp_enabled: false, external_email_enabled: true }));
    expect(f.severity).toBe("Low");
    expect(f.confidence).not.toBe("N/A");
    expect(f.title).not.toContain("conditional");
  });

  it("reframes the leaked-password finding to an Info conditional when password auth is OFF (OAuth-only)", () => {
    const f = hibp(checkAuthConfig({ password_hibp_enabled: false, external_email_enabled: false }));
    // Still surfaced (fail-loud) and same taxonomy so a re-audit matches it — but never an asserted Medium/Low.
    expect(f.severity).toBe("Info");
    expect(f.confidence).toBe("N/A");
    expect(f.title).toContain("conditional");
    expect(f.taxonomy).toBe("Auth config: leaked-password protection off");
  });

  it("reframes to conditional when the method can't be confirmed (no enablement signal)", () => {
    const f = hibp(checkAuthConfig({ password_hibp_enabled: false }));
    expect(f.severity).toBe("Info");
    expect(f.title).toContain("conditional");
  });

  // #1098 — each OTP lifetime is its own API field, so each gates on the provider that issues it:
  // a long SMS window on an email-only project is a conditional note, not an asserted Low.
  it("gates each OTP expiry on its OWN provider", () => {
    const emailOnly = checkAuthConfig({ mailer_otp_exp: 7200, sms_otp_exp: 7200, external_email_enabled: true, external_phone_enabled: false });
    expect(emailOnly.find((f) => f.id === "SB-AUTH-OTP-EXPIRY-EMAIL")!.severity).toBe("Low");
    expect(emailOnly.find((f) => f.id === "SB-AUTH-OTP-EXPIRY-SMS")!.severity).toBe("Info");

    const neither = checkAuthConfig({ mailer_otp_exp: 7200, external_email_enabled: false, external_phone_enabled: false });
    expect(neither[0]!.severity).toBe("Info");
    expect(neither[0]!.taxonomy).toBe("Auth config: long OTP expiry");
  });

  it("never gates the wildcard-redirect advisor (applies to OAuth flows too)", () => {
    const f = checkAuthConfig({ uri_allow_list: "https://app.example.com/*,*", external_email_enabled: false });
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("High");
    expect(f[0]!.title).not.toContain("conditional");
  });
});

describe("checkAuthConfig — Batch B8 planted config.toml shape", () => {
  // The planted values live in targets/calibration/supabase/config.toml (CLI spelling:
  // [auth.email] otp_expiry = 86400, auth.additional_redirect_urls includes "*") — see
  // GROUND-TRUTH.md §"Batch B8". The check reads the HOSTED Management API response, whose
  // spelling differs, so the CLI keys are translated here rather than passed through:
  // otp_expiry -> mailer_otp_exp, additional_redirect_urls -> uri_allow_list. #1098: passing the
  // CLI spelling straight in is what made this check dead on every real target while this test
  // stayed green — the conformance test below now blocks that shape at the type level.
  it("flags the planted 24h OTP expiry and wildcard redirect allowlist together", () => {
    const findings = checkAuthConfig({ mailer_autoconfirm: false, password_hibp_enabled: true, mailer_otp_exp: 86400, uri_allow_list: "https://127.0.0.1:3000,*" });
    const taxonomies = findings.map((f) => f.taxonomy);
    expect(taxonomies).toContain("Auth config: long OTP expiry");
    expect(taxonomies).toContain("Auth config: wildcard redirect allowlist");
    expect(findings).toHaveLength(2);
  });
});

// #1098 — the gate that would have caught the bug: every field the scan reads must exist, with the
// declared type, in Supabase's own published response schema for GET /projects/{ref}/config/auth.
// The fixture is a vendor capture, not a hand-written literal (see __fixtures__/supabase/PROVENANCE.md).
describe("AuthConfig conforms to the captured Management API response schema", () => {
  const schema = JSON.parse(
    readFileSync(new URL("./__fixtures__/supabase/auth-config-response-schema-2026-07-26.json", import.meta.url), "utf8"),
  ) as { properties: Record<string, { type?: string; anyOf?: { type: string }[] }> };

  // A field is declared either as {type} or as {anyOf:[{type},{type:"null"}]} for a nullable one.
  const declaredTypes = (name: string): string[] => {
    const prop = schema.properties[name];
    if (!prop) return [];
    return (prop.anyOf ?? [prop]).map((t) => t.type).filter((t): t is string => t !== undefined && t !== "null");
  };

  it.each(Object.entries(AUTH_CONFIG_FIELDS))("%s exists in the response schema as %s", (field, type) => {
    expect(declaredTypes(field)).toContain(type);
  });

  it("does not resurrect otp_expiry — the config.toml key that is not an API field", () => {
    expect(schema.properties).not.toHaveProperty("otp_expiry");
    expect(Object.keys(AUTH_CONFIG_FIELDS)).not.toContain("otp_expiry");
  });

  // #1291 — the schema lists every one of its 237 properties as `required`, and PROVENANCE.md used
  // to infer from that "a well-formed response carries every one of them". An adversarial review
  // obtained a live 200 that did NOT carry `nimbus_oauth_email_optional`, so the inference is false:
  // a vendor spec documenting a response is not the response. Nothing in the scan reasoned from
  // `required` when that was found — every AuthConfig field is optional and a missing one leaves its
  // check unrun — and this test is what keeps that true. The `required` list is read from the
  // fixture rather than named inline, so a re-capture moves the assertion with the schema.
  it("treats every schema-`required` field as optional — a response missing one leaves that check unrun", () => {
    const required = (JSON.parse(
      readFileSync(new URL("./__fixtures__/supabase/auth-config-response-schema-2026-07-26.json", import.meta.url), "utf8"),
    ) as { required: string[] }).required;
    for (const field of Object.keys(AUTH_CONFIG_FIELDS)) expect(required).toContain(field);

    // A response carrying only the ONE field each check reads must produce only that check's
    // finding — never a finding derived from a sibling the wire happened to omit.
    expect(checkAuthConfig({ mailer_autoconfirm: true, external_email_enabled: true }).map((f) => f.id)).toEqual(["SB-AUTH-AUTOCONFIRM"]);
    expect(checkAuthConfig({ password_hibp_enabled: false, external_email_enabled: true }).map((f) => f.id)).toEqual(["SB-AUTH-HIBP"]);
    // And an EMPTY response — every `required` property absent — produces nothing at all, rather
    // than reading each missing field as its unsafe value.
    expect(checkAuthConfig({})).toEqual([]);
  });
});

// #1291 — the same conformance question asked of the WIRE instead of the spec. Until now every
// assertion in this file was against `AuthConfigResponse`, the vendor's own description of its
// response, and #1291's whole finding is that the two differ. `config-auth-live-2026-07-31.json` is
// a redacted 200 from a live project the operator owns (see __fixtures__/supabase/PROVENANCE.md for
// the command, the redaction rule and the gitleaks/trufflehog check on the result).
describe("AUTH_CONFIG_FIELDS against a LIVE response body, not the vendor spec (#1291)", () => {
  const live = JSON.parse(
    readFileSync(new URL("./__fixtures__/supabase/config-auth-live-2026-07-31.json", import.meta.url), "utf8"),
  ) as Record<string, unknown>;
  const schema = JSON.parse(
    readFileSync(new URL("./__fixtures__/supabase/auth-config-response-schema-2026-07-26.json", import.meta.url), "utf8"),
  ) as { properties: Record<string, unknown>; required: string[] };

  it("the capture is a real body and not the schema by another name — 242 keys, and the two disagree", () => {
    // Without this the assertions below could pass over a file that is just the spec re-serialised,
    // which is the exact substitution #1291 found.
    expect(Object.keys(live)).toHaveLength(242);
    const onlyLive = Object.keys(live).filter((k) => !(k in schema.properties));
    const onlySchema = Object.keys(schema.properties).filter((k) => !(k in live));
    expect(onlyLive.sort()).toEqual([
      "audit_log_disable_postgres",
      "index_worker_ensure_user_search_indexes_exist",
      "mailer_subjects_custom_contents",
      "mailer_templates_custom_contents",
      "mfa_allow_low_aal",
      "security_update_password_require_current_password",
    ]);
    // The falsifying row: the schema lists it as `required`, the wire does not carry it.
    expect(onlySchema).toEqual(["nimbus_oauth_email_optional"]);
    expect(schema.required).toContain("nimbus_oauth_email_optional");
  });

  it.each(Object.entries(AUTH_CONFIG_FIELDS))("%s is present on the wire as %s", (field, type) => {
    expect(Object.keys(live)).toContain(field);
    const actual = typeof live[field];
    expect(type === "integer" ? "number" : type).toBe(actual);
  });

  it("the real consumer runs against the real body and grades only what it received", () => {
    // The first time checkAuthConfig has ever been handed a live Management API response. The one
    // finding is derived from this project's actual settings: `password_hibp_enabled` is false with
    // the email provider on. The OTP check stays SILENT because `mailer_otp_exp` is exactly 3600 —
    // asserted below rather than left implied, because "the boundary value does not fire" is the
    // half of a threshold nobody writes down and the reason this list is one row and not two.
    expect(live.password_hibp_enabled).toBe(false);
    expect(live.mailer_otp_exp).toBe(3600);
    expect(checkAuthConfig(live).map((f) => f.id)).toEqual(["SB-AUTH-HIBP"]);
    expect(checkAuthConfig({ ...live, mailer_otp_exp: 3601 }).map((f) => f.id).sort()).toEqual(["SB-AUTH-HIBP", "SB-AUTH-OTP-EXPIRY-EMAIL"]);
  });
});

describe("checkDangerousExtensions", () => {
  it("flags pg_net when installed", () => {
    const findings = checkDangerousExtensions([{ name: "pg_net", schema: "extensions", installed_version: "0.20.3" }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.precisionTier).toBe("review");
  });

  it("does not flag pg_net when not installed", () => {
    expect(checkDangerousExtensions([{ name: "pg_net", schema: null, installed_version: null }])).toEqual([]);
  });

  it("does not flag an extension outside the dangerous set", () => {
    expect(checkDangerousExtensions([{ name: "pgcrypto", schema: "extensions", installed_version: "1.3" }])).toEqual([]);
  });
});

describe("extension capability posture through scanner, assembly and report (#2209)", () => {
  const meta: ReportMeta = {
    client: "Owned extension fixture", subtitle: "Capability inventory", date: "2026-09-25",
    commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 7,
    tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Extension capabilities",
    scope: "Owned Management API responses", methodology: "Read-only catalog fixture",
    outOfScope: "Live projects and callable exploit paths",
  };
  const limitation = "No attacker-controlled URL, executable function grant, or reachable caller path is established by extension presence.";
  const impact = "This is capability inventory, not a demonstrated outbound-access or SSRF finding. A concrete callable path and controllable destination require separate evidence.";

  it.each([true, false])("retains installed=%s pg_net/http posture in each rendered finding", async (installed) => {
    const queries: string[] = [];
    const fetchImpl: typeof fetch = async (url, init) => {
      const path = new URL(String(url));
      expect(path.origin).toBe("https://api.supabase.com");
      expect(path.pathname).toMatch(/^\/v1\/projects\/owned-extension-fixture\//);
      if (path.pathname.endsWith("/config/auth")) return Response.json({});
      if (path.pathname.endsWith("/advisors/security")) return Response.json({ lints: [] });
      if (path.pathname.endsWith("/postgrest")) return Response.json({ db_schema: "public" });
      expect(path.pathname).toBe("/v1/projects/owned-extension-fixture/database/query");
      expect(init?.method).toBe("POST");
      const { query, read_only } = JSON.parse(String(init?.body)) as { query: string; read_only: boolean };
      expect(read_only).toBe(true);
      queries.push(query);
      if (query.includes("from pg_catalog.pg_extension;")) return Response.json([
        { name: "pgcrypto", schema: "extensions", installed_version: "1.3" },
        ...(installed ? [
          { name: "pg_net", schema: "extensions", installed_version: "0.20.3" },
          { name: "http", schema: "extensions", installed_version: "1.6" },
        ] : []),
      ]);
      return Response.json([]);
    };
    const findings = await runSupabaseScan({
      projectRef: "owned-extension-fixture", managementApiToken: "owned-fixture-token", fetchImpl,
    });
    expect(queries.filter((query) => query.includes("from pg_catalog.pg_extension;"))).toHaveLength(1);
    const document = assembleEngagementDocument([
      { module: "M1", status: "partial", detail: "Owned extension catalog examined", reason: "Fixture does not exercise callable paths" },
    ], { connected: true, dynamic: false, llm: false }, findings, meta);
    const html = buildHtml(document);
    const expectedIds = installed ? ["SB-EXT-pg_net", "SB-EXT-http"] : [];
    for (const rows of [findings, document.findings]) {
      expect(rows.filter((finding) => finding.id.startsWith("SB-EXT-")).map((finding) => finding.id)).toEqual(expectedIds);
    }
    for (const name of ["pg_net", "http"]) {
      const id = `SB-EXT-${name}`;
      if (!installed) {
        expect(html).not.toContain(`data-finding-id="${id}"`);
        continue;
      }
      for (const rows of [findings, document.findings]) {
        const finding = rows.find((row) => row.id === id)!;
        expect(finding).toMatchObject({ severity: "Info", precisionTier: "review", impact });
        expect(finding.evidence).toContain(limitation);
        expect(finding.evidence).toContain(`${name}@${name === "pg_net" ? "0.20.3" : "1.6"} is installed.`);
      }
      const card = html.split('<div class="finding"').find((part) => part.includes(`data-finding-id="${id}"`));
      expect(card).toBeDefined();
      expect(card).toMatch(/class="badge"[^>]*>Info<\/span>/);
      expect(card).toContain(limitation);
      expect(card).toContain(impact);
      expect(card).toContain("Review: unreviewed.");
    }
  });
});

describe("checkEdgeFunctionSecrets", () => {
  it("flags a hardcoded service-role key literal", () => {
    const findings = checkEdgeFunctionSecrets([{ name: "sync", content: `const SUPABASE_SERVICE_ROLE_KEY = "eyJhbGciOiJIUzI1NiJ9.abc.def";` }]);
    expect(findings).toHaveLength(1);
  });

  it("does not flag a function reading the secret from Deno.env", () => {
    const findings = checkEdgeFunctionSecrets([{ name: "sync", content: `const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");` }]);
    expect(findings).toEqual([]);
  });
});

describe("checkRealtimeAuthorization", () => {
  it("flags realtime.messages with RLS disabled", () => {
    const findings = checkRealtimeAuthorization({ exists: true, rlsEnabled: false });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.taxonomy).toBe("Realtime channel lacks authorization");
    // GitLab #1609: whether tenant data travels over private channels is not established by the
    // catalog, so the finding is review-tier Info (operator question open on #1609); the
    // P-REALTIME-NO-AUTHZ corpus row expects the same.
    expect(findings[0]).toMatchObject({ severity: "Info", precisionTier: "review" });
  });

  // GitLab #1609: MEASURED on a stock calibration stack, realtime.messages with RLS off has no
  // policies and anon + authenticated hold SELECT/INSERT, so private-channel authorization is void.
  it("states the measured grants and that private-channel authorization is void when the client roles hold them", () => {
    const [finding] = checkRealtimeAuthorization({
      exists: true,
      rlsEnabled: false,
      grants: [{ role: "anon", select: true, insert: true }, { role: "authenticated", select: true, insert: false }],
    });
    expect(finding?.severity).toBe("Info");
    expect(finding?.evidence).toContain("anon holds SELECT/INSERT; authenticated holds SELECT");
    expect(finding?.impact).toContain("Private-channel authorization is void");
    expect(finding?.impact).toContain("any anon-key holder can join any private topic");
    expect(finding?.impact).toContain("not established by this check");
  });

  it("says any signed-in user, not any anon-key holder, when only authenticated holds the grants", () => {
    const [finding] = checkRealtimeAuthorization({
      exists: true,
      rlsEnabled: false,
      grants: [{ role: "anon", select: false, insert: false }, { role: "authenticated", select: true, insert: true }],
    });
    expect(finding?.impact).toContain("any signed-in user can join any private topic");
    expect(finding?.impact).not.toContain("anon-key holder");
  });

  it("says so when neither client role holds a grant, and does not claim the authorization is void", () => {
    const [finding] = checkRealtimeAuthorization({
      exists: true,
      rlsEnabled: false,
      grants: [{ role: "anon", select: false, insert: false }, { role: "authenticated", select: false, insert: false }],
    });
    expect(finding?.evidence).toContain("neither anon nor authenticated holds SELECT or INSERT");
    expect(finding?.impact).not.toContain("authorization is void");
  });

  it("says the grants were not read when the caller supplied none", () => {
    const [finding] = checkRealtimeAuthorization({ exists: true, rlsEnabled: false });
    expect(finding?.evidence).toContain("were not read");
    expect(finding?.impact).not.toContain("authorization is void");
  });

  // ATC-prod live state (2026-07-10): realtime.messages rls_enabled=true — the negative case.
  it("does not flag realtime.messages with RLS enabled", () => {
    expect(checkRealtimeAuthorization({ exists: true, rlsEnabled: true })).toEqual([]);
  });

  it("does not flag when the realtime.messages table is absent", () => {
    expect(checkRealtimeAuthorization({ exists: false, rlsEnabled: false })).toEqual([]);
  });
});

describe("checkRealtimePublicationRls", () => {
  it("flags a published table with RLS disabled", () => {
    const findings = checkRealtimePublicationRls([{ schema: "public", name: "orders", rlsEnabled: false }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "Info", taxonomy: "Realtime publication broadcasts an unprotected table", location: "public.orders" });
  });

  it("does not flag a published table with RLS enabled", () => {
    expect(checkRealtimePublicationRls([{ schema: "public", name: "orders", rlsEnabled: true }])).toEqual([]);
  });

  it("flags each unprotected published table and skips the protected ones", () => {
    const findings = checkRealtimePublicationRls([
      { schema: "public", name: "orders", rlsEnabled: false },
      { schema: "public", name: "messages", rlsEnabled: true },
      { schema: "public", name: "events", rlsEnabled: false },
    ]);
    expect(findings.map((f) => f.location)).toEqual(["public.orders", "public.events"]);
  });

  it("does not flag when the publication has no tables", () => {
    expect(checkRealtimePublicationRls([])).toEqual([]);
  });
});

describe("checkDefaultPrivilegesToClientRoles", () => {
  it("flags a default ACL granting future tables in a schema to anon", () => {
    const findings = checkDefaultPrivilegesToClientRoles([
      { schema: "public", role: "anon", objectType: "table", privileges: ["INSERT", "SELECT"] },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      taxonomy: "Default privileges grant future objects to client role",
      severity: "Info",
      precisionTier: "review",
      location: "schema public: default privileges for anon",
    });
  });

  it("does not flag when there are no default ACLs granting to anon/authenticated", () => {
    expect(checkDefaultPrivilegesToClientRoles([])).toEqual([]);
  });
});

describe("checkColumnGrantsToClientRoles", () => {
  it("flags an explicit column-level grant to authenticated", () => {
    const findings = checkColumnGrantsToClientRoles([
      { schema: "public", tableName: "profiles", columnName: "ssn", role: "authenticated", privilegeType: "SELECT" },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      taxonomy: "Column-level privilege inventory",
      severity: "Info",
      location: "public.profiles.ssn",
      precisionTier: "review",
    });
  });

  it("does not flag when there are no column-level grants to anon/authenticated", () => {
    expect(checkColumnGrantsToClientRoles([])).toEqual([]);
  });
});

describe("checkExposedSchemas", () => {
  it("flags a schema exposed beyond the public/graphql_public default", () => {
    const findings = checkExposedSchemas(["public", "graphql_public", "internal"]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location).toBe("exposed schema: internal");
  });

  it("does not flag the default schemas", () => {
    expect(checkExposedSchemas(["public", "graphql_public"])).toEqual([]);
  });
});

describe("checkGraphqlIntrospection", () => {
  it("flags pg_graphql installed with graphql_public exposed", () => {
    const findings = checkGraphqlIntrospection(true, ["public", "graphql_public"]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.taxonomy).toBe("pg_graphql introspection enabled in production");
  });

  // ATC-prod live state (2026-07-10): pg_graphql installed_version=null — the negative case.
  it("does not flag when pg_graphql is not installed", () => {
    expect(checkGraphqlIntrospection(false, ["public", "graphql_public"])).toEqual([]);
  });

  it("does not flag when graphql_public is not exposed", () => {
    expect(checkGraphqlIntrospection(true, ["public"])).toEqual([]);
  });
});

describe("compareVersions", () => {
  it("orders numeric dotted versions and tolerates a v prefix / short parts", () => {
    expect(compareVersions("2.160.0", "2.185.0")).toBe(-1);
    expect(compareVersions("v2.185.0", "2.185.0")).toBe(0);
    expect(compareVersions("2.200.0", "2.185.0")).toBe(1);
    expect(compareVersions("2.170", "2.170.0")).toBe(0);
  });
});

describe("checkGotrueVersion", () => {
  it("flags the OIDC bypass on an old version with Apple/Azure enabled", () => {
    const findings = checkGotrueVersion({ version: "2.170.0", appleEnabled: true });
    expect(findings.map((f) => f.taxonomy)).toContain("Self-hosted GoTrue OIDC issuer bypass");
  });

  it("does not flag the OIDC bypass without Apple/Azure enabled", () => {
    const findings = checkGotrueVersion({ version: "2.170.0", appleEnabled: false, azureEnabled: false });
    expect(findings.map((f) => f.taxonomy)).not.toContain("Self-hosted GoTrue OIDC issuer bypass");
  });

  it("flags email-link poisoning inside the 2.67.1–2.163.0 range", () => {
    const findings = checkGotrueVersion({ version: "2.100.0" });
    expect(findings.map((f) => f.taxonomy)).toContain("Self-hosted GoTrue email-link poisoning");
  });

  it("does not flag a patched version", () => {
    expect(checkGotrueVersion({ version: "2.185.0", appleEnabled: true })).toEqual([]);
  });

  it("returns nothing when the version is unknown", () => {
    expect(checkGotrueVersion({ version: null, appleEnabled: true })).toEqual([]);
  });
});

describe("checkCronJobs", () => {
  const baseJob: CronJob = {
    jobid: 1,
    schedule: "*/5 * * * *",
    command: "select public.rollup_daily_stats();",
    nodename: "localhost",
    database: "postgres",
    username: "postgres",
    active: true,
    isSuperuser: false,
  };

  it("flags a job running as a superuser role", () => {
    const findings = checkCronJobs([{ ...baseJob, isSuperuser: true }]);
    expect(findings.map((f) => f.taxonomy)).toContain("pg_cron job runs as a superuser role");
  });

  it("does not flag a job running as a non-superuser role", () => {
    expect(checkCronJobs([baseJob]).map((f) => f.taxonomy)).not.toContain("pg_cron job runs as a superuser role");
  });

  it("flags a job whose command calls a known SECURITY DEFINER function", () => {
    const findings = checkCronJobs([baseJob], ["rollup_daily_stats"]);
    expect(findings.map((f) => f.taxonomy)).toContain("pg_cron job calls a SECURITY DEFINER function");
  });

  // GitLab #3848: the whole command is quoted, so a job that also sends a key in a header carried the key into the report.
  it("hides a credential in the quoted command and keeps the statements around it (GitLab #3848)", () => {
    const planted = "madeUpValue0000Planted";
    const command = `select net.http_post(url := 'https://hooks.example/x', headers := '{"Authorization": "Bearer ${planted}"}'::jsonb); select public.rollup_daily_stats();`;
    const findings = checkCronJobs([{ ...baseJob, command }], ["rollup_daily_stats"]);
    expect(findings.map((f) => f.id)).toEqual(["SB-CRON-DEFINER-1"]);
    expect(findings[0]!.evidence).toContain("select net.http_post(url := 'https://hooks.example/x'");
    expect(findings[0]!.evidence).toContain("select public.rollup_daily_stats();");
    expect(JSON.stringify(findings)).not.toContain(planted);
  });

  // Review 492-S2-1 (GitLab #3893): any text can be scheduled, also one the server only fails to run.
  it.each([
    "PGPASSWORD=<V> psql -h db -c 'select rollup_daily_stats()'", "export PGPASSWORD=<V>; psql -c 'select rollup_daily_stats()'", "API_KEY=<V> curl https://h/rollup_daily_stats()",
    "psql host=db user=u password=<V> -c 'select rollup_daily_stats()'", "host=db user=u password=<V> dbname=d; select rollup_daily_stats()",
    "select rollup_daily_stats() host=db user=u password=<V>", "select rollup_daily_stats(), host=db user=u password=<V>", "select dblink_connect(host=db password=<V>), rollup_daily_stats()",
    "# password = <V>\nselect rollup_daily_stats()", "// password = <V>\nselect rollup_daily_stats()", "select rollup_daily_stats(); # password = <V>", "select rollup_daily_stats(); password = <V>",
    "select rollup_daily_stats() &password=<V>", "https://h/rollup_daily_stats()?token=<V>", "@daily token=<V> rollup_daily_stats()", "select rollup_daily_stats(p_token := <V>)", "select rollup_daily_stats() where token = <V>",
  ])("hides a bare value in a scheduled text that is not SQL, or names no table: %s", (row) => {
    const findings = checkCronJobs([{ ...baseJob, command: row.replace("<V>", "madeupvalue") }], ["rollup_daily_stats"]);
    expect(findings.map((f) => f.id)).toEqual(["SB-CRON-DEFINER-1"]);
    expect(findings[0]!.evidence).not.toContain("madeupvalue");
  });

  // Review 492-S3-1: a word assigned in a DO block need not name anything.
  it.each(["winter_fell", "\"winter_fell\"", "\"winter fell again\""])("hides a word assigned in a scheduled DO block: %s", (word) => {
    const command = (assigned: string): string => `do $$ declare v_code_1 text; begin perform rollup_daily_stats(); password := ${assigned}; password = ${assigned}; update t set token = ${assigned}; end $$`;
    const evidence = (assigned: string): string => checkCronJobs([{ ...baseJob, command: command(assigned) }], ["rollup_daily_stats"])[0]!.evidence;
    expect(evidence(word)).not.toMatch(/winter.fell/);
    for (const name of ["v_code_1", "new.invite_code"]) expect(evidence(name)).toContain(command(name));
  });

  // Review 492-S4-1: the same without a DO block, and behind a MERGE that a loop reads.
  it.each(["winter_fell", "\"winter_fell\"", "\"winter fell again\""])("hides a word assigned by a plain scheduled statement, or in a loop over a MERGE: %s", (word) => {
    for (const command of [
      `update invites set token = ${word}; select rollup_daily_stats()`,
      `insert into invites (id) values (1) on conflict (id) do update set token = ${word}; select rollup_daily_stats()`,
      `do $$ begin perform rollup_daily_stats(); for r in merge into t using s on t.id = s.id when matched then update set a = 1 returning t.id loop token = ${word}; end loop; end $$`,
    ]) {
      const evidence = checkCronJobs([{ ...baseJob, command }], ["rollup_daily_stats"])[0]!.evidence;
      expect(evidence).not.toMatch(/winter.fell/);
      expect(evidence).toContain("[REDACTED]");
    }
  });

  it("prints a scheduled statement's comparison with a column (GitLab #3893)", () => {
    const command = "delete from invites where token = used_token; select rollup_daily_stats();";
    expect(checkCronJobs([{ ...baseJob, command }], ["rollup_daily_stats"])[0]!.evidence).toContain(command);
  });

  it("does not flag when the command calls no known SECURITY DEFINER function", () => {
    const findings = checkCronJobs([baseJob], ["some_other_function"]);
    expect(findings.map((f) => f.taxonomy)).not.toContain("pg_cron job calls a SECURITY DEFINER function");
  });

  it("flags a command embedding a JWT-shaped secret literal", () => {
    const job = { ...baseJob, command: `select net.http_post('https://api.example.com', headers := '{"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop.signaturepart"}');` };
    const findings = checkCronJobs([job]);
    expect(findings.map((f) => f.taxonomy)).toContain("pg_cron job embeds a secret-shaped literal");
  });

  it("does not flag a plain command with no secret-shaped literal", () => {
    expect(checkCronJobs([baseJob]).map((f) => f.taxonomy)).not.toContain("pg_cron job embeds a secret-shaped literal");
  });

  it("returns no findings for a job with no privileged/definer/secret signal", () => {
    expect(checkCronJobs([baseJob])).toEqual([]);
  });
});

describe("checkUnsignedWebhookHandlers", () => {
  it("flags a webhook-named function with no signature check", () => {
    const findings = checkUnsignedWebhookHandlers([{ name: "stripe-webhook", content: `export default async (req) => { const body = await req.json(); }` }]);
    expect(findings).toHaveLength(1);
  });

  it("keeps a merely named inline verifier without data-flow proof for review", () => {
    const findings = checkUnsignedWebhookHandlers([{ name: "stripe-webhook", content: `stripe.webhooks.constructEvent(body, sig, secret);` }]);
    expect(findings).toHaveLength(1);
  });

  it("does not flag a non-webhook function even with no signature check", () => {
    expect(checkUnsignedWebhookHandlers([{ name: "resize-image", content: `export default async () => {}` }])).toEqual([]);
  });

  const webhookFixture = (variant: string, names: string[]): SourceInput[] => names.map((name) => ({
    path: `supabase/functions/stripe-webhook/${name}.ts`,
    text: readFileSync(new URL(`./__fixtures__/source-precision/${variant}/${name}.ts.txt`, import.meta.url), "utf8"),
  }));

  const handlerFor = (sources: SourceInput[]) => ({
    name: "stripe-webhook",
    path: sources[0]!.path,
    content: sources[0]!.text,
  });

  it("clears an imported verifier only when raw body, signature and secret resolve to verification before mutation (#2130)", () => {
    const sources = webhookFixture("webhook-valid", ["handler", "shared", "implementation"]);
    sources.push({
      path: "supabase/functions/deno.json",
      text: JSON.stringify({ imports: { "@fixture/shared/stripe": "./stripe-webhook/implementation.ts" } }),
    });
    expect(checkUnsignedWebhookHandlers([handlerFor(sources)], sources)).toEqual([]);
  });

  it.each([
    ["verification removed", "webhook-no-verification"],
    ["verification moved after the effect", "webhook-after-effect"],
  ])("broken twin: %s restores the review candidate (#2130)", (_label, variant) => {
    const sources = webhookFixture(variant, ["handler", "implementation"]);
    const findings = checkUnsignedWebhookHandlers([handlerFor(sources)], sources);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("does not provably guard and precede");
    expect(findings[0]!.precisionTier).toBe("review");
  });

  it.each([
    ["wrong verifier inputs", "implementation", (text: string) => text.replace("verifyStripeSignature(params.rawBody, params.signatureHeader, params.secret)", 'verifyStripeSignature("other-body", "other-signature", "other-secret")')],
    ["conditional verification", "implementation", (text: string) => text.replace("  const valid =", "  if (Math.random() > 0.5) {\n  const valid =").replace('  await params.grantEntitlement', '  }\n  await params.grantEntitlement')],
    ["handler effect before helper", "handler", (text: string) => text.replace("  return processWebhook", '  await database.entitlements.upsert({ userId: "unverified" });\n  return processWebhook')],
    ["missing secret rejection", "handler", (text: string) => text.replace('  if (!secret) throw new Error("Missing webhook secret");', '')],
    ["shadowed environment reader", "handler", (text: string) => 'import { Deno } from "./untrusted.js";\n' + text],
    ["wrong request body", "handler", (text: string) => text.replace("await req.text()", '"unrelated-body"')],
    ["wrong request header", "handler", (text: string) => text.replace('req.headers.get("Stripe-Signature")', '"unrelated-signature"')],
    ["request-controlled secret", "handler", (text: string) => text.replace('Deno.env.get("STRIPE_WEBHOOK_SECRET")', 'req.headers.get("Secret")')],
    ["misnamed raw-body property", "handler", (text: string) => text.replace("    rawBody,", '    rawBody: "unrelated-body",')],
    ["spread override", "handler", (text: string) => text.replace("    rawBody,", '    rawBody, ...other,')],
    ["fake crypto body", "implementation", (text: string) => text.replace("  return timingSafeEqual(expected, v1)", "  return true")],
    ["comparison bypass", "implementation", (text: string) => text.replace("  return diff === 0", "  return true")],
    ["wrong HMAC body", "implementation", (text: string) => text.replace('`${timestamp}.${rawBody}`', '`${timestamp}.unrelated`')],
    ["wrong HMAC secret", "implementation", (text: string) => text.replace("new TextEncoder().encode(secret)", 'new TextEncoder().encode("unrelated")')],
    ["catching failed verification", "implementation", (text: string) => text.replace("  const valid =", "  try {\n  const valid =").replace('  await params.grantEntitlement', '  } catch {}\n  await params.grantEntitlement')],
    ["finally effect on rejection", "implementation", (text: string) => text.replace("  const valid =", "  try {\n  const valid =").replace('  await params.grantEntitlement', '  } finally { await params.grantEntitlement("unverified"); }\n  await params.grantEntitlement')],
    ["unrelated verified decoy", "handler", (text: string) => text.replace("export async function handle", "async function decoy") + '\nexport async function handle(req) { return database.entitlements.upsert(await req.json()); }'],
    ["second unverified exported entry", "handler", (text: string) => text + '\nexport default async (req) => database.entitlements.upsert(await req.json());'],
  ])("retains %s as an explicit unresolved provenance candidate (#2130)", (_label, changed, transform) => {
    const sources = webhookFixture("webhook-valid", ["handler", "implementation"]);
    sources[0]!.text = sources[0]!.text.replace("./shared.js", "./implementation.js");
    const source = sources.find((item) => item.path.endsWith(`/${changed}.ts`))!;
    source.text = transform(source.text);
    const findings = checkUnsignedWebhookHandlers([handlerFor(sources)], sources);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.precisionTier).toBe("review");
    expect(findings[0]!.evidence).toContain("verification");
  });

  it("never accepts a declared verifier by its name (#2130)", () => {
    const sources = webhookFixture("webhook-valid", ["handler", "implementation"]);
    sources[0]!.text = sources[0]!.text.replace("./shared.js", "./implementation.js");
    sources[1]!.text = 'declare function verifyStripeSignature(...args: unknown[]): Promise<boolean>;\n' + sources[1]!.text.slice(sources[1]!.text.indexOf("export async function processWebhook"));
    expect(checkUnsignedWebhookHandlers([handlerFor(sources)], sources)).toHaveLength(1);
  });

  it("accepts the complete evidenced helper with an omitted optional clock argument (#2130)", () => {
    const sources = webhookFixture("webhook-valid", ["handler", "implementation"]);
    sources[0]!.text = sources[0]!.text.replace("./shared.js", "./implementation.js");
    sources[1]!.text = sources[1]!.text.replace("params.signatureHeader, params.secret)", "params.signatureHeader, params.secret, undefined, params.nowMs)");
    expect(checkUnsignedWebhookHandlers([handlerFor(sources)], sources)).toEqual([]);
  });

  it("does not clear on an unrelated verifier import that the handler never calls (#2130)", () => {
    const sources = webhookFixture("webhook-unrelated-import", ["handler", "verification"]);
    const findings = checkUnsignedWebhookHandlers([handlerFor(sources)], sources);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("Imported verification provenance was not proved");
  });

  it("retains an unresolved imported call as an explicit candidate with call provenance (#2130)", () => {
    const handler: SourceInput = {
      path: "supabase/functions/stripe-webhook/index.ts",
      text: `
        import { processWebhook } from "@missing/shared";
        export async function handle(req: Request) {
          const rawBody = await req.text();
          const signatureHeader = req.headers.get("Stripe-Signature");
          const secret = getSecret();
          return processWebhook({ rawBody, signatureHeader, secret, grantEntitlement });
        }
      `,
    };
    const findings = checkUnsignedWebhookHandlers([{ name: "stripe-webhook", path: handler.path, content: handler.text }], [handler]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("could not be resolved");
    expect(findings[0]!.evidence).toContain("rawBody, signatureHeader, secret");
  });
});
