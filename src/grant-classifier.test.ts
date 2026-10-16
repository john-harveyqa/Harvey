import { describe, expect, it } from "vitest";
import { classifyNoPolicyTable, grantFindings, type NoPolicyTable, type RoleAuthority } from "./grant-classifier.js";

// Fixtures modeled on docs/example-report-atc.md F-03 (13 RLS-no-policy tables,
// mostly deny-all-by-design; tier_definitions/stripe_price_map/pricing_* called
// out to confirm) and the issue's ATC calibration note (11 of 13 locked, 2 flagged).

const ordinary = (role: string): RoleAuthority => ({ role, superuser: false, bypassRls: false, ownerAccess: false });
const clientAuthority = [ordinary("anon"), ordinary("authenticated")];

const serviceRoleOnly: NoPolicyTable = {
  schema: "public",
  table: "webhook_events",
  grants: [
    { grantee: "service_role", privilege: "SELECT" },
    { grantee: "service_role", privilege: "INSERT" },
  ],
  queriedByClientCode: false,
};

const grantedButUnread: NoPolicyTable = {
  schema: "public",
  table: "internal_audit_log",
  grants: [
    { grantee: "authenticated", privilege: "SELECT" },
    { grantee: "service_role", privilege: "SELECT" },
  ],
  queriedByClientCode: false,
  forced: false,
  authority: clientAuthority,
};

const grantedAndQueried: NoPolicyTable = {
  schema: "public",
  table: "pricing_tiers",
  grants: [{ grantee: "anon", privilege: "SELECT" }],
  queriedByClientCode: true,
  forced: false,
  authority: clientAuthority,
};

describe("classifyNoPolicyTable", () => {
  it("clears a table with no client-facing SELECT grant as deny-all by design", () => {
    const v = classifyNoPolicyTable(serviceRoleOnly);
    expect(v.verdict).toBe("ok");
    expect(v.clientSelectGrant).toBe(false);
  });

  it("flags a client SELECT grant with no policy and no client reader as a vestigial deny-by-default grant", () => {
    const v = classifyNoPolicyTable(grantedButUnread);
    expect(v.verdict).toBe("flag");
    expect(v.rlsBypassed).toBe(false);
    expect(v.reason).toContain("RLS deny-by-default");
    expect(v.reason).toContain("not exposure");
    expect(v.reason).toContain("vestigial");
  });

  it("flags a client SELECT grant with no policy where client code actually queries the table — the read is silently broken", () => {
    const v = classifyNoPolicyTable(grantedAndQueried);
    expect(v.verdict).toBe("flag");
    expect(v.reason).toContain("silently returning zero rows");
  });

  // #1308: deny-by-default is a claim about the role, not the grant.
  it.each([
    ["BYPASSRLS", { bypassRls: true }, false, "has BYPASSRLS"],
    ["superuser", { superuser: true }, false, "is a superuser"],
    ["owner without FORCE RLS", { ownerAccess: true }, false, "owns the table"],
  ])("reports an unrestricted read, not deny-by-default, when the client role is %s", (_label, attrs, forced, phrase) => {
    const v = classifyNoPolicyTable({ ...grantedButUnread, forced, authority: [{ ...ordinary("authenticated"), ...attrs }] });
    expect(v.verdict).toBe("flag");
    expect(v.rlsBypassed).toBe(true);
    expect(v.reason).toContain(phrase);
    expect(v.reason).not.toContain("deny-by-default");
  });

  it("keeps an owner bound by RLS when FORCE ROW LEVEL SECURITY is on", () => {
    const v = classifyNoPolicyTable({ ...grantedButUnread, forced: true, authority: [{ ...ordinary("authenticated"), ownerAccess: true }] });
    expect(v.rlsBypassed).toBe(false);
    expect(v.reason).toContain("FORCE ROW LEVEL SECURITY is on");
  });

  it.each([
    ["no authority at all", { forced: undefined, authority: undefined }],
    ["FORCE RLS unknown", { forced: undefined }],
    ["the granted role missing from the authority list", { authority: [ordinary("anon")] }],
  ])("refuses to assert deny-by-default or exposure with %s", (_label, change) => {
    const v = classifyNoPolicyTable({ ...grantedButUnread, ...change });
    expect(v.verdict).toBe("ambiguous");
    expect(v.reason).toContain("neither deny-by-default nor exposure is established");
  });

  it("surfaces over-broad TRUNCATE/REFERENCES grants independent of the main verdict", () => {
    const v = classifyNoPolicyTable({
      ...serviceRoleOnly,
      grants: [...serviceRoleOnly.grants, { grantee: "authenticated", privilege: "TRUNCATE" }],
    });
    expect(v.verdict).toBe("ok");
    expect(v.overBroadGrants).toEqual(["authenticated: TRUNCATE"]);
  });
});

describe("grantFindings", () => {
  it("reports a per-table verdict, not a blanket finding across all RLS-no-policy tables", () => {
    const verdicts = [serviceRoleOnly, grantedButUnread, grantedAndQueried].map(classifyNoPolicyTable);
    const findings = grantFindings(verdicts);
    expect(findings.map((f) => f.location)).toEqual(["public.internal_audit_log", "public.pricing_tiers"]);
  });

  it("does not emit a finding for the deny-all-by-design table", () => {
    const verdicts = [serviceRoleOnly].map(classifyNoPolicyTable);
    expect(grantFindings(verdicts)).toHaveLength(0);
  });

  it("separates missing-policy inventory from proven exposure in title and severity (#1308)", () => {
    const [vestigial, broken, bypassed, unknown] = grantFindings([
      grantedButUnread,
      grantedAndQueried,
      { ...grantedButUnread, table: "bypassed", authority: [{ ...ordinary("authenticated"), bypassRls: true }] },
      { ...grantedButUnread, table: "unknown", authority: undefined, forced: undefined },
    ].map(classifyNoPolicyTable));
    expect([vestigial?.severity, broken?.severity, bypassed?.severity, unknown?.severity]).toEqual(["Low", "Medium", "High", "Low"]);
    expect(vestigial?.title).toContain("deny-by-default");
    expect(broken?.title).toContain("deny-by-default");
    expect(bypassed?.title).toContain("every row is readable");
    expect(unknown?.title).toContain("not established");
    expect(vestigial?.impact).toContain("not a data leak");
    expect(bypassed?.impact).not.toContain("not a data leak");
  });

  it("emits a separate low-severity finding for an over-broad grant even on an otherwise-OK table", () => {
    const overBroad: NoPolicyTable = {
      ...serviceRoleOnly,
      grants: [...serviceRoleOnly.grants, { grantee: "anon", privilege: "REFERENCES" }],
    };
    const findings = grantFindings([classifyNoPolicyTable(overBroad)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toContain("Over-broad grant");
    expect(findings[0]?.severity).toBe("Low");
  });
});
