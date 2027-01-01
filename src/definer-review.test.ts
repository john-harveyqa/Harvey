import { describe, expect, it } from "vitest";
import { definerReviewFindings, needsAuthzReview } from "./definer-review.js";
import { classifyDefinerFunction, type DefinerFunction } from "./definer-classifier.js";

// POSITIVE — P-SECDEF-PRIV-WRITE-NOAUTH: privileged write to profiles.role with no caller check.
const promoteToAdmin: DefinerFunction = {
  schema: "public",
  name: "promote_to_admin",
  argNames: ["target_user_id"],
  exposedTo: ["authenticated"],
  body: "UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id;",
};

// The guarded variant: raises unless the CALLER is already an admin before the write. Reviewed all the same by the
// operator's ruling of 2027-01-01 (GitLab #1245): the role may be held in one tenant and the target sit in another.
const promoteToAdminChecked: DefinerFunction = {
  schema: "public",
  name: "promote_to_admin_checked",
  argNames: ["target_user_id"],
  exposedTo: ["authenticated"],
  body:
    "IF NOT EXISTS (SELECT 1 FROM public.profiles WHERE id = auth.uid() AND role = 'admin') THEN " +
    "RAISE EXCEPTION 'not authorized'; END IF; " +
    "UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id;",
};

// NEGATIVE — the same guard before a write that no parameter picks.
const demoteBannedChecked: DefinerFunction = {
  ...promoteToAdminChecked,
  name: "demote_banned_checked",
  body: promoteToAdminChecked.body.replace("role = 'admin' WHERE id = target_user_id", "role = 'member' WHERE banned"),
};

describe("needsAuthzReview", () => {
  it("flags a privileged write with no caller-auth check", () => {
    expect(needsAuthzReview(promoteToAdmin)).toBe(true);
  });

  it("flags a write of the row a parameter picks after a role read from the caller's own row", () => {
    expect(needsAuthzReview(promoteToAdminChecked)).toBe(true);
  });

  it("clears a privileged write gated on the caller's own identity that no parameter picks", () => {
    expect(needsAuthzReview(demoteBannedChecked)).toBe(false);
  });
});

// GitLab #1245: any auth.uid() in the text used to pass for a check of the caller.
describe("needsAuthzReview looks for a check, not a mention (GitLab #1245)", () => {
  const WRITE = "UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id;";
  const needs = (body: string, exposedTo = ["authenticated"]) => needsAuthzReview({ ...promoteToAdmin, exposedTo, body });

  it.each([
    ["a comment", `-- auth.uid() is checked by the caller\n${WRITE}`],
    ["an audit row", `BEGIN INSERT INTO audit (actor, action) VALUES (auth.uid(), 'promote'); ${WRITE} END;`],
    ["a signed-in test", `BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'sign in'; END IF; ${WRITE} END;`],
    ["a check after the write", `BEGIN ${WRITE} IF NOT EXISTS (SELECT 1 FROM admins WHERE user_id = auth.uid() AND active) THEN RAISE NOTICE 'late'; END IF; END;`],
    ["a check in one branch", `BEGIN IF target_user_id IS NOT NULL THEN ${promoteToAdminChecked.body.split("UPDATE")[0]} END IF; ${WRITE} END;`],
    ["a check whose error is caught", `BEGIN BEGIN ${promoteToAdminChecked.body.split("UPDATE")[0]} EXCEPTION WHEN OTHERS THEN NULL; END; ${WRITE} END;`],
    ["a lookup that only shows the caller has a profile", `DECLARE v uuid; BEGIN SELECT tenant_id INTO v FROM profiles WHERE id = auth.uid(); IF v IS NULL THEN RAISE EXCEPTION 'no'; END IF; ${WRITE} END;`],
    ["a new row for another tenant", "INSERT INTO members (tenant_id, user_id, role) VALUES (target_user_id, auth.uid(), 'owner')"],
    ["one field of a record", "DECLARE r record; BEGIN r.actor := auth.uid(); UPDATE profiles SET role = 'admin' WHERE id = r.target; END;"],
    ["one field of a record, loaded", "DECLARE r record; BEGIN SELECT id INTO r.actor FROM profiles WHERE id = auth.uid(); UPDATE profiles SET role = 'admin' WHERE id = r.target; END;"],
    ["an audit row beside a list the caller sent", "BEGIN INSERT INTO audit (actor) VALUES (auth.uid()); UPDATE profiles p SET role = 'admin' FROM unnest(target_user_id) AS x(id) WHERE p.id = x.id; END;"],
    ["an audit row beside a loop over a list the caller sent", "DECLARE x uuid; BEGIN INSERT INTO audit (actor) VALUES (auth.uid()); FOR x IN SELECT v FROM unnest(target_user_id) v LOOP UPDATE profiles SET role = 'admin' WHERE id = x; END LOOP; END;"],
    ["a check a labelled EXIT goes round", `<<chk>> BEGIN IF target_user_id IS NULL THEN EXIT chk; END IF; ${promoteToAdminChecked.body.split("UPDATE")[0]} END chk; UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id;`],
    ["an audit row before SQL run inside a condition", "BEGIN INSERT INTO audit (actor) VALUES (auth.uid()); IF dblink_exec('main', format('update public.profiles set role = %L', 'admin')) = 'UPDATE 1' THEN RETURN; END IF; END;"],
    ["an audit row, with the write in a place that is not followed", "BEGIN INSERT INTO audit (actor) VALUES (auth.uid()); RETURN; UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id; END;"],
    ["SQL kept in a string", "BEGIN PERFORM auth.uid(); EXECUTE 'update profiles set role = ''admin'' where true'; END;"],
    ["a write inside a WITH list", "WITH w AS (UPDATE profiles SET role = 'admin' RETURNING id) SELECT * FROM w WHERE id = auth.uid()"],
  ])("keeps a write whose auth reference is %s", (_, body) => {
    expect(needs(body)).toBe(true);
  });

  it.each([
    ["a role read first", `DECLARE v text; BEGIN SELECT role INTO v FROM profiles WHERE id = auth.uid(); IF v IS DISTINCT FROM 'admin' THEN RAISE EXCEPTION 'no'; END IF; ${WRITE} END;`],
    ["FOUND after a lookup", `BEGIN PERFORM 1 FROM profiles WHERE id = auth.uid() AND role = 'admin'; IF NOT FOUND THEN RAISE EXCEPTION 'no'; END IF; ${WRITE} END;`],
    ["a flag set from EXISTS", `DECLARE v boolean; BEGIN SELECT EXISTS (SELECT 1 FROM profiles WHERE id = auth.uid() AND role = 'admin') INTO v; IF NOT v THEN RETURN; END IF; ${WRITE} END;`],
    ["the write inside the checked branch", `BEGIN IF EXISTS (SELECT 1 FROM profiles WHERE id = auth.uid() AND role = 'admin') THEN ${WRITE} END IF; END;`],
    ["a helper given the caller's id", `BEGIN IF NOT public.has_role(auth.uid(), 'admin') THEN RAISE EXCEPTION 'no'; END IF; ${WRITE} END;`],
    ["a new row of the caller's own", "INSERT INTO posts (user_id, body) VALUES (auth.uid(), 'hello')"],
    ["the caller's address, against the invitation's", `DECLARE mine text; invite invitations; BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'sign in'; END IF; SELECT email INTO mine FROM auth.users WHERE id = auth.uid(); SELECT * INTO invite FROM invitations WHERE token = target_user_id; IF lower(invite.email) <> lower(mine) THEN RAISE EXCEPTION 'no'; END IF; ${WRITE} END;`],
    ["the owner of the row, read first", `DECLARE v uuid; BEGIN SELECT owner_id INTO v FROM profiles WHERE id = target_user_id; IF v IS DISTINCT FROM auth.uid() THEN RAISE EXCEPTION 'no'; END IF; ${WRITE} END;`],
  ])("asks for a review of a write checked by %s, which no pattern names (GitLab #1245)", (_, body) => {
    expect(needs(body)).toBe(true);
  });

  it.each([
    ["the role guard", `BEGIN ${demoteBannedChecked.body} END;`],
    ["its own WHERE", "UPDATE public.profiles SET name = 'x' WHERE id = target_user_id AND owner_id = auth.uid();"],
    ["its own WHERE, behind a condition", "BEGIN IF target_user_id IS NOT NULL THEN DELETE FROM public.sessions WHERE user_id = auth.uid(); END IF; END;"],
  ])("clears a write checked by %s", (_, body) => {
    expect(needs(body)).toBe(false);
  });

  it("asks for a review of a `<> auth.uid()` guard whoever can call it", () => {
    const body = "BEGIN IF target_user_id <> auth.uid() THEN RAISE EXCEPTION 'no'; END IF; UPDATE profiles SET name = 'x' WHERE id = target_user_id; END;";
    expect(needs(body, ["authenticated"])).toBe(true);
    expect(needs(body, ["anon", "authenticated"])).toBe(true);
  });

  it("does not take a row lock for a write in a body that names the caller", () => {
    expect(needs("SELECT * FROM profiles WHERE id = target_user_id AND auth.uid() IS NOT NULL FOR UPDATE;")).toBe(false);
  });
});

describe("definerReviewFindings", () => {
  it("names the function and the reason for an incidental auth reference, and leaves out a checked write and a read (GitLab #1245)", () => {
    const audited: DefinerFunction = {
      ...promoteToAdmin,
      name: "promote_with_audit",
      body: `BEGIN INSERT INTO audit (actor) VALUES (auth.uid()); ${promoteToAdmin.body} END;`,
    };
    const readOnly: DefinerFunction = { ...promoteToAdmin, name: "read_profile", body: "SELECT * FROM profiles WHERE id = target_user_id AND auth.uid() IS NOT NULL;" };
    const findings = definerReviewFindings([readOnly, audited, demoteBannedChecked, promoteToAdmin]);
    expect(findings.map((f) => [f.id, f.location, f.title])).toEqual([
      ["M1-DEF-AUTHZ-01", "public.promote_with_audit", "SECURITY DEFINER public.promote_with_audit — caller-authorization review"],
      ["M1-DEF-AUTHZ-02", "public.promote_to_admin", "SECURITY DEFINER public.promote_to_admin — caller-authorization review"],
    ]);
    expect(findings[0]!.evidence).toContain("names auth.uid()/auth.jwt(), but no recognised check limits it to an authorized caller (the INSERT is not limited");
    expect(findings[1]!.evidence).toContain("with no auth.uid()/auth.jwt() check on the caller before it runs");
    expect(findings.every((f) => f.precisionTier === "review")).toBe(true);
  });

  it("emits a review-tier finding only for the unauthorized privileged write", () => {
    const findings = definerReviewFindings([promoteToAdmin, demoteBannedChecked]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location).toBe("public.promote_to_admin");
    expect(findings[0]?.precisionTier).toBe("review");
    expect(findings[0]?.confidence).toBe("Review");
  });

  it("carries the function body into the evidence for offline adjudication", () => {
    const findings = definerReviewFindings([promoteToAdmin]);
    expect(findings[0]?.evidence).toContain("UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id;");
  });

  // GitLab #3845: evidence is printed in the client report as it stands, so a credential in the body must be hidden here.
  it("hides a credential in the body and keeps the statements a reviewer judges", () => {
    const planted = "madeUpValue0000Planted";
    const findings = definerReviewFindings([{
      ...promoteToAdmin,
      body: `PERFORM net.http_post(url := 'https://hooks.example/x', headers := jsonb_build_object('Authorization', 'Bearer ${planted}')); ${promoteToAdmin.body}`,
    }]);
    expect(findings).toHaveLength(1);
    expect(JSON.stringify(findings)).not.toContain(planted);
    expect(findings[0]?.evidence).toContain("PERFORM net.http_post(url := 'https://hooks.example/x'");
    expect(findings[0]?.evidence).toContain("UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id;");
  });
});

// The rules main used before GitLab #1245. The new reader may add findings; it may not take one away.
describe("no finding of the rules it replaced is lost (GitLab #1245)", () => {
  const WRITES = /\b(update|insert\s+into|delete\s+from|grant)\b/i;
  const NAMES_CALLER = /auth\.(uid|jwt)\s*\(\)/i;
  const COMPARES = /(=|<>|!=|in\s*\()\s*auth\.(uid|jwt)\s*\(\)|auth\.(uid|jwt)\s*\(\)\s*(->>?\s*'[^']*'\s*)?(=|<>|!=|::)/i;
  const before = ["", "INSERT INTO audit (actor) VALUES (auth.uid());", "IF auth.uid() IS NULL THEN RAISE EXCEPTION 'no'; END IF;", "IF p_id IS DISTINCT FROM auth.uid() THEN RAISE EXCEPTION 'no'; END IF;", "IF NOT is_member(p_id, auth.uid()) THEN RETURN; END IF;", "-- owner = auth.uid()\n", "<<b>> BEGIN IF p_id IS NULL THEN EXIT b; END IF; RAISE EXCEPTION 'no'; END b;", "RETURN;"];
  const uses = [
    "RETURN QUERY SELECT * FROM public.records WHERE tenant_id = p_id;",
    "RETURN QUERY SELECT * FROM public.records WHERE tenant_id = p_id AND auth.uid() IS NOT NULL;",
    "RETURN QUERY SELECT * FROM public.records r WHERE r.tenant_id = p_id AND (SELECT auth.uid()) = r.owner_id;",
    "RETURN QUERY SELECT r.* FROM public.records r JOIN unnest(p_id) t(id) ON r.tenant_id = t.id;",
    "UPDATE public.profiles SET role = 'admin' WHERE id = p_id;",
    "UPDATE public.profiles p SET role = 'admin' FROM unnest(p_id) x(id) WHERE p.id = x.id;",
    "UPDATE public.profiles p SET role = r.role FROM jsonb_to_recordset(p_id) r(id uuid, role text) WHERE p.id = r.id;",
    "DELETE FROM public.members WHERE id IN (SELECT x FROM unnest(p_id) x);",
    "DELETE FROM public.members m USING unnest(p_id) x(id) WHERE m.id = x.id;",
    "INSERT INTO public.members (user_id) SELECT x FROM jsonb_array_elements_text(p_id) x;",
    "WITH ids AS (SELECT x FROM unnest(p_id) x) UPDATE public.profiles SET role = 'admin' WHERE id IN (SELECT x FROM ids);",
    "FOR x IN SELECT v FROM unnest(p_id) v LOOP DELETE FROM public.members WHERE id = x; END LOOP;",
    "IF EXISTS (SELECT 1 FROM unnest(p_id) v WHERE v IS NOT NULL) THEN DELETE FROM public.members; END IF;",
    "IF dblink_exec('main', 'update public.profiles set role = 1') = 'UPDATE 1' THEN RETURN; END IF;",
    "SELECT * FROM public.records WHERE id = p_id FOR UPDATE;",
    "RAISE EXCEPTION 'cannot update %', p_id;",
  ];

  it("over every pair of a first statement and a use of the parameter", () => {
    let flagged = 0;
    let reviewed = 0;
    for (const first of before) for (const use of uses) {
      const fn: DefinerFunction = { schema: "public", name: "f", argNames: ["p_id"], exposedTo: ["anon", "authenticated"], body: `BEGIN ${first} ${use} END;` };
      const verdict = classifyDefinerFunction(fn).verdict;
      if (/\bp_id\b/.test(fn.body) && !COMPARES.test(fn.body)) { flagged++; expect(verdict, fn.body).toBe("flag"); }
      if (WRITES.test(fn.body) && !NAMES_CALLER.test(fn.body)) {
        reviewed++;
        expect(needsAuthzReview(fn), fn.body).toBe(true);
        expect(verdict, fn.body).not.toBe("ok");
      }
    }
    expect([flagged, reviewed]).toEqual([108, 36]);
  });
});
