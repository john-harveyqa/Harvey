import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { extractBody, extractLanguage } from "./cli/detect-deeper.js";
import { statedLanguage } from "./definer-classifier.js";
import { checkMigrationDefinerAuthz } from "./scan/supabase-static.js";
import { definerReviewFindings, needsAuthzReview } from "./definer-review.js";
import type { DefinerFunction } from "./definer-classifier.js";

// POSITIVE — P-SECDEF-PRIV-WRITE-NOAUTH: privileged write to profiles.role with no caller check.
const promoteToAdmin: DefinerFunction = {
  schema: "public",
  name: "promote_to_admin",
  argNames: ["target_user_id"],
  exposedTo: ["authenticated"],
  body: "UPDATE public.profiles SET role = 'admin' WHERE id = target_user_id;",
};

// NEGATIVE — the guarded variant: raises unless the CALLER is already an admin before the write.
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

describe("needsAuthzReview", () => {
  it("flags a privileged write with no caller-auth check", () => {
    expect(needsAuthzReview(promoteToAdmin)).toBe(true);
  });

  it("clears a privileged write gated on the caller's own identity", () => {
    expect(needsAuthzReview(promoteToAdminChecked)).toBe(false);
  });
});

describe("definerReviewFindings", () => {
  it("emits a review-tier finding only for the unauthorized privileged write", () => {
    const findings = definerReviewFindings([promoteToAdmin, promoteToAdminChecked]);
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

// GitLab #3893: the review quotes the body alone, so the function's language must come with it from both feeds. Made-up values.
describe("a definer body is read as SQL only when its language is SQL (GitLab #3893)", () => {
  const V = "winter_fell";
  const live = (definition: string): string =>
    definerReviewFindings([{ schema: "public", name: "f", argNames: [], exposedTo: ["anon"], body: extractBody(definition), language: extractLanguage(definition) }])[0]!.evidence;
  const migration = (definition: string): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-definer-language-"));
    try {
      mkdirSync(join(dir, "supabase", "migrations"), { recursive: true });
      // A function before it, so the parser's match starts in one that names another language.
      writeFileSync(join(dir, "supabase", "migrations", "1.sql"), `create function public.a() returns int language sql as $$ select 1 $$;\n${definition}`);
      const findings = checkMigrationDefinerAuthz(dir);
      expect(findings).toHaveLength(1);
      return findings[0]!.evidence;
    } finally {
      rmSync(dir, { recursive: true });
    }
  };
  const defined = (language: string, body: string): string[] => [
    `CREATE OR REPLACE FUNCTION public.f()\n RETURNS void\n LANGUAGE ${language}\n SECURITY DEFINER\nAS $function$${body}$function$\n`,
    `create function public.f() returns void security definer as $b$${body}$b$ language ${language};\n`,
    `create function public.f() returns void security definer as $b$${body}$b$ /* ; */ language ${language};\n`,
  ];

  it.each([
    ["a JavaScript string", "plv8", `const secret = "${V}"; plv8.execute("update t set a = 1");`],
    ["a JavaScript string with a blank", "plv8", `const secret = "${V} x"; plv8.execute("update t set a = 1");`],
    ["a JavaScript comment", "plv8", `// password = ${V}\nplv8.execute("update t set a = 1");`],
    ["a JavaScript template", "plv8", `const c = \`host=db password=${V}\`; plv8.execute("update t set a = 1");`],
    ["a Python string", "plpython3u", `api_token = "${V}"\nplpy.execute("update t set a = 1")`],
    ["a Python comment", "plpython3u", `# password = ${V}\nplpy.execute("update t set a = 1")`],
    ["a Perl string", "plperlu", `my $d = qq{host=db password=${V}}; spi_exec_query(qq{update t set a = 1});`],
    ["a shell assignment", "'plsh'", `\nPGPASSWORD=${V}\npsql -c "update t set a = 1"`],
  ])("hides %s, from a live definition and from a migration", (_name, language, body) => {
    for (const definition of defined(language, body)) {
      expect(live(definition)).not.toContain(V);
      expect(migration(definition)).not.toContain(V);
    }
  });

  it.each(["sql", "plpgsql", "'plpgsql'", "PLPGSQL"])("prints a comparison with a name in a %s body, and hides its setting", (language) => {
    for (const definition of defined(language, `begin if tg_op = 'UPDATE' then set local app.jwt_secret = ${V}; end if; update t set a = 1 where token = invite_code; end`)) {
      for (const evidence of [live(definition), migration(definition)]) {
        expect(evidence).toContain("where token = invite_code");
        expect(evidence).toContain("set local app.jwt_secret = [REDACTED]");
      }
    }
  });

  it("does not guess a language", () => {
    expect(definerReviewFindings([{ ...promoteToAdmin, body: "update t set a = 1 where token = invite_code" }])[0]!.evidence).not.toContain("invite_code");
    expect(statedLanguage("create function f() language sql as ", "")).toBe("sql");
    for (const [before, after] of [
      ["create function f() returns int as ", ";"],
      ["create function f() language sql as ", " language plv8;"],
      ["create function f() /* language sql */ language plv8 as ", ""],
      ["create function f() language E'sql' as ", ""],
      ["create function f() language sql default ", ""],
      [`create function f(${"a int, ".repeat(700)}b int) language sql as `, ""],
      ["create function f() language sql as $$ $$; create function g() as ", ";"],
    ] as const) expect(statedLanguage(before, after), before.slice(0, 80) + after).toBeUndefined();
  });
});
