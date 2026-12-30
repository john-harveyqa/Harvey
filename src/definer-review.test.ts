import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { extractBody, runDetectDeeper } from "./cli/detect-deeper.js";
import { checkMigrationDefinerAuthz } from "./scan/supabase-static.js";
import { parseDefinerFunctions } from "./migration-sql-parse.js";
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
  // The live query reads the language from the catalog (src/secret-redact-sql.pg.test.ts), never from the definition.
  const live = (definition: string, language: string): string =>
    definerReviewFindings([{ schema: "public", name: "f", argNames: [], exposedTo: ["anon"], body: extractBody(definition), language: language.replaceAll("'", "").toLowerCase() }])[0]!.evidence;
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
      expect(live(definition, language)).not.toContain(V);
      expect(migration(definition)).not.toContain(V);
    }
  });

  it.each(["sql", "plpgsql", "'plpgsql'", "PLPGSQL"])("prints a comparison with a name in a %s body, and hides its setting", (language) => {
    for (const definition of defined(language, `begin if tg_op = 'UPDATE' then set local app.jwt_secret = ${V}; end if; update t set a = 1 where token = invite_code; end`)) {
      for (const evidence of [live(definition, language), migration(definition)]) {
        expect(evidence).toContain("where token = invite_code");
        expect(evidence).toContain("set local app.jwt_secret = [REDACTED]");
      }
    }
  });

  // Review 492-S3-1: Postgres stores an assignment of a word that names nothing, so a value can stand there.
  it("hides an assigned word that names nothing, and prints a parameter, a variable and a qualified name", () => {
    const body = (word: string): string => `declare v_code_1 text; begin v_token := ${word}; update t set token = ${word} where id = 1; end`;
    const migrated = (word: string): string => definerReviewFindings([{ ...parseDefinerFunctions(`create function public.f(p_code_1 text) returns void security definer as $b$${body(word)}$b$ language plpgsql;`)[0]!, exposedTo: ["anon"] }])[0]!.evidence;
    const deployed = (word: string): string => definerReviewFindings([{ schema: "public", name: "f", argNames: ["p_code_1"], exposedTo: ["anon"], body: body(word), language: "plpgsql" }])[0]!.evidence;
    for (const evidence of [migrated, deployed]) {
      for (const word of ["winter_fell", "\"winter_fell\"", "\"winter fell again\""]) {
        expect(evidence(word)).not.toMatch(/winter.fell/);
        expect(evidence(word).match(/\[REDACTED\]/g)).toHaveLength(2);
      }
      for (const word of ["p_code_1", "v_code_1", "new.invite_code"]) expect(evidence(word)).toContain(body(word));
    }
  });

  it("does not guess a language", () => {
    expect(definerReviewFindings([{ ...promoteToAdmin, body: "update t set a = 1 where token = invite_code" }])[0]!.evidence).not.toContain("invite_code");
  });

  // Review 492-S2-2: words in a comment or a string are the client's text and decide nothing.
  it.each([
    ["the old header in a block comment", "language plpython3u security definer /* create function public.f() returns void language sql */ as"],
    ["a remark in a block comment", "language plpython3u security definer\n/* a create function in language sql was too slow */\nas"],
    ["a line comment", "language plpython3u security definer -- create function f() language sql\nas"],
    ["a setting's string", "language plpython3u security definer set app.note to 'create function language sql ' as"],
    ["a setting's string beside a comment mark", "security definer set app.a to '/*' language plpython3u set app.b to '*/ language sql ' as"],
    ["a default's string", "security definer language plpython3u set app.a to 'create function f() language sql as' as"],
  ])("reads the language of a migration's function past %s", (_name, clauses) => {
    // A body that reads as SQL too, so only the language keeps the value hidden.
    const sql = `create function public.f(p text default 'language sql') returns void ${clauses} $b$select(api_token = "madeupvalue"); update t set a = 1;$b$;\n`;
    expect(parseDefinerFunctions(sql)[0]!.language).toBe("plpython3u");
    expect(migration(sql)).not.toContain("madeupvalue");
    expect(migration(sql.replaceAll("plpython3u", "sql"))).toContain("madeupvalue");
  });

  it.each(["plpython3u", "plv8"])("takes a deployed function's language from the catalog, not from its definition: %s", async (language) => {
    const row = {
      schema: "public", name: "f", arg_names: [], exposed_to: ["anon"], language,
      full_definition: `CREATE OR REPLACE FUNCTION public.f()\n RETURNS void\n LANGUAGE ${language}\n SECURITY DEFINER\n SET app.note TO 'create function language sql '\nAS $function$select(api_token = "madeupvalue"); update t set a = 1;$function$\n`,
    };
    const { findings } = await runDetectDeeper({ unsafe: async (text: string) => (text.includes("pg_language") ? [row] : []) } as never);
    const review = findings.find((finding) => finding.id.startsWith("M1-DEF-AUTHZ-"))!;
    expect(review.evidence).toContain("api_token");
    expect(review.evidence).not.toContain("madeupvalue");
  });
});
