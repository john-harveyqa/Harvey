import { describe, expect, it } from "vitest";
import { dollarMarks, routineBodies } from "./sql-routines.js";

// The language found for each body, in the text's order, by the body's own text.
const read = (sql: string): Record<string, string | undefined> =>
  Object.fromEntries([...routineBodies(sql)].map(([at, language]) => [/^[^$]*/.exec(sql.slice(at))![0].trim(), language]));

describe("routineBodies reads a body's language from its statement's own words (GitLab #3893)", () => {
  it.each<[string, Record<string, string | undefined>]>([
    ["create function f() returns int language SQL as $$ a $$", { a: "sql" }],
    ["create or replace procedure f() as $x$ a $x$ language 'plpgsql';", { a: "plpgsql" }],
    ["create function f() returns void language \"plv8\" as $$ a $$", { a: "plv8" }],
    ["do $$ a $$; do language plpgsql $$ b $$; do $$ c $$ language plv8", { a: "plpgsql", b: "plpgsql", c: "plv8" }],
    ["create function f() as $$ a $$", { a: undefined }],
    ["create function f() language plv8 as $$ a $$ language sql", { a: undefined }],
    ["create function f(language sql) returns table (language sql) as $$ a $$ language plv8", { a: "plv8" }],
    ["create function f() as $$ a $$ /* ; language sql */ language -- sql\n plv8", { a: "plv8" }],
    ["create function f() as $$ a $$ set x to 'language sql; ' language plv8", { a: "plv8" }],
    ["create function f() as $$ a $$ set x to '/*' language plv8 set y to '*/ language sql '", { a: "plv8" }],
    ["create function f() as $$ language sql $$ language plv8", { "language sql": "plv8" }],
    ["create function f() as $$ a $$ language E'sql'", { a: "e" }],
    ["/* create function g() language sql as $$ b $$; */ create function f() language plv8 as $$ a $$", { a: "plv8" }],
    ["select 'create function g() language sql as $$ b $$'; create function f() language plv8 as $$ a $$", { a: "plv8" }],
    ["select $$ create function g() language sql as $x$ b $x$ $$", {}],
    ["comment on function f() is $$ a $$; select 'function' as $$ b $$ language sql", {}],
    // The rows of a COPY hold quotes of any kind.
    ["copy t from stdin;\n1\tit's\n\\.\ncreate function f() language plv8 as $$ a $$", { a: "plv8" }],
    // From where the quotes are in doubt nothing is known.
    ["create function f() language sql as $$ a $$; select 'a\\' language sql ; create function g() language sql as $$ b $$", { a: "sql" }],
    ["create function f() language sql set x to 'open as $$ a $$", {}],
    ["create function f() language sql /* open as $$ a $$", {}],
    ["create function f() language sql as $é$ a $é$", {}],
  ])("%s", (sql, expected) => {
    expect(read(sql)).toEqual(expected);
  });

  it("finds a mark that starts at the dollar sign another ends with", () => {
    const next = dollarMarks("$a$b$ $$ $a$");
    expect([next("$a$", 0), next("$a$", 1), next("$b$", 0), next("$$", 0), next("$c$", 0)]).toEqual([0, 9, 2, 6, 12]);
  });
});
