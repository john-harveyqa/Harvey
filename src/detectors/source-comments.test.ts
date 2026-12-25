import { describe, expect, it } from "vitest";
import { parseFresh } from "./common.js";
import { sourceComments } from "./source-comments.js";

const read = (text: string, path = "a.ts"): string[] => sourceComments(parseFresh(path, text)).map((c) => c.text);

describe("sourceComments (GitLab #2162)", () => {
  it.each([
    ["a backtick in a regular expression", "a.ts", "const r = s.replace(/[`]/g, \"\"); // after"],
    ["a quote and a brace in a regex inside a substitution", "a.ts", "const r = `${s.replace(/[\"}]/g, \"\")}`; // after"],
    ["a template with a substitution", "a.ts", "const r = `v ${x}`;\n// after"],
    ["an apostrophe in JSX text", "a.tsx", "const p = <p>We've sent it</p>; // after"],
    ["a backtick in JSX text", "a.tsx", "const p = <p>run `npm</p>;\n// after"],
    ["JSX in a .js file", "a.js", "const p = <p>run `npm</p>;\n// after"],
    ["a division after a parenthesis", "a.ts", "const d = (a) / 2 / b; // after"],
    ["a shebang line", "a.ts", "#!/usr/bin/env node\n// after"],
    ["a decorator", "a.ts", "@dec(`${x}`)\n// after\nclass C {}"],
  ])("reads the comment after %s", (_name, path, text) => {
    expect(read(text, path)).toEqual(["// after"]);
  });

  it("reads comments inside template substitutions and JSX expression containers and tags", () => {
    expect(read("const t = `a ${/* one */ x /* two */} b ${`${y // three\n}`} c`;")).toEqual(["/* one */", "/* two */", "// three"]);
    expect(read("const p = <div /* one */ a={1 /* two */} // three\n>{/* four */}</div>;", "a.tsx")).toEqual(["/* one */", "/* two */", "// three", "/* four */"]);
  });

  it("does not read a // inside a literal or JSX text as a comment", () => {
    expect(read("const a = `${x} // no`, b = \"/* no */\", c = /\\/*no/, d = `// no`;")).toEqual([]);
    expect(read("const p = <p>// no {x} /* no */</p>;", "a.tsx")).toEqual([]);
  });

  it("parses by the file name: an angle-bracket cast in .ts is JSX in .tsx", () => {
    const text = "const a = <string>x; // cast\nconst b = <p>// text</p>;";
    expect(read("const a = <string>x; // cast", "a.ts")).toEqual(["// cast"]);
    expect(read("const b = <p>// text</p>;", "a.tsx")).toEqual([]);
    expect(read(text, "a.ts")).toContain("// cast");
  });

  it.each([
    ["an unclosed JSX element", "a.tsx", "const p = <p>oops\n// after"],
    ["an unclosed fragment", "a.tsx", "const p = <>oops\n// after"],
    ["an unterminated template", "a.ts", "const t = `oops\n// after"],
    ["an unterminated string", "a.ts", "const s = 'oops\n// after"],
    ["an angle-bracket cast read as .tsx", "a.tsx", "const a = <string>x;\n// after"],
    ["a missing brace", "a.ts", "function f( {\n// after"],
  ])("still reads the comment after %s in a broken file", (_name, path, text) => {
    expect(read(text, path)).toContain("// after");
  });

  it("returns line and block comments with their offsets, including an unclosed one", () => {
    const found = sourceComments(parseFresh("a.ts", "x; // a\r\ny; /* b\nc"));
    expect(found).toEqual([
      { pos: 3, end: 7, text: "// a", single: true },
      { pos: 12, end: 18, text: "/* b\nc", single: false },
    ]);
  });
});
