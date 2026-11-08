import { describe, expect, it } from "vitest";
import type { SourceInput } from "../detectors/common.js";
import { delimiterProblem, maskLiterals } from "./brace-scan.js";
import { classifyM5PolyglotQualityFindings } from "./polyglot-quality.js";

const rust = (text: string): SourceInput[] => [{ path: "src/lib.rs", text }];
const unwrapRows = (text: string): number => classifyM5PolyglotQualityFindings(rust(text)).filter((f) => f.evidence.includes("unsafe")).length;

describe("GitLab #1633 Rust unsafe-unwrap over nested blocks", () => {
  it("fires on .unwrap() inside a nested block of an unsafe block", () => {
    expect(unwrapRows("fn f() { unsafe { { let p = q(); p.unwrap() } } }\n")).toBe(1);
    expect(unwrapRows("fn f() { unsafe { if a { match b { _ => { x.unwrap() } } } } }\n")).toBe(1);
  });

  it("still fires when a stray brace leaves the unsafe block unclosed", () => {
    expect(unwrapRows("fn f() { unsafe { { let p = q(); p.unwrap() }\n")).toBe(1);
  });

  it("reports an unsafe block that nests another once, not twice", () => {
    expect(unwrapRows("fn f() { unsafe { unsafe { x.unwrap() } } }\n")).toBe(1);
  });

  it("does not fire on an unwrap after the unsafe block closes, or inside a string or comment", () => {
    expect(unwrapRows("fn f() { unsafe { { read() } }; y.unwrap(); }\n")).toBe(0);
    expect(unwrapRows('fn f() { unsafe { let s = "}.unwrap("; /* .unwrap( */ read() } }\n')).toBe(0);
    expect(unwrapRows("fn f() { unsafe { read() } }\n")).toBe(0);
    expect(unwrapRows('fn f() { unsafe { let s = ".unwrap("; read() } }\n')).toBe(0);
  });
});

describe("delimiter balance over masked Go and Rust", () => {
  it("ignores delimiters inside strings, comments, raw strings, runes and lifetimes", () => {
    expect(delimiterProblem(maskLiterals('fn f<\'a>(x: &\'a str) { let c = \'{\'; let s = "}"; // (\n let r = r#"]"#; /* /* { */ */ }\n', "rust"))).toBeUndefined();
    expect(delimiterProblem(maskLiterals("func f() { s := `}`; r := '{'; _ = \"(\" // [\n}\n", "go"))).toBeUndefined();
  });

  it("masks Rust c-strings and raw c-strings, so a brace inside one does not unbalance the file", () => {
    expect(delimiterProblem(maskLiterals('fn f() { let a = c"}"; let b = cr#"{" "#; let c = b"{"; }\n', "rust"))).toBeUndefined();
  });

  it("names the first delimiter that is never closed, mismatched or unmatched", () => {
    expect(delimiterProblem(maskLiterals("func f() {\n\tg(\n", "go"))).toBe("line 2: `(` is never closed");
    expect(delimiterProblem(maskLiterals("fn f() {\n    g(]\n}\n", "rust"))).toBe("line 2: `]` closes `(` opened at line 2");
    expect(delimiterProblem(maskLiterals("fn f() {}\n}\n", "rust"))).toBe("line 2: unmatched `}`");
  });
});
