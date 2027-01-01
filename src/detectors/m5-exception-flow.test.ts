import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import type { SourceInput } from "./common.js";
import { detectM1ExceptionFlowFindings, detectM5ExceptionFlowFindings } from "./m5-exception-flow.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const CALIBRATION = fileURLToPath(new URL("../../targets/calibration/src/", import.meta.url));

function fixture(path: string): SourceInput {
  return { path, text: readFileSync(`${CALIBRATION}${path}`, "utf8") };
}

const unsafe = fixture("m5-exception-flow/unsafe.ts");
const nestedUnsafe = fixture("m5-exception-flow/nested-unsafe.ts");
const safe = fixture("m5-exception-flow/safe-controls.ts");
const boundaries = [
  fixture("m5-exception-flow/auth/session.ts"),
  fixture("m5-exception-flow/billing/charge.ts"),
  fixture("m5-exception-flow/app/api/orders/route.ts"),
];

describe("M5 exception-flow AST classifier", () => {
  it("reports empty, log-only, ambiguous-success, and nested catches at review tier with exact evidence", () => {
    const findings = detectM5ExceptionFlowFindings([unsafe, nestedUnsafe]);
    expect(findings).toHaveLength(4);
    // Numbered in walk order, not argument order, so an id names the same catch however the
    // caller ordered its files (GitLab #1404): nested-unsafe.ts sorts before unsafe.ts.
    expect(findings.map((finding) => finding.taxonomy)).toEqual([
      "M5 — Empty catch",
      "M5 — Empty catch",
      "M5 — Log-only catch",
      "M5 — Ambiguous exception success",
    ]);
    expect(findings.map((finding) => `${finding.id} ${finding.location}`)).toEqual([
      "M5EXC-01 m5-exception-flow/nested-unsafe.ts:9",
      "M5EXC-02 m5-exception-flow/unsafe.ts:7",
      "M5EXC-03 m5-exception-flow/unsafe.ts:14",
      "M5EXC-04 m5-exception-flow/unsafe.ts:26",
    ]);
    expect(detectM5ExceptionFlowFindings([nestedUnsafe, unsafe])).toEqual(findings);
    for (const finding of findings) {
      expect(finding).toMatchObject({ confidence: "Review", category: "Maintainability", status: "Open" });
      expect(finding.evidence).toMatch(/catch \(.+\).*\.$/);
    }
  });

  it("keeps rationale-bearing cleanup/telemetry, rethrows, typed failure, compensation, termination, and nesting silent", () => {
    expect(detectM5ExceptionFlowFindings([safe])).toEqual([]);
    expect(detectM1ExceptionFlowFindings([safe])).toEqual([]);
  });

  it("routes auth, billing, and request-boundary cases only to the M1 export", () => {
    expect(detectM5ExceptionFlowFindings(boundaries)).toEqual([]);
    const security = detectM1ExceptionFlowFindings(boundaries);
    expect(security).toHaveLength(3);
    // Walk order: app/ sorts before auth/ and billing/.
    expect(security.map((finding) => finding.taxonomy)).toEqual([
      "M1 — Swallowed exception at request boundary",
      "M1 — Swallowed exception at auth/security boundary",
      "M1 — Swallowed exception at billing/payment boundary",
    ]);
    expect(new Set(security.map((finding) => finding.location)).size).toBe(3);
  });

  it("treats an explicit HTTP error response followed by a bare return as termination", () => {
    const responseControl: SourceInput = {
      path: "pages/api/redirect.ts",
      text: "export default function handler(_req: unknown, res: any) { try { parse(); } catch (error) { res.status(400).json({ error: 'invalid' }); return; } }",
    };
    expect(detectM1ExceptionFlowFindings([responseControl])).toEqual([]);
  });

  it("fails closed when the production classifiers are disabled", () => {
    const enabled = detectM5ExceptionFlowFindings([unsafe, nestedUnsafe]);
    const disabled = detectM5ExceptionFlowFindings([unsafe, nestedUnsafe], {
      emptyCatch: false,
      logOnlyFallthrough: false,
      ambiguousSuccess: false,
    });
    expect(enabled).toHaveLength(4);
    expect(disabled).toHaveLength(0);
  });
});

describe("an ignore rationale is read where the parser says it is (GitLab #2162)", () => {
  const caught = (path: string, body: string): number =>
    detectM5ExceptionFlowFindings([{ path, text: `export function f(g: () => void, s: string) {\n  try { g(); } catch (e) {\n${body}\n    return null;\n  }\n}\n` }]).length;

  it.each([
    ["a regular expression holding a backtick", "src/a.ts", "    s.replace(/[`]/g, \"\");"],
    ["JSX text holding an apostrophe", "src/a.tsx", "    const p = <p>We've sent it</p>;"],
    ["a template literal with a substitution", "src/a.ts", "    log(`v ${s}`);"],
  ])("honours the rationale after %s", (_name, path, statement) => {
    // The comment shares the statement's line: a swallowed quote stops at the end of a line.
    expect(caught(path, `${statement} // best-effort`)).toBe(0);
    expect(caught(path, statement)).toBe(1);
  });

  it("does not take a rationale from inside a template or JSX text", () => {
    expect(caught("src/a.ts", "    log(`${s} // best-effort`);")).toBe(1);
    expect(caught("src/a.tsx", "    log(<p>// best-effort</p>);")).toBe(1);
  });

  it("judges each catch of one file by its own comments", () => {
    const one = (comment: string) => `  try { g(); } catch (e) {\n    log(\`v \${s}\`); ${comment}\n    return null;\n  }`;
    const text = `export function f(g: () => void, s: string) {\n${one("")}\n${one("// best-effort")}\n${one("")}\n}\n`;
    expect(detectM5ExceptionFlowFindings([{ path: "src/a.ts", text }]).map((f) => f.location)).toEqual(["src/a.ts:2", "src/a.ts:10"]);
  });
});
