// GitLab #4065: what the sentence masking costs on a large report. Rows name the same files over and over, and a row's
// sentence is the client's to make long, so each path and name is judged once and each sentence is read once.
import { describe, expect, it, vi } from "vitest";
import { printedNames } from "./scan/evidence-label.js";
import { redactSecrets } from "./secret-redact.js";

vi.mock("./secret-redact.js", async (actual) => {
  const real = await actual<typeof import("./secret-redact.js")>();
  return { ...real, redactSecrets: vi.fn(real.redactSecrets) };
});

const judged = (rows: number): number => {
  vi.mocked(redactSecrets).mockClear();
  const files = ["src/password=Zq9hunterTwo7xLm4/a.ts", "src/b.ts"];
  printedNames(Array.from({ length: rows }, () => ({ location: `${files[0]}:1, ${files[1]}:2`, reachability: { files }, evidence: `Read in ${files[1]} and ${files[0]}.` })));
  return vi.mocked(redactSecrets).mock.calls.length;
};

describe("printedNames", () => {
  it("judges no name more often for more rows that hold the same ones", () => {
    const one = judged(1);
    expect(one).toBeGreaterThan(0);
    expect(judged(500)).toBe(one);
  });

  it("returns a long run that names no file unchanged, and masks the one that does", () => {
    const long = `${"a".repeat(200_000)}${".".repeat(200_000)}x`;
    const print = printedNames([{ location: "src/password=Zq9hunterTwo7xLm4/a.ts" }, { location: "b", evidence: long } as { location: string }]);
    expect(print(long)).toBe(long);
    expect(print("in src/password=Zq9hunterTwo7xLm4/a.ts")).not.toContain("Zq9hunterTwo7xLm4");
  });
});
