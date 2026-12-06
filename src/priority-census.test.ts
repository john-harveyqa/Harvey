import { describe, expect, it } from "vitest";
import { collectPriorityCensus, formatPriorityCensus } from "./priority-census.js";

const row = (iid: number, ...labels: string[]) => ({ iid, title: `issue ${iid}`, labels });

// Serves `all` in pages exactly as GitLab's per_page/page does.
const serve = (all: ReturnType<typeof row>[]) => (path: string): unknown => {
  const page = Number(/[?&]page=(\d+)/.exec(path)![1]);
  const per = Number(/per_page=(\d+)/.exec(path)![1]);
  return all.slice((page - 1) * per, page * per);
};

describe("priority census", () => {
  it("counts unrated, multiply rated and P1 issues", () => {
    const c = collectPriorityCensus(serve([row(1, "P1", "bug"), row(2, "sonnet"), row(3, "P2", "P3"), row(4, "P3"), row(5)]));
    expect(c.open).toBe(5);
    expect(c.unrated.map((i) => i.iid)).toEqual([2, 5]);
    expect(c.multiplyRated.map((i) => i.iid)).toEqual([3]);
    expect(c.p1.map((i) => i.iid)).toEqual([1]);
  });

  it("reads every page, not only the first", () => {
    const all = Array.from({ length: 250 }, (_, i) => row(i + 1, i % 2 ? "P2" : "haiku"));
    const c = collectPriorityCensus(serve(all));
    expect(c.open).toBe(250);
    expect(c.unrated).toHaveLength(125);
  });

  it("prints the counts with their expectation", () => {
    const lines = formatPriorityCensus(collectPriorityCensus(serve([row(1, "P1"), row(2)])));
    expect(lines).toContain("Open issues with no priority label (0 expected): 1");
    expect(lines).toContain("Open P1s (each is a candidate until checked against current main and for duplicates): 1");
  });
});
