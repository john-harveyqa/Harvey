import inspector from "node:inspector";

// GitLab #2394, GitLab #4313: the counter of the work a run does that a search counter (scanned-work-test-support.ts) does not
// see, shared by src/secret-redact-work-growth.test.ts and src/machine-paths-work-growth.test.ts.
//
// `workOf` is the engine's own count of how many times each block of code ran (block coverage: every loop body, branch and
// call of any code in the process outside node itself and node_modules; a call of a built-in is ONE count, whatever it scans),
// plus what the copying built-ins move, charged by the length of what they return: Array slice, concat, splice and join, and
// String toUpperCase, toLowerCase, normalize, repeat, padStart, padEnd and concat (split by the length it reads). It is the
// same number on a busy machine and an idle one. It does not charge String slice and substring (V8 shares their storage, so
// a length charge would invent growth), the scans of includes, startsWith and endsWith, nor the steps inside one regular
// expression.
//
// V8 counts the blocks of a function only if it first runs after counting starts, and a function that has run before reads
// as nearly nothing (MEASURED 2026-12-19: 300 earlier passes of each redactor shape left 0.0 to 0.3 blocks per character
// where a cold run read 1.0 to 13.5). So counting starts when this module is loaded: a file that imports it holds only
// counted rows, since no other test shares a worker with it, and each row checks that the count it took is in proportion to
// the text instead of passing on zero. The count slows the process by several times.
type Coverage = { url: string; functions: { ranges: { count: number }[] }[] };
const takeCoverage = ((): (() => Coverage[]) => {
  const session = new inspector.Session();
  session.connect();
  const post = (method: string, params?: object): Coverage[] => {
    let taken: Coverage[] = [];
    session.post(method, params, (error, reply) => {
      if (error) throw error;
      if (reply && "result" in reply) taken = reply.result as Coverage[];
    });
    return taken;
  };
  post("Profiler.enable");
  post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
  return () => post("Profiler.takePreciseCoverage");
})();

type Method = (this: unknown, ...args: unknown[]) => unknown;
const COPIES: [object, string, (self: unknown, out: unknown) => number][] = [
  ...["slice", "concat", "splice"].map((name): [object, string, (self: unknown, out: unknown) => number] => [Array.prototype, name, (_self, out) => (out as unknown[]).length]),
  [Array.prototype, "join", (_self, out) => (out as string).length],
  ...["toUpperCase", "toLowerCase", "normalize", "repeat", "padStart", "padEnd", "concat"].map((name): [object, string, (self: unknown, out: unknown) => number] => [String.prototype, name, (_self, out) => (out as string).length]),
  [String.prototype, "split", (self, out) => (self as string).length + (out as unknown[]).length],
];
/** The two parts of `workOf` apart: the blocks the engine counted, which are lost for a function that ran before counting
 * started, and what the copying built-ins moved, which is not. A check for a lost count reads `ran` alone. */
export const workPartsOf = (run: () => void): { ran: number; copied: number } => {
  let copied = 0;
  const originals = COPIES.map(([proto, name, charge]) => {
    const record = proto as Record<string, Method>;
    const original = record[name]!;
    record[name] = function (this: unknown, ...args: unknown[]) {
      const out = original.apply(this, args);
      copied += charge(this, out);
      return out;
    };
    return [record, name, original] as const;
  });
  takeCoverage();
  try {
    run();
  } finally {
    for (const [record, name, original] of originals) record[name] = original;
  }
  let ran = 0;
  for (const script of takeCoverage()) {
    if (script.url.startsWith("node:") || script.url.includes("node_modules")) continue;
    for (const fn of script.functions) for (const range of fn.ranges) ran += range.count;
  }
  return { ran, copied };
};

export const workOf = (run: () => void): number => {
  const { ran, copied } = workPartsOf(run);
  return ran + copied;
};
