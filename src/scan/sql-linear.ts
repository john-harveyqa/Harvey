// GitLab #2266: shapes that read client SQL in one pass. A regex such as `\s+([^;]+);` or `[(,\n]\s*x` retries a
// blank run, or the whole text up to a terminator, from every start it can be tried from, so a long run or a
// repeated head with no terminator costs O(n^2). These helpers answer the same questions without the retry.

/** The index of the first `needle` at or after `from`, or -1. Asked with a non-decreasing `from`, it scans each part of the text once. */
export function forwardIndex(text: string, needle: string): (from: number) => number {
  let at = -2;
  let asked = 0;
  return (from) => {
    if (at === -1 && from >= asked) return -1;
    if (at >= from && from >= asked) return at;
    asked = from;
    at = text.indexOf(needle, from);
    return at;
  };
}

/** The leftmost match of the global `re` starting at or after `from`. Same single-pass contract as `forwardIndex`. */
export function forwardMatch(text: string, re: RegExp): (from: number) => RegExpExecArray | null {
  let hit: RegExpExecArray | null | undefined;
  let asked = 0;
  return (from) => {
    if (hit !== undefined && from >= asked && (hit === null || hit.index >= from)) return hit;
    asked = from;
    re.lastIndex = from;
    hit = re.exec(text);
    return hit;
  };
}

/**
 * Every run of two or more blanks becomes one blank, or one newline where the run held a newline. A pattern whose
 * blank runs are `\s*` or `\s+` then reads each run in one step; use it where only which tokens neighbour each other
 * matters, never where an offset or a line number is read from the result.
 */
export function squeezeBlanks(text: string): string {
  return text.replace(/\s{2,}/g, (run) => (run.includes("\n") ? "\n" : " "));
}

/**
 * `raw.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "))` without its retry: a `/*` that is never closed
 * made the pattern scan to the end of the text from every `/*` after it. Newlines stay, so line numbers hold.
 */
export function blankBlockComments(raw: string): string {
  let out = "";
  let from = 0;
  for (let open = raw.indexOf("/*"); open !== -1; open = raw.indexOf("/*", from)) {
    const close = raw.indexOf("*/", open + 2);
    if (close === -1) break;
    out += raw.slice(from, open) + raw.slice(open, close + 2).replace(/[^\n]/g, " ");
    from = close + 2;
  }
  return out + raw.slice(from);
}
