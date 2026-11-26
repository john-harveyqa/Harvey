// GitLab #2179: `^<head>(.+?)\s*$` over a client line backtracks quadratically on a long blank run that is
// followed by anything but the end (`ARG A<400,000 blanks>x`): every extension of the lazy capture rescans
// the run. This reads the same capture with the head regex alone, then trims in code, which is linear.

const LINE_TERMINATOR = /[\n\r\u2028\u2029]/;

/**
 * The capture `^<head>(.+?)\s*$` would take from `line`, or undefined where that pattern does not match.
 * `afterBlank` is true when the capture follows a greedy blank run in the pattern (`ARG\s+(.+?)`,
 * `=\s*(.+?)`), so its leading blanks are dropped too; then `head` ends with `(?=\s)` where the run is
 * `\s+`. `.` never matches a line terminator, so a value holding one does not match. A value that is all
 * blanks is reported as no match; the pattern would capture a blank there, which no caller reads.
 */
export function lineRest(line: string, head: RegExp, afterBlank: boolean): { head: RegExpExecArray; value: string } | undefined {
  const match = head.exec(line);
  if (!match || match.index !== 0) return undefined;
  const rest = line.slice(match[0].length);
  const value = afterBlank ? rest.trim() : rest.trimEnd();
  return value !== "" && !LINE_TERMINATOR.test(value) ? { head: match, value } : undefined;
}

/**
 * The capture `^<head>\s*(.*)$` would take from `line`: the rest after its leading blanks, an empty value included, or
 * undefined where that pattern does not match (no head, or a line terminator in the value). That pattern retried every
 * split of a long blank run before a line terminator (GitLab #2220). For `^<head>\s*(.*?)\s*$`, pass `line.trimEnd()`.
 */
export function lineValue(line: string, head: RegExp): { head: RegExpExecArray; value: string } | undefined {
  const match = head.exec(line);
  if (!match || match.index !== 0) return undefined;
  const value = line.slice(match[0].length).trimStart();
  return LINE_TERMINATOR.test(value) ? undefined : { head: match, value };
}

/**
 * `line.replace(/<marker>.*$/, "")` without its quadratic retry from every marker on a line of markers
 * that ends in `\r` or U+2028: the first marker after the last line terminator starts what is removed.
 */
export function stripTrailingComment(line: string, marker: string): string {
  let lastTerminator = -1;
  for (let index = line.length - 1; index >= 0; index--) {
    if (LINE_TERMINATOR.test(line[index]!)) {
      lastTerminator = index;
      break;
    }
  }
  const start = line.indexOf(marker, lastTerminator + 1);
  return start === -1 ? line : line.slice(0, start);
}
