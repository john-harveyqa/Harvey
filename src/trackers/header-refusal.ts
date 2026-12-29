// GitLab #3890: Node's fetch quotes a header value it rejects in its error. It lives under src/trackers/ because
// epic-builder-web compiles the trackers and its workflow builds only the paths it lists.

// What fetch strips from both ends of a header value before it judges it. A loop, because an end-anchored regex
// backtracks quadratically over a long run of spaces inside the value.
const HTTP_WHITESPACE = new Set(["\t", "\n", "\r", " "]);

/**
 * For a whole header set, at a send that also carries cookies and scheme words and so allows spaces: refuses exactly
 * the values fetch would quote back, a NUL or a line break left after the ends are stripped.
 */
export function headerRefusal(headers: Readonly<Record<string, unknown>>): string | null {
  for (const [name, raw] of Object.entries(headers)) {
    const value = String(raw);
    let start = 0;
    let end = value.length;
    while (start < end && HTTP_WHITESPACE.has(value[start]!)) start++;
    while (end > start && HTTP_WHITESPACE.has(value[end - 1]!)) end--;
    if (/[\0\r\n]/.test(value.slice(start, end))) return `the request was not sent: its ${name} header holds a line break or a NUL character; set the credential it carries to the token alone`;
  }
  return null;
}
