// GitLab #3881, #3890: Node's fetch quotes a header value it rejects in its error, so a malformed credential that
// reaches a header can be printed whole. The two rules for refusing one first. Neither message holds the value.

/** For a credential that is one token, named by its variable or option. Only printable ASCII passes (GitLab#2736). */
export function credentialRefusal(name: string, value: string): string | null {
  return /[^\x21-\x7e]/.test(value) ? `${name} holds whitespace or a control character, or another character outside printable ASCII; set it to the token alone` : null;
}

export function assertCredential(name: string, value: string): void {
  const refusal = credentialRefusal(name, value);
  if (refusal) throw new Error(refusal);
}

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
