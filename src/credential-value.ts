// GitLab #3881, #3890: Node's fetch quotes a header value it rejects in its error, so a malformed credential that
// reaches a header can be printed whole. The rule for refusing one first; its message does not hold the value. The
// rule for a whole header set is src/trackers/header-refusal.ts.

/** For a credential that is one token, named by its variable or option. Only printable ASCII passes (GitLab#2736). */
export function credentialRefusal(name: string, value: string): string | null {
  return /[^\x21-\x7e]/.test(value) ? `${name} holds whitespace or a control character, or another character outside printable ASCII; set it to the token alone` : null;
}

export function assertCredential(name: string, value: string): void {
  const refusal = credentialRefusal(name, value);
  if (refusal) throw new Error(refusal);
}
