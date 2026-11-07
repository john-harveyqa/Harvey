// A target repository's JSON is untrusted input: syntactically invalid text throws, and valid JSON
// can still be `null`, `42` or `[]` where a detector expects an object (GitLab #1681). Callers
// that read a manifest get `undefined` for every one of those and decide how to disclose it,
// instead of dereferencing a value that was never an object.
export function parseJsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  } catch {
    return undefined;
  }
}
