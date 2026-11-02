// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-LOOP-INLINE, GitLab #1546/#1517).
// harvey-jsx-prop-spread-injection now clears a for-of copy over an inline array literal of string
// literals, so a literal that names `type`, spread onto a native <input>, must be carried by
// harvey-jsx-prop-allowlist-admits-type or neither rule reports it. Two spellings, one finding each.

export function InlineLoopNamesType({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", "disabled", "type"]) {
    if (k in raw) safe[k] = raw[k];
  }
  return <input {...safe} />;
}

export function InlineLoopNamesTypeAsConst({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", "type"] as const) {
    if (k in raw) safe[k] = raw[k];
  }
  return <input {...safe} />;
}
