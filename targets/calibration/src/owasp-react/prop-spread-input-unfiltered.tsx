// POSITIVE for harvey-jsx-prop-spread-injection (P-OWASP-REACT-PROP-SPREAD-INPUT, #1517): the
// UNFILTERED spread onto a native <input>. Planted as the control for the one-finding-per-spread
// property of harvey-jsx-prop-allowlist-admits-type: this spread reaches an <input> too, but no
// allow-list ever ran, so the first rule reports it and the second must stay out — otherwise one
// spread is counted twice.

export function ProfileInputUnfiltered({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  return <input {...userInput} />;
}
