// TRUE NEGATIVE (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-NO-TYPE, #1517). The same shape as
// prop-spread-allowlist-input-type.tsx — an allow-list over the caller's object, spread onto a
// native <input> — with `type` left out of the list. This is the merged sheet's own advice
// followed, and it is what proves harvey-jsx-prop-allowlist-admits-type keys on the list naming
// `type` and not on every allow-list that reaches an input: the first rule clears it too, so the
// file must be silent from both.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "aria-label"]);

export function ProfileInputNoType({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  return <input {...safeProps} />;
}
