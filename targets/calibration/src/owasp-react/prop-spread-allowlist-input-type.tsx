// OWASP React Security CS (merged, PR #2196), XSS Prevention: "Avoid Prop Injection via Spread
// Syntax". The merged sheet adds: "Avoid `type` in allow-lists for inputs unless the permitted
// values are also constrained, because `type="image"` inputs accept `src` and `formAction`." The
// allow-list below is the pinned revision's own remedy list, filtering every key the caller sends
// against a fixed set — but the set admits `type` unconstrained and the spread lands on a native
// <input>, so the caller can still choose the input's type.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function ProfileInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  return <input {...safeProps} />;
}
