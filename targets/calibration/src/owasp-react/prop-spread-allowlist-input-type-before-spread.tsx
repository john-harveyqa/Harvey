// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-BEFORE-SPREAD, #1517), the other
// half of prop-spread-allowlist-input-type-overridden.tsx. A `type` written BEFORE the spread does
// not fix anything: in JSX, and in an object literal, the later key wins, so the caller's `type`
// from the allow-listed object overwrites the literal. A rule that treated "a type attribute is
// present anywhere on the element" as a constraint would clear both components below and report a
// vulnerable spread as safe. Semgrep itself matches attribute lists and object fields without
// regard to order, so this is the control that proves the exclusion reads order.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function TypeBeforeSpread({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  return <input type="text" {...safeProps} />;
}

export function TypeBeforeSpreadInLiteral({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  const props = { type: "text", ...safeProps };
  return <input {...props} />;
}
