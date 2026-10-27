// TRUE NEGATIVE (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-OVERRIDDEN, #1517) and the ADVERSARIAL
// control for harvey-jsx-prop-allowlist-admits-type. Every component below filters the caller's
// object through an allow-list that names `type` and spreads it onto a native <input> — the exact
// shape prop-spread-allowlist-input-type.tsx must report — but each one then fixes the type, so the
// merged OWASP sheet's condition ("unless the permitted values are also constrained") is met and
// the caller cannot choose it. The rule has to tell these from the positive by what happens to
// `type` after the allow-list, not by the list alone: a rule that reported the list would be
// flagging the sheet's own remedy, and one that cleared any mention of `type` would be the
// #989/#1066 trade. Its order-sensitive sibling, where the spread wins, is
// prop-spread-allowlist-input-type-before-spread.tsx.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);
const SAFE_TYPES = new Set(["text", "email", "search"]);

export function TypeAfterSpread({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  return <input {...safeProps} type="text" />;
}

export function TypeValidatedAfterSpread({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  const type = SAFE_TYPES.has(String(safeProps.type)) ? String(safeProps.type) : "text";
  return <input {...safeProps} type={type} />;
}

export function TypeDeleted({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  delete safeProps.type;
  return <input {...safeProps} />;
}

export function TypeAssigned({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  safeProps.type = "text";
  return <input {...safeProps} />;
}

export function TypeOverriddenInLiteral({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  const props = { ...safeProps, type: SAFE_TYPES.has(String(safeProps.type)) ? String(safeProps.type) : "text" };
  return <input {...props} />;
}

export function TypeAfterSpreadMultiline({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  return (
    <input
      {...safeProps}
      onChange={(event) => console.log(event.target.value)}
      type="text"
    />
  );
}

export function TypeQuotedKeyInLiteral({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(
    Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)),
  );
  const props = { ...safeProps, "type": "text" };
  return <input {...props} />;
}
