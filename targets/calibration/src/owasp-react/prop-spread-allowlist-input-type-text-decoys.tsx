// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-TEXT-DECOYS, #1517). The type
// overrides harvey-jsx-prop-allowlist-admits-type accepts are read from the source text, because
// Semgrep matches JSX attributes and object fields without regard to order. Each component below
// carries the text " type =" or " type:" somewhere an override is NOT: inside an attribute string,
// inside a handler body, inside a string value of the literal. None of them fixes the type, so each
// must stay reported; the earlier scan-to-`>` regexes cleared the first three (MEASURED 2026-10-23).
// The fourth spreads a constant AFTER the caller's object in a literal; that constant sets no type,
// and Semgrep dropped the taint of the whole literal until the spread propagator was added.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);
const DEFAULTS = { className: "field" };

export function TypeInAttributeString({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} title="enter type = value" />;
}

export function TypeAssignedInHandler({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  let type = "";
  return <input {...safeProps} onChange={(event) => { type = event.target.value; }} />;
}

export function TypeInLiteralStringValue({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, title: "the type: field" };
  return <input {...props} />;
}

export function UntypedConstantSpreadAfter({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, ...DEFAULTS };
  return <input {...props} />;
}
