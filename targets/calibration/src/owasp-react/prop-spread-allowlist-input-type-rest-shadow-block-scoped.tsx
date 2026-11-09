// GitLab #1648 — the type-rule twin of prop-spread-rest-shadow-block-scoped.tsx. A `type`-admitting
// allow-list is object-rest copied inside a block that shadows a PARAMETER named `rest`; the
// destructure keeps `type` in the rest object, and the <input> reads that rest copy, not the
// parameter. #1547's shadow exclusion hid it.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function BlockShadowsParameterInput(rest: unknown, search: URLSearchParams) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (rest) {
    const { placeholder, ...rest } = safeProps;
    return <input {...rest} aria-describedby={placeholder ? "hint" : undefined} />;
  }
  return null;
}
