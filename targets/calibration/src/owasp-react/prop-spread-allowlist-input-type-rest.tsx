// GitLab #1547 — a `type`-admitting allow-list reaches a native <input> through OBJECT-REST
// destructuring that keeps `type` in the rest object. Neither form below takes `type` out, so the
// caller still chooses the input's type (prop-spread-allowlist-input-type.tsx says why that matters).
// Before #1547 both were silent, because Semgrep's IL leaves a rest binding unassigned.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function RestOnlyInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const { ...rest } = safeProps;
  return <input {...rest} />;
}

export function RestAfterOtherKeyInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const { placeholder, ...rest } = safeProps;
  return <input {...rest} aria-describedby={placeholder ? "hint" : undefined} />;
}
