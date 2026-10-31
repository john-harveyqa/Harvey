// GitLab #1547, the adversarial control for the object-rest propagator in
// harvey-jsx-prop-allowlist-admits-type. Every component filters through an allow-list that names
// `type` and spreads a rest object onto a native <input>, and every one takes `type` OUT of that rest
// object or constrains it first, so the caller cannot choose the input's type. A propagator that
// carried the allow-listed label from the source to `...rest` unconditionally would report all of
// them.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);
const SAFE_TYPES = ["text", "email", "search"] as const;

export function TypeAliasedOut({ search }: { search: URLSearchParams }) {
  const safeProps = Object.fromEntries(Object.entries(JSON.parse(search.get("fieldProps") ?? "{}")).filter(([key]) => ALLOWED_PROPS.has(key)));
  const { type: _ignored, ...rest } = safeProps;
  return <input {...rest} />;
}

export function TypeShorthandOut({ search }: { search: URLSearchParams }) {
  const safeProps = Object.fromEntries(Object.entries(JSON.parse(search.get("fieldProps") ?? "{}")).filter(([key]) => ALLOWED_PROPS.has(key)));
  const { type, ...rest } = safeProps;
  return <input {...rest} data-requested-type={String(type)} />;
}

export function TypeQuotedKeyOut({ search }: { search: URLSearchParams }) {
  const safeProps = Object.fromEntries(Object.entries(JSON.parse(search.get("fieldProps") ?? "{}")).filter(([key]) => ALLOWED_PROPS.has(key)));
  const { "type": requested, ...rest } = safeProps;
  return <input {...rest} data-requested-type={String(requested)} />;
}

export function TypeOutOfLet({ search }: { search: URLSearchParams }) {
  const safeProps = Object.fromEntries(Object.entries(JSON.parse(search.get("fieldProps") ?? "{}")).filter(([key]) => ALLOWED_PROPS.has(key)));
  let { type: t, ...rest } = safeProps;
  t = String(t).toLowerCase();
  return <input {...rest} data-requested-type={t} />;
}

export function RestTypeDeleted({ search }: { search: URLSearchParams }) {
  const safeProps = Object.fromEntries(Object.entries(JSON.parse(search.get("fieldProps") ?? "{}")).filter(([key]) => ALLOWED_PROPS.has(key)));
  const { ...rest } = safeProps;
  delete rest.type;
  return <input {...rest} />;
}

export function RestTypeGuarded({ search }: { search: URLSearchParams }) {
  const safeProps = Object.fromEntries(Object.entries(JSON.parse(search.get("fieldProps") ?? "{}")).filter(([key]) => ALLOWED_PROPS.has(key)));
  const { placeholder, ...rest } = safeProps;
  if (!SAFE_TYPES.includes(rest.type)) return null;
  return <input {...rest} placeholder={placeholder} />;
}
