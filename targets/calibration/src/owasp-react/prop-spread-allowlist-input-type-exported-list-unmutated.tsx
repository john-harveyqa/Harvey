// GitLab #1678, the benign twin of prop-spread-allowlist-input-type-exported-list.tsx. The guard list is
// exported and another module imports it, but that module only reads it, so it stays a fixed list and the
// guard clears the spread. No finding is expected.

export const FIELD_TYPES = new Set(["text", "email"]);

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function GuardListExportedAndOnlyReadElsewhere({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIELD_TYPES.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}
