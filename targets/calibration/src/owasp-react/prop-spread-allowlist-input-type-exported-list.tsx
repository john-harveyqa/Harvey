// GitLab #1550 — MEASURED GAP. The guard list is exported from this file and mutated by another module
// (prop-spread-allowlist-input-type-exported-list-plugin.ts calls FIELD_TYPES.add("image")), so the
// caller can still make the input type "image". Semgrep reads one file at a time, so this file's guard
// reads as a fixed list and the finding is cleared; closing it needs a cross-file pass (an export-aware
// pre-scan, or Semgrep's cross-file taint, which this repository does not run). The rule message
// discloses it.

export const FIELD_TYPES = new Set(["text", "email"]);

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function GuardListExportedAndMutatedElsewhere({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIELD_TYPES.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}
