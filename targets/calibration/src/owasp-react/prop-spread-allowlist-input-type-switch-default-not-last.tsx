// GitLab #1549 — MEASURED GAP, the allow-list twin of prop-spread-switch-default-not-last.tsx. A
// `type`-admitting allow-list spread onto a native <input> in a switch whose `default:` is not its
// last clause, switching on a key that is not `type` so no guard sanitizer is involved. This is the
// defect harvey-jsx-prop-allowlist-admits-type reports in prop-spread-allowlist-input-type.tsx, and
// here it is silent for the same Semgrep reason: the whole switch becomes one FixmeStmt in the IL.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function AllowListedAfterDefault({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (userInput.kind) {
    default:
      console.warn("unknown field kind");
    // falls through
    case "text":
      return <input {...safeProps} />;
  }
}
