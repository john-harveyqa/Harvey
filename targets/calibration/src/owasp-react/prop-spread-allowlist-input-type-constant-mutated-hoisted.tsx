// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED, GitLab
// #1548). The constant that sets `type` is assigned by a function declared textually ABOVE it, which is
// hoisted, so the assignment runs against the constant and "after its declaration" never saw it. Kept in
// its own file because a function above disqualifies the constant arms for everything below it.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

function setHoistedType(value: string) {
  HOISTED_TYPE.type = value;
}

const HOISTED_TYPE = { type: "text" };

export function ConstantAssignedByHoistedFunction({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...HOISTED_TYPE} />;
}
