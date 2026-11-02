// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-BRACKET,
// GitLab #1548, the MR !128 verifier's probe x19). Like prop-spread-allowlist-input-type-constant-
// mutated-hoisted.tsx, but the function declared above the constant writes through an index
// (`HOISTED_INDEXED[key] = value`) instead of `.type =`, so only the hoisted index-assignment arm
// reads it. Its own file because a function above disqualifies the constant arms for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

function setHoistedKey(key: string, value: string) {
  HOISTED_INDEXED[key] = value;
}

const HOISTED_INDEXED = { type: "text" };

export function ConstantIndexAssignedByHoistedFunction({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...HOISTED_INDEXED} />;
}
