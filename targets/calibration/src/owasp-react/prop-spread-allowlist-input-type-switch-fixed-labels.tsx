// TRUE NEGATIVE (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-SWITCH-FIXED-LABELS, GitLab #1552). Each
// component filters the caller's object through an allow-list that names `type`, spreads it onto a
// native <input>, and first switches on the type with a default that returns. The case labels are
// not string or number literals but they are just as fixed: a member of a TypeScript enum declared
// in this file, a member of an `as const` object, or a member of an Object.freeze'd object. The
// caller cannot choose what the switch admits, so harvey-jsx-prop-allowlist-admits-type must stay
// silent. The positives that look like these but whose label the caller can choose are in
// prop-spread-allowlist-input-type-guard-not-exiting.tsx (a parameter, a member of a mutable
// object, a parameter's member beside an enum member).

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

enum FieldType {
  Text = "text",
  Email = "email",
}

enum Rank {
  Low = 1,
  High,
}

const INPUT_TYPES = { TEXT: "text", EMAIL: "email" } as const;
const FROZEN_TYPES = Object.freeze({ SEARCH: "search" });

export function SwitchOverEnumMembers({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case FieldType.Text:
    case FieldType.Email:
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}

export function SwitchOverNumericEnumMember({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case Rank.High:
      break;
    default:
      throw new Error("rejected input type");
  }
  return <input {...safeProps} />;
}

export function SwitchOverAsConstMember({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case INPUT_TYPES.TEXT:
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}

export function SwitchOverFrozenMember({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case FROZEN_TYPES.SEARCH:
    case "text":
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}
