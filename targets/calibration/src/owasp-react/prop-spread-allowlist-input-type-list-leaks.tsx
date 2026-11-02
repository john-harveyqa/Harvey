// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-LIST-LEAKS, GitLab #1550), a sibling
// of prop-spread-allowlist-input-type-guard-not-exiting.tsx. Each component guards `type` against a
// fixed list and returns when it fails, which prop-spread-allowlist-input-type-guarded.tsx shows is a
// real constraint, yet the caller can still choose the type here because the list is not fixed or the
// guard's exit renders the unchecked value: the list is mutated through a second name, handed to a
// function that adds to it, or pushed to by a function declared above it (a hoisted declaration); the
// failing exit passes the object to a helper or a custom component, which may render the <input>.
// Before #1550 each of these cleared the finding. The last two are the shapes the issue listed as
// silent that were measured reported already (an <input> held in a variable and returned from the
// guard's exit), kept so they stay reported.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

const ALIASED_TYPES = ["text", "email"];
const aliasOfTypes = ALIASED_TYPES;
aliasOfTypes.push(new URLSearchParams(window.location.search).get("extra") ?? "");

export function GuardListMutatedThroughAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ALIASED_TYPES.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

function registerAll(set: Set<string>, extras: string[]) {
  for (const extra of extras) set.add(extra);
}
const HELPER_TYPES = new Set(["text"]);
registerAll(HELPER_TYPES, JSON.parse(window.location.hash.slice(1) || "[]"));

export function GuardListMutatedByHelper({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!HELPER_TYPES.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}

function registerHoisted(type: string) {
  HOISTED_TYPES.push(type);
}
const HOISTED_TYPES = ["text", "email"];

export function GuardListMutatedByHoistedFunction({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!HOISTED_TYPES.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

const EXIT_TYPES = new Set(["text", "email"]);

function renderInput(props: Record<string, unknown>) {
  return <input {...props} />;
}

export function GuardExitRendersThroughHelper({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!EXIT_TYPES.has(safeProps.type)) return renderInput(safeProps);
  return <input {...safeProps} />;
}

export function GuardBlockExitRendersThroughHelper({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!EXIT_TYPES.has(safeProps.type)) {
    return renderInput(safeProps);
  }
  return <input {...safeProps} />;
}

export function GuardExitRendersThroughComponent({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!EXIT_TYPES.has(safeProps.type)) return <Fallback {...safeProps} />;
  return <input {...safeProps} />;
}

export function SwitchExitReturnsHeldInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const field = <input {...safeProps} />;
  switch (safeProps.type) {
    case "checkbox":
      return null;
    default:
      return field;
  }
}

export function GuardExitReturnsHeldInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const field = <input {...safeProps} />;
  if (!EXIT_TYPES.has(safeProps.type)) return field;
  return null;
}

function Fallback(props: Record<string, unknown>) {
  return <input {...props} />;
}
