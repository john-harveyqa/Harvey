// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARD-NOT-EXITING, #1517), the other
// half of prop-spread-allowlist-input-type-guarded.tsx. Every component checks `type` and every one
// still lets a caller-chosen type reach the <input>: the check only logs, its exit is itself
// conditional, its default falls through, its list is read off the request, it checks a different
// object, its throw is swallowed, or it is ANDed with another condition. A guard sanitizer that
// cleared on "a check of x.type is present" would silence all seven, which is the #1066 trade.
// The last four are the #1517 round-3 verifier's shapes: the guard's own exit RENDERS the unchecked
// value into an <input> (the switch default of the polymorphic-field idiom, and an `if` whose failing
// branch returns the input), or the fixed list is mutated after its declaration (locally, or from
// another function for a module-level list). Each was silent when the guard sanitizers ignored what
// the exit did and whether the list stayed fixed. The four after those are the round-4 shapes: the
// guard renders the input in the call it makes before exiting (returning or throwing), or the list
// is mutated through optional chaining (`PLUGIN_TYPES?.add(t)`). The four after those are the
// round-5 shapes: the list is mutated through a TypeScript non-null assertion (`LIST!.add(t)`,
// `LIST![2] = t`, `(LIST!).push(t)`), which is the same mutation as the bare name, or the switch
// on the type has a case label read off the request (`case search.get("t"):`), so the caller
// chooses the value the switch admits. The three after those are the GitLab #1552 shapes that keep
// the fixed-label exemption (enum and const members) from admitting what the caller chooses: a
// parameter label after a literal one (a switch whose only label is a parameter is reported for
// another reason as well, so it would not catch an over-broad exemption), a member of a const
// object that is not `as const` or frozen, and a parameter's member beside an enum member in the
// same switch. One finding per component, counted in
// src/cli/quick-scan.test.ts.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);
const SAFE_TYPES = new Set(["text", "email", "search"]);
const REGISTERED_TYPES = new Set(["text", "email"]);

export function registerInputType(type: string) {
  REGISTERED_TYPES.add(type);
}

export function GuardLogsOnly({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(String(safeProps.type))) console.warn("unexpected input type");
  return <input {...safeProps} />;
}

export function GuardExitIsConditional({ search, strict }: { search: URLSearchParams; strict: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(String(safeProps.type))) {
    if (strict) return null;
  }
  return <input {...safeProps} />;
}

export function SwitchDefaultFallsThrough({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case "text":
      break;
    default:
      console.warn("unexpected input type");
  }
  return <input {...safeProps} />;
}

export function GuardListFromRequest({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const permittedTypes = new Set(userInput.permittedTypes);
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!permittedTypes.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}

export function GuardChecksAnotherObject({ search, defaults }: { search: URLSearchParams; defaults: { type: string } }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(defaults.type)) return null;
  return <input {...safeProps} />;
}

export function GuardThrowSwallowed({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  try {
    if (!SAFE_TYPES.has(String(safeProps.type))) throw new Error("unexpected input type");
  } catch {
    console.warn("ignored");
  }
  return <input {...safeProps} />;
}

export function GuardAndedWithFlag({ search, strict }: { search: URLSearchParams; strict: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(String(safeProps.type)) && strict) return null;
  return <input {...safeProps} />;
}

export function SwitchDefaultRendersInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case "checkbox":
      return <Checkbox {...safeProps} />;
    default:
      return <input {...safeProps} />;
  }
}

export function GuardExitRendersInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(safeProps.type)) return <input {...safeProps} />;
  return <input {...safeProps} type="text" />;
}

export function GuardListMutatedLocally({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const permitted = ["text", "email"];
  permitted.push(userInput.extraType);
  if (!permitted.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

export function GuardListMutatedElsewhere({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!REGISTERED_TYPES.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}

export function GuardCallRendersInputBeforeExit({ search, setField }: { search: URLSearchParams; setField: (el: unknown) => void }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(safeProps.type)) { setField(<input {...safeProps} />); return null; }
  return null;
}

export function GuardCallRendersInputBeforeThrow({ search, show }: { search: URLSearchParams; show: (el: unknown) => void }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(safeProps.type)) { show(<label>Unsupported <input {...safeProps}></input></label>); throw new Error("unsupported input type"); }
  return null;
}

const PLUGIN_TYPES = new Set(["text", "email"]);
const PLUGIN_TYPE_LIST = ["text", "email"];

export function registerPluginType(type: string) {
  PLUGIN_TYPES?.add(type);
  PLUGIN_TYPE_LIST?.push(type);
}

export function GuardSetMutatedThroughOptionalChain({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!PLUGIN_TYPES.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}

export function GuardListMutatedThroughOptionalChain({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!PLUGIN_TYPE_LIST.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

const ASSERTED_TYPES = new Set(["text", "email"]);
const ASSERTED_TYPE_LIST = ["text", "email"];
const ASSERTED_TYPE_LIST_2 = ["text", "email"];

export function registerAssertedType(type: string) {
  ASSERTED_TYPES!.add(type);
  ASSERTED_TYPE_LIST![2] = type;
  (ASSERTED_TYPE_LIST_2!).push(type);
}

export function GuardSetMutatedThroughNonNull({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ASSERTED_TYPES.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}

export function GuardListIndexAssignedThroughNonNull({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ASSERTED_TYPE_LIST.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

export function GuardListPushedThroughParenthesisedNonNull({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ASSERTED_TYPE_LIST_2.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

export function SwitchCaseLabelFromRequest({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case search.get("t"):
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}

const MUTABLE_TYPES = { text: "text", email: "email" };
enum DeclaredType { Text = "text" }

export function SwitchCaseLabelFromParameter({ search, wanted }: { search: URLSearchParams; wanted: string }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case "text":
      break;
    case wanted:
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}

export function SwitchCaseLabelFromMutableConstMember({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case MUTABLE_TYPES.text:
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}

export function SwitchCaseLabelFromParameterMemberBesideEnum({ search, config }: { search: URLSearchParams; config: { type: string } }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case DeclaredType.Text:
      break;
    case config.type:
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}

export function SwitchCaseLabelFromRequestThrowingDefault({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case search.get("t"):
      break;
    default:
      throw new Error("unsupported type");
  }
  return <input {...safeProps} />;
}

export function SwitchCaseLabelFromParameterThrowingDefault({ search, wanted }: { search: URLSearchParams; wanted: string }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case "text":
      break;
    case wanted:
      break;
    default:
      throw new Error("unsupported type");
  }
  return <input {...safeProps} />;
}

function Checkbox(props: Record<string, unknown>) {
  return <input type="checkbox" {...props} />;
}
