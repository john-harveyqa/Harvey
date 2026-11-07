// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-AND-PROPERTY-ALIAS, GitLab #1686),
// a sibling of prop-spread-allowlist-input-type-list-leaks.tsx (GitLab #1550). Each component guards
// `type` against a fixed list and returns when it fails, which prop-spread-allowlist-input-type-guarded.tsx
// shows is a real constraint, yet the caller can still choose the type here: the failing exit hands a
// helper a COPY of the allow-listed object (`renderInput({ ...safeProps })`, `Object.assign({}, safeProps)`,
// `[safeProps]`), which may build the <input> from it, or the list is held under a second name that is
// not `const other = LIST` (a property, an index, a cast property, an object literal, an array), which
// anything can push to. Before #1686 the exit arm read only the bare identifier as an argument and the
// alias arm only `const other = LIST`, so every one of these cleared the finding.
//
// Exit forms come in two spellings each, `if (c) return f(...)` and a block with a statement before the
// return, because the rule reads them with separate arms.

declare const registry: Record<string, unknown>;
const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

function renderInput(props: Record<string, unknown>) {
  return <input {...props} />;
}

const COPY_EXIT_TYPES = new Set(["text", "email"]);

export function GuardExitHandsHelperACopy({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!COPY_EXIT_TYPES.has(safeProps.type)) return renderInput({ ...safeProps });
  return <input {...safeProps} />;
}

export function GuardBlockExitHandsHelperACopy({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!COPY_EXIT_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput({ extra: true, ...safeProps });
  }
  return <input {...safeProps} />;
}

const ASSIGN_EXIT_TYPES = new Set(["text", "email"]);

export function GuardExitHandsHelperAnAssignCopy({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ASSIGN_EXIT_TYPES.has(safeProps.type)) return renderInput(Object.assign({}, safeProps));
  return <input {...safeProps} />;
}

export function GuardBlockExitHandsHelperAnAssignCopy({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ASSIGN_EXIT_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput(Object.assign({}, safeProps));
  }
  return <input {...safeProps} />;
}

const ARRAY_EXIT_TYPES = new Set(["text", "email"]);

export function GuardExitHandsHelperAnArrayHoldingIt({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ARRAY_EXIT_TYPES.has(safeProps.type)) return renderInput([safeProps]);
  return <input {...safeProps} />;
}

export function GuardBlockExitHandsHelperAnArrayHoldingIt({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ARRAY_EXIT_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput([safeProps]);
  }
  return <input {...safeProps} />;
}

const CAST_ALIASED_TYPES = ["text", "email"];
(window as any).types = CAST_ALIASED_TYPES;

export function GuardListAliasedThroughCastProperty({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!CAST_ALIASED_TYPES.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

const PLAIN_ALIASED_TYPES = new Set(["text", "email"]);
registry.types = PLAIN_ALIASED_TYPES;

export function GuardListAliasedThroughProperty({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!PLAIN_ALIASED_TYPES.has(safeProps.type)) return null;
  return <input {...safeProps} />;
}

const INDEXED_ALIASED_TYPES = ["text", "email"];
registry["types"] = INDEXED_ALIASED_TYPES;

export function GuardListAliasedThroughIndex({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!INDEXED_ALIASED_TYPES.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

const OBJECT_HELD_TYPES = ["text", "email"];
const typeRegistry = { types: OBJECT_HELD_TYPES };

export function GuardListHeldInObjectLiteral({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!OBJECT_HELD_TYPES.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

const SHORTHAND_HELD_TYPES = ["text", "email"];
const shorthandRegistry = { SHORTHAND_HELD_TYPES };

export function GuardListHeldByShorthandProperty({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SHORTHAND_HELD_TYPES.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}

const ARRAY_HELD_TYPES = ["text", "email"];
const typeRegistries = [ARRAY_HELD_TYPES];

export function GuardListHeldInArray({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!ARRAY_HELD_TYPES.includes(safeProps.type)) return null;
  return <input {...safeProps} />;
}
