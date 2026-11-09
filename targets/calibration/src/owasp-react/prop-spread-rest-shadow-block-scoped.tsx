// GitLab #1648 — a block-scoped object-rest copy that shadows a PARAMETER is the binding the spread
// reads, so it is reported. #1547's shadow exclusion read any function with a parameter of the
// rest's name as "the read is that parameter" and never asked whether the function declared the
// rest itself. Both components below spread the REST COPY of request input (the parameter named
// `rest` is never read at the spread); the counterpart that must stay silent, a callback parameter
// over a static list, is prop-spread-rest-shadowed.tsx.

import { Field } from "./field";

export function BlockShadowsParameter(rest: unknown, search: URLSearchParams) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  if (rest) {
    const { id, ...rest } = raw;
    console.log(id);
    return <Field {...rest} />;
  }
  return null;
}

export function ArrowDeclaresItsOwnRest(search: URLSearchParams) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  return (rest: unknown) => {
    if (rest) {
      const { dangerouslySetInnerHTML, ...rest } = raw;
      return <Field {...rest} data-rest={String(Boolean(dangerouslySetInnerHTML))} />;
    }
    return null;
  };
}
