// TRUE NEGATIVE (GitLab #1547, MR !107 verifier probe R2). An object-rest copy of request input is
// made and only logged; the element spreads a callback PARAMETER that happens to share its name,
// over a static list. The object-rest propagators match the read by name, so this fired until a
// read named like an enclosing function's parameter was excluded as that parameter.

import { Field } from "./field";

const ITEMS = [{ title: "a" }, { title: "b" }];

export function ShadowedArrow({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const { id, ...rest } = raw;
  console.log(id, rest);
  return <ul>{ITEMS.map((rest) => <Field {...rest} />)}</ul>;
}

export function ShadowedFunction({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const { ...rest } = raw;
  console.log(rest);
  return <ul>{ITEMS.map(function (rest) { return <Field {...rest} />; })}</ul>;
}
