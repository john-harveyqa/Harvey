// GitLab #1547 — an unfiltered object reaches a component's props through OBJECT-REST destructuring.
// The second component takes `dangerouslySetInnerHTML` out first, which is a blocklist: the rest
// object still carries every other prop the caller chose, and the rule's message says never to rely
// on one because new dangerous props keep being added. Semgrep's IL leaves a rest binding
// unassigned, so before #1547 both spreads below arrived at the sink clean while the object-literal
// copy `{ ...raw }` was reported. One component per destructure shape.

import { Field } from "./field";

export function RestOnly({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const { ...rest } = raw;
  return <Field {...rest} />;
}

export function RestAfterNamedKey({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const { dangerouslySetInnerHTML, ...rest } = raw;
  return <Field {...rest} />;
}
