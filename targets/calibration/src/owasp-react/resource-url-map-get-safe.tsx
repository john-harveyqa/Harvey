'use client';

// TRUE NEGATIVE (N-OWASP-REACT-RESOURCE-URL-MAP-GET, GitLab #1595): the iframe URL comes from a Map the
// module filled with its own constants, looked up by a prop. A `.get()` is not the page address.
// Before #1595 harvey-unvalidated-resource-origin read every `.get(...)` as a query-string read and
// reported this with a message saying the URL came from the page's own address.

const WIDGETS = new Map([
  ["chart", "https://widgets.example.com/chart"],
  ["map", "https://widgets.example.com/map"],
]);

export function WidgetById({ name }: { name: string }) {
  const src = WIDGETS.get(name);
  return src ? <iframe src={src} title={name} /> : null;
}
