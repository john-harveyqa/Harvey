'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-DESTRUCTURED-HREF, GitLab #1595): `href` destructured out of
// `window.location` beside another field, parsed with `new URL(...)`, and a query parameter loaded into an
// object tag.
export function ObjectFromDestructuredHref() {
  const { origin, href } = window.location;
  void origin;
  const doc = new URL(href).searchParams.get("doc") ?? "";
  return <object data={doc} />;
}
