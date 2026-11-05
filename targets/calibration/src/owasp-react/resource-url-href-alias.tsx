'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-HREF-ALIAS, GitLab #1595): the page href is copied to a local,
// parsed with `new URL(...)`, and a query parameter is loaded into an iframe.
export function EmbedFromHrefAlias() {
  const href = window.location.href;
  const embed = new URL(href).searchParams.get("embed") ?? "";
  return <iframe src={embed} title="embed" />;
}
