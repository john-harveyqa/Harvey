'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-HREF-PARAM, GitLab #1595): the query parameter is read through
// `new URL(window.location.href).searchParams`, the spelling that does not pass through location.search.
// With the rule's receiver-agnostic `.get()` gone, this arm is the only route to it.
export function EmbedFromHref() {
  const pageUrl = new URL(window.location.href);
  const embed = pageUrl.searchParams.get("embed") ?? "";
  return <iframe src={embed} title="embed" />;
}
