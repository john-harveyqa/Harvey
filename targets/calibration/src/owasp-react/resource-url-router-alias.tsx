'use client';

import { useRouter } from "next/router";

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-ROUTER-ALIAS, GitLab #1595): the pages-router instance is bound
// to a short name, so a router-NAME test misses it. The receiver is bound by `useRouter()`.
export function EmbedFromRouterAlias() {
  const r = useRouter();
  const embed = String(r.query.embed ?? "");
  return <iframe src={embed} title="embed" />;
}
