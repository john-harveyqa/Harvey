'use client';

import { useRouter } from "next/router";

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-ROUTER-QUERY-DESTRUCTURED, GitLab #1595): `query` destructured
// out of `useRouter()` and a field loaded into an iframe. main's rule did not catch this spelling either.
export function EmbedFromDestructuredQuery() {
  const { isReady, query } = useRouter();
  if (!isReady) return null;
  return <iframe src={String(query.embed ?? "")} title="embed" />;
}
