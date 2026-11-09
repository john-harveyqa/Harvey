'use client';

import { useRouter } from "next/router";

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-ROUTER-TWO-STEP, GitLab #1755): the router is held in a variable
// and `query` is taken from it in a second step, then a field is loaded into an iframe. The variable is
// bound by what was assigned (`useRouter()`), not by its name.
export function EmbedFromTwoStepQuery() {
  const nav = useRouter();
  const { query } = nav;
  return <iframe src={String(query.embed ?? "")} title="embed" />;
}
