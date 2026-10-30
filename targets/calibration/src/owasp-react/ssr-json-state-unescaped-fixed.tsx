// TRUE NEGATIVE for harvey-json-state-injection (GitLab #1513): the escape remedy Next.js documents
// for JSON-LD. `JSON.stringify(x).replace(/</g, "\\u003c")` turns every `<` into the JSON escape
// \u003c, so a `</script>` inside the data cannot end the element. Both spellings, JSX and string.

import { db } from "../db/client";

export default async function ProductJsonLd({ params }: { params: { id: string } }) {
  const product = await db.getWorkspaceState(params.id);
  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: JSON.stringify(product).replace(/</g, "\\u003c") }}
    />
  );
}

export function renderStateScript(state: unknown): string {
  return `<script>window.__STATE__ = ${JSON.stringify(state).replaceAll("<", "\\u003c")}</script>`;
}
