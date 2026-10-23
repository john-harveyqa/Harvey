// OWASP React Security CS (merged, PR #2196), Server-Side Rendering Security: "JSON State
// Serialization". `JSON.stringify` does not escape `<`, so a state string containing `</script>`
// closes the script element early and everything after it is parsed as markup — the attacker's, if
// any field of `state` is attacker-controlled. This is the SSR hydration payload, i.e. the
// `window.__INITIAL_STATE__` / `__NEXT_DATA__` family.

import { db } from "../db/client";

export default async function Document({ params }: { params: { id: string } }) {
  const state = await db.getWorkspaceState(params.id);
  return (
    <html>
      <body>
        <div id="root" />
        <script dangerouslySetInnerHTML={{ __html: `window.__INITIAL_STATE__ = ${JSON.stringify(state)};` }} />
      </body>
    </html>
  );
}
