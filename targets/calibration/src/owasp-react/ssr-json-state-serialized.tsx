// TRUE NEGATIVE for the JSON-state rule — the merged sheet's own remedy. The same hydration payload,
// serialized by serialize-javascript, which escapes `<`, `>`, `/` and the U+2028/2029 line
// separators, so a `</script>` inside a state string cannot terminate the element. Its own file: a
// negative sharing a location with a firing positive can only be scored trivially.

import serialize from "serialize-javascript";
import { db } from "../db/client";

export default async function DocumentSerialized({ params }: { params: { id: string } }) {
  const state = await db.getWorkspaceState(params.id);
  return (
    <html>
      <body>
        <div id="root" />
        <script dangerouslySetInnerHTML={{ __html: `window.__INITIAL_STATE__ = ${serialize(state)};` }} />
      </body>
    </html>
  );
}
