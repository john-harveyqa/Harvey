// The #1066 shape for the JSON-state rule (GitLab #1513): a locally defined pass-through NAMED
// `serialize` that is really JSON.stringify. The name is the remedy's; the behaviour is the defect's,
// so it must be reported. Only the serialize-javascript import clears a `serialize(...)` call.

import { db } from "../db/client";

const serialize = (value: unknown): string => JSON.stringify(value);

export default async function DocumentPassThrough({ params }: { params: { id: string } }) {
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
