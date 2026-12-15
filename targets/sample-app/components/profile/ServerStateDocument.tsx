import { admin } from "../../lib/supabase/admin";

// PLANT: the server-rendered hydration payload is JSON.stringify output placed in a script element without escaping "<".
export default async function Document({ params }: { params: { id: string } }) {
  const { data: state } = await admin.from("projects").select("id, name").eq("id", params.id).maybeSingle();
  return (
    <html>
      <body>
        <div id="root" />
        <script dangerouslySetInnerHTML={{ __html: `window.__INITIAL_STATE__ = ${JSON.stringify(state)};` }} />
      </body>
    </html>
  );
}
