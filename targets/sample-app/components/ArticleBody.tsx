import createDOMPurify from "dompurify";
import { admin } from "../lib/supabase/admin";

const purify = createDOMPurify(globalThis.window);

// PLANT: a browser-only sanitizer in a server-rendered component. On the server there is no DOM behind it, so it is the
// inert sanitizer and the stored HTML renders raw during server rendering.
export async function ArticleBody({ id }: { id: string }) {
  const { data } = await admin.from("comments").select("content").eq("id", id).maybeSingle();
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize((data?.content as string) ?? "") }} />;
}
