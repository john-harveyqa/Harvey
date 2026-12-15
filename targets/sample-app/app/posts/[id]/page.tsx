import { admin } from "../../../lib/supabase/admin";

export const dynamic = "force-dynamic";

// PLANTED BUG (stored XSS): renders a comment read from the database as raw HTML, with no sanitizer: stored XSS.
export default async function CommentPage({ params }: { params: { id?: string } }) {
  const result = await admin.from("comments").select("content").eq("id", params.id ?? "").single();
  return <div dangerouslySetInnerHTML={{ __html: result.data?.content ?? "" }} />;
}
