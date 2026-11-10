// OWASP Next.js Security CS, "Protect Draft Mode as a privileged state change": the benign twin of
// ../draft/route.ts. The secret is checked, the requested slug is looked up in the content source, and
// the redirect goes to a fixed-prefix path built from the stored slug, never to the query parameter itself.
import { draftMode } from "next/headers";
import { redirect } from "next/navigation";
import { getPostBySlug, isValidDraftToken } from "../../../lib/cms";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  if (!isValidDraftToken(searchParams.get("secret"))) {
    return new Response("Invalid token", { status: 401 });
  }
  const post = await getPostBySlug(searchParams.get("slug") ?? "");
  if (!post) {
    return new Response("Invalid slug", { status: 401 });
  }
  const draft = await draftMode();
  draft.enable();
  redirect(`/posts/${post.slug}`);
}
