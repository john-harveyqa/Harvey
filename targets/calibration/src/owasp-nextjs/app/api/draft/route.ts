// OWASP Next.js Security CS, "Protect Draft Mode as a privileged state change": the shared secret is
// checked here, so the missing-secret rule has nothing to say, but the handler then redirects straight
// to an untrusted query parameter instead of a path the content source returned. The check goes through
// a helper so this file reads no environment variable and draws no secret-handling finding of its own.
import { draftMode } from "next/headers";
import { redirect } from "next/navigation";
import { isValidDraftToken } from "../../../lib/cms";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  if (!isValidDraftToken(searchParams.get("secret"))) {
    return new Response("Invalid token", { status: 401 });
  }
  const draft = await draftMode();
  draft.enable();
  redirect(searchParams.get("slug") as string);
}
