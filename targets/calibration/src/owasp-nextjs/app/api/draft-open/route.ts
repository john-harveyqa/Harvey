// OWASP Next.js Security CS, "Protect Draft Mode as a privileged state change": the sheet's own
// spelling is `const draft = await draftMode(); draft.enable()`, and `enable()` sets the
// __prerender_bypass cookie without authenticating anyone. No secret, session or content check here.
import { draftMode } from "next/headers";

export async function GET() {
  const draft = await draftMode();
  draft.enable();
  return new Response("Draft mode is enabled");
}
