import { NextResponse } from "next/server";

// PLANTED BUG (P-REDIRECT-NEXTRESPONSE-NEW-URL-STATUS, GitLab #1596): the idiomatic
// `NextResponse.redirect(new URL(next, request.url), 307)`. The base only resolves a RELATIVE value:
// `next = "https://evil.example/"` or `"//evil.example"` replaces the host, so this is the same open
// redirect as the bare form.
export async function GET(request: Request) {
  const next = new URL(request.url).searchParams.get("next") ?? "/";
  return NextResponse.redirect(new URL(next, request.url), 307);
}
