import { createServerClient } from "@supabase/ssr";
import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

// The auth gate the dominant Next + Supabase shape uses: the session comes from the request's
// cookies, and an Authorization header is never consulted. getUser() validates the access token
// against the Supabase Auth server, so a forged or absent session is refused here.
async function handle(request) {
  const supabase = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY, {
    cookies: { getAll: () => request.cookies.getAll(), setAll: () => {} },
  });
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  // PLANTED (NO-RATE-LIMIT): the checkout flow accepts the same request any number of times.
  return NextResponse.json({ ok: true, user: data.user.id });
}

export const GET = handle;
export const POST = handle;
