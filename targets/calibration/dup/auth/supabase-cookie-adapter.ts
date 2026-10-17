// #1773 negative control — M4-N-DIV-COOKIE-ADAPTER.
// The @supabase/ssr `cookies: { get, set, remove }` adapter exactly as the mvp-boilerplate and
// subscription-payments middleware carry it. `set` and `remove` are the same request+response write
// and differ only in `value` vs `value: ''` — that is the adapter contract, not a security check
// that drifted. The near-miss pass must not pair them.
import { createServerClient, type CookieOptions } from "./supabase-ssr-shim";
import { type NextRequest, NextResponse } from "./next-shim";

export const createClient = (request: NextRequest) => {
  let response = NextResponse.next({ request: { headers: request.headers } });
  const supabase = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {
    cookies: {
      get(name: string) {
        return request.cookies.get(name)?.value;
      },
      set(name: string, value: string, options: CookieOptions) {
        request.cookies.set({ name, value, ...options });
        response = NextResponse.next({ request: { headers: request.headers } });
        response.cookies.set({ name, value, ...options });
      },
      remove(name: string, options: CookieOptions) {
        request.cookies.set({ name, value: "", ...options });
        response = NextResponse.next({ request: { headers: request.headers } });
        response.cookies.set({ name, value: "", ...options });
      },
    },
  });
  return { supabase, response };
};
