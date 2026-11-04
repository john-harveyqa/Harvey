import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The portal sub-app's middleware LOOKS like an authorization layer (it reads the session token and
// redirects a caller without one), but every GET returns before that check runs, so a page load is
// never denied. It is the control N-MW-SOLE-AUTHZ-GET-BYPASS (GitLab #1001) relies on: the
// sole-middleware rule must not call this middleware the layer in front of app/reports/page.tsx.
export async function middleware(req: NextRequest) {
  if (req.method === "GET") return NextResponse.next();
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
