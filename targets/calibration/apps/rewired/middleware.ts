import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The rewired sub-app's middleware is the read-then-deny shape over /reports, but its next.config
// rewrites /stats to /reports, and Next tests the matcher against /stats, so a caller reaches the
// page there without the middleware. It is the control N-MW-SOLE-AUTHZ-NEXTCONFIG-REWRITES (GitLab
// #1001 round 7, verifier probe D7): a next.config that sets rewrites (or pageExtensions,
// basePath, i18n, trailingSlash, a skip flag) is disclosed, never claimed.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
