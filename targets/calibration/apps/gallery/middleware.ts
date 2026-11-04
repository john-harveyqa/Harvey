import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The gallery sub-app's middleware is the read-then-deny shape over /reports, and the page below
// is an intercepting route, `(.)photo`: which URL renders it depends on client navigation, so
// whether the matcher admits it is not resolved. It is the control N-MW-SOLE-AUTHZ-INTERCEPTING
// (GitLab #1001 round 8, verifier probe P6): an intercepting route is counted and disclosed
// (M1-MWSOLE-00), never claimed and never dropped.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
