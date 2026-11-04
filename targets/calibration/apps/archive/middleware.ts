import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The archive sub-app's middleware is the read-then-deny shape, and its matcher `/reports/(.*)`
// admits every URL under /reports but not /reports itself, which the optional catch-all page also
// serves. It is the control N-MW-SOLE-AUTHZ-OPTIONAL-CATCHALL (GitLab #1001 round 8, verifier probe
// P1, confirmed on a next@16.2.10 server: /reports/x got 401 and /reports served the data).
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/(.*)"],
};
