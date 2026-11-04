import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The dupe sub-app's middleware is the read-then-deny shape, but its config gives `matcher` twice,
// and the second (which admits nothing here) is the one Next runs. It is the control
// N-MW-SOLE-AUTHZ-DUPLICATE-MATCHER (GitLab #1001 round 8, verifier probe M11, confirmed on a
// next@16.2.10 server): a duplicate key in the config is unresolved, never read first-wins.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
  matcher: ["/nothing"],
};
