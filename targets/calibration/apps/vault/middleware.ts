import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The vault sub-app's middleware is the read-then-deny shape, and its matcher admits only numeric
// ids. The page it protects is a dynamic [id] route, which also serves /reports/abc, where the
// middleware never runs. It is the control N-MW-SOLE-AUTHZ-DYNAMIC-SEGMENT (GitLab #1001 round 7,
// verifier probe D3, confirmed on a next@16.2.10 server): a dynamic route is covered only when the
// matcher provably admits every URL it serves.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:id(\\d+)"],
};
