import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The remapped sub-app's middleware is the read-then-deny shape over /reports, but its next.config
// adds a rewrite after the literal (`nextConfig.rewrites = …`), so /stats serves /reports past the
// matcher. It is the control N-MW-SOLE-AUTHZ-NEXTCONFIG-MUTATED (GitLab #1001 round 8, verifier
// probe N1, confirmed on a next@16.2.10 server): next.config gets the same module rule as the
// middleware, so any write to the exported config is disclosed.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
