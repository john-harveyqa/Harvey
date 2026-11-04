import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The legacy sub-app's Next 16 `proxy.ts` is the read-then-deny shape, but this target declares
// next ^14 (targets/calibration/package.json), and Next before 16 never runs a proxy.* file. It is
// the control N-MW-SOLE-AUTHZ-PROXY-OLD-NEXT (GitLab #1001 round 7, verifier probe D9): proxy.* is a
// gate only where the app's Next version is provably 16 or later.
export async function proxy(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
