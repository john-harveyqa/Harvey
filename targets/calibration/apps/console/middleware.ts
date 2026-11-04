import "server-only";
import jwt from "jsonwebtoken";
import { NextResponse, type NextRequest } from "next/server";

// The console sub-app's middleware. Unlike the root middleware.ts, which reads the token but lets
// every caller through, this one IS an authorization layer: it verifies the session token's
// signature (algorithm pinned, secret from the environment) and returns 403 to anyone who is not an
// admin, for every URL its matcher admits. It is the layer P-MW-SOLE-AUTHZ (GitLab #1001) relies on,
// and the ONLY one in front of app/admin/metrics/page.tsx. It was a Next 16 `proxy.ts` until
// GitLab #1001 round 7: this target declares next ^14 (package.json), and Next before 16 never runs
// a proxy.* file, so the plant moved to the middleware.ts every supported Next runs.
export function middleware(req: NextRequest) {
  const token = req.cookies.get("console_session")?.value ?? "";
  let session: { role?: string };
  try {
    session = jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ["HS256"] }) as { role?: string };
  } catch {
    return new NextResponse("Forbidden", { status: 403 });
  }
  if (session.role !== "admin") return new NextResponse("Forbidden", { status: 403 });
  return NextResponse.next();
}

export const config = {
  matcher: ["/admin/:path*"],
};
