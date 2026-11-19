import { AdminApiAuthService } from "../../../../lib/admin-api-auth-service";
import { queue } from "../../../../lib/queue";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-MULTI-METHOD, GitLab #1805): the GET export is guarded, the POST
// export that purges a user is not. Each exported method is its own endpoint, so the guard on GET does not
// protect POST. Every handler a route file exports needs its own guard.
export async function GET(request: Request) {
  if (!AdminApiAuthService.handleAdminAuth(request)) return new Response(null, { status: 401 });
  return Response.json({ users: [] });
}

export async function POST(request: Request) {
  const { id } = await request.json();
  await queue.enqueue({ job: "purge-user", id });
  return Response.json({ deleted: id });
}
