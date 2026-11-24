import { admin } from "../../../../../lib/supabaseAdmin";
import { getServerSession } from "next-auth";

// TRUE NEGATIVE (N-MW-SOLE-AUTHZ-HELPER-SESSION, GitLab #1965): the benign twin of
// ../member-lookup/page.tsx. The local helper reads the caller's session through next-auth and throws
// for anyone who is not an admin, so the page re-checks its caller before the service-role read.
async function requireAdmin() {
  const session = await getServerSession();
  if (session?.user?.role !== "admin") throw new Error("forbidden");
  return session;
}

export default async function MemberLookupGuardedPage({ searchParams }: { searchParams: { email: string } }) {
  await requireAdmin();
  const { data } = await admin.from("member_audit").select("event").eq("email", searchParams.email);
  return <pre>{JSON.stringify(data)}</pre>;
}
