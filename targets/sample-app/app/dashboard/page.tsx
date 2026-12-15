import { admin } from "../../lib/supabase/admin";
import { UserCard } from "./UserCard";

export const dynamic = "force-dynamic";

// PLANTED BUG (server data leak): the whole profile row, password hash and billing reference included, crosses into a
// Client Component. The read is not scoped to a caller, so it returns whichever profile comes first.
export default async function DashboardPage() {
  const { data: user } = await admin.from("profiles").select("*").limit(1).maybeSingle();
  if (!user) return null;

  return <UserCard user={user} />;
}
