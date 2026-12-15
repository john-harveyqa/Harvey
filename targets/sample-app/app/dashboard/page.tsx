import { admin } from "../../lib/supabase/admin";
import { UserCard } from "./UserCard";

// The whole profile row crosses into a Client Component, password hash and billing reference included.
export default async function DashboardPage() {
  const { data: user } = await admin.from("profiles").select("*").single();
  if (!user) return null;

  return <UserCard user={user} />;
}
