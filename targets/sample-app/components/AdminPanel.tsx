"use client";

import { createClient } from "@supabase/supabase-js";

// Builds its own service-role client inside a Client Component, so the key is inlined into the browser bundle.
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL ?? "http://127.0.0.1:54321", process.env.SUPABASE_SERVICE_ROLE_KEY ?? "service-role-key-from-environment");

export default function AdminPanel({ rows }: { rows: { id: string; name: string }[] }) {
  void admin;
  return (
    <ul>
      {rows.map((r) => (
        <li key={r.id}>{r.name}</li>
      ))}
    </ul>
  );
}
