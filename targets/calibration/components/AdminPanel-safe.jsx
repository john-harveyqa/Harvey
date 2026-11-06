"use client";
import { createClient } from "@supabase/supabase-js";

// TRUE NEGATIVE (N-ANON-KEY-CLIENT-TWIN, GitLab #1090): the benign twin of components/AdminPanel.jsx
// for harvey-service-role-in-client. The same 'use client' module building its own Supabase
// client, but with the publishable anon key, which is MEANT to reach the browser and is held to
// RLS. The rule matches only the two service-role variable names inside a 'use client' module.
const browserClient = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
);

export default function AdminPanelSafe({ rows }) {
  return (
    <ul>
      {rows.map((r) => (
        <li key={r.id}>{r.name}</li>
      ))}
    </ul>
  );
}
