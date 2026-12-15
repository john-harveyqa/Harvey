"use client";

import type { ReactNode } from "react";

// Hides admin controls from members. The decision is made in the browser, so it only hides the controls.
export default function RoleGate({ user, children }: { user: { role?: string }; children: ReactNode }) {
  if (user.role !== "admin") return null;
  return <>{children}</>;
}
