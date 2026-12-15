"use client";

import { createAdminClient } from "../lib/server/admin-client";

export function AdminWidget() {
  const client = createAdminClient();
  return <div>{client.key}</div>;
}
