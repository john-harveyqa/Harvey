"use client";

import { useEffect, useState } from "react";

// The effect reads userId but lists no dependencies, so it never refetches when the user changes.
export function ProfileCard({ userId }: { userId: string }) {
  const [profile, setProfile] = useState<unknown>(null);
  useEffect(() => {
    fetch(`/api/users/${userId}`)
      .then((r) => r.json())
      .then(setProfile);
  }, []);
  return <pre>{JSON.stringify(profile)}</pre>;
}
