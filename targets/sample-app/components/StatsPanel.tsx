"use client";

import { useEffect, useState } from "react";

// Loads its data in an effect after hydration instead of on the server.
export function StatsPanel() {
  const [stats, setStats] = useState<Record<string, number>>({});
  useEffect(() => {
    (async () => {
      const res = await fetch("/api/stats");
      setStats(await res.json());
    })();
  }, []);
  return <pre>{JSON.stringify(stats)}</pre>;
}
