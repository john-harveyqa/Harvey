"use client";

import { Chart } from "chart.js/auto";
import { useEffect, useRef } from "react";

// chart.js comes in statically, so it sits in the route's first-load JS.
export function BurndownChart({ points }: { points: number[] }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    if (ref.current) new Chart(ref.current, { type: "line", data: { labels: points.map((_, i) => String(i)), datasets: [{ data: points }] } });
  }, [points]);
  return <canvas ref={ref} />;
}
