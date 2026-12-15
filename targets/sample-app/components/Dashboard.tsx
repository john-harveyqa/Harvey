"use client";

import type { ReactNode } from "react";

function Chart(_props: { options?: object; margins?: number[]; data: number[] }): ReactNode {
  return null;
}

export function Dashboard({ points }: { points: number[] }) {
  return (
    <div>
      <Chart options={{ stacked: true, legend: false }} data={points} />
      <Chart margins={[8, 16, 8, 16]} data={points} />
    </div>
  );
}
