"use client";

import { createContext, useState } from "react";
import { formatPrice } from "../../lib/ui";

const BoardContext = createContext<{ density: string; setDensity: (d: string) => void } | null>(null);

function Row({ label, options }: { label: string; options: { dense: boolean } }) {
  return <li data-dense={options.dense}>{label}</li>;
}

// PLANT: three render-cost mistakes in one list. The context value is a new object on every render, the rows are keyed by
// array index, and each row gets an inline object literal for its options prop.
export function TaskTable({ tasks, totalCents }: { tasks: string[]; totalCents: number }) {
  const [density, setDensity] = useState("compact");
  return (
    <BoardContext.Provider value={{ density, setDensity }}>
      <p>{formatPrice(totalCents)}</p>
      <ul>
        {tasks.map((label, index) => (
          <Row key={index} label={label} options={{ dense: true }} />
        ))}
      </ul>
    </BoardContext.Provider>
  );
}
