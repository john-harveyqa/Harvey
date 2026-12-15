"use client";

import { createContext, useState, type ReactNode } from "react";

export const ThemeContext = createContext({ theme: "light", toggle: () => {} });

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState("light");
  return <ThemeContext.Provider value={{ theme, toggle: () => setTheme(theme === "light" ? "dark" : "light") }}>{children}</ThemeContext.Provider>;
}
