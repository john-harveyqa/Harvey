import type { ReactNode } from "react";

export const metadata = { title: "Tideboard", description: "Work tracking for small crews" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
