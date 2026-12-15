import type { ReactNode } from "react";

export const metadata = { title: "Tideboard", description: "Work tracking for small crews" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        {/* PLANT: a font stylesheet linked by hand from the layout instead of next/font, which blocks rendering on a third-party host. */}
        <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter&display=swap" />
      </head>
      <body>{children}</body>
    </html>
  );
}
