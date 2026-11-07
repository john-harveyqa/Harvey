export const metadata = { title: "ssr-cookie-app", description: "Harvey M2 cookie-session fixture — do not deploy" };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
