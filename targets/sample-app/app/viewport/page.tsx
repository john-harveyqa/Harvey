export const dynamic = "force-dynamic";

// A Server Component (no 'use client') that touches `window`, which does not exist on the server.
export default function ViewportWidget() {
  const width = window.innerWidth;
  return <div>Viewport: {width}px</div>;
}
