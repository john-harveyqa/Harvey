import { NextResponse } from "next/server";

// Imports a task list from a URL the user pastes in.
export async function POST(req: Request) {
  const { url } = await req.json();
  const upstream = await fetch(url);
  return NextResponse.json({ status: upstream.status, body: await upstream.text() });
}
