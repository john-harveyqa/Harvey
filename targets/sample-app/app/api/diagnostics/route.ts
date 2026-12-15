import { execSync } from "node:child_process";
import { NextResponse } from "next/server";

// Pings a host from the server so support can check connectivity. The host goes into a shell command unescaped.
export async function GET(req: Request) {
  const host = new URL(req.url).searchParams.get("host") ?? "";
  const output = execSync(`ping -c 1 ${host}`).toString();
  return NextResponse.json({ output });
}
