export const dynamic = "force-dynamic";

// A loop with no exit: the request never completes and the function burns its whole execution budget.
export async function GET() {
  let n = 0;
  while (true) {
    n += 1;
  }
}
