export const dynamic = "force-dynamic";

// A loop with no exit: the request never completes and holds its slot for the whole execution budget.
export async function GET() {
  let ticks = 0;
  while (true) {
    ticks += await new Promise<number>((resolve) => setTimeout(() => resolve(1), 1000));
  }
}
