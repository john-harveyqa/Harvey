import { initTRPC, TRPCError } from "@trpc/server";
import { prisma } from "./client";

// GitLab #1845 positive fixture: a procedure NAMED like a project membership gate whose middleware
// only checks that a session exists. Any signed-in user can pass another tenant's projectId and read
// that project's row. Twin of tenant-row-repo.ts, whose middleware compares the projectId with the
// session's projects and throws.

type Ctx = { session: { user: { id: string } } | null };
const t = initTRPC.context<Ctx>().create();

const isAuthed = t.middleware(async ({ ctx, next }) => {
  if (!ctx.session) throw new TRPCError({ code: "UNAUTHORIZED" });
  return next();
});

const protectedProjectProcedure = t.procedure.use(isAuthed);

export const projectSettings = protectedProjectProcedure.input({}).query(async ({ input }: { input: { projectId: string } }) =>
  prisma.project.findUnique({ where: { id: input.projectId }, select: { retentionDays: true } }),
);
