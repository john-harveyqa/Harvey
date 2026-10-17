// #1068 positive — M4-P-DIV-GUARD-DROPPED.
// Two NestJS handlers with identical bodies; the legacy copy lost its
// `@UseGuards(AuthGuard("jwt"), RolesGuard)` decorator. In NestJS that decorator IS the
// authorization check, so this is the patched-one-copy drift the near-miss pass exists for. Its
// sibling negative is oauth-callbacks.controller.ts, where the twins differ only in routing metadata.
import { AuthGuard, Body, Controller, HttpException, Post, Req, RolesGuard, UseGuards } from "./nest-shim";
import type { Request } from "./http-shim";
import type { BillingService, TeamsRepository } from "./billing-shim";

@Controller("billing")
export class GuardedBillingController {
  constructor(private readonly teams: TeamsRepository, private readonly billing: BillingService) {}

  @Post("charge")
  @UseGuards(AuthGuard("jwt"), RolesGuard)
  public async chargeTeam(@Req() request: Request, @Body() body: { teamId: string; amount: number }) {
    const user = request.user as { id: string };
    const team = await this.teams.findOne({ where: { id: body.teamId, ownerId: user.id } });
    if (!team) throw new HttpException("forbidden", 403);
    const result = await this.billing.charge(team.id, body.amount, { actor: user.id });
    return { ok: true, id: result.id };
  }

  @Post("charge-legacy")
  public async chargeTeamLegacy(@Req() request: Request, @Body() body: { teamId: string; amount: number }) {
    const user = request.user as { id: string };
    const team = await this.teams.findOne({ where: { id: body.teamId, ownerId: user.id } });
    if (!team) throw new HttpException("forbidden", 403);
    const result = await this.billing.charge(team.id, body.amount, { actor: user.id });
    return { ok: true, id: result.id };
  }
}
