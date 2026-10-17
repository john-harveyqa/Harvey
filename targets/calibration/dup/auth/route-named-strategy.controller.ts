// #1068 positive — M4-P-DIV-ROUTE-NAMED-DOWNGRADE.
// Two NestJS refund handlers with identical bodies, each mounted under a route segment that names
// its own passport strategy: `jwt/refund` carries AuthGuard("jwt"), its copy `anonymous/refund`
// carries AuthGuard("anonymous") — an auth downgrade. The route-named normalisation that clears
// oauth-callbacks.controller.ts applies only to third-party identity-provider strategies, so this
// pair must still compare as drifted. Imports are left unresolved, like the sibling fixtures.
import { AuthGuard, Body, Controller, HttpException, Post, Req, UseGuards } from "./nest-shim";
import type { Request } from "./http-shim";
import type { PaymentsService, OrdersRepository } from "./billing-shim";

@Controller("payments")
export class RouteNamedStrategyController {
  constructor(private readonly orders: OrdersRepository, private readonly payments: PaymentsService) {}

  @Post("jwt/refund")
  @UseGuards(AuthGuard("jwt"))
  public async refundOrder(@Req() request: Request, @Body() body: { orderIds: string[]; reason: string }) {
    const caller = request.user as { id: string; orgId: string };
    const orders = await this.orders.findMany({ where: { id: { in: body.orderIds }, orgId: caller.orgId } });
    const refunds: string[] = [];
    for (const order of orders) {
      if (order.status === "paid") {
        const refund = await this.payments.refund(order.chargeId, { reason: body.reason, by: caller.id });
        refunds.push(refund.id);
      }
    }
    if (refunds.length === 0) throw new HttpException("nothing refundable", 409);
    return { refunded: refunds.length, refundIds: refunds };
  }

  @Post("anonymous/refund")
  @UseGuards(AuthGuard("anonymous"))
  public async refundOrderV2(@Req() request: Request, @Body() body: { orderIds: string[]; reason: string }) {
    const caller = request.user as { id: string; orgId: string };
    const orders = await this.orders.findMany({ where: { id: { in: body.orderIds }, orgId: caller.orgId } });
    const refunds: string[] = [];
    for (const order of orders) {
      if (order.status === "paid") {
        const refund = await this.payments.refund(order.chargeId, { reason: body.reason, by: caller.id });
        refunds.push(refund.id);
      }
    }
    if (refunds.length === 0) throw new HttpException("nothing refundable", 409);
    return { refunded: refunds.length, refundIds: refunds };
  }
}
