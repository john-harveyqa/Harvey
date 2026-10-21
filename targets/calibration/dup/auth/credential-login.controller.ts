// #1400 negative control — M4-N-DIV-CALL-TARGET.
// Two NestJS login endpoints written to one house template: await a service call inside a
// try/catch that turns any failure into a 403. What makes each endpoint an authentication decision
// is WHICH service it calls (a static access token vs a WebAuthn assertion), and that call — its
// target and its arguments — is the only runtime difference; the rest is the template plus type
// annotations. This is the template of the ghostfolio auth.controller.ts accessTokenLogin/
// verifyAuthentication pair read as FALSE in #1068's triage: two callers of different things, not
// one check that drifted. The callees here are deliberately OUTSIDE the guard vocabulary
// (src/scan/guard-vocabulary.ts). ghostfolio's own pair still fires because `verifyAuthentication`
// is a guard name, and a swapped guard is never spared (org-records-guard.ts). Its sibling
// positive is api-token-revoke.ts, where a copy of a small guard LOST a statement.
import { Body, Controller, HttpException, Post, reasonPhrase, StatusCodes, UseGuards } from "./nest-shim";
import type { AccessTokenService, AssertionPayload, LoginResult, PasskeyService, RateLimitGuard } from "./login-shim";

@Controller("session")
export class CredentialLoginController {
  constructor(private readonly accessTokens: AccessTokenService, private readonly passkeys: PasskeyService) {}

  @Post("token")
  @UseGuards(RateLimitGuard)
  public async loginWithAccessToken(@Body() body: { token: string }): Promise<LoginResult> {
    try {
      const sessionToken = await this.accessTokens.exchangeStaticToken(body.token);
      return { sessionToken };
    } catch {
      throw new HttpException(reasonPhrase(StatusCodes.FORBIDDEN), StatusCodes.FORBIDDEN);
    }
  }

  @Post("passkey/verify")
  @UseGuards(RateLimitGuard)
  public async loginWithPasskey(@Body() body: { deviceId: string; assertion: AssertionPayload }) {
    try {
      const sessionToken = await this.passkeys.verifyAssertion(body.deviceId, body.assertion);
      return { sessionToken };
    } catch {
      throw new HttpException(reasonPhrase(StatusCodes.FORBIDDEN), StatusCodes.FORBIDDEN);
    }
  }
}
