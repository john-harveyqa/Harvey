// #1773 negative control — M4-N-DIV-DECORATOR-ONLY.
// Two NestJS callback handlers whose BODIES are byte-identical; the only difference is the mount
// metadata in their decorators (route path + the passport strategy that route is named for). That is
// the ghostfolio auth.controller.ts shape the diverged-clone pass reported as a drifted security
// check. Routing decorators (@Get, @Version) are excluded from the compared text and an
// AuthGuard('<strategy>') naming a segment of its own route is normalised, so these compare as an
// exact clone and stay out of the near-miss pass. The guard decorators themselves stay compared:
// see guarded-billing.controller.ts (#1068) for the twin whose guard was dropped. The bodies are kept under jscpd's 50-token floor so the exact-clone pass does not
// surface them either — this fixture guards the near-miss boundary, not duplication volume.
import { AuthGuard, Controller, Get, Req, Res, UseGuards, Version, VERSION_NEUTRAL } from "./nest-shim";
import type { Request, Response } from "./http-shim";

const ROOT_URL = "https://app.example.test";

@Controller("auth")
export class OauthCallbacksController {
  @Get("google/callback")
  @UseGuards(AuthGuard("google"))
  @Version(VERSION_NEUTRAL)
  public googleLoginCallback(@Req() request: Request, @Res() response: Response) {
    const jwt = (request.user as { jwt?: string } | undefined)?.jwt;
    if (jwt) {
      response.redirect(`${ROOT_URL}/en/auth/${jwt}`);
    } else {
      response.redirect(`${ROOT_URL}/en/auth`);
    }
  }

  @Get("oidc/callback")
  @UseGuards(AuthGuard("oidc"))
  @Version(VERSION_NEUTRAL)
  public oidcLoginCallback(@Req() request: Request, @Res() response: Response) {
    const jwt = (request.user as { jwt?: string } | undefined)?.jwt;
    if (jwt) {
      response.redirect(`${ROOT_URL}/en/auth/${jwt}`);
    } else {
      response.redirect(`${ROOT_URL}/en/auth`);
    }
  }
}
