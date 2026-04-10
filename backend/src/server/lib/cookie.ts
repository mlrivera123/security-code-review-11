import { FastifyReply } from "fastify";

import { getConfig } from "@app/lib/config/env";
import { logger } from "@app/lib/logger";

/**
 * CSRF protection model for cookie-authenticated endpoints in this codebase:
 *
 * 1. The only cookies used as auth credentials are `jid` (refresh token) and the
 *    short-lived session cookies inside SAML/OIDC passport flows.
 * 2. Every auth cookie is set with `sameSite: "strict"` and NO `domain` attribute,
 *    so browsers will not attach it to any cross-origin or cross-site request.
 *    That is our CSRF defense.
 * 3. Any NEW cookie-authenticated state-changing endpoint MUST:
 *    - Only accept JSON bodies (do not use `application/x-www-form-urlencoded`).
 *    - Not be accessible via `GET` (browsers attach same-site cookies to top-level
 *      navigations even on sameSite=lax).
 *    - Keep `sameSite: "strict"` on the credential cookie.
 *    - Keep the cookie host-only (no `domain` attribute) unless absolutely required.
 *
 * If any new auth mode needs to be added that authenticates solely via a cookie,
 * introduce a double-submit CSRF token pattern before extending this list.
 */

/**
 * `aod` (Auth Origin Domain) cookie is used to store the origin domain of the application when user was last authenticated.
 *  This is useful for determining the target domain for authentication redirects, especially in cloud deployments.
 *  It is set only in cloud mode to ensure that the cookie is shared across subdomains.
 *
 * SECURITY: the cookie is domain-scoped to the eTLD+1 (e.g. `.infisical.com`) so every
 * subdomain of the zone can read and write it. That means a subdomain takeover (or any
 * XSS on any sibling subdomain) could forge an `aod` value and silently redirect
 * authenticating users to an attacker-controlled Infisical region. We now set
 * `signed: true` so `@fastify/cookie` prefixes the value with an HMAC derived from
 * COOKIE_SECRET_SIGN_KEY; any tampered cookie will fail `unsignCookie()` on the server.
 * The cookie is still `httpOnly: false` because the frontend reads it to determine the
 * correct region for login redirects — signing gives us integrity without changing that.
 */
export function addAuthOriginDomainCookie(res: FastifyReply) {
  try {
    const appCfg = getConfig();

    // Only set the cookie if the app is running in cloud mode
    if (!appCfg.isCloud) return;

    const siteUrl = appCfg.SITE_URL!;
    let domain: string;

    const { hostname } = new URL(siteUrl);

    const parts = hostname.split(".");

    if (parts.length >= 2) {
      // For `app.infisical.com` => `.infisical.com`
      domain = `.${parts.slice(-2).join(".")}`;
    } else {
      // If somehow only "example", fallback to itself
      domain = `.${hostname}`;
    }

    void res.setCookie("aod", siteUrl, {
      domain,
      path: "/",
      sameSite: "strict",
      httpOnly: false,
      secure: appCfg.HTTPS_ENABLED,
      signed: true
    });
  } catch (error) {
    logger.error(error, "Failed to set auth origin domain cookie");
  }
}
