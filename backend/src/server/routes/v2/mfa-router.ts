import { FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { TUsers } from "@app/db/schemas";
import { getConfig } from "@app/lib/config/env";
import { crypto } from "@app/lib/crypto";
import { BadRequestError, NotFoundError } from "@app/lib/errors";
import { mfaRateLimit } from "@app/server/config/rateLimiter";
import { addAuthOriginDomainCookie } from "@app/server/lib/cookie";
import { AuthModeMfaJwtTokenPayload, AuthTokenType, MfaMethod } from "@app/services/auth/auth-type";

const handleMfaVerification = async (
  req: FastifyRequest & {
    mfa: { userId: string; orgId?: string; user: TUsers; pinnedMfaMethod?: MfaMethod };
  },
  res: FastifyReply,
  server: FastifyZodProvider,
  mfaToken: string,
  mfaMethod: MfaMethod,
  isRecoveryCode?: boolean
) => {
  const userAgent = req.headers["user-agent"];
  const mfaJwtToken = req.headers.authorization?.replace("Bearer ", "");
  if (!userAgent) throw new Error("user agent header is required");
  if (!mfaJwtToken) throw new Error("authorization header is required");
  const appCfg = getConfig();

  // SECURITY: if the MFA JWT pinned a specific method at login time, reject any verify
  // request that asks for a different method. Without this check a user with TOTP or
  // WebAuthn configured could be bypassed via email MFA by an attacker who has the
  // password + access to the victim's mailbox — a classic MFA downgrade.
  // Recovery codes are a sanctioned bypass for the TOTP factor only; the service-layer
  // `verifyWithUserRecoveryCode` enforces that the user actually has TOTP configured.
  if (req.mfa.pinnedMfaMethod && !isRecoveryCode && req.mfa.pinnedMfaMethod !== mfaMethod) {
    throw new Error(`MFA method ${mfaMethod} not allowed. This session requires ${req.mfa.pinnedMfaMethod}.`);
  }

  const { user, token } = await server.services.login.verifyMfaToken({
    userAgent,
    mfaJwtToken,
    ip: req.realIp,
    userId: req.mfa.userId,
    orgId: req.mfa.orgId,
    mfaToken,
    mfaMethod,
    isRecoveryCode
  });

  void res.setCookie("jid", token.refresh, {
    httpOnly: true,
    path: "/",
    sameSite: "strict",
    secure: appCfg.HTTPS_ENABLED
  });

  addAuthOriginDomainCookie(res);

  return {
    ...user,
    token: token.access,
    protectedKey: user.protectedKey || null,
    protectedKeyIV: user.protectedKeyIV || null,
    protectedKeyTag: user.protectedKeyTag || null
  };
};

export const registerMfaRouter = async (server: FastifyZodProvider) => {
  const cfg = getConfig();

  server.decorateRequest("mfa", null);
  server.addHook("preValidation", async (req, res) => {
    const authorizationHeader = req.headers.authorization;

    if (!authorizationHeader || !authorizationHeader.startsWith("Bearer ")) {
      void res.status(401).send({ error: "Missing bearer token" });
      return res;
    }
    const token = authorizationHeader.split(" ")[1];
    if (!token) {
      void res.status(401).send({ error: "Missing bearer token" });
      return res;
    }

    // SECURITY: pin to HS256. See L-2 note in auth-token-service.ts.
    const decodedToken = crypto.jwt().verify(token, cfg.AUTH_SECRET, {
      algorithms: ["HS256"]
    }) as AuthModeMfaJwtTokenPayload;
    if (decodedToken.authTokenType !== AuthTokenType.MFA_TOKEN) throw new Error("Unauthorized access");

    const user = await server.store.user.findById(decodedToken.userId);
    if (!user) throw new Error("User not found");
    req.mfa = {
      userId: user.id,
      user,
      orgId: decodedToken.organizationId,
      // The server-decided MFA method is pinned in the JWT; the verify route uses it
      // to reject downgrade attempts where the client asks for a weaker factor.
      pinnedMfaMethod: decodedToken.mfaMethod
    };
  });

  server.route({
    method: "POST",
    url: "/mfa/send",
    config: {
      rateLimit: mfaRateLimit
    },
    schema: {
      operationId: "resendMfaToken",
      response: {
        200: z.object({
          message: z.string()
        })
      }
    },
    handler: async (req) => {
      // Pass through the JWT-pinned MFA method so the service refuses to send an
      // email code when the session requires a non-email factor.
      await server.services.login.resendMfaToken(req.mfa.userId, req.mfa.pinnedMfaMethod);
      return { message: "Successfully send new mfa code" };
    }
  });

  server.route({
    method: "GET",
    url: "/mfa/check/totp",
    config: {
      rateLimit: mfaRateLimit
    },
    schema: {
      operationId: "checkTotpMfa",
      response: {
        200: z.object({
          isVerified: z.boolean()
        })
      }
    },
    handler: async (req) => {
      try {
        const totpConfig = await server.services.totp.getUserTotpConfig({
          userId: req.mfa.userId
        });

        return {
          isVerified: Boolean(totpConfig)
        };
      } catch (error) {
        if (error instanceof NotFoundError || error instanceof BadRequestError) {
          return { isVerified: false };
        }

        throw error;
      }
    }
  });

  server.route({
    url: "/mfa/verify",
    method: "POST",
    config: {
      rateLimit: mfaRateLimit
    },
    schema: {
      operationId: "verifyMfa",
      body: z.object({
        mfaToken: z.string().trim(),
        mfaMethod: z.nativeEnum(MfaMethod).optional().default(MfaMethod.EMAIL)
      }),
      response: {
        200: z.object({
          encryptionVersion: z.number().default(1).nullable().optional(),
          protectedKey: z.string().nullish(),
          protectedKeyIV: z.string().nullish(),
          protectedKeyTag: z.string().nullish(),
          publicKey: z.string().nullish(),
          encryptedPrivateKey: z.string().nullish(),
          iv: z.string().nullish(),
          tag: z.string().nullish(),
          token: z.string()
        })
      }
    },
    handler: async (req, res) => {
      return handleMfaVerification(req, res, server, req.body.mfaToken, req.body.mfaMethod);
    }
  });

  server.route({
    url: "/mfa/verify/recovery-code",
    method: "POST",
    config: {
      rateLimit: mfaRateLimit
    },
    schema: {
      operationId: "verifyMfaRecoveryCode",
      body: z.object({
        recoveryCode: z.string().trim().length(8, "Recovery code must be 8 characters")
      }),
      response: {
        200: z.object({
          encryptionVersion: z.number().default(1).nullable().optional(),
          protectedKey: z.string().nullish(),
          protectedKeyIV: z.string().nullish(),
          protectedKeyTag: z.string().nullish(),
          publicKey: z.string().nullish(),
          encryptedPrivateKey: z.string().nullish(),
          iv: z.string().nullish(),
          tag: z.string().nullish(),
          token: z.string()
        })
      }
    },
    handler: async (req, res) => {
      return handleMfaVerification(req, res, server, req.body.recoveryCode, MfaMethod.TOTP, true);
    }
  });

  // WebAuthn MFA routes
  server.route({
    method: "GET",
    url: "/mfa/check/webauthn",
    config: {
      rateLimit: mfaRateLimit
    },
    schema: {
      operationId: "checkWebauthnMfa",
      response: {
        200: z.object({
          hasPasskeys: z.boolean()
        })
      }
    },
    handler: async (req) => {
      try {
        const credentials = await server.services.webAuthn.getUserWebAuthnCredentials({
          userId: req.mfa.userId
        });

        return {
          hasPasskeys: credentials.length > 0
        };
      } catch (error) {
        if (error instanceof NotFoundError) {
          return { hasPasskeys: false };
        }

        throw error;
      }
    }
  });
};
