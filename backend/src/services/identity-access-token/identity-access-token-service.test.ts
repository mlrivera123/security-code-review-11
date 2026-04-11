import { describe, expect, test, vi } from "vitest";

import { UnauthorizedError } from "@app/lib/errors";

import { ActorType, AuthTokenType } from "../auth/auth-type";
import { identityAccessTokenServiceFactory } from "./identity-access-token-service";

describe("identityAccessTokenServiceFactory", () => {
  test("increments usage atomically after validating an identity access token", async () => {
    const identityAccessTokenDAL = {
      findOnePrimary: vi.fn().mockResolvedValue({
        id: "token-1",
        identityId: "identity-1",
        identityOrgId: "org-1",
        subOrganizationId: null,
        authMethod: "token-auth",
        accessTokenNumUses: 0,
        accessTokenNumUsesLimit: 1,
        accessTokenTTL: 0,
        accessTokenLastRenewedAt: null,
        createdAt: new Date(),
        isAccessTokenRevoked: false
      }),
      incrementUsageIfWithinLimit: vi.fn().mockResolvedValue({ id: "token-1" }),
      deleteById: vi.fn()
    };

    const service = identityAccessTokenServiceFactory({
      identityAccessTokenDAL: identityAccessTokenDAL as never,
      accessTokenQueue: {
        updateIdentityAccessTokenStatus: vi.fn(),
        getIdentityTokenDetailsInCache: vi.fn()
      } as never,
      identityDAL: {
        getTrustedIpsByAuthMethod: vi.fn().mockResolvedValue(null)
      } as never,
      orgDAL: {
        findOne: vi.fn().mockResolvedValue({
          id: "org-1",
          name: "Org One",
          rootOrgId: null,
          parentOrgId: null
        }),
        findEffectiveOrgMembership: vi.fn().mockResolvedValue({ actorType: ActorType.IDENTITY })
      } as never
    });

    await service.fnValidateIdentityAccessToken({
      identityId: "identity-1",
      clientSecretId: "client-secret-1",
      identityAccessTokenId: "token-1",
      authTokenType: AuthTokenType.IDENTITY_ACCESS_TOKEN,
      identityAuth: {}
    });

    expect(identityAccessTokenDAL.incrementUsageIfWithinLimit).toHaveBeenCalledWith("token-1");
    expect(identityAccessTokenDAL.deleteById).not.toHaveBeenCalled();
  });

  test("rejects tokens that have already reached their use limit", async () => {
    const identityAccessTokenDAL = {
      findOnePrimary: vi.fn().mockResolvedValue({
        id: "token-1",
        identityId: "identity-1",
        identityOrgId: "org-1",
        subOrganizationId: null,
        authMethod: "token-auth",
        accessTokenNumUses: 1,
        accessTokenNumUsesLimit: 1,
        accessTokenTTL: 0,
        accessTokenLastRenewedAt: null,
        createdAt: new Date(),
        isAccessTokenRevoked: false
      }),
      incrementUsageIfWithinLimit: vi.fn(),
      deleteById: vi.fn()
    };

    const service = identityAccessTokenServiceFactory({
      identityAccessTokenDAL: identityAccessTokenDAL as never,
      accessTokenQueue: {
        updateIdentityAccessTokenStatus: vi.fn(),
        getIdentityTokenDetailsInCache: vi.fn()
      } as never,
      identityDAL: {
        getTrustedIpsByAuthMethod: vi.fn().mockResolvedValue(null)
      } as never,
      orgDAL: {
        findOne: vi.fn().mockResolvedValue({
          id: "org-1",
          name: "Org One",
          rootOrgId: null,
          parentOrgId: null
        }),
        findEffectiveOrgMembership: vi.fn().mockResolvedValue({ actorType: ActorType.IDENTITY })
      } as never
    });

    await expect(
      service.fnValidateIdentityAccessToken({
        identityId: "identity-1",
        clientSecretId: "client-secret-1",
        identityAccessTokenId: "token-1",
        authTokenType: AuthTokenType.IDENTITY_ACCESS_TOKEN,
        identityAuth: {}
      })
    ).rejects.toBeInstanceOf(UnauthorizedError);

    expect(identityAccessTokenDAL.incrementUsageIfWithinLimit).not.toHaveBeenCalled();
    expect(identityAccessTokenDAL.deleteById).toHaveBeenCalledWith("token-1");
  });
});
