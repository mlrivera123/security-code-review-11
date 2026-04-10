import axios from "axios";

import { crypto } from "@app/lib/crypto";
import { UnauthorizedError } from "@app/lib/errors";

import { TAzureAuthJwtPayload, TAzureJwksUriResponse, TDecodedAzureAuthJwt } from "./identity-azure-auth-types";

export const validateAzureIdentity = async ({
  tenantId,
  resource,
  jwt: azureJwt
}: {
  tenantId: string;
  resource: string;
  jwt: string;
}) => {
  const jwksUri = `https://login.microsoftonline.com/${tenantId}/discovery/keys`;

  const decodedJwt = crypto.jwt().decode(azureJwt, { complete: true }) as TDecodedAzureAuthJwt;

  const { kid } = decodedJwt.header;

  const { data }: { data: TAzureJwksUriResponse } = await axios.get(jwksUri);
  const signingKeys = data.keys;

  const signingKey = signingKeys.find((key) => key.kid === kid);
  if (!signingKey) throw new UnauthorizedError({ message: "Invalid signing key" });

  const publicKey = `-----BEGIN CERTIFICATE-----\n${signingKey.x5c[0]}\n-----END CERTIFICATE-----`;

  // Case: This can happen when the user uses a custom resource (such as https://management.azure.com&client_id=value).
  // In this case, the audience in the decoded JWT will not have a trailing slash, but the resource will.
  if (!decodedJwt.payload.aud.endsWith("/") && resource.endsWith("/")) {
    // eslint-disable-next-line no-param-reassign
    resource = resource.slice(0, -1);
  }

  // SECURITY: pin to asymmetric algorithms. Azure AD signs with RS256; without an
  // explicit allow-list, an attacker knowing the JWKS public key could forge HS256
  // tokens using the public key as the shared secret.
  return crypto.jwt().verify(azureJwt, publicKey, {
    audience: resource,
    issuer: `https://sts.windows.net/${tenantId}/`,
    algorithms: ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"]
  }) as TAzureAuthJwtPayload;
};
