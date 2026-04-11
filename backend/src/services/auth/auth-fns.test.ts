import jwt from "jsonwebtoken";
import { vi } from "vitest";

import { crypto } from "@app/lib/crypto";

import { validateAccessTokenAuthorization, validatePasswordResetAuthorization } from "./auth-fns";
import { AuthMethod, AuthTokenType } from "./auth-type";

const AUTH_SECRET = "test-auth-secret";

vi.mock("@app/lib/config/env", () => ({
  getConfig: () => ({ AUTH_SECRET })
}));

vi.mock("@app/lib/crypto", () => ({
  crypto: {
    jwt: () => ({
      sign: (payload: object, secret: string, options?: jwt.SignOptions) => jwt.sign(payload, secret, options),
      verify: (token: string, secret: string) => jwt.verify(token, secret)
    })
  }
}));

describe("auth-fns", () => {
  test("validateAccessTokenAuthorization accepts access tokens", () => {
    const signedToken = crypto.jwt().sign(
      {
        authMethod: AuthMethod.EMAIL,
        authTokenType: AuthTokenType.ACCESS_TOKEN,
        userId: "user-1",
        tokenVersionId: "session-1",
        accessVersion: 1
      },
      AUTH_SECRET
    );

    expect(validateAccessTokenAuthorization(`Bearer ${signedToken}`)).toMatchObject({
      authMethod: AuthMethod.EMAIL,
      authTokenType: AuthTokenType.ACCESS_TOKEN,
      userId: "user-1",
      tokenVersionId: "session-1",
      accessVersion: 1
    });
  });

  test("validateAccessTokenAuthorization rejects refresh tokens", () => {
    const signedToken = crypto.jwt().sign(
      {
        authMethod: AuthMethod.EMAIL,
        authTokenType: AuthTokenType.REFRESH_TOKEN,
        userId: "user-1",
        tokenVersionId: "session-1",
        refreshVersion: 1
      },
      AUTH_SECRET
    );

    expect(() => validateAccessTokenAuthorization(`Bearer ${signedToken}`)).toThrow();
  });

  test("validatePasswordResetAuthorization accepts signup tokens", () => {
    const signedToken = crypto.jwt().sign(
      {
        authTokenType: AuthTokenType.SIGNUP_TOKEN,
        userId: "user-1"
      },
      AUTH_SECRET
    );

    expect(validatePasswordResetAuthorization(`Bearer ${signedToken}`)).toMatchObject({
      authTokenType: AuthTokenType.SIGNUP_TOKEN,
      userId: "user-1"
    });
  });

  test("validatePasswordResetAuthorization rejects access tokens", () => {
    const signedToken = crypto.jwt().sign(
      {
        authMethod: AuthMethod.EMAIL,
        authTokenType: AuthTokenType.ACCESS_TOKEN,
        userId: "user-1",
        tokenVersionId: "session-1",
        accessVersion: 1
      },
      AUTH_SECRET
    );

    expect(() => validatePasswordResetAuthorization(`Bearer ${signedToken}`)).toThrow();
  });
});
