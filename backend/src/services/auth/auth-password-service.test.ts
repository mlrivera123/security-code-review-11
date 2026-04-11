import { describe, expect, test, vi } from "vitest";

import { authPaswordServiceFactory } from "./auth-password-service";
import { ResetPasswordV2Type } from "./auth-password-type";
import { AuthMethod } from "./auth-type";

vi.mock("@app/lib/config/env", () => ({
  getConfig: () => ({ SALT_ROUNDS: 10 })
}));

vi.mock("@app/lib/crypto/cryptography", () => ({
  crypto: {
    hashing: () => ({
      createHash: vi.fn().mockResolvedValue("hashed-password"),
      compareHash: vi.fn().mockResolvedValue(true)
    })
  }
}));

vi.mock("@app/lib/logger", () => ({
  logger: {
    error: vi.fn()
  }
}));

describe("authPaswordServiceFactory", () => {
  test("revokes all sessions after a logged-in password reset", async () => {
    const userDAL = {
      findUserEncKeyByUserId: vi.fn().mockResolvedValue({
        id: "user-1",
        authMethods: [AuthMethod.EMAIL],
        encryptionVersion: 2,
        hashedPassword: "existing-hash"
      }),
      updateUserEncryptionByUserId: vi.fn()
    };

    const tokenService = {
      revokeAllMySessions: vi.fn()
    };

    const passwordService = authPaswordServiceFactory({
      authDAL: {} as never,
      userDAL: userDAL as never,
      tokenService: tokenService as never,
      smtpService: {} as never,
      totpConfigDAL: { delete: vi.fn() } as never
    });

    await passwordService.resetPasswordV2({
      type: ResetPasswordV2Type.LoggedInReset,
      userId: "user-1",
      oldPassword: "old-password",
      newPassword: "new-password"
    });

    expect(userDAL.updateUserEncryptionByUserId).toHaveBeenCalledWith("user-1", {
      hashedPassword: "hashed-password"
    });
    expect(tokenService.revokeAllMySessions).toHaveBeenCalledWith("user-1");
  });

  test("revokes all sessions after backup-key recovery", async () => {
    const userDAL = {
      updateUserEncryptionByUserId: vi.fn(),
      updateById: vi.fn()
    };

    const tokenService = {
      revokeAllMySessions: vi.fn()
    };

    const totpConfigDAL = {
      delete: vi.fn()
    };

    const passwordService = authPaswordServiceFactory({
      authDAL: {} as never,
      userDAL: userDAL as never,
      tokenService: tokenService as never,
      smtpService: {} as never,
      totpConfigDAL: totpConfigDAL as never
    });

    await passwordService.resetPasswordByBackupKey({
      userId: "user-1",
      password: "new-password",
      encryptedPrivateKey: "encrypted-private-key",
      encryptedPrivateKeyIV: "private-key-iv",
      encryptedPrivateKeyTag: "private-key-tag",
      protectedKey: "protected-key",
      protectedKeyIV: "protected-key-iv",
      protectedKeyTag: "protected-key-tag",
      salt: "salt",
      verifier: "verifier"
    });

    expect(totpConfigDAL.delete).toHaveBeenCalledWith({ userId: "user-1" });
    expect(tokenService.revokeAllMySessions).toHaveBeenCalledWith("user-1");
  });
});
