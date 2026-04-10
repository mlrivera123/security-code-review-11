import slugify from "@sindresorhus/slugify";
import { z } from "zod";

import { CharacterType, characterValidator } from "@app/lib/validator/validate-string";

interface SlugSchemaInputs {
  min?: number;
  max?: number;
  field?: string;
}

export const slugSchema = ({ min = 1, max = 64, field = "Slug" }: SlugSchemaInputs = {}) => {
  return z
    .string()
    .trim()
    .min(min, {
      message: `${field} field must be at least ${min} lowercase character${min === 1 ? "" : "s"}`
    })
    .max(max, {
      message: `${field} field must be at most ${max} lowercase character${max === 1 ? "" : "s"}`
    })
    .refine((v) => slugify(v, { lowercase: true }) === v, {
      message: `${field} field can only contain lowercase letters, numbers, and hyphens`
    });
};

export const GenericResourceNameSchema = z
  .string()
  .trim()
  .min(1, { message: "Name must be at least 1 character" })
  .max(64, { message: "Name must be 64 or fewer characters" })
  .refine(
    (val) =>
      characterValidator([
        CharacterType.AlphaNumeric,
        CharacterType.Hyphen,
        CharacterType.Underscore,
        CharacterType.Spaces
      ])(val),
    "Name can only contain alphanumeric characters, dashes, underscores, and spaces"
  );

export const BaseSecretNameSchema = z.string().trim().min(1);

export const SecretNameSchema = BaseSecretNameSchema.refine(
  (el) => !el.includes(":") && !el.includes("/"),
  "Secret name cannot contain colon or forward slash."
);

/**
 * Shared password policy for user-chosen passwords (signup, invite acceptance, password
 * reset, admin initial signup). The previous schemas allowed any `z.string()` — including
 * a single character — which is a weak-password footgun especially on self-hosted
 * instances where rate limiting is relaxed.
 *
 * Limits:
 *  - min 12 characters: NIST-aligned minimum, resists GPU brute force when combined with
 *    bcrypt and the existing progressive lockout.
 *  - max 72 bytes: bcrypt silently truncates input longer than 72 bytes, so a password
 *    longer than this cannot be fully verified and should be rejected at validation time
 *    to avoid surprising users.
 *
 * NOTE: do NOT apply this to existing-password fields (login, unlock, old-password
 * verification). Those must accept whatever the user originally chose, even if it
 * predates this policy, so they aren't locked out.
 */
export const UserPasswordPolicySchema = z
  .string()
  .trim()
  .min(12, "Password must be at least 12 characters.")
  .max(72, "Password must be at most 72 characters.");
