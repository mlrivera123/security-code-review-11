import { TEnvConfig } from "@app/lib/config/env";

export type TAdminSignUpDTO = {
  email: string;
  password: string;
  lastName?: string;
  firstName: string;
  ip: string;
  userAgent: string;
};

export type TAdminBootstrapInstanceDTO = {
  email: string;
  password: string;
  organizationName: string;
  // Pre-shared secret from the `x-infisical-bootstrap-secret` header. When the
  // INFISICAL_BOOTSTRAP_SECRET env var is configured, this must match exactly.
  bootstrapSecret?: string;
  // IP address of the caller, used for optional CIDR allow-list enforcement.
  callerIp?: string;
};

export type TAdminGetUsersDTO = {
  offset: number;
  limit: number;
  searchTerm: string;
  adminsOnly: boolean;
};

export type TAdminGetIdentitiesDTO = {
  offset: number;
  limit: number;
  searchTerm: string;
};

export type TGetOrganizationsDTO = {
  offset: number;
  limit: number;
  searchTerm: string;
};

export type TCreateOrganizationDTO = {
  name: string;
  inviteAdminEmails: string[];
};

export type TResendOrgInviteDTO = {
  organizationId: string;
  membershipId: string;
};

export enum LoginMethod {
  EMAIL = "email",
  GOOGLE = "google",
  GITHUB = "github",
  GITLAB = "gitlab",
  SAML = "saml",
  LDAP = "ldap",
  OIDC = "oidc"
}

export enum CacheType {
  ALL = "all",
  SECRETS = "secrets"
}

export type TAdminIntegrationConfig = {
  slack: {
    clientSecret: string;
    clientId: string;
  };
  microsoftTeams: {
    appId: string;
    clientSecret: string;
    botId: string;
  };
  gitHubAppConnection: {
    clientId: string;
    clientSecret: string;
    appSlug: string;
    appId: string;
    privateKey: string;
  };
};

export interface EnvOverrides {
  [key: string]: {
    name: string;
    fields: {
      key: keyof TEnvConfig;
      // `value` is intentionally never populated with the plaintext override value.
      // Historically this route returned decrypted env-override secret values in full,
      // which meant any super-admin compromise trivially exfiltrated every OAuth client
      // secret, AWS key, GCP credential, etc. stored on the instance. It is now always
      // returned as an empty string; use `hasOverrideValue` to tell whether an override
      // is currently set, and post a new value through PATCH /config to update it.
      value: string;
      hasOverrideValue: boolean;
      hasEnvEntry: boolean;
      description?: string;
    }[];
  };
}
