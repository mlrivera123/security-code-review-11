# Backend Security Review Executive Summary

Date: 2026-04-11

## Scope

Manual security review of the backend codebase covering authentication, authorization, secret access controls, machine identity flows, outbound integrations, SSRF protections, session handling, and first-run administration flows.

## Executive Summary

- Total vulnerabilities identified: 16
- Critical: 2
- High: 7
- Medium: 5
- Low: 2
- Remediated in this session: 14
- Remaining open: 2 low-severity issues

The highest-risk issues allowed password-only account takeover, MFA bypass, fresh-session minting from stale or revoked JWTs, machine-token persistence after revocation, IP allowlist bypass, privilege escalation through service tokens, import-based secret exfiltration, SSRF into internal services, and a first-run bootstrap race that could create multiple privileged footholds.

All critical findings were fixed. All identified high and medium findings were also remediated during this session. Two low-severity issues remain open.

## Verification Performed

- `npm run type:check`
- `npm run test:unit -- src/services/auth/auth-fns.test.ts`
- `npm run test:unit -- src/services/auth/auth-password-service.test.ts src/services/identity-access-token/identity-access-token-service.test.ts`

## Findings And Remediation Status

### Critical

1. Pre-MFA JWTs were accepted on password recovery and sensitive enrollment flows, enabling password-only account takeover and MFA bypass.
Status: Fixed.
Fix applied: Tightened token validation so legacy password recovery routes only accept password-reset/signup-style tokens, and sensitive account mutation and enrollment routes now require fully authenticated JWT flows instead of broadly trusting partially authenticated tokens.

2. `/api/v3/login/select-organization` accepted any signed JWT and could mint fresh sessions from revoked, stale, or refresh tokens.
Status: Fixed.
Fix applied: Added strict bearer access-token validation and live session validation through the auth-token service before issuing organization-scoped tokens.

### High

3. Revoked identity access tokens remained valid until the cleanup job removed them.
Status: Fixed.
Fix applied: Identity access-token validation now reads from the primary database and requires `isAccessTokenRevoked = false` at authentication time.

4. Client-controlled forwarding headers could define `req.realIp`, bypassing IP allowlists and rate limits.
Status: Fixed.
Fix applied: Removed direct trust in user-supplied forwarding headers, restricted Fastify proxy trust to configured trusted proxies, and now derive `req.realIp` from Fastify's trusted `req.ip`.

5. Service-token creators could mint stronger permissions than they themselves possessed.
Status: Fixed.
Fix applied: Added a permission-boundary check that compares requested service-token abilities against the creator's effective project permissions before token creation succeeds.

6. Secret imports could be retargeted to out-of-scope source paths, then read through imported-secret resolution.
Status: Fixed.
Fix applied: Updating an import now requires permission on the new source path, and service tokens no longer receive unconditional imported-secret traversal.

7. Legacy integration auth URLs allowed SSRF, and GitLab OAuth flows could leak the instance-wide GitLab client secret to attacker-controlled hosts.
Status: Fixed.
Fix applied: GitLab OAuth and refresh flows are now pinned to the configured GitLab base URL, reject arbitrary URL overrides, and store the normalized trusted instance URL.

8. SSRF validation only checked the first hop, while outbound clients still followed redirects into internal targets.
Status: Fixed.
Fix applied: Disabled HTTP redirect following in the shared request client and explicit direct Axios calls used by integration code.

9. First-run admin signup/bootstrap was raceable and could create multiple privileged footholds.
Status: Fixed.
Fix applied: Wrapped initialization flows in a single advisory-lock-protected transaction so only one bootstrap path can complete and mark the instance initialized.

### Medium

10. Logout did not reliably revoke the underlying session.
Status: Fixed.
Fix applied: This was resolved as part of the earlier auth-token correction. Refresh-token validation now correctly expects `REFRESH_TOKEN`, allowing logout to revoke the intended session.

11. Password reset and password recovery flows did not revoke existing active sessions.
Status: Fixed.
Fix applied: Password reset, backup-key recovery, and password setup flows now revoke all active sessions for the affected user after credentials are changed.

12. Identity access-token usage limits were bypassable because of off-by-one logic and non-atomic state updates.
Status: Fixed.
Fix applied: Changed the limit check from `>` to `>=` and added an atomic database increment guarded by the configured usage limit.

13. `/api/v1/admin/config` was unauthenticated and exposed privileged deployment metadata.
Status: Fixed.
Fix applied: The route now requires authenticated super-admin access.

14. Folder and environment-tree endpoints leaked out-of-scope structure to limited users and scoped tokens.
Status: Fixed.
Fix applied: Folder list, folder lookup, deep traversal, counts, and environment-tree responses are now filtered and enforced against path-scoped folder read permissions.

### Low

15. `COOKIE_SECRET_SIGN_KEY` has a hardcoded default shared across deployments.
Status: Open.
Recommended fix: Remove the shared default and require an explicit deployment-specific secret or generate one securely at installation time.

16. Email MFA codes use `Math.random()` instead of a cryptographically secure RNG.
Status: Open.
Recommended fix: Replace the code generator with `crypto.randomInt(...)`.

## Applied Code Changes

Key files updated during remediation:

- `src/services/auth/auth-fns.ts`
- `src/services/auth/auth-login-service.ts`
- `src/server/routes/v1/password-router.ts`
- `src/server/routes/v1/user-router.ts`
- `src/server/routes/v2/password-router.ts`
- `src/server/routes/v2/user-router.ts`
- `src/server/routes/v1/admin-router.ts`
- `src/services/auth/auth-password-service.ts`
- `src/services/auth-token/auth-token-service.ts`
- `src/services/identity-access-token/identity-access-token-dal.ts`
- `src/services/identity-access-token/identity-access-token-service.ts`
- `src/server/app.ts`
- `src/server/plugins/ip.ts`
- `src/lib/config/env.ts`
- `src/lib/config/request.ts`
- `src/services/service-token/service-token-service.ts`
- `src/services/secret-import/secret-import-service.ts`
- `src/services/secret/secret-service.ts`
- `src/services/integration-auth/integration-token.ts`
- `src/services/integration-auth/integration-auth-service.ts`
- `src/services/app-connection/gitlab/gitlab-connection-fns.ts`
- `src/services/app-connection/dbt/dbt-connection-fns.ts`
- `src/services/super-admin/super-admin-service.ts`
- `src/services/secret-folder/secret-folder-service.ts`

Focused unit tests added:

- `src/services/auth/auth-fns.test.ts`
- `src/services/auth/auth-password-service.test.ts`
- `src/services/identity-access-token/identity-access-token-service.test.ts`

## Residual Risk

The two remaining open issues are low severity and do not represent immediate compromise paths based on the reviewed code. They should still be remediated because they weaken deployment hygiene and MFA robustness.

Recommended next steps:

1. Remove the shared cookie-signing default.
2. Replace email MFA code generation with a cryptographically secure RNG.
3. Add end-to-end regression coverage for the critical and high-severity auth/authz cases that were remediated.
