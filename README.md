# Excalibase Auth

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16+-blue.svg)](https://www.postgresql.org/)

## Overview

Excalibase Auth is the **multi-tenant end-user authentication service** of [Excalibase](https://github.com/excalibase/excalibase), an open-source platform as a service. It is written in Go. It provides per-project user authentication with automatic schema migrations, issuing JWT access tokens whose claims (user id, project, role) the API engine ([excalibase-graphql](https://github.com/excalibase/excalibase-graphql)) uses to enforce **per-role permissions**: row filters and column lists, applied by the engine itself so they work the same on Postgres and MySQL.

### How It Fits in the Platform

```
                          ┌────────────────────────────────────────────┐
                          │         excalibase-graphql                  │
┌──────────┐    JWT       │  1. verifies JWT (public key from vault)   │
│  Client   │────────────▶│  2. extracts userId, projectId, role       │
│           │◀────────────│  3. compiles the role's permissions in SQL │
└──────────┘              │  4. executes one query (rows filtered)     │
     │                    └───────────────────────┬────────────────────┘
     │  register/login                            │
     ▼                                            ▼
┌──────────────────┐         credentials    ┌──────────┐
│ excalibase-auth   │◀──── vault API ──────▶│provisioning│
│ (this service)    │                       │ service    │
└──────────────────┘                        └──────────┘
```

### Features

- **Multi-tenant**: Each project gets isolated `auth` schema with its own users and tokens
- **Dynamic pool management**: Per-project PostgreSQL connection pools, cached with TTL, auto-refreshed on credential rotation
- **JWT (ECDSA ES256)**: Signing key fetched from provisioning vault at startup; tokens carry `userId`, `projectId`, `role` claims
- **Automatic migrations**: Embedded SQL migrations via [golang-migrate](https://github.com/golang-migrate/migrate) run on first connection per project
- **Refresh token rotation**: a refresh token is revoked on use; repeating it within 10 seconds answers the same successor, and any later reuse ends the session
- **Lightweight**: Single static Go binary (~15MB), 64MB memory baseline

## API Endpoints

All endpoints are scoped under `/auth/{orgSlug}/{projectName}/`:

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/auth/{orgSlug}/{projectName}/register` | Register a new user |
| `POST` | `/auth/{orgSlug}/{projectName}/login` | Authenticate and receive tokens |
| `POST` | `/auth/{orgSlug}/{projectName}/guest` | Start a session for a new guest account, with no address (optional Turnstile token) |
| `GET`/`POST` | `/auth/{orgSlug}/{projectName}/factors` | List, or enrol, the signed-in user's TOTP factors (when the project switched MFA on) |
| `POST` | `/auth/{orgSlug}/{projectName}/factors/{factorId}/challenge`, `/verify` | Open a challenge, then answer it with a code: the session moves to `aal2` |
| `POST` | `/auth/{orgSlug}/{projectName}/factors/recovery`, `/recovery-codes` | Spend a recovery code for `aal2`; replace the set (needs `aal2`) |
| `DELETE` | `/auth/{orgSlug}/{projectName}/factors/{factorId}` | Remove a factor (needs `aal2` once one is verified) |
| `POST` | `/auth/{orgSlug}/{projectName}/validate` | Validate a JWT and return claims |
| `POST` | `/auth/{orgSlug}/{projectName}/refresh` | Exchange refresh token for new token pair |
| `POST` | `/auth/{orgSlug}/{projectName}/logout` | Revoke a refresh token; `?scope=others` or `?scope=global` (with the access token) ends the user's other or all sessions |
| `GET`  | `/auth/{orgSlug}/{projectName}/authorize` | Start a Google or GitHub sign-in (PKCE) |
| `GET`  | `/auth/{orgSlug}/{projectName}/callback/{provider}` | The provider's redirect back; hands the app a single-use code |
| `POST` | `/auth/{orgSlug}/{projectName}/otp` | Email a sign-in link or eight-digit code (PKCE) |
| `POST` | `/auth/{orgSlug}/{projectName}/verify` | Spend an emailed link or code with the PKCE verifier; returns a session |
| `GET`  | `/auth/{orgSlug}/{projectName}/user/identities` | The signed-in user's linked identities and whether the account has a password |
| `POST` | `/auth/{orgSlug}/{projectName}/user/identities/authorize` | Start linking Google or GitHub; returns a ticket for `/authorize` (recent sign-in) |
| `POST` | `/auth/{orgSlug}/{projectName}/user/identities/email` | Email a link or code that proves an address to link (recent sign-in) |
| `DELETE` | `/auth/{orgSlug}/{projectName}/user/identities/{id}` | Unlink an identity unless it is the last way in (recent sign-in) |
| `GET`  | `/auth/{orgSlug}/{projectName}/user` | The signed-in user's account with its user and app metadata |
| `PATCH` | `/auth/{orgSlug}/{projectName}/user` | Change the name, user metadata, password or address (the last two need a recent sign-in) |
| `POST` | `/auth/{orgSlug}/{projectName}/user/email/confirm` | Spend the link mailed to a new address, with the asking account's token, and move the account to it |
| `GET`  | `/auth/{orgSlug}/{projectName}/users` | List the project's accounts (user admin or service token) |
| `PUT`  | `/auth/{orgSlug}/{projectName}/users/{userId}/role` | Set an account's role and allowed roles (user admin or service token) |
| `GET`/`PATCH`/`DELETE` | `/auth/{orgSlug}/{projectName}/users/{userId}` | Read an account with its metadata, merge its app/user metadata and name, or delete it (user admin or service token) |
| `GET`  | `/healthz` | Health check |

### Register

```bash
curl -X POST http://localhost:24000/auth/my-org/my-project/register \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "password": "secret123", "fullName": "Alice Smith"}'
```

**Response (201):**
```json
{
  "accessToken": "eyJhbGciOiJFUzI1NiIs...",
  "refreshToken": "550e8400-e29b-41d4-a716-446655440000",
  "tokenType": "Bearer",
  "expiresIn": 3600,
  "user": {
    "id": 1,
    "email": "alice@example.com",
    "fullName": "Alice Smith"
  }
}
```

The password must be at least 8 characters, at most 256 bytes and not only whitespace; a breach answers 400 naming the rule.

Capital letters do not make another address, at sign-up or at any sign-in: only `A`-`Z` are folded, so an accent or a look-alike letter still makes a different address. Mail goes to the address as it was stored. Where two accounts made earlier differ only in capitals, each is reached by its exact spelling and any other spelling is answered like an unknown address. Wrong-password locks and mail limits count all spellings together.

When the project requires email verification, no session is returned and the verification link is mailed. A new address and one that already has an account get the same `201 {"emailVerificationRequired": true, "message": ..., "user": {"email", "fullName"}}`. A verified account gets no mail. An account nobody has verified yet takes the new sign-up's name, keeps neither sign-up's password and gets a fresh link that works like a resend link (at most 3 such mails per address per hour). For app builders: after a second sign-up the password is chosen through the mail, so until then signing in answers `401`; point the user to their inbox or to `/forgot-password`. When verification is not required, sign-up signs the user in directly and sends no verification mail, so a taken address answers `409` (it cannot be hidden without breaking that flow). On a project that requires verification, an unverified account can neither sign in nor refresh (`403 email_not_verified`).

Verifying (`GET|POST /verify-email`) revokes every refresh token the account holds. A link from sign-up proves the password that sign-up set and answers `{"verified": true}`. A link from `/resend-verification` or from a second sign-up proves only the address: the stored password is disabled, a password-reset link is mailed, and the answer is `{"verified": true, "passwordResetRequired": true}`; the user signs in after `/reset-password`.

`/resend-verification` takes 3 requests an hour per address and 20 per client address; `/forgot-password` takes 3 per address and 3 per client address.

### Login

```bash
curl -X POST http://localhost:24000/auth/my-org/my-project/login \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "password": "secret123"}'
```

### Validate

```bash
curl -X POST http://localhost:24000/auth/my-org/my-project/validate \
  -H "Content-Type: application/json" \
  -d '{"token": "eyJhbGciOiJFUzI1NiIs..."}'
```

**Response (200):**
```json
{
  "valid": true,
  "sub": "1",
  "email": "alice@example.com",
  "userId": 1,
  "projectId": "my-org/my-project",
  "role": "user"
}
```

`userId` and `email` are absent for api-key tokens, `email` also for a guest.

### Refresh

```bash
curl -X POST http://localhost:24000/auth/my-org/my-project/refresh \
  -H "Content-Type: application/json" \
  -d '{"refreshToken": "550e8400-e29b-41d4-a716-446655440000"}'
```

### Logout

```bash
curl -X POST http://localhost:24000/auth/my-org/my-project/logout \
  -H "Content-Type: application/json" \
  -d '{"refreshToken": "550e8400-e29b-41d4-a716-446655440000"}'
```

### Google and GitHub sign-in

On only for a project whose control plane lists the provider in `/info` (the project's own client id, its client secret in the vault at `projects/{id}/auth/providers/{provider}`). Otherwise `/authorize` answers `404 method_not_enabled`, and `503` when the settings cannot be read.

1. The app sends the browser to `/authorize?provider=github&redirect_to=<url>&code_challenge=<S256 of its verifier>&code_challenge_method=S256`. `redirect_to` must equal the site URL or one of the project's redirect URLs (scheme, host, port and path; the query may differ).
2. After the provider, the browser lands on `redirect_to?code=…`, or `redirect_to?error=<code>` (`access_denied`, `email_not_verified`, `signup_disabled`, `account_disabled`, `invalid_email`, `method_not_enabled`, `temporarily_unavailable`, `server_error`).
3. The app redeems the code once, within 5 minutes: `POST /token {"grant_type":"pkce","auth_code":"…","code_verifier":"…"}`.

Only a provider-verified address is accepted. It joins an account with the same address when that account is verified; an unverified one is taken over (password cleared, sessions and pending links ended). Provider tokens are not stored.

### Sign-in by emailed link or code

On only for a project whose control plane sends `emailOtpEnabled: true` on `/info` (the project's own switch). Otherwise both routes answer `404 method_not_enabled`, and `503` when the settings cannot be read.

1. The app keeps a PKCE verifier and asks: `POST /otp {"email":"…","type":"magiclink"|"email","create_user":true,"redirect_to":"<url>","code_challenge":"<S256>","code_challenge_method":"S256"}`. A link goes to `redirect_to` (default: the site URL), which must be on the redirect allow-list; a code needs none.
2. The answer is the same `200` for every address. Mail goes only to an address with an enabled account, or to a new one when `create_user` is true and sign-ups are open. An address may ask once a minute and five times an hour, and a client 50 times a day (`429 rate_limited`; an IPv6 client counts by its /64, and the client is the one `TRUSTED_PROXY_CIDRS` lets through, so an app that calls `/otp` from its own server shares one budget for all its users). A project mails at most 500 a day; past that the answer is still `200` and nothing is sent. These budgets are counted in the project's own database.
3. The link lands on `redirect_to?token_hash=…&type=magiclink`; the code arrives in the mail. Either is good for 10 minutes and once: `POST /verify {"type":"magiclink","token_hash":"…","code_verifier":"…"}` or `{"type":"email","email":"…","token":"12345678","code_verifier":"…"}`. The verifier must be the one whose challenge asked, so a link opened in another browser, or a code typed elsewhere, does not sign in. A link is spent by its first try; a code by its fifth wrong one; with eight digits and the send budgets there is no address-wide cap, so nobody can lock a user out. A guess is checked only against the code its verifier's challenge asked for, so another browser cannot spend it.

A mail scanner that fetches the link spends nothing: only the POST does. The code is stored as an HMAC under a key derived from the signing key, so reading the `auth` schema does not reveal it. An account is reached as a provider sign-in reaches it: a verified one keeps its password, an unverified one is taken over, a disabled one is refused (`403 account_disabled`, never taken over), a new one is made only when sign-ups are open and the project's sign-up budget allows. Each sign-in writes `auth.audit_log` (user, `sign_in`/`sign_up`/`takeover`, method, client IP).

### Linking identities

A signed-in user adds Google, GitHub or another address to the one account, and removes them. The routes take the user's own access token and answer `404 method_not_enabled` when the project has neither providers nor email sign-in, `503` when the settings cannot be read. Linking and unlinking need a sign-in in the last 5 minutes: the access token carries `auth_time`, which a refresh keeps, so an old session gets `403 reauthentication_required` and the app signs the user in again first. The account's own address must be proven (`403 email_not_verified`).

- Google or GitHub: `POST /user/identities/authorize {"provider","redirect_to","code_challenge","code_challenge_method":"S256"}` returns `{"linkTicket","expiresIn":120}`. The browser goes to `/authorize?link_ticket=…` and through the provider as for a sign-in, landing on `redirect_to?code=…`. The link is written only when the app redeems that code with its verifier (`grant_type=pkce`), which returns a session; a code that leaks without the verifier links nothing.
- Another address (ASCII only): `POST /user/identities/email` takes the `/otp` body and mails a link or code under the `/otp` budgets plus 10 address links per account a day, in the relay's `link_magic_link`/`link_email_otp` templates, which say the address is being added to an account. Spending it at `/verify` with the verifier links the address. A linked address then reaches the account by email and by a provider sign-in with that address; if another verified account also answers to it, neither is reached.

The session a link returns carries no `auth_time`, so one sign-in cannot be stretched by linking again. Ending an account's sessions (password reset, verification, takeover) also drops its links in flight. A linked address cannot be registered with a password. Unlinking a provider whose address is the account's own, or a linked one, does not stop that provider account from linking again at its next sign-in.

An identity already on any account, or an address another proven account answers to, gets `409 identity_already_exists`; an unproven account answering to the address is deleted, as a sign-in replaces it. `DELETE /user/identities/{id}` answers `204`, `404 identity_not_found`, or `409 last_sign_in_method` when no other identity and no usable password would be left. Each link and unlink writes `auth.audit_log` (`identity_linked`, `identity_unlinked`, and `takeover` for each unproven account a link deleted; method = provider or `email`).

A link also mails the account's own proven address the relay's `identity_linked` notice (the method and the linked address, "if this wasn't you…"), and so does a provider sign-in that joins a proven account by its address. An unproven address is never sent one.

### The signed-in account

Answering only while the control plane sends `userApiEnabled` on `/info` (`404 method_not_enabled` otherwise, `503` when unreadable):

- `GET /user` returns `{id, email, fullName, emailVerified, hasPassword, userMetadata, appMetadata, createdAt}`.
- `PATCH /user {fullName?, data?, password?, currentPassword?, email?, emailRedirectTo?}`. `data` merges into `user_metadata` by top-level key, `null` removing one; each metadata object is at most 16 KB as compact JSON and 8 levels deep (`400 invalid_metadata` / `metadata_too_large`). A body naming any other field, `appMetadata` included, is `400 invalid_request`: only the project writes app metadata.
- A password change needs `currentPassword` (under the sign-in failure lock) or a sign-in in the last 5 minutes (`403 reauthentication_required`). It ends every session of the account, every unspent reset link and every pending address change, and answers a new `session` that keeps the old sign-in time. Password and address are changed in separate requests (`400 password_and_email_separately`).
- An address change needs a sign-in in the last 5 minutes and a proven own address (`403 email_not_verified`). It mails `email_change_notice` to the current address and, when the new address is free, `email_change` with a link to `emailRedirectTo` (default the site URL, allow-listed) carrying `token_hash` and `type=email_change`, valid an hour. The answer and the notice are the same whether or not the address is taken. One a minute and five a day per account, 200 a day per project (`429 rate_limited`). Ending the account's sessions, a password change or reset, a verification or a role change cancels a pending change.
- `POST /user/email/confirm {"token_hash"}` with the access token of the account that asked moves it to the proven address, so a link sent to someone else's inbox cannot be clicked onto the asker's account. Unproven accounts on the address are deleted (`takeover` in the audit log; `409 user_referenced` when an app table references one), links sent to the old address stop working, and an address a proven account took meanwhile answers `409 email_exists`.
- `POST /logout?scope=others|global` with the access token: `others` needs the body's `refreshToken` to be a live session of the same user and keeps it.

Metadata never goes into the access token: the engine turns every claim into a permission variable.

### Guest accounts

`POST /guest {"captchaToken"?}` makes an account with no address and no password, role `guest` (`allowed_roles: ["guest"]`), and answers a session whose `user` carries `isGuest: true`. It answers only while the control plane sends `guestSignInEnabled` on `/info`, and the project switched guests on (`404 method_not_enabled` otherwise, `503` when the settings cannot be read, `403 signup_disabled` while the project takes no new accounts). The `guest` role has no grants: until the project gives it permissions, a guest reaches nothing (ADR 0036). `anon` stays the role of the publishable key, which has no account.

- Abuse limits, counted in the project's database: 30 sign-ups an hour per client (an IPv4 address or an IPv6 /64) and 1000 a day per project (`429 rate_limited`), plus the per-IP `/register` budget; guests leave `/register`'s per-project budget to real sign-ups.
- With `guestCaptchaEnabled` the request needs a Cloudflare Turnstile token, checked with the project's secret from the vault (`projects/{id}/auth/captcha`): `400 captcha_required` / `captcha_failed`, `503 captcha_unavailable` when the secret or Turnstile cannot be reached.
- A guest's session refreshes while the control plane sends `guestSignInEnabled`, whatever the project's switch (the switch only stops new guests); without it a refresh answers `403 method_not_enabled`. Email verification never applies to a guest.
- A guest becomes a full account, keeping its id, by proving an address (`PATCH /user {email}` then `/user/email/confirm`) or by linking Google, GitHub or an address (`/user/identities/*`). It takes the address, proven, and the role `guest` becomes `user`; a role the project gave it stays. An address another proven account holds is refused (`409`). A guest has nothing to sign in again with, so for these routes a token issued in the last 5 minutes stands for a recent sign-in: the app refreshes first. A guest's address changes are also capped at 5 a day per client and half the project's 200 a day, so free guests cannot spend the mail full accounts need; an address another account linked is refused to a guest's provider link (`409`); a password before an address is `400 email_required`.
- Guests that neither signed in nor refreshed for `GUEST_INACTIVE_DAYS` (30) are deleted once a day, per project, only while the control plane sends `guestSignInEnabled`; one an app table references is kept.

### Auth hooks

When the project switched a hook on, `/info` carries `authHooks` with the hook's HTTPS URL, and auth calls it with a POST signed in the [Standard Webhooks](https://www.standardwebhooks.com/) format (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64 HMAC-SHA256 of id.timestamp.body>`) with the project's secret from the vault (`projects/{id}/auth/hooks`). A hook endpoint should refuse a timestamp more than 5 minutes off and an id it has seen.

- `custom_access_token` `{type, projectId, userId, claims}` → `{claims}`, on every end-user access token (refresh included, before the refresh token rotates; never for api keys). New claims may be added: lower-case names (`^[a-z][a-z0-9_]{0,62}$`, not a claim auth sets), strings up to 1 KB, numbers, booleans or flat lists of up to 32 of those, at most 32 claims and 4 KB. `role` may change to one of the account's `allowed_roles`, never `service`/`anon`. Every other claim auth set must come back unchanged or not at all.
- `before_user_created` `{type, projectId, method, provider?, user:{email, isGuest}}` → `{decision: "allow"|"deny"}`. `/register` asks on every attempt, before looking the address up, so a deny reads the same for a taken address; provider, email-code/link and guest sign-in ask only when they would make an account. A deny is `403 signup_denied` (a provider callback lands with `error=signup_denied`).
- `send_email` `{type, projectId, email:{to, template, data}}` → any 2xx: the project's mail goes there instead of the relay, with no fallback. A failure is logged and the caller's answer stays the same.
- Calls go only to public addresses (checked on every connect, so a name that re-resolves inside the platform is refused) outside `AUTH_HOOKS_DENY_CIDRS`, over TLS 1.2+ verified against the system roots plus `AUTH_HOOKS_CA_FILE`, with no proxy and no redirects; 2 s for the whole call, 64 KB of answer. Anything else, a bad answer, a missing secret, or `/info` unreadable while the last copy had hooks fails closed: `503 auth_hook_failed`, an `audit_log` row `hook_failed`, and a log line naming the project, the hook and the reason, never the URL, payload or answer.

### Multi-factor authentication (TOTP)

The `/factors` routes answer only while the project switched MFA on (`mfaEnabled` on `/info`; `404 method_not_enabled` otherwise, `503` when the settings cannot be read). They take the signed-in user's access token; a guest is refused (`403 email_required`).

- `POST /factors {"factorType":"totp","friendlyName"?,"issuer"?}` answers `201` with the factor (`status: unverified`) and, once, its `totp.secret` (base32) and `totp.uri` (`otpauth://`, for a QR code). At most 10 factors; an unverified one is dropped after a day.
- `POST /factors/{id}/challenge` opens a challenge for 5 minutes; `POST /factors/{id}/verify {"challengeId","code","refreshToken"}` checks the six-digit code (one 30-second step of skew either way) and spends the presented refresh token into an `aal2` successor in the same session. When the account has no unspent recovery code (its first verified factor, a set whose answer was lost, or the last code spent) the answer carries 10 new `recoveryCodes`, shown once; if they could not be stored it carries `"recoveryCodesMissing": true` instead, and the next step-up (or `POST /factors/recovery-codes`) hands them out. A step is never accepted twice (`last_used_step`). Wrong codes: `400 invalid_code`; after 5 within 5 minutes per factor the session answers `429 too_many_attempts` even to the right code (audited as `mfa_too_many_attempts`), counted in the project's database so every replica shares the budget.
- Wrong codes are budgeted per session (refresh-token family), so whoever holds the password and burns a session's budget does not lock the owner's other sessions: 5 per 5 minutes per factor or for recovery codes, 10 a day across all of them. Six-digit codes from `aal1` sessions are also capped at 20 a day per account; recovery codes (50 bits) and `aal2` callers are not, so a recovery code always gets the owner in.
- `POST /factors/recovery {"code","refreshToken"}` spends one recovery code (stored as an HMAC under the project's key, single use, 5 failures per 5 minutes per session) for an `aal2` session with `amr` ending in `recovery`. `POST /factors/recovery-codes` replaces the set and needs `aal2`.
- Once the account has a verified factor, enrolling another, removing one, regenerating codes, changing the password or address and linking or unlinking an identity need an `aal2` session (`403 insufficient_aal`). Removing the last verified factor removes the recovery codes.
- Factor secrets are sealed with AES-256-GCM under a key derived from the project's vault key (`projects/{id}/auth/mfa`, field `key`, read on every use) and bound to the account and factor ids, because developers can read the `auth` schema. A missing key answers `503 mfa_unavailable`.
- `DELETE /users/{userId}/factors` (user-admin or secret-key token) removes every factor and code of an end user who lost them and ends the account's sessions. The audit row's method says who: `studio` or `service-key`.
- A password reset by email does not ask for the second factor (as on Supabase). It is not a way around MFA: the reset ends every session, and the next sign-in is `aal1` until a factor or recovery code is answered. Whoever controls the mailbox can set a new password, so the mailbox is still part of the account's security.
- While MFA is on every end-user token carries `aal` (`aal1`/`aal2`) and `amr` (methods, first factor first: `password`, `oauth`, `magiclink`, `email_otp`, `guest`, then `totp` or `recovery`). A refresh keeps the session's level; a password change keeps the caller's. The engine surfaces `aal` as `x-excalibase-aal`, so a permission can require `aal2`.

### End-user roles

Two callers may use `/users`, both for the project in the path only (`/users/{userId}` also needs `userApiEnabled` on `/info`):

- the control plane's **user-admin token**: `token_use: "user_admin"`, `aud: ["excalibase-auth:<projectId>"]`,
  `exp - iat` at most 60 s, and a non-empty `actor` claim naming the Studio platform user;
- the project's **secret-key token** (`role` and `scope` both `service`).

End-user, publishable-key (`anon`) and `key_admin` tokens are refused, and a `user_admin` token is refused
by `/api-keys`. API keys are created and revoked in Studio: `POST` and `DELETE` on `/api-keys` take only the
`key_admin` token the control plane signs, a secret-key token can only list them. No token or a bad one answers `401`; the wrong kind of token `403 insufficient_scope`; a
token for another project `403 token_project_mismatch`.

```bash
curl http://localhost:24000/auth/my-org/my-project/users?limit=100&offset=0 \
  -H "Authorization: Bearer $TOKEN"
# 200 {"users":[{"id":1,"email":"alice@example.com","role":"user","allowedRoles":["user"],"enabled":true,"emailVerified":true}]}

curl -X PUT http://localhost:24000/auth/my-org/my-project/users/1/role \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"role": "editor", "allowedRoles": ["editor", "user"]}'
# 200 {"id":1,"email":"alice@example.com","role":"editor","allowedRoles":["editor","user"],"enabled":true,"emailVerified":true}
```

- `GET /users` is ordered by id; `limit` defaults to 100 (1–500), `offset` to 0; others answer `400 invalid_pagination`.
- `allowedRoles` is optional (stored as `NULL`, read as `[role]`), must contain `role`, and holds at most 20 names.
- `PUT` answers `400` with `invalid_request`, `invalid_user_id`, `invalid_role`, `reserved_role`,
  `role_not_in_allowed_roles` or `too_many_allowed_roles`; `404 user_not_found`. It shares the `/token` per-IP rate limit.
- A change revokes every refresh token of the account in the same transaction, so the new roles apply at its
  next sign-in, and writes an `auth.role_changes` row whose `actor` is `studio:<actor>` or `service-key:<keyId>`.

## Quick Start

### Prerequisites

- Go 1.26.12+
- Docker (for tests and local development)

### Option 1: Docker Compose (Recommended)

```bash
git clone https://github.com/excalibase/excalibase-auth.git
cd excalibase-auth

# Set your provisioning service PAT
export PROVISIONING_PAT=your-pat-here

# Start auth service + PostgreSQL
make docker.up
```

The service will be available at `http://localhost:24000`.

### Option 2: Run Locally

```bash
git clone https://github.com/excalibase/excalibase-auth.git
cd excalibase-auth

# Required: provisioning service must be running
export PROVISIONING_PAT=your-pat-here
export PROVISIONING_URL=http://localhost:24005/api

make dev
```

### Option 3: Build Binary

```bash
make build
./bin/excalibase-auth
```

## Configuration

All configuration is via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `PROVISIONING_PAT` | — (required unless `PROVISIONING_PAT_FILE` is set) | Access token for vault API access |
| `PROVISIONING_PAT_FILE` | — | Path to a token file rotated in place; re-read on each provisioning call, no restart needed. If both this and `PROVISIONING_PAT` are set, the file wins; `PROVISIONING_PAT` is only the seed value used until the file is first read. With neither set, or a file that is empty/unreadable and has never yielded a value, startup and every provisioning call fail with an explicit error rather than sending an empty bearer token. |
| `PROVISIONING_URL` | `http://localhost:24005/api` | Provisioning service base URL |
| `PORT` | `24000` | HTTP server port |
| `ACCESS_TTL` | `3600` | Access token lifetime in seconds (the signed `exp` and the advertised `expires_in`) |
| `REFRESH_EXPIRATION` | `604800` | Refresh token TTL in seconds (default: 7d) |
| `RATE_LIMIT_ENABLED` | `true` | Throttle the credential endpoints (see below) |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Window for the per-IP and per-project budgets |
| `RATE_LIMIT_REGISTER_PER_IP` | `5` | `/register` requests per client IP per window |
| `RATE_LIMIT_LOGIN_PER_IP` | `100` | Wrong passwords one client IP may send in 10 minutes, over `/login` and the `/token` password grant; right ones are never counted |
| `RATE_LIMIT_TOKEN_PER_IP` | `30` | `/token` (and legacy `/refresh`) requests per client IP per window |
| `RATE_LIMIT_REGISTER_PER_PROJECT` | `60` | `/register` requests per project per window, across all IPs |
| `RATE_LIMIT_LOGIN_FAILURES` | `5` | Failed logins per project and email before that sign-in is locked |
| `RATE_LIMIT_LOGIN_FAILURE_WINDOW_SECONDS` | `900` | Window over which login failures are counted |
| `RATE_LIMIT_OTP_PER_IP` | `5` | `/otp` requests per client IP per window (the per-address and per-project budgets live in the project database) |
| `RATE_LIMIT_DATABASE_URL` / `_FILE` | — | Postgres with the platform's `shared_rate_limits` table, so every replica spends one budget; unset counts per replica (see `docs/rate-limit-keys.md`) |
| `TRUSTED_PROXY_CIDRS` | — (empty) | Comma-separated CIDRs allowed to set `X-Forwarded-For` |
| `CORS_ORIGINS` | `https://app.excalibase.io` | Platform (Studio) origins, trusted with credentials on every route. On `/auth/{org}/{project}/*` a `*` here is ignored: other origins come from the project's allowlist (`corsAllowedOrigins` on provisioning's `/projects/{id}/info`, the list the engine uses), exact match, no credentials; an allowlist that cannot be read refuses the origin |
| `PROJECT_CORS_TTL_SECONDS` | `30` | How long a project's allowlist is cached; a failed refresh keeps the last list |
| `CANONICAL_DB_IDS` | `false` | Project routes also take a public `db-...` id in `/auth/{org}/{project}/...`; it is resolved through provisioning's `/projects/{id}/info` to the internal key, which is what tokens carry in `projectId`. An id that does not resolve is 404 (503 when provisioning cannot answer); never guessed. Lookups spend the per-IP `/token` budget on a cache miss. Needs `PROVISIONING_URL` set explicitly or the service refuses to start |
| `DB_ID_CACHE_TTL_SECONDS` | `30` | How long a resolved `db-` id is cached (max 300); an unknown id is remembered 2 s |
| `NATS_URL` | — | The bus the control plane announces project changes on (`policies.{projectId}.changed`). A suspension evicts the project's cached info, database pool and CORS list at once; without it the one-minute cache TTL is the bound |
| `REQUEST_METRICS_ENABLED` | `false` | `true` serves each project's request count, outcome and latency histogram on an internal listener for Studio's request charts. Off: no listener, nothing recorded |
| `REQUEST_METRICS_ADDRESS` | empty | The one address that listener binds; empty is every interface. A single host names its platform-only network so tenant containers cannot reach it |
| `REQUEST_METRICS_PORT` | `9465` | That listener's port. It answers only `GET /metrics`; the chart admits only provisioning to it |
| `REQUEST_METRICS_MAX_PROJECTS` | `1000` | Projects recorded per process; only projects whose vault record resolved are counted |
| `AUTH_HOOKS_DENY_CIDRS` | — | Comma-separated ranges auth hooks may never reach, on top of every internal range (the platform's own public addresses); the chart's value is `hooks.denyCIDRs` |
| `AUTH_HOOKS_CA_FILE` | — | PEM bundle of extra roots hook servers may be verified against |
| `AUTH_SITE_URL` | — | Base URL used for the links in verification and reset emails when the project does not give its own |
| `AUTH_AUD_PREFIX` | `excalibase:` | Prefix of the token `aud` claim, followed by the project |
| `GUEST_INACTIVE_DAYS` | `30` | Days a guest account may go without signing in or refreshing before the daily sweep deletes it (1 to 3650) |
| `TENANT_DB_SSLMODE` | `verify-full` | `disable` (docker AIO only: password login, no TLS) or a TLS mode. `require`, `verify-ca` and `verify-full` all mean verify-full with the client certificate from the vault record (`sslcert`/`sslkey`/`sslrootcert`); a record without them is refused. `prefer`/`allow` and anything else fail startup |

Password hashing runs `PASSWORD_HASH_CONCURRENCY` at a time. Further sign-ins wait in line, at most 10 seconds, addresses taking turns; a full line answers `503` with `Retry-After` at once. The line holds what the container's CPU limit can serve in 10 seconds (100 at 0.2 CPU).

### CORS

The same rule as the GraphQL/REST engine and the functions gateway:

| Request | Origin allowed | Origin not allowed |
|---|---|---|
| Preflight | 204 with the grant headers | 403, no CORS headers (the browser blocks the call) |
| Actual request | served, `Access-Control-Allow-Origin` set | served, no `Access-Control-Allow-Origin` (a page cannot read it) |

Auth takes credentials in the request body or a bearer token, never a cookie,
so the server has no reason to refuse a request for its `Origin`; doing so
would only break native apps and server-side proxies. Every answer to a
request with `Origin` carries `Vary: Origin`.

Native apps run in a WebView, which preflights like a browser, so their origin
must be on the project's allowlist: `capacitor://localhost` (Capacitor iOS),
`https://localhost` (Capacitor Android), `ionic://localhost`,
`tauri://localhost` (Tauri macOS/Linux), `http://tauri.localhost` (Tauri
Windows), or the custom scheme an Electron app registers. `null` (Electron
`file://` pages) cannot be listed; use a custom protocol.

### Rate Limiting

`/register`, `/login`, `/token` and the legacy `/refresh` alias are throttled with keyed token buckets:

| Scope | Key | Default |
|-------|-----|---------|
| Per client IP | resolved address | 5/min register, 10/min login, 30/min token+refresh |
| Per project | `{projectId}` from the URL | 60/min register |
| Per identity | SHA-256 of the project id and email (never logged or stored in clear) | 5 failed logins per 15 min, on `/login` and `/token` with `grant_type=password`; a successful login clears the counter |

`/login` and `/token` take one JSON object of at most 1 MiB. Anything else, or a password sign-in without an email, with an email over 320 characters or a password over 1 KiB, is answered `400` before any password is checked.

A throttled request gets `429` with a `Retry-After` header and the body:

```json
{"error": "rate_limited", "retryAfter": 12}
```

Every rejection increments `auth_rate_limited_total{route="register|login|token"}` on `/metrics`.

**Client address behind a proxy.** The TCP peer address is used unless it falls inside `TRUSTED_PROXY_CIDRS`, in which case `X-Forwarded-For` is walked from the right and the first hop that is not a trusted proxy wins. A client sending its own `X-Forwarded-For` therefore cannot pick its bucket. The forgot-password and resend-verification per-IP caps resolve the client the same way. Set the variable to the ingress or load-balancer address range only; leaving it empty is safe but collapses all clients behind a proxy into one bucket, and a malformed value fails startup.

**Multi-replica semantics.** Auth has no database of its own (its only databases are the tenant pools the limiter protects), so with `RATE_LIMIT_DATABASE_URL` set it counts in the platform's `shared_rate_limits` table and every replica spends one budget; while that store does not answer, each replica counts on its own (metric `auth_rate_limit_store_down`) and goes back by itself. Without the DSN, counters live in each pod's memory, a client can spend up to N times each budget with N replicas, and auth logs a warning at start. See `docs/rate-limit-keys.md` for the least-privilege role and the key naming.

## Architecture

### Project Structure

```
excalibase-auth/
├── cmd/server/          # Application entrypoint
├── internal/
│   ├── auth/            # JWT signing/verification (ECDSA ES256)
│   ├── config/          # Environment-based configuration
│   ├── domain/          # Domain types and DTOs
│   ├── handler/         # HTTP handlers (chi router)
│   ├── migrate/         # golang-migrate runner with embedded SQL
│   │   └── migrations/  # Versioned SQL migration files
│   └── pool/            # Multi-tenant connection pool manager
├── e2e/                 # End-to-end tests
├── helm/                # Kubernetes Helm chart
├── devbox/docker/       # Docker Compose for local dev
├── Dockerfile           # Multi-stage build
└── Makefile
```

### Multi-Tenant Connection Flow

1. Request arrives at `/auth/{orgSlug}/{projectName}/register`
2. `pool.Manager` checks cache for an existing pool for this project
3. If missing or expired (1h TTL, the ceiling), fetches credentials from provisioning vault:
   `GET {PROVISIONING_URL}/vault/secrets/projects/{projectId}/credentials/auth_admin`
4. Creates a new `pgxpool.Pool` (verify-full + the record's client certificate unless `TENANT_DB_SSLMODE=disable`) and runs golang-migrate migrations over that pool
5. If the record changed (rotated password, renewed certificate or CA), the old pool is closed and replaced
6. Handler executes queries against the per-tenant `auth` schema

### Database Schema

Each project gets an `auth` schema, managed by golang-migrate. The main tables are below; later migrations add tables for identities, one-time codes, second factors and guest sign-ups:

```sql
-- auth.users
id BIGSERIAL PRIMARY KEY
email VARCHAR(100) UNIQUE NOT NULL
password VARCHAR(255) NOT NULL        -- bcrypt hash
full_name VARCHAR(100) NOT NULL
role VARCHAR(63) DEFAULT 'user'
enabled BOOLEAN DEFAULT true
created_at TIMESTAMPTZ
updated_at TIMESTAMPTZ
last_login_at TIMESTAMPTZ

allowed_roles TEXT[]                  -- NULL = [role]

-- auth.role_changes (one row per role change)
id BIGSERIAL PRIMARY KEY
user_id BIGINT REFERENCES users(id) ON DELETE CASCADE
old_role, new_role TEXT NOT NULL
old_allowed_roles, new_allowed_roles TEXT[] NOT NULL
actor TEXT NOT NULL                   -- studio:<platform user id> | service-key:<api key id>
changed_at TIMESTAMPTZ

-- auth.refresh_tokens
id BIGSERIAL PRIMARY KEY
token_hash CHAR(64) UNIQUE NOT NULL  -- SHA-256 of the token; the plaintext is never stored
family_id UUID NOT NULL               -- one login; replaying a rotated token revokes the family
user_id BIGINT REFERENCES users(id) ON DELETE CASCADE
expiry_date TIMESTAMPTZ NOT NULL      -- set at login; rotation keeps it
created_at TIMESTAMPTZ
revoked BOOLEAN DEFAULT false
```

### JWT Claims

Tokens are signed with ECDSA P-256 (ES256). The private key is fetched from the provisioning vault at startup.

```json
{
  "sub": "1",
  "email": "alice@example.com",
  "is_guest": false,
  "userId": 1,
  "projectId": "my-org/my-project",
  "orgSlug": "my-org",
  "projectName": "my-project",
  "orgName": "My Org",
  "role": "user",
  "allowed_roles": ["user"],
  "scope": "authenticated",
  "email_verified": true,
  "token_use": "access",
  "session_id": "0b6f0c7e-8a0d-4a55-9b0f-5a8c0c1e2d3f",
  "aud": ["excalibase:my-org/my-project"],
  "iss": "excalibase",
  "iat": 1712200000,
  "exp": 1712286400
}
```

`session_id` names the sign-in: a refresh keeps it, api-key tokens do not carry it, and a hook cannot
set it. Once that sign-in is ended (sign-out, password reset or change, role change, MFA reset, account
deleted), this service's account routes, `/logout?scope=global` and `/logout?scope=others` included,
answer the token `401` and `/validate` answers `"valid": false`. Signing out one device
(`/logout` with its refresh token) answers as before, also when repeated. When the project database
cannot be asked, the routes answer `503` and `/validate` judges the token by its signature, after up
to 3 seconds if the database is silent. A token issued by an earlier release has no `session_id` and
is not refused by any of these until `exp`. A backend that verifies tokens offline accepts any token
until `exp`.

So that the platform's own services refuse it too, auth posts the ids of the sign-ins an action ends
to `POST {PROVISIONING_URL}/ended-sessions` (`{"projectId","sessionIds","expiresAt"}`, expiring five
minutes after `ACCESS_TTL`; the service token needs `sessions:end`), before the action is carried out:
while the platform is asked, no transaction, row or database connection is held, and a sign-in made
meanwhile is listed and ended too.
If the list cannot be written, the sign-ins are not ended here and the action answers `503`, "try
again" (a reset or verification link stays usable). Not everything is undone: a name or metadata sent
with a new password is already saved, and an emailed code or provider sign-in that would have taken an
account over is spent. The platform may still have taken the list or part of it (a late answer, a
later batch refused, a commit the database refused): its services then refuse those sign-ins until
the action succeeds or the user signs in again. Once the platform has been asked, the action is
finished even if the caller hangs up.

Each post waits up to 3 seconds and carries 500 ids. After 4 such questions with new sign-ins each
time, the fifth is asked with the account held, so nobody signs in to it meanwhile. Two endings go
through whatever the list says and log `auth.sessions.not_listed`: signing out one device, and the
revoke that follows a replayed refresh token. A second sign-up on an unproven address answers as
always and, unlisted, changes nothing. A platform with no such route (`404`) is logged, counted
(`auth_ended_sessions_unsupported_total`) and carried on with.

`role` is the default role the engine runs the request as; `allowed_roles` lists the roles the token
may act as and always contains `role`.

| Token | `role` / `allowed_roles` | `scope` | `userId` | `sub` |
|-------|--------------------------|---------|----------|-------|
| password login, registration, refresh | `users.role` / `users.allowed_roles` (or `[role]` when unset) | `authenticated` | the account id | the account id |
| guest | `guest` / `["guest"]` until changed | `authenticated` | the account id | the account id |
| publishable api key | `anon` / `["anon"]` | `public` | absent | `apikey:<id>` |
| secret api key | `service` / `["service"]` | `service` | absent | `apikey:<id>` |

`email` is the account's address, absent when it has none. `sub` is always the account id, which an address change does not move, and `userId` equals it. While the control plane sends `stableSubject`, `is_guest` says whether the account is a guest; without it `is_guest` is absent. `stableSubject` no longer changes `sub`.

An account's roles are read from `users.role` and `users.allowed_roles` at every login and refresh.
Every name must match `^[a-z][a-z0-9_]{0,62}$` and must not be reserved: `anon`, `service`, the platform
roles `postgres`, `auth_admin`, `excalibase_app`, `cdc_watcher`, `streaming_replica`,
`excalibase_docbrowser`, `app`, or any name starting with `pg_` or `excalibase_`; `role` must be one of
the allowed roles. Otherwise login and refresh answer `403 {"error": "invalid_account_role"}`.

excalibase-graphql fetches the public key from the provisioning vault, verifies the JWT directly, and uses the claims to set PostgreSQL RLS context:
```sql
SELECT set_config('request.user_id', '1', true);
-- RLS policies then filter rows based on current_setting('request.user_id')
```

## Testing

```bash
# Unit tests (no Docker required)
make test.unit

# Unit + integration tests (uses testcontainers — needs Docker)
make test

# E2E tests (starts docker-compose PostgreSQL + builds real binary)
make test.e2e

# Run a single test
go test ./internal/handler/ -run TestIntegration_FullAuthFlow -count=1
```

### Test Strategy

| Layer | Tool | Docker Required | What It Tests |
|-------|------|-----------------|---------------|
| Unit | `go test -short` | No | Input validation, error paths, JWT signing |
| Integration | testcontainers-go | Yes | Full auth flows against real PostgreSQL |
| Migration | testcontainers-go | Yes | Schema up/down/idempotent/roundtrip |
| E2E | docker-compose + binary | Yes | Real HTTP requests against running server |

## Deployment

### Docker

```bash
# Build image
make docker.build

# Run with docker-compose (auth + PostgreSQL)
make docker.up

# Stop
make docker.down
```

### Kubernetes (Helm)

```bash
helm install excalibase-auth ./helm/excalibase-auth \
  --set provisioning.url=http://excalibase-provisioning:24005/api \
  --set provisioning.pat=your-pat-here
```

Or with an existing secret:
```bash
kubectl create secret generic auth-secrets \
  --from-literal=provisioning-pat=your-pat-here

helm install excalibase-auth ./helm/excalibase-auth \
  --set provisioning.url=http://excalibase-provisioning:24005/api \
  --set provisioning.existingSecret=auth-secrets
```

With rate limiting on, more than one replica needs a shared rate-limit store (`rateLimit.sharedStore.existingSecret`, or `RATE_LIMIT_DATABASE_URL` through `extraEnv`); the chart refuses to install without one. See [docs/rate-limit-keys.md](docs/rate-limit-keys.md).

See [helm/excalibase-auth/values.yaml](helm/excalibase-auth/values.yaml) for all configurable values.

## Database Roles

The provisioning service creates two roles per project:

| Role | Purpose |
|------|---------|
| `auth_admin` | Owns the `auth` schema. Used by this service for user registration, login, token management |
| `excalibase_app` | Has `public` schema access with RLS enforced. Used by excalibase-graphql/rest for data queries |

## Related Services

| Service | Description |
|---------|-------------|
| [excalibase](https://github.com/excalibase/excalibase) (the platform: provisioning, vault, Studio) | Project provisioning, vault, database creation |
| [excalibase-graphql](https://github.com/excalibase/excalibase-graphql) | Auto-generated GraphQL API with RLS |

## License

This project is licensed under the [Apache License 2.0](LICENSE).
