# Shared rate limits

Auth throttles its credential endpoints (`/register`, `/guest`, `/login`, `/token`, `/otp`) with budgets that every replica can share through Postgres.

## Why Postgres, and which one

Auth has no database of its own. Its only databases are the tenant pools it fetches from the vault, and the limiter exists to protect those, so it cannot count in them. When `RATE_LIMIT_DATABASE_URL` (or `RATE_LIMIT_DATABASE_URL_FILE`, which wins) is set, auth counts in the `shared_rate_limits` table of that Postgres. The table belongs to the platform: migration `000133_shared_rate_limits` creates it. Auth never runs DDL on it.

When neither is set, auth keeps the in-process token bucket and logs a `WARNING` at start: limits are then counted per replica, so N replicas allow a client N times every limit. Any deployment with more than one replica (or autoscaling) must set the DSN.

## Least-privilege role

Auth needs only row access to one table:

```sql
CREATE ROLE auth_ratelimit LOGIN PASSWORD '...';
GRANT SELECT, INSERT, UPDATE, DELETE ON shared_rate_limits TO auth_ratelimit;
-- plus CONNECT on the database and USAGE on the table's schema if not already granted
```

Give auth a DSN for that role only, delivered from a Secret (chart value `rateLimit.sharedStore.existingSecret`).

## Semantics

- A replica also holds an account to the failures it counted itself, until they age out. A result the store did not take is written once more in the background.

- Places for password checks fall back like every limit: per replica while the store is down. A full pool never does that for a place; the sign-in asks again.

- A visitor is counted by IPv4 address or IPv6 /64.
- One request waits at most about 800 ms for the store in all; a charge or clear still gets 100 ms after that. A call cut short by this, or one that found every connection of the replica's pool in use, is answered from the replica's own count without calling the store down. `auth_rate_limit_local_decisions_total{reason}` counts every such answer and `auth_rate_limit_store_outages_total` every change to counting per replica.

- Fixed windows that open at a key's first hit and end at `expires_at`, judged by the database clock, so replicas with different clocks agree. One upsert per hit; the row lock serialises concurrent hits on one key, so the limit holds across replicas.
- `Allow` spends a hit. `Exhausted` is a read-only `SELECT` of the live window (the login-failure lock checks it before the password is tried). `Refund` decrements the hit only while the window it was counted in is still live (guarded by `window_start`). `Reset` deletes the key.
- `Retry-After` is the time to the window's end, from the database clock.
- A request waits at most 500 ms for the store. When a statement errors or times out, the replica counts on its own in memory, at once and for every limit, instead of refusing: sign-ins keep working. It probes the store every 5 s (a counted hit on the key `auth.probe`) and goes back by itself.

**Outage behaviour:** while the store is down each replica holds each limit alone, so N replicas allow up to N times a limit until it answers again. A replica remembers the hits it saw itself before the outage; hits counted during the outage are not written to the store afterwards. Each change logs one line (`auth.rate_limit.store_down cause=...`, `auth.rate_limit.store_recovered after=...`; never the DSN) and sets the gauge `auth_rate_limit_store_down` (1 while counting alone): alert on it.
- Ended windows are deleted every 10 minutes by each replica, in batches of 1000. When the table is in the platform database, the platform leader sweeps it as well.

## Key naming (platform, auth, engine)

One convention for every service that counts in `shared_rate_limits`:

```
stored key = hex(sha256(scope + "|" + key))
scope      = "<service>.<limiter>"
```

The key part is the client IP or an already-hashed identity (`ratelimit.IdentityKey`, sha256 of the project id and the email as the account lookup compares it); raw emails are never stored.

Auth's scopes:

| Scope | Key | Budget |
|---|---|---|
| `auth.register_ip` | client IP | `RATE_LIMIT_REGISTER_PER_IP` per window (also `/guest`) |
| `auth.wrong_password_ip` | client IP | `RATE_LIMIT_LOGIN_PER_IP` wrong passwords per 10 minutes |
| `auth.right_sign_in` | hashed project id, account id and caller's network | 30 right passwords a minute from one address, each of them a session |
| `auth.token_ip` | client IP | `RATE_LIMIT_TOKEN_PER_IP` per window (every `/token` grant but `password`) |
| `auth.otp_ip` | client IP | `RATE_LIMIT_OTP_PER_IP` per window |
| `auth.register_project` | project id | `RATE_LIMIT_REGISTER_PER_PROJECT` per window |
| `auth.login_failures` | hashed project id and email | `RATE_LIMIT_LOGIN_FAILURES` per `RATE_LIMIT_LOGIN_FAILURE_WINDOW_SECONDS` |
| `auth.login_failures.running` | hashed project id and email, plus a place number | one row per password check in progress, at most the failure limit, 30 s at the longest |
| `auth.register_refund` | client IP | half the register budget: refunds of load refusals |
| `auth.token_refund` | client IP | half the token budget |

The platform hashes `scope|key` the same way, but its scopes have no service prefix yet: `signup`, `access-key-failure`, `account-notice`, `mail-public`, `mail-confirm`, `mail-address`, `mail-send`, `unauth`, `vault-lifecycle`, `token-create`, `org-create`. None collides with an `auth.` scope. The platform and the engine should move to `platform.<name>` and `engine.<name>` so no two services can ever share a budget by accident.
