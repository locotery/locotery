# Locotery

Internal AWS Organization inventory, log analytics, security and cost portal
for the `backplane`, `dev`, `stg` and `prod` stacks. Built with Loco (Axum +
SeaORM), Tera and HTMX. See `AGENTS.md` for architecture and rules.

## Local development (SQLite)

```sh
cargo loco db migrate
cargo loco task user:create email:you@example.com name:You password:'a-long-password' role:admin
cargo loco start            # http://localhost:5150
```

Password reset mail goes to SMTP on `localhost:1025`, for example
`docker run -p 1025:1025 -p 8025:8025 axllent/mailpit`.

## Production (PostgreSQL)

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | Postgres; also backs the job queue |
| `SESSION_SECRET` | signs session and CSRF cookies; boot fails without it (`openssl rand -base64 64`) |
| `HOST` | public `https://` origin; turns on `Secure` cookies |
| `BACKPLANE_ACCOUNT_ID`, `DEV_ACCOUNT_ID`, `STG_ACCOUNT_ID`, `PROD_ACCOUNT_ID` | stack → account mapping |
| `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`, `ENTRA_REDIRECT_URL` | Entra ID sign-in (on by default in production; `ENTRA_ENABLED=false` turns it off) |
| `MAILER_HOST`, `MAILER_USER`, `MAILER_PASSWORD` | SMTP for password reset |

Run the web server with `locotery-cli start`, and run one or more
`locotery-cli start --worker` processes to consume the queue.

## Microsoft Entra ID app registration

1. Create a single-tenant app registration (*Accounts in this organizational
   directory only*).
2. Add a **Web** redirect URI: `https://<host>/auth/entra/callback`. It must
   equal `ENTRA_REDIRECT_URL`.
3. Create a client secret and store it as `ENTRA_CLIENT_SECRET`.
4. Under **App roles**, add `Locotery.Admin` and `Locotery.Viewer` (allowed
   member type: users/groups). The mapping lives in `settings.entra.role_map`.
5. In the Enterprise application, set **Assignment required = Yes** and assign
   users or groups to a role. Anyone without a mapped role is refused at
   sign-in.

On each sign-in, a user's role is updated from their App Role assignment. Local
password accounts with the same email are linked on first SSO sign-in.
