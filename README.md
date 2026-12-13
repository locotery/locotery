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
| `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`, `ENTRA_REDIRECT_URL` | Entra ID sign-in (on by default in production; `ENTRA_ENABLED=false` turns it off) |
| `MAILER_HOST`, `MAILER_USER`, `MAILER_PASSWORD` | SMTP for password reset |

Run the web server with `locotery start`, and run one or more
`locotery start --worker` processes to consume the queue.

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

## AWS inventory

Locotery runs in `backplane` and assumes one read-only role in every account
(`backplane`, `dev`, `stg`, `prod`), so each account needs the role and the
Locotery task role needs permission to assume it. No access keys are stored.

- Role name: `InfraInventoryReadOnlyRole` (`AWS_INVENTORY_ROLE_NAME`). If you set
  `AWS_INVENTORY_EXTERNAL_ID`, the trust policy must require that external ID.
- Trust: the Locotery task role in `backplane`.
- Permissions the role needs (all read-only):
  `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVolumes`,
  `ec2:DescribeVpcs`, `ecs:ListClusters`, `ecs:DescribeClusters`,
  `ecs:ListServices`, `ecs:DescribeServices`, `rds:DescribeDBInstances`,
  `rds:DescribeDBClusters`, `elasticache:DescribeReplicationGroups`,
  `elasticache:DescribeCacheClusters`, `elasticache:ListTagsForResource`,
  `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTags`,
  `cloudfront:ListDistributions`, `cloudfront:ListTagsForResource`,
  `s3:ListAllMyBuckets`, `s3:GetBucketTagging`, `s3:GetBucketPublicAccessBlock`,
  `iam:ListRoles`, `iam:ListRoleTags`, `kms:ListKeys`, `kms:DescribeKey`,
  `kms:ListAliases`, `kms:ListResourceTags`, `route53:ListHostedZones`,
  `route53:ListTagsForResource`, `ssm:DescribeParameters`,
  `ssm:ListTagsForResource`; optionally `iam:ListAccountAliases` for
  the name lookup.
- Locotery's own role needs `sts:AssumeRole` on
  `arn:aws:iam::<account>:role/InfraInventoryReadOnlyRole` for each account.

**Accounts start empty.** After the first sign-in, an admin opens **Accounts** in
the menu and adds each AWS account (12-digit ID, a name, and the regions to scan).
Only the listed regions are scanned. An account can be renamed, have its regions
changed, be paused (inventory kept) or removed (inventory and history deleted).

**Name lookup.** *Look up name in AWS* fills the name in for you, best effort:
1. AWS Organizations `DescribeAccount`, using Locotery's own identity. This needs
   `organizations:DescribeAccount` and only works where that identity can read the
   organization (the management or a delegated-admin account).
2. Otherwise the account alias, read through the inventory role with
   `iam:ListAccountAliases` (add it to the role's policy; the module in
   maprium/terraform does not grant it by default).

The lookup also checks that the role exists in the account and trusts Locotery.
It never saves anything, and typing the name by hand always works.

Required tags and the default regions offered for new accounts are in the
`settings:` block of `config/<env>.yaml`. Locally, run with
`AWS_PROFILE=<profile>` (the profile's identity must be allowed to assume the
role) or set `AWS_INVENTORY_ENABLED=false` to use the UI without AWS.

Syncs run from the **Sync now** button (admins), or `cargo loco task
inventory:sync`. In production the scheduler runs the task hourly at :15; run
one `locotery scheduler` process for that.

## Vulnerability scanning

A scan matches the inventory's database and container versions against NVD CVE
ranges and flags the CISA KEV catalog. It runs after every sync, from
`cargo loco task security:scan`, or from the **Force NVD refresh** button
(admins).

- Sync and CLI scans query NVD only for software whose lookup is older than
  `settings.security.refresh_hours` (default 24).
- **Force NVD refresh** queries NVD for every component. Expect a long run on a
  large inventory; without `settings.security.nvd_api_key`, NVD allows 5 requests
  per 30 seconds.
- KEV is downloaded on every scan.

Set `settings.security.enabled: false` to turn scanning off.

## Docker

```sh
docker run --rm -p 5150:5150 \
  -e DATABASE_URL=postgres://user:pass@db:5432/locotery \
  -e SESSION_SECRET="$(openssl rand -base64 64)" \
  -e HOST=https://locotery.example.com \
  -e MAILER_HOST=smtp.example.com -e MAILER_USER=... -e MAILER_PASSWORD=... \
  -e ENTRA_TENANT_ID=... -e ENTRA_CLIENT_ID=... -e ENTRA_CLIENT_SECRET=... \
  -e ENTRA_REDIRECT_URL=https://locotery.example.com/auth/entra/callback \
  locotery/locotery
```

The image runs in `production` mode as a non-root user and needs the variables in
the table above (`ENTRA_ENABLED=false` skips Entra ID). The image contains no
secrets. Three commands share one image:

- web server: `locotery/locotery` (default, `start`)
- queue worker: `locotery/locotery start --worker`
- scheduler: `locotery/locotery scheduler`

Create the first admin with
`docker run --rm ... locotery/locotery task user:create email:you@example.com name:You password:... role:admin`
(the app creates the schema on first start; run the task after that).

Tags: `edge` is built from every push to `main` (bleeding edge, may break).
`X.Y.Z`, `X.Y` and `latest` are published only for stable releases (a `vX.Y.Z`
tag); `latest` never points at `main` or a pre-release. The image is
**`linux/arm64` only** (Graviton, Apple silicon). On an amd64 host, build it
yourself with `docker build -t locotery .`.

## License

MIT, see `LICENSE`.
