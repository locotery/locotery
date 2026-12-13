# Agent guide for Locotery

Locotery is an internal cloud engineering portal built on [Loco](https://loco.rs)
(**Rails for Rust**). When you are unsure how something should work here, the
answer is almost always "the way Rails does it." Where Loco diverges, it is
because Rust forced it.

## Project scope

The product is an AWS Organization inventory, security, and cost portal for a
Ruby on Rails infrastructure spanning four stacks: `backplane` (shared tooling,
central logs, where Locotery runs), `dev`, `stg`, and `prod`.

**Current state:** milestones 1 and 2 are done: SQLite/Postgres, password + Entra ID
sign-in, RBAC, stack filter, HTMX shell, and the AWS inventory (sync, history,
tag compliance, UI). Security and cost are **planned**. Check the code before
assuming a module exists. ALB and CloudFront access-log analytics is out of
scope: another tool covers it.

1. **Infrastructure (Phase 1, done):** inventory of `EC2`, `ECS`, `RDS`,
   `ElastiCache`, `S3`, `ALB`, `CloudFront`, `IAM`, and others via free
   `Describe*`/`List*` APIs, plus tag compliance and drift snapshots.
2. **Security (Phase 2, done except IAM):** CVE matching and posture rules, both
   on the `/security` page (see "Vulnerability scan" and "Posture rules").
   Still planned: permissive IAM, which needs policy documents the inventory
   does not collect yet.
3. **Cost (Phase 3, planned):** S3 Cost & Usage Reports and low-frequency
   `aws-sdk-costexplorer` snapshots mapped to stack and resource tags.

## Read this first

A complete Loco skill ships with this app at **`.claude/skills/loco/`**, matched
to the exact `loco-rs` version in `Cargo.toml`:

| File | What it gives you |
|---|---|
| `.claude/skills/loco/SKILL.md` | start here: the router, `AppContext`, project layout, CLI |
| `.claude/skills/loco/doctrine.md` | what good Loco code looks like; read before writing any |
| `.claude/skills/loco/api-index.md` | every public `loco_rs` symbol, generated from rustdoc. **Check here before guessing an API name.** |
| `.claude/skills/loco/recipes/` | how to add a model, endpoint, worker, task, mailer, middleware, auth, tests |

The same skill is copied to **`.agents/skills/loco/`** for Zed, Cursor, and other
Agent Skills clients. The two copies are identical. If your tool does not load
Agent Skills, read `SKILL.md` directly.

## The three rules that prevent most mistakes

1. **Generate, then edit.** `cargo loco generate <thing>` writes the file *and*
   the wiring. Rust has no autoloading; hand-wiring is how "the handler exists
   but 404s" happens.
2. **Use the batteries.** Loco already provides an ORM, queue, scheduler, mailer,
   task runner, storage, cache, and test harness. Adding a crate for something
   Loco already does is the most common mistake.
3. **Fat model, slim controller.** Domain logic lives on the model. Handlers
   parse input, call a model or service method, and render.

## Cost and architecture constraints

These are hard limits for the planned AWS work:

* **No AWS Athena.** Avoid per-TB scan costs.
* **No AWS Resource Explorer or Config aggregators.** Use direct `Describe*`,
  `List*`, and `Get*` calls scoped to active regions.
* **No Amazon Detective, GuardDuty, or Security Hub.** Evaluate posture locally
  against stored inventory.
* **No DynamoDB.** Use relational SQL through SeaORM. Relational, filtered views
  are the core access pattern.

## Tech stack

* **Language:** Rust, async on `tokio`.
* **Web:** `loco-rs` (on `axum`), with `sea-orm` 2.x. Versions are pinned in
  `Cargo.toml`.
* **Database:**
  * Dev and test: SQLite. `config/development.yaml` defaults to
    `sqlite://locotery_development.sqlite?mode=rwc`; `config/test.yaml` uses
    `locotery_test.sqlite`.
  * Prod: PostgreSQL via `DATABASE_URL` (`config/production.yaml`).
  * Write migrations and queries that run cleanly on both.
* **Background jobs:** Loco workers (`src/workers/`). Dev runs them in-process
  (`BackgroundAsync`). Prod uses the Postgres-backed queue (`queue: kind: Postgres`)
  plus a `start --worker` process; there is no Redis. Recurring work is a Task plus
  a `scheduler:` entry. Planned uses are AWS polling and rule evaluation.
* **Settings:** the `settings:` block in `config/*.yaml` holds the AWS access
  settings (role name, external ID, default regions, required tags) and Entra
  config. It is parsed and validated at boot into `crate::settings::Settings`,
  which lives in `ctx.shared_store`. Read it with `Settings::from_context(&ctx)`.
* **AWS accounts are data, not config.** They live in the `accounts` table (name,
  12-digit account ID, colour, regions, enabled) and **start empty**. Never
  hardcode account IDs or stack names. A stack name is an account's slugified
  name; `resources.stack` stores it, and renaming an account relabels its
  resources in one transaction. Read accounts with `accounts::Model::list_all`
  / `list_enabled`.
* **Auth:** Loco server-side sessions (`auth_session`, `store: database`), so
  sign-out and disabling a user revoke access at once. Both sign-in paths end in
  `session.renew().set_user_id(pid)`:
  * local email-or-username + password (`loco_rs::hash`, Argon2);
  * Microsoft Entra ID, single tenant, OIDC code flow + PKCE in
    `src/services/auth/entra.rs`. It uses `openidconnect` because Loco's OAuth only
    reads userinfo, and `oid`, `tid` and App Roles are only in the ID token.
  * Roles: `viewer` and `admin`. For SSO users, the role comes from Entra App Roles
    (`settings.entra.role_map`) on every sign-in. Users with no mapped role are
    refused.
  * Extractors: `CurrentUser<users::Model>` (any signed-in user) and
    `RequireAdmin`. Both are in handler signatures; there are no ad-hoc role
    checks.
  * No JWT, API keys, self-registration or magic links.
* **Frontend:** Tera **2** templates in `assets/views/`, with `fluent-templates`
  for i18n. Vendored HTMX 2 and Pico CSS 2 are in `assets/static/vendor/`; the
  CSRF header hook is in `assets/static/app.js`.
  **No Node.js, npm, webpack, or SPA frameworks.** Use server-rendered inline
  `<svg>` for charts.
  * Tera 2 has no `urlencode` filter. Build URLs in the controller.
  * Every page receives `current_user`, set to `null` when signed out.
  * Partials are named `_name.html`.
* **AWS SDKs:** `aws-config` plus `sts`, `ec2`, `ecs`, `rds`, `elasticache`,
  `elasticloadbalancingv2`, `cloudfront`, `s3`, `iam`. Each is built with
  `default-features = false` and `rustls`. Add `costexplorer` etc. only when the
  feature needs it.

## Repository layout

```text
├── assets/
│   ├── i18n/                   # fluent-templates locales (shared.ftl)
│   ├── static/                 # vendored static assets
│   └── views/                  # Tera templates
├── config/                     # development.yaml, test.yaml, production.yaml
├── examples/
├── migration/                  # SeaORM migrations (SQLite and Postgres compatible)
├── src/
│   ├── app.rs                  # Loco Hooks, initializers, worker registration
│   ├── controllers/            # sessions, entra, passwords, dashboard, inventory, admin_users, admin_accounts
│   ├── dtos/                   # JSON DTOs (unused by the HTML UI)
│   ├── extractors/             # HxRequest, RequireAdmin, StackFilter
│   ├── fixtures/               # YAML seed data (admin@ / viewer@example.com)
│   ├── initializers/           # view engine (Tera + i18n)
│   ├── mailers/                # password reset
│   ├── models/                 # SeaORM entities and domain logic (users, Role)
│   ├── services/auth/          # Entra OIDC client, safe_return_to
│   ├── services/aws/           # access (assume role), collector trait, collectors/, inventory (sync), discovery (account name lookup)
│   ├── settings.rs             # typed `settings:` block
│   ├── tasks/                  # user:create, user:role, user:delete
│   ├── views/                  # template view models (never pass entities)
│   └── workers/
└── tests/                      # requests/, models/, tasks/, views/
```

## Coding conventions

### Database portability (SQLite dev, Postgres prod)

1. **Portable queries only.** Avoid dialect-specific raw SQL: `DISTINCT ON`,
   Postgres `INTERVAL` literals, JSONB operators (`@>`, `->>`), and SQLite pragmas
   in application queries. Use the SeaORM query builder or ANSI SQL.
2. **JSON columns.** Store tags and metadata with SeaORM's `Json` column type
   (`ColumnDef::json()`). Do tag and attribute filtering in Rust or on simple
   portable columns, not Postgres-only JSONB operators.
3. **UTC timestamps.** Store `DateTimeWithTimeZone` in UTC. Convert to display
   timezones in Rust or Tera.
4. **SQLite write contention.** Keep dev polling intervals conservative so
   background workers do not lock the SQLite file during interactive requests.

### HTTP and HTMX (when adding HTMX UI)

1. **No build pipeline.** Keep frontend assets static and vendored.
2. **Dual render.** Take `HxRequest(hx)`. A full request renders a page extending
   `layouts/base.html`. An HTMX request renders only the `_partial.html`. A history
   restore counts as a full request. Send `Vary: HX-Request`.
3. **URL-driven state.** Use `hx-push-url="true"` on navigation, filters and
   search. Take `StackFilter` for `?stack=`; it returns 400 for an unknown stack.
4. **CSRF.** `forgery_protection` runs in `mode: token`. Forms use
   `{{ csrf_field() }}`. `base.html` emits `{{ csrf_meta_tags() }}`, and `app.js`
   sends it as `X-CSRF-Token` on every non-GET HTMX call. A POST without the token
   gets 403.
5. **Signed-out HTMX calls** get `401` with `HX-Redirect: /login`, not a 303 that
   HTMX would swap into the page.

### Inventory (done)

* **One scope per collector, account and region.** `inventory::plan` builds the
  scopes: regional services once per configured region, global ones (`s3`,
  `iam`, `cloudfront`) once per account. Scopes run concurrently, bounded by
  `settings.aws.max_concurrency`; each is applied in its own transaction.
* **A failed scope is never applied.** `Resources::apply_scan` deletes whatever a
  listing did not contain, so applying a partial listing would delete real
  resources. A failing scope is recorded on the run (`partial` or `failed`) and
  its rows are left as they were. Never call `apply_scan` with an incomplete
  result.
* **Change detection:** the fingerprint is a SHA-256 over canonical (key-sorted)
  JSON of name, tags and metadata. An unchanged resource gets no snapshot and no
  row rewrite, only a bulk `last_seen_at` stamp. A change, a restore or a delete
  appends a `resource_snapshots` row. Deletes are soft (`deleted_at`).
* **One sync at a time**, enforced by the unique `sync_runs.active_guard` column
  (a constant while queued or running, NULL after). A run older than an hour is
  presumed dead and failed on the next start.
* **Adding a service:** write a `Collector` in `src/services/aws/collectors/`
  with pure `fn(&SdkType, ...) -> Option<NewResource>` mappers and unit tests that
  build SDK types with their builders, then add it to `collectors::all()`. Set
  `is_global()` for global services, and put the real region in
  `NewResource.region`.
* **Triggering:** the admin button queues `InventorySync` (worker); the
  `inventory:sync` task runs one inline and is what the `scheduler:` entry calls
  (production, hourly at :15). `settings.aws.enabled: false` makes a sync fail at
  once without calling AWS; `config/test.yaml` sets it so tests never reach AWS (lookup included).
* **Tag compliance** reads `settings.aws.required_tags`. An empty tag value counts
  as missing. Tag filters are evaluated in Rust (portable JSON), after the SQL
  filters.
* **Inventory UI:** one `/inventory` endpoint renders a full page, `_main.html`
  (HX-Target `inventory-main`, used by the stack switcher) or `_results.html`
  (HX-Target `inventory-results`, used by the filters and paging). The sync panel
  polls `/inventory/sync/{id}` every 2s while active, and the response that sees
  it finish sends `HX-Trigger: inventory-synced` to refresh the table.
* Tera 2 does not allow tuple indexing (`item.0`); view models use named fields.

### Vulnerability scan (done)

* **UI:** `/security` (any signed-in user, nav item "Security") lists open
  findings ranked exploited-first, then by CVSS, with stack, severity,
  exploited-only, text and "show resolved" filters. It follows the inventory
  page's dual render: `index.html`, `_main.html` (HX-Target `security-main`, the
  stack switcher) or `_results.html` (HX-Target `security-results`, the
  filters and paging). `findings::Model::search` filters, ranks and pages in
  Rust over the joined rows; counts above the table ignore the filters.
  Admins get a "Force NVD refresh" button; the status panel polls
  `/security/scan/{id}` every 2s while a scan is active, and the poll that sees
  it finish sends `HX-Refresh` so the table and counts update.
* **Triggers.** A scan runs (1) after every inventory sync, (2) from the "Force
  NVD refresh" button, and (3) from `security:scan`. There is no scheduler entry of its
  own: the hourly `inventory:sync` job already runs one. After a sync, the
  inventory worker queues the scan (`workers::security_scan::queue_after_sync`);
  the `inventory:sync` task, which the scheduler runs and which exits when
  done, runs it inline instead (`run_after_sync`). A queued job from a
  short-lived process would be lost and leave the guard held. No scan follows a
  sync that failed outright or when `settings.security.enabled` is false.
* **One scan at a time**, enforced like syncs by the unique
  `scan_runs.active_guard`; a run older than an hour is presumed dead and
  failed on the next start. A scan whose feeds partly failed ends `partial`;
  its problems are on the run (`scan_runs.errors`). `scan::run(ctx, run_id, policy)`
  does nothing for a run that is no longer active, so a redelivered job cannot
  scan twice. `scan::execute(ctx, policy)` is the untracked core; call `run` instead.
* **NVD policy** (`scan::NvdRefresh`): `RespectAge` (default; sync, CLI) queries
  NVD only for components whose `component_lookups` entry is older than
  `refresh_hours`, so the hourly scan mostly re-evaluates the inventory. `Force`
  (the button) queries every component. The policy travels in
  `WorkerArgs.nvd`, `#[serde(default)]` so jobs queued before it existed still
  mean `RespectAge`. KEV is downloaded on every scan under either policy.

* **Feeds:** NVD API 2.0 (CVEs, CPE ranges, CVSS) and the CISA KEV catalog
  (`kev` flag on `cve_records`). Settings under `settings.security`
  (`enabled`, `nvd_api_key`, `refresh_hours`); `NVD_API_KEY` is optional but
  raises the rate limit from 5 to 50 requests per 30 seconds.
* **Pipeline** (`src/services/security/`): `component::components_for` turns a
  stored resource into `vendor:product:version` components; `nvd` fetches
  candidate CVEs per distinct component and stores them in `cve_records` and
  `cve_ranges`; `scan::reconcile` evaluates every component against the stored
  ranges and maintains `findings`. See "Triggers" above for what runs it.
* **NVD's `cpeName` filter only returns candidates.** It also returns CVEs whose
  vulnerable ranges exclude the version, so always evaluate ranges locally
  (`version::Range::matches`). Only `vulnerable: true` application CPEs count.
* **Findings carry how far to trust them:** `source` is `engine` (the service
  reported the version) or `image-tag` (read from a container tag); `basis` is
  `exact`, `range` or `all-versions` (NVD gave no bound, so every version
  matches; treat as low confidence).
* **A failed lookup never resolves findings.** A component whose NVD fetch
  failed is left out of reconciliation, like a failed inventory scope. Findings
  resolve only when the software left the resource or was evaluated against
  fresh data and no longer matches. Findings reopen if a CVE matches again.
* **Covered:** RDS and Aurora PostgreSQL, RDS MySQL and MariaDB, ElastiCache
  redis, valkey and memcached (replication groups take the version of their
  member clusters), and ECS task definition images whose tag pins a full
  release of postgres, mysql, mariadb, redis, valkey, memcached or nginx.
* **Not covered, on purpose:** Aurora MySQL (its version scheme does not map to
  a MySQL release), Lambda managed runtimes (AWS patches them, so interpreter
  CVEs would be false positives; runtime end-of-life is the useful signal), and
  EC2 AMIs (no package data). Covering them needs another data source.
* Tables are named plural because `create_table` pluralizes: a singular name
  breaks later index statements.
* **Adding a product:** map it in `component.rs` (`rds_product`,
  `elasticache_product` or `image_product`) with the vendor and product NVD
  uses; check them with the NVD CPE API first (Valkey is `lfprojects:valkey`).

### Posture rules (done)

* **What:** local checks over the stored inventory, no extra AWS calls beyond
  collecting the facts. Each rule in `src/services/security/rules/` is a pure
  `fn(&Subject) -> Option<Hit>` over one resource's metadata, with a severity,
  a sentence and the raw evidence. Add one by writing the function plus a
  `Rule` constant, listing it in `rules::ALL`, and unit-testing it with
  `json!` metadata; its `service` decides which resources are loaded.
* **Rules:** `sg-open-to-internet` (0.0.0.0/0 or ::/0 ingress: all traffic is
  critical, a sensitive port such as SSH/RDP/databases is high, other ports
  medium; 80/443 and ICMP are ignored), `rds-publicly-accessible`,
  `rds-storage-unencrypted` (an aurora member is judged through its cluster),
  `ebs-volume-unencrypted`, `s3-public-access-not-blocked` (bucket level only),
  `elasticache-unencrypted`, and the two unapplied-update rules below.
* **Unapplied updates:** the RDS collector adds `pending_maintenance` from
  `DescribePendingMaintenanceActions` (matched by ARN) and the ElastiCache
  collector adds `pending_updates` from `DescribeUpdateActions` (available
  service updates that are not applied, scheduled or waiting; matched by
  replication group or cluster id). `rds-pending-maintenance` is medium, high
  once AWS has set a forced apply date. `elasticache-pending-update` takes AWS's
  own severity and is raised one step once its recommended apply-by date has
  passed.
* **These two calls are optional.** The inventory role may not allow
  `rds:DescribePendingMaintenanceActions` or `elasticache:DescribeUpdateActions`
  (a custom role will not unless granted them), and a denied call must never
  fail the RDS or ElastiCache scope. The collector then stores `null` for
  `pending_maintenance` / `pending_updates`, where `[]` means "asked, nothing
  pending". A rule declares what it cannot see with `Rule::blind`; for a blind
  resource its findings are neither opened nor resolved (not seeing a problem is
  not the same as it being fixed), and the rules tab lists the missing
  permission and how many resources it affects. A row collected before the
  field existed also reads as unknown until the next sync.
* **Findings** live in `rule_findings`, unique per resource and rule.
  `rules::store::reconcile` runs at the start of every scan, so rules update
  even when the NVD or CISA feeds fail. Every current resource is evaluated, so
  a finding resolves as soon as no rule reports it (fixed, or the resource is
  gone) and reopens if it returns. Unchanged findings only get `last_seen_at`
  touched.
* **UI:** `/security?view=rules` ("Misconfigurations & updates" tab, with open
  counts on both tabs) lists them most severe first, with an evidence drawer
  per finding. It shares the stack switcher, search, severity and "show
  resolved" filters with the CVE tab; the filter form carries `view`.
* **Not covered:** permissive IAM (no policy documents collected) and missing
  tags (already on the inventory page).

### Accounts admin (done)

* `/admin/accounts` (admin only): add, edit, pause (`enabled = false`: not
  synced, inventory kept), remove (deletes the account's resources and history).
  Every action returns one `#accounts-panel` fragment for HTMX, or the whole page
  without it.
* Validation lives on `accounts::Model` (12 digits, slug name, region shape,
  unique name and ID, `all` reserved); the controller maps `Invalid` to a message
  and 422. Add `Invalid` variants rather than checking in handlers.
* **Name lookup** (`services/aws/discovery.rs`): Organizations `DescribeAccount`
  first, then the account alias via the assumed inventory role (which also proves
  the role works). Both are optional and failures are reported as notes, never as
  errors. A lookup never saves.
* A sync with no enabled accounts is refused, and `plan()` skips disabled ones.
* Tests seed accounts with `seed_accounts` in `tests/requests/prepare_data.rs`;
  an empty install is the default state.

### AWS access

1. **No static keys.** Never hardcode or store `AWS_ACCESS_KEY_ID` or
   `AWS_SECRET_ACCESS_KEY`. Locotery runs in `backplane` with an IAM task or pod
   role, then assumes read-only cross-account roles (`InfraInventoryReadOnlyRole`)
   in each stack through `aws-sdk-sts`.
2. **Scoped regions.** Use an explicit per-stack allowlist of active regions, not
   every global region. Skip DB writes when a resource's `metadata_hash` is
   unchanged.
3. **Account-to-stack mapping.** Keep explicit config that maps account IDs to
   `backplane`, `dev`, `stg`, and `prod`, with a color badge for each.

### Data model

* **`resources`, `resource_snapshots`, `sync_runs` (present):** as below. The
  `resources` columns `arn` (unique), `stack`, `service`, `resource_type`,
  `deleted_at` and the `(account_id, region, service)` scope are indexed.
* **`users` (present):** `pid`, `email` (unique, lowercase), `username` (optional,
  unique, lowercase), `name`, `password_hash` (`None` for SSO-only), `role`,
  `entra_oid` (unique), `entra_tid`, `reset_token`/`reset_sent_at`,
  `last_sign_in_at`, `disabled_at`.
  * `sign_in_with_entra` matches on `oid` first, then links an unlinked local
    account by email.
  * It refuses an email that is already linked to another `oid`, and it refuses
    disabled accounts.
  * The tenant (`tid`) is checked against `settings.entra.tenant_id` on every
    callback.
* **`resources`:** `id`, `arn` (unique), `account_id`, `stack`, `region`,
  `service`, `resource_type`, `name`, `tags` (`Json`), `metadata` (`Json`),
  `metadata_hash`, `last_seen_at`, `deleted_at` (`Option`). Index `arn`, `stack`,
  `service`, and `resource_type` so later security and cost records join cleanly.

## Common commands

* Run migrations (SQLite by default; tasks do not auto-migrate): `cargo loco db migrate`
* Create the first admin:
  `cargo loco task user:create email:you@example.com name:You password:... role:admin`
* Change role or access: `cargo loco task user:role email:... role:admin active:false`
* Sync the inventory now: `cargo loco task inventory:sync`
* Scan the inventory for CVEs now: `cargo loco task security:scan` (a scan also
  runs after every sync)
* Generate SeaORM entities: `cargo loco db entities`
* Start the web server: `cargo loco start`
* Start the background worker: `cargo loco start --worker`
* Test migrations against PostgreSQL:
  `DATABASE_URL=postgres://user:pass@localhost:5432/locotery_test cargo loco db migrate`
* Run the test suite: `cargo test` (SQLite), or with
  `DATABASE_URL=postgres://...` for Postgres. CI runs both.
* Request tests that POST forms: use `request_with_config(with_cookies(), ..)`
  and `csrf_from(&request, page)` from `tests/requests/prepare_data.rs`. Sign in
  with `sign_in_as`.

## Agent workflow

* **Check existing patterns first.** Before adding a controller, worker, or task,
  read the matching directory in `src/` and reuse its error handling
  (`loco_rs::Result<Response>`) and `AppContext` usage.
* **Keep handlers thin.** AWS SDK calls, STS credential caching, S3 log streaming,
  and SQL aggregation belong in `src/services/` once that exists, not in
  controllers.
* **Schema changes go through migrations.** Create a SeaORM migration in
  `migration/`. Do not edit schemas by hand. Keep migrations and queries
  compatible with both SQLite and PostgreSQL.
* **Minimal dependencies.** Prefer the standard library, existing workspace
  crates, and Loco's built-in features before adding a crate.

## Before you call it done

```sh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings -W clippy::pedantic -W clippy::nursery -W rust-2018-idioms
cargo test
```

The clippy line is what CI runs, and it is stricter than the plain
`-D warnings`.

## More

* Docs: <https://loco.rs/docs/>
* Framework agent guide: <https://loco.rs/AGENTS.md>
