# HTTP API

Base path `/api/v1`. All responses are JSON unless noted. Errors are `{"error": "<message>"}` with a
matching status code. Every response carries an `X-Request-ID` header.

The UI uses exactly this API, so anything the UI does can be scripted. The TypeScript types in
`web/src/api.ts` mirror the response shapes.

## Authentication

| Kind | How | Used by |
|---|---|---|
| **session** | the `owl_session` cookie (`__Host-owl_session` over HTTPS) from signing in | every endpoint below; admin-only ones are marked 🔒 |
| **API token** | `Authorization: Bearer owl_pat_…` ([personal API token](cli.md#personal-api-tokens)) | like a session of its owner, with the limits below |
| **agent** | `Authorization: Bearer <agent token>` | `POST /snapshots` only |
| none | — | `/healthz`, `GET /agent/manifest`, `GET /agent/host-compose` and the sign-in endpoints (`/auth/…` below) |

- Without a valid session: `401`. Signed in as a viewer on an admin endpoint: `403`.
- **Writes must come from Owl's own pages**: a browser request with `Sec-Fetch-Site` other than
  `same-origin`, or an `Origin` that doesn't match the host, gets `403 cross-origin request refused`.
  Non-browser clients (no such headers) aren't affected.
- Requests with a `Host` that isn't `localhost`, the `OWL_PUBLIC_URL` host or in `OWL_ALLOWED_HOSTS`
  get `421` (except `/healthz` and agent ingest).
- Request bodies of writes must be `Content-Type: application/json` (`415` otherwise); unknown fields
  are rejected.

**API tokens** (milestone 12) are for scripts and the [CLI](cli.md):

- A **read-only** token may only `GET` (plus `POST /users/plan`, which changes nothing). A
  **read & write** token works only while its owner is an admin; otherwise it's read-only (`403 this
  API token is read-only`).
- A token may **read** everything its owner can (except `/auth/…` other than `GET /auth/me`), and
  **change** only what the CLI needs: `POST /clusters`, `POST /clusters/{name}/rotate-token`,
  `DELETE /clusters/{name}`, `POST /backups`, `POST /users`, `PATCH /users/{id}`, `POST /users/plan`,
  `POST /users/apply` and `DELETE /tokens/current` (revoke itself). Every other write is
  browser-only: `403 API tokens can't do this`.
- A missing, revoked or expired token, or a disabled owner: `401` with a `WWW-Authenticate: Bearer`
  header. After 30 failed attempts from one IP in 15 minutes, further bad tokens get `429` (valid
  tokens keep working).
- Invite links are never returned to a token (`link` is empty): without email, an admin sends the
  invite from the UI.
- Only `Authorization: Bearer owl_pat_…` counts as a token; other `Authorization` headers (e.g. a
  reverse proxy's basic auth) are ignored.
- A cookie **and** a token on one request: `400`. Token requests skip the cross-origin check (no
  cookie, so a browser can't send one on another site's behalf).

```bash
B=https://owl.example.com
curl -s -H "Authorization: Bearer $OWL_TOKEN" $B/api/v1/report
curl -s -H "Authorization: Bearer $OWL_TOKEN" -X POST $B/api/v1/backups   # needs a read & write token
```

## Status codes

| Code | Meaning |
|---|---|
| 200 / 201 / 202 | OK / created / snapshot accepted |
| 400 | Invalid input (the message says what) |
| 401 / 403 | Not signed in (or the session ended) / not allowed: viewer on an admin endpoint, or a cross-origin write |
| 404 | Not found |
| 409 | Already exists, in use (deleting a stage/tenant that clusters use), or would leave no active admin |
| 429 | Too many attempts (sign-in, reset emails) |
| 413 | Body too large |
| 415 | Wrong content type |
| 421 | Host not allowed |
| 503 | Backups disabled on this server |

## Health

| | |
|---|---|
| `GET /healthz` | `200 ok` (plain text). No auth, no host check. |

## Sign-in

All under `/api/v1/auth/` except the two Google redirects.

| Endpoint | |
|---|---|
| `GET /auth/config` | Public. `{password, google, forgot}`: which sign-in methods the login page offers. |
| `POST /auth/login` | Public. `{email, password}` → `200 me` and the session cookie. `401 "Wrong email or password."` for any failure; `403` when password sign-in is off; `429` after 10 failures per account from one IP / 30 per IP in 15 minutes. |
| `POST /auth/logout` | Ends the session. |
| `GET /auth/me` | `{email, role, hasPassword, hasGoogle, digestEmail, emailAvailable}` |
| `PUT /auth/digest-email` | `{on}` — your own digest-by-email opt-in → `me`. `409` when turning it on without SMTP. |
| `POST /auth/password` | `{current, new}` — change your password (signs out your other sessions). |
| `POST /auth/token` | Public. `{token}` → `{email, kind: invite \| reset, password, google}` for an invite/reset page, without using the link. |
| `POST /auth/accept` | Public. `{token, password}` → sets the password, uses up the link, `200 me` and the session cookie. |
| `POST /auth/forgot` | Public. `{email}` → always the same `200 {message}`; emails a reset link (1 hour) to active accounts only. `404` when email or password sign-in is off. |
| `GET /auth/google/start` | Redirects to Google (not under `/api/v1`). |
| `GET /auth/google/callback` | Google redirects back here; on success a session and a redirect to `/`, otherwise to `/login?error=<reason>`. |

## Users 🔒

| Endpoint | |
|---|---|
| `GET /users` | `[{id, email, role, createdAt, activatedAt?, lastLoginAt?, disabledAt?, hasPassword, hasGoogle, digestEmail, managed, invitePending}]` — `managed`: listed in a users file; `invitePending`: an invite link that still works |
| `POST /users` | `{email, role: admin \| viewer}` → `201 {user, link, emailed, emailError?}` — the invite link is returned **only here** (and emailed when SMTP is set up) |
| `POST /users/{id}/invite` | New invite link for a pending user (the old one stops working) → `{user, link, emailed}` |
| `POST /users/{id}/reset` | Password-reset link for an active user (1 hour) → `{user, link, emailed}`. `409` when password sign-in is off. |
| `PATCH /users/{id}` | `{role, disabled}` → user. Disabling ends their sessions. `409` for yourself, the last active admin, or — with password sign-in off — the last admin who signs in with Google. |
| `DELETE /users/{id}` | `409` in the same cases. |
| `POST /users/plan` | Users file → plan, changes nothing (a read-only admin token may call it). Body `{users: [{email, role}], prune?, source?}` (≤ 2000 users, ≤ 1 MiB; every problem listed in one `400`). → `{id, changes: [{email, actions, role, fromRole?}], notInFile: [email]}`. Actions: `invite`, `role`, `enable`, `reinvite` (never signed in, invite expired), `disable` (prune), `manage`, `unmanage`. |
| `POST /users/apply` | Same body plus `expect: <plan id>` → `{plan, links: [{user, link, emailed, emailError?}]}` (one invite per new user). `409` when users changed since that plan, when it would disable or demote the caller, or leave no active admin. One transaction; audited with `via=<source>`. |
| `GET /auth/settings` | `{passwordLogin, google: {configured, domain, redirectURL, linkedAdmins}, mail: {configured, host, port, from, tls}, publicURL}` |
| `PUT /auth/settings` | `{passwordLogin}` — turning it off needs Google configured and an admin who signed in with Google (`409` otherwise). |
| `POST /mail/test` | Sends a test email to you → `{to}`; `502` with the SMTP error. |

## API tokens

| Endpoint | |
|---|---|
| `GET /tokens` | Your tokens: `[{id, userId, userEmail, name, prefix, scope: read \| write, createdAt, expiresAt?, lastUsedAt?}]` (never the secret) |
| `POST /tokens` | Browser session only. `{name, scope?, expiresDays?}` — name 1–40 letters, digits, spaces, `. _ -`, unique per user; scope `read` (default) or `write` (admins); `expiresDays` 30, 90 (default), 365 or 0 (never) → `201 {token, secret}` — the secret is returned **only here**. At most 50 per user. |
| `DELETE /tokens/{id}` | Browser session: your own token, or anyone's if you're an admin → `204` |
| `DELETE /tokens/current` | With a token: revokes that token (`owl logout`) → `204` |
| `GET /tokens/all` 🔒 | Every user's tokens |
| `GET /auth/me` | With a token, also `token: {name, scope, expiresAt?}` — `scope` is the effective one |

## CLI downloads

| Endpoint | |
|---|---|
| `GET /cli` | `{version, files: [{os, arch, sha256, size}]}` — empty without the image's `/cli` directory |
| `GET /cli/{os}-{arch}` | The client binary (`application/octet-stream`, `X-Checksum-Sha256`) |

## Docs

| Endpoint | |
|---|---|
| `GET /docs` | `{version, pages: [{id, title, description}], sections: [{page, anchor, heading, level, text}]}` — the built-in docs and their search index; `404` when the server was built without them |
| `GET /docs/{page}` | `{id, title, description, html}` — one page, rendered when Owl was built |

## Inventory and reports (read)

| Endpoint | Returns |
|---|---|
| `GET /clusters` | `[{name, stage, tenant, kubernetesVersion, agentVersion, lastSeenAt}]` |
| `GET /clusters/{name}/images` | Current workloads/containers of one cluster (intended image, running images, replicas) |
| `GET /changes?cluster=&q=&limit=` | Change history, newest first. `cluster` optional; `q` (≤ 200 characters) keeps changes whose old/new value, workload, namespace or container contains it, case-insensitively; `limit` default 200, max 1000. Apt packages: `kind: "package"`, `namespace: "apt"`, type `added` / `removed` / `package_changed`. |
| `GET /inventory` | Components × clusters with instances, plus `unpinned`, `inHouse`, `unrecognized`, `ignored` lists. An instance has `bundledWith: rke2 \| k3s` when the cluster's distribution ships that image itself, `runningVersions` (other versions its pods still run, oldest first) and `notRolledOut: true` when no pod runs the template's image. |
| `GET /report` | The scored report: `summary` (components per level), `components[]` with `level`, `target`, `upstream`, `instances[]` (each with `score` + reasons and `action`), `drift[]`, `action`; plus `policies`, `stages`, counts. `action.kind`: `none`, `patch`, `upgrade`, `update`, `plan`, `replace`, `pin`, `check`, `rollout`, `apt` (Ubuntu's build of an apt package: take Ubuntu's security update). An apt package instance has `kind: "package"`, `namespace: "apt"`, `packageBuild` (`ubuntu` | `vendor`), `packageSource` and, for Ubuntu's build, `distro` (`Ubuntu:24.04:LTS`); its `version` is the full Debian version then. `score.stillRunning` is set when an older version the pods still run decided the level (`score.templateLevel` is then the template version's own level). |
| `GET /components/{id}` | `component` (catalog entry), `inventory` (where it runs), `upstream` (lines, EOL, archived, …), `advisoriesByVersion[]`, `imageScans[]` (its images, as in `GET /vulns`), `trivyConfirmed[]` (advisory ids Trivy found in them too) |
| `GET /upstream` | Upstream info for every component running in a cluster, and every custom one (release lines, latest stable, archived/retired, advisory source, fetch time, `stale`, errors) |
| `GET /catalog` | The built-in catalog |
| `GET /policies` | `{global, overrides: {componentId: policy}, presets}` |
| `GET /stages` | `[{name, position, clusters}]` in stage order |
| `GET /tenants` | `[{name, clusters}]` |
| `GET /catalog/overrides` | `[{repository, kind, component, updatedAt, recognizedAs}]` — `recognizedAs`: the component the catalog itself now recognizes the repository as (a `map` then no longer applies; `inhouse`/`ignore` still do) |
| `GET /settings` | `{serverURL, agentImage}` |
| `GET /agent/manifest` | `agent.yaml` (YAML, download) with the configured agent image. Contains no secrets. |
| `GET /agent/host-compose` | the Docker host agent's `compose.yaml` (socket-proxy + agent) with the configured agent image. No secrets (the token goes in `.env`). |

Drift entries: `{kind: pending_promotion | anomaly | only_in, text, tenant, clusters}`.
Levels: `critical`, `high`, `medium`, `low`, `unknown`, `ok`.

## Image vulnerabilities

Reads: any signed-in user or API token. Writes (🔒): admins in the browser only — API tokens can't
rescan, cancel or accept.

| Endpoint | |
|---|---|
| `GET /vulns` | `{enabled, images[]}`. An image: `key` (its digest, or the kubelet image ID when not scannable), `digest`, `ref` (`repository@sha256:…`), `repositories[]`, `inHouse`, `components[]`, `places[]` (`cluster, stage, tenant, namespace, kind, workload, container`), `state` (`ok`, `failed`, `scanning`, `queued`, `not scanned yet`, `not scannable`), `queue`, `scannedAt`, `error`, `os`, `fixable` and `total` (per severity, accepted and component-advisory findings left out), `accepted`, `confirmed`. In-house first, then by fixable Critical/High. |
| `GET /vulns/images/{digest}` | `{image, vulns[], confirmed[]}` — `vulns[]`: `id, package, installed, fixed, severity, class (os\|lang), pkgType, target, title, url, accepted?, expiredAcceptance?`; `confirmed[]`: `{id, component}` shown as component advisories instead. `404` if no cluster runs it. |
| `GET /vulns/scanner` | `{enabled, reason?, status?}` — `status`: `current`, `queue[]` (first 20), `queueLength`, `recent[]` (last 20 with `outcome`, `tookMs`, `error`), `db`, `lastDaily`, `authFailures[]`, `credentialPrefixes[]`, `credentialsExpiring[]` (`{prefix, expiresAt, expired}`) |
| `GET /vulns/acceptances` | `[{repository, vulnId, reason, expiresAt, createdBy, createdAt}]` |
| `POST /vulns/images/{digest}/rescan` 🔒 | `{queued}` — `false` when it's already queued or being scanned; `404` if no cluster runs it; `409` when scanning is off |
| `POST /vulns/scanner/cancel` 🔒 | `{"digest": "sha256:…"}`: stop the running scan of it or remove it from the queue → `204`; `404` if it's neither |
| `PUT /vulns/acceptances` 🔒 | `{"repository", "vulnId", "reason", "expiresAt": "2027-03-31" \| ""}` → `204` (replaces an existing one) |
| `DELETE /vulns/acceptances` 🔒 | `{"repository", "vulnId"}` → `204`, `404` if there's none |

### Registry logins

Logins: admins in the browser only, reads included — API tokens get `403`. A password is accepted, never
returned. A login is used for one or more prefixes (`scopes`).

| Endpoint | |
|---|---|
| `GET /registries` | `{logins[], canEdit, scanning, scansOff}` — a login: `key, id?` (UI logins), `name, username, source (ui\|file), expiresAt?, updatedAt?, updatedBy?, problem?` (why it isn't used), `scopes[]`: `{prefix, problem?, authFailedAt?, images, lastTest?}` (`images` = running images that pull with this prefix; `lastTest` = `{outcome, message, at}`) |
| `POST /registries` | `{"name"?, "prefix", "username", "password", "expiresAt": "2027-03-31" \| ""}` → `201 {id}`; `409` for a taken name or prefix, a prefix from the file, or without `OWL_SECRET_KEY`. `name` defaults to `username @ prefix`. |
| `PUT /registries/{id}` | `{"name"?, "expiresAt", "username"?, "password"?}` — username + password together replace the login → `204` |
| `DELETE /registries/{id}` | → `204` (its prefixes go too), `404` |
| `POST /registries/{id}/scopes` | `{"prefix"}` → `204`; `409` if a login already uses it (or the file has it) |
| `DELETE /registries/scopes` | `{"prefix"}` → `204`; `409` for a login's last prefix (delete the login instead) |
| `GET /registries/suggest?ref=<image>` | `{repository, current, options[]}` — the prefixes along the image's path: `{prefix, failing, usedBy?, fromFile?, suggested?}` (`failing` = images whose scan couldn't log in that would pull with it) |
| `GET /registries/internal` | `{server[], ui[]}` — in-house registries from `OWL_INTERNAL_REGISTRIES` (read-only) and from the UI. Any signed-in user. |
| `PUT /registries/internal` | `{"registries": ["registry.gitlab.example.com", "10.20.0.5:5000"]}` → `{ui[]}`: replaces the UI's list (host[:port], at most 50; entries already in the server's list are dropped). Admin. |
| `POST /registries/test` | `{"prefix", "ref"?}` → `{outcome: ok\|rejected\|dns\|connect\|tls\|unexpected, message, at, prefix}` — tests the login used for that prefix and checks read access on `ref` (an image that prefix covers), else on a running image below it (one that failed to log in first) |

## Agent ingest

| Endpoint | |
|---|---|
| `POST /snapshots` | Agent token. Body: a snapshot as the agent sends it (see `owl agent --print`), optionally `Content-Encoding: gzip`. `schemaVersion` must match the server's (currently `1`). Returns `202 {cluster, changes}`; to a Docker host also `watchPackages` — the apt package names to report from the next push on. |

The token decides which cluster or host a snapshot belongs to. A cluster's snapshot also carries `cluster.id`
(the `kube-system` namespace UID) — only for the "one token, one cluster" check. A Docker host's snapshot
has a `host` block (engine version and platform, OS, kernel, architecture, engine ID) and workloads of kind
`compose` / `container`; a cluster's has Kubernetes data. A snapshot that doesn't fit the token's kind is
refused (`400`). Other answers: `429` + `Retry-After` — more than one push per 30 s for this cluster or host;
`409` — a host's token used by a second Docker engine, or a cluster's token by a second cluster (its
`cluster.id`, the `kube-system` namespace UID), while the first is active (rotate the token, or give the
other machine or cluster its own entry).

A host's `host` block may carry `packageDB: "dpkg"` (the agent reads the package database), `packages:
[{name, source, version}]` — only names from `watchPackages`; the server drops any other —, `watched` (the names
the agent looked for: History compares only packages watched on both pushes) and `packagesPending: true` (the
agent hasn't received the list yet, or couldn't read the database this time: the server keeps the host's last
packages).

## Policies 🔒

| Endpoint | Body |
|---|---|
| `PUT /policies/{scope}` | `{"policy": "n-2"}` — `scope` is `global` or a component id; `pin:` only for a component (400 for `global`) |
| `DELETE /policies/{scope}` | — (component goes back to the global policy) |

Policies: `lts-or-n-1`, `lts`, `latest`, `n-1`, `n-2` (any `n-<0..10>`), `pin:<version>`.

## Clusters 🔒

| Endpoint | Body / result |
|---|---|
| `POST /clusters` | `{name, stage, tenant, kind?}` → `201 {cluster, token}` — the token is returned **only here**; `kind`: `cluster` (default) or `host` (a Docker host), fixed afterwards |
| `PATCH /clusters/{name}` | `{stage, tenant}` → cluster (a `kind` is refused: it can't change) |
| `POST /clusters/{name}/rotate-token` | → `{cluster, token}`; old tokens revoked immediately |
| `DELETE /clusters/{name}` | → `{deleted}`; removes all its data, revokes its tokens permanently |
| `GET /clusters/{name}/export` | JSON download `{format: "owl/cluster-export", version: 1, cluster, createdAt, images, changes}` |
| `POST /clusters/import` | body: an export (`application/json`, ≤ 64 MiB) → `201 {cluster, token}` |


A cluster in `GET /clusters` (signed in) has `kind`, and for a host `host: {engineVersion, enginePlatform,
operatingSystem, osVersion, kernelVersion, architecture, engineNote?, osNote?, packageDB?, packages?}` (a note says why that part
isn't scored; `packageDB: "dpkg"` = the agent reads apt packages, `packages` = how many watched ones it reported), `events` (the agent pushes on changes — hosts and clusters), `otherEngineAt` (a second engine or cluster
was refused within the hour) and `refusedPushes: {count, last}` (pushes refused for coming too often within the hour).
`GET /agent/host-compose` (public, like `/agent/manifest`) is the host agent's Compose file with the
configured agent image.
## Stages, tenants 🔒

| Endpoint | Body |
|---|---|
| `POST /stages` | `{name}` → stage list |
| `PUT /stages` | `{order: [names…]}` — every stage exactly once → stage list |
| `DELETE /stages/{name}` | → stage list (`409` if in use) |
| `POST /tenants` | `{name}` → tenant list |
| `PATCH /tenants/{name}` | `{name: <new name>}` → tenant list (renames it on every cluster) |
| `DELETE /tenants/{name}` | → tenant list (`409` if in use) |

## Catalog overrides 🔒

| Endpoint | Body |
|---|---|
| `PUT /catalog/overrides` | `{repository, kind: map \| inhouse \| ignore, component}` (`component` only for `map`) → override list |
| `DELETE /catalog/overrides?repository=<repo>` | → override list |

`repository` is `registry/path` without tag or digest, e.g. `harbor.example.com/proxy/redis`.

## Catalog components (milestone 11)

| Endpoint | |
|---|---|
| `GET /catalog` | The current catalog: built-in components plus the ones added in the UI (`custom: true`). |
| `GET /catalog/custom` | `[{component, state: {id, active, replacedBy?, problem?}, createdAt, updatedAt}]` |
| `POST /catalog/custom` 🔒 | `{component: {id, name, images?, packages?, ubuntu?, github?, eol?, versionParts?, tagPrefix?, releaseTagPrefix?, versionPattern?}}` → `201` list. Images or apt `packages` required; `github` required unless the component is packages with an `ubuntu` source package only. `409` when the id, an image or a package is taken (built-in or added); `400` for invalid fields (`osv`, `releaseNotes`, `source`, `notes` can't be set; Debian package names only). |
| `PUT /catalog/custom/{id}` 🔒 | Same body (the id comes from the path) → list |
| `GET /catalog/custom/{id}/impact` 🔒 | `{policy, overrides: [repository]}` — what a delete would also remove |
| `DELETE /catalog/custom/{id}` 🔒 | Deletes it, its policy and the overrides mapped to it → `{removed, components}` |
| `POST /catalog/preview` 🔒 | Same body as create; nothing is saved → `{upstream, githubLatest, eolLatest, tags: [{image, clusters, status, version?, reason?}], warnings, conflict?, ubuntuRecords?}` (`ubuntuRecords`: Ubuntu CVE records for the `ubuntu` source package) |
| `GET /catalog/suggest?image=<repository>` 🔒 | `{image, name, id, github: [{repo, from: label \| same-name}], eol: [{slug, label}], labelSource?, labelError?}` |

## Settings 🔒

| Endpoint | Body |
|---|---|
| `PUT /settings` | `{serverURL, agentImage}` |
| `GET /ops` 🔒 | `{settings, backupsEnabled, logFile, backup: {target, dir, lastOK, lastAttempt, lastError, pendingUploads, nextRun, warnings}}` |
| `PUT /ops` | `{backupTime: "03:00", backupLocalDays, backupLocalCopies, logLevel, logRetentionDays, auditRetentionDays}` — all fields required → same as `GET /ops` |

## Backups and restore 🔒

| Endpoint | |
|---|---|
| `GET /backups` | `{backups: [{name, size, at, local, remote, uploaded}], remoteError?}` — a bucket error still returns the local list |
| `POST /backups` | Take a backup now → `201` backup info |
| `GET /backups/{name}` | Download (`application/gzip`) |
| `POST /backups/{name}/restore` | Restore a stored backup → `{restored, safetyBackup}` |
| `POST /restore` | Restore an uploaded file. Raw body, `Content-Type` one of `application/gzip`, `application/x-gzip`, `application/octet-stream`, `application/vnd.sqlite3`, `application/x-sqlite3`; ≤ 2 GiB → `{restored, safetyBackup}` |

```bash
curl -s -H "Authorization: Bearer $OWL_TOKEN" -X POST $B/api/v1/backups     # or: owl backup now
curl -s -H "Authorization: Bearer $OWL_TOKEN" -H 'Content-Type: application/gzip' \
  --data-binary @owl-20261117-030000.db.gz $B/api/v1/restore
```

## Claude upgrade summaries

| Endpoint | |
|---|---|
| `GET /summaries` | `{mode, enabled, paused, jumps: [{component, name, from, to, state, tokens, exact, maxCostMicros, sources: [{version, url}], error, summary?}]}`. `summary` has `headline`, `breakingChanges`, `migrations`, `deprecations`, `securityFixes`, `notableFeatures` (each `[{text, version}]`), `upgradePath {direct, via, reason}`, `risk {level, reason}`, `sources`, `model`, `promptVersion`, `createdAt`. States: `ready`, `off`, `collecting`, `no_notes`, `error`, `estimate`, `no_key`, `paused`, `too_large`, `failed`, `budget`, `available`, `queued`. |
| `GET /summaries/status` 🔒 | `{settings, enabled, model, fallback, price, paused, spentTodayMicros, spentMonthMicros, spentTotalMicros, maxPerSummaryMicros, summaries, requests: [last 20]}` |
| `PUT /summaries/settings` 🔒 | `{mode: off \| estimate \| manual \| auto, dailyCapMicros, monthlyCapMicros, maxInputTokens, maxOutputTokens}` — all required → status |
| `POST /summaries/generate` 🔒 | `{component, from, to, force}` — writes one summary now (synchronous, up to a minute). `force` = "Generate anyway" above the input limit. `409` when nothing was sent (mode, paused, too large, budget, no notes); `503` without an API key; `502` when the request was made and failed. → same as `GET /summaries` |
| `POST /summaries/resume` 🔒 | Clears a pause after repeated failures → status |

Money is in micro-dollars (`1000000` = $1). Days and months for the caps are UTC.

## Notifications 🔒

| Endpoint | |
|---|---|
| `GET /notifications` | `{settings: {digest, critical, unrecognized, newCluster, digestDay, digestTime, digestTimeZone}, status: {webhookConfigured, mailConfigured, linksConfigured, lastSentAt?, lastSentKind?, lastErrorAt?, lastError?, lastDigest?, nextDigest?, emailRecipients, tracking}}`. Never the webhook URL. |
| `PUT /notifications` | The `settings` object, all fields → same as `GET`. `digestDay` `monday`…`sunday`, `digestTime` `HH:MM`, `digestTimeZone` an IANA zone (`Europe/Belgrade`, `UTC`). |
| `POST /notifications/test` | Posts a test message. `502` with the reason when Mattermost refuses or can't be reached. |
| `POST /notifications/digest` | Posts this week's digest now (Mattermost only; doesn't count as the scheduled one). |

## Audit log 🔒

| Endpoint | |
|---|---|
| `GET /audit?limit=` | `[{id, at, action, details, remote, actor?}]`, newest first; `limit` default 500, max 5000. `actor` is the signed-in user's email (empty for entries from before sign-in). |
