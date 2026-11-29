# Troubleshooting

When reporting a problem, include the **request id** from the `X-Request-ID` response header (browser
dev tools → Network) — it's in the matching server log line.

## Sign-in and UI

### I'm signed out right after signing in / the login page keeps coming back

The browser didn't keep the session cookie, which is `Secure`: Owl must be opened over **https://**
(only `http://localhost` / `127.0.0.1` work without it). The sign-in page warns when it's on plain
HTTP. Behind a proxy, make sure users reach it through the HTTPS address in `OWL_PUBLIC_URL`.

### "This link is invalid, was already used or has expired"

Invite links work once for 72 hours, reset links once for an hour, and a new link replaces the
previous one. Ask an admin for a new one (Settings → Users → Send invite again / Reset password).

### "Wrong email or password" / "Too many failed sign-ins"

After 10 failures for an account from your IP (or 30 from your IP in total) in 15 minutes, sign-in
from there waits 15 minutes. Use
**Forgot password?** or ask an admin for a reset link.

### Google: "That Google account hasn't been invited to Owl"

The invite must be for the exact address of the Google account. Ask an admin to invite that address
(and delete the other invite). "isn't from the allowed Google Workspace domain" means
`OWL_GOOGLE_DOMAIN` excludes it; "linked to a different Google account" means this Owl user already
signed in with another Google account — an admin can delete and re-invite the user.

### Google: "The sign-in took too long or was started in another browser"

Start again from the sign-in page; the round trip to Google must finish within 10 minutes in the
same browser.

### Google: `redirect_uri_mismatch` on Google's page

The client's *Authorized redirect URI* in the Google Cloud console must be exactly
`<OWL_PUBLIC_URL>/auth/google/callback` (Settings → Users shows it).

### Locked out (no admin can sign in)

On the server: `docker compose exec owl /owl db user reset-link --email you@example.com` prints a link
that sets a new password and signs you in — it works even with password sign-in turned off. No users
at all yet: `owl db user invite --admin you@example.com`.

### Emails don't arrive

Settings → Users → **Send me a test email** shows the SMTP error. "doesn't offer STARTTLS": the port is
for implicit TLS — use `OWL_SMTP_TLS=tls` with port 465. Check the spam folder and that `OWL_SMTP_FROM`
is a sender your mail server may use. "Forgot password?" never sends to unknown, invited or disabled
accounts (by design, it doesn't say so).

### "cross-origin request refused"

A write came from another site or origin. Use Owl's own address (`OWL_PUBLIC_URL`), not another name
or port that reaches the same server.

### `421 host not allowed (set OWL_ALLOWED_HOSTS)`

You opened the UI under a host name the server doesn't know. Add it to `OWL_ALLOWED_HOSTS` and
restart. `localhost`/`127.0.0.1` always work.

### "UI not built: run `make ui`"

The binary was built without the UI. Use the Owl image (it always includes the UI), or build with
`make ui && make build`.

### "The docs aren't built into this server"

The binary was built without its documentation. Use the Owl image (it always includes the docs), or
build with `make build`, which renders them first.

## Agents

### A cluster stays "waiting for the first report"

```bash
kubectl -n owl get pods
kubectl -n owl logs deploy/owl-agent
```
| Agent log | Cause / fix |
|---|---|
| `server rejected snapshot: 401 … invalid or revoked token` | Token wrong, rotated or the cluster was deleted/restored. **Rotate token**, apply the new Secret, `kubectl -n owl rollout restart deploy/owl-agent`. |
| `refusing to send the token over plain http` | Use `https://`, or `OWL_ALLOW_INSECURE_HTTP=true` for local dev only. |
| `push failed, retrying` with connection errors | The cluster can't reach the server: URL, DNS, firewall, proxy. |
| `server rejected snapshot: 400 … unsupported schemaVersion` | Agent and server versions are incompatible — update the older one. |
| `server rejected snapshot: 413 … snapshot too large` | More than ~100k containers in one cluster; report it. |
| `forbidden: … cannot list …` | The ClusterRole doesn't match the agent — re-apply the current `agent.yaml`. |
| `the agent may not watch the cluster (re-apply agent.yaml …)` | An `agent.yaml` from before pushes on changes: the agent works and reports every 15 minutes. Re-apply the current `agent.yaml`. |
| `server rejected snapshot: 409 … another Kubernetes cluster` | The same token Secret is applied in a second cluster: add that cluster to Owl with its own token. If this cluster was rebuilt, rotate the token (or wait an hour). |
| `server URL (OWL_SERVER_URL) and token (OWL_TOKEN) are required` | The `owl-agent` Secret is missing or incomplete in namespace `owl` (if the Secret is missing entirely, the pod shows `CreateContainerConfigError`). |

### A Docker host stays "waiting for the first report"

On the host, in the agent's directory: `docker compose ps` and `docker compose logs owl-agent socket-proxy`.

| Log | Cause / fix |
|---|---|
| `set DOCKER_GID in .env` (from `docker compose up`) | `.env` needs the Docker socket's group: `stat -c %g /var/run/docker.sock`. |
| proxy: `socket not available` / agent: `GET /version: … refused` or connection errors | The proxy can't open the socket: wrong `DOCKER_GID`, or `DOCKER_SOCKET` (rootless Docker: `/run/user/<uid>/docker.sock`). |
| `the socket proxy refused it (403)` | The Compose file was edited: download it again (`/api/v1/agent/host-compose`). |
| `DOCKER_HOST … expected tcp://` | The agent only talks to the proxy; don't point it at a socket. |
| `Docker … is too old` | Docker Engine before 20.10 (API 1.41) isn't supported. |
| `server rejected snapshot: 409 … another Docker engine` | The same `.env` is on a second machine: add that machine as its own host. If Docker on this host was reinstalled, rotate the token (or wait an hour). |
| `server rejected snapshot: 400 … belongs to a Kubernetes cluster` | A cluster's token in a host's `.env` (or the other way round): add a host and use its token. |

### A cluster says "polling only"

Its agent may not `watch` (an older `agent.yaml`, or an older agent image), so it reports only every 15
minutes. Update the agent image and re-apply the current `agent.yaml`; the agent log says
`the agent may not watch the cluster` until then. It retries once an hour.

### A host says "polling only"

Its agent couldn't open Docker's event stream, so it reports only every 15 minutes. The agent log says why
(`event stream interrupted …`); usually the proxy's allowlist lacks `/events` (an old or edited Compose file).

### "pushing too often" / `429 … pushing too often`

The server accepts one push per cluster or host every 30 seconds. An agent that keeps hitting the limit is
looping (e.g. a container restarting every few seconds is fine — the agent pushes at most once a minute — but
a modified agent or a copied token isn't). Check the agent's log.

### A cluster's last report is old

The agent is down, can't reach the server, or its token was revoked — check its logs as above. On a
laptop that sleeps, late reports are normal.

## Data looks wrong

### A host's apt packages are "not visible"

The agent can't read the host's package database. Download the current Compose file
(`/api/v1/agent/host-compose`, or Settings → Clusters & hosts) — it mounts `/var/lib/dpkg` read-only — and
`docker compose up -d`. If the database is elsewhere, set `DPKG_DIR` in `.env`. A host without apt (Alpine,
RHEL, Docker Desktop) reports no packages; that's expected. The agent log says `can't read the package
database` when the mount exists but the file can't be read.

A package Owl should know but doesn't show: only packages in the catalog are reported (Settings → Catalog;
add a component with its apt package names), and software installed without apt — a binary copied by an
install script (rclone's `install.sh`) — is invisible.

### An apt package is "Unknown"

- *only Ubuntu's packages are scored* — the host isn't Ubuntu (Owl reads Ubuntu's security data only).
- *built from source package X, not Y* — the package comes from another source than the catalog's
  `ubuntu` entry, so Owl has no Ubuntu data for it.
- *no Ubuntu security data yet* — the first fetch after the package appeared is still running, or OSV was
  unreachable (server log: `osv ubuntu`).

### A component is "Unknown"

No upstream release data yet: the first refresh runs at startup and takes a moment; GitHub may be
rate-limiting (set `GITHUB_TOKEN`); or the project has no releases. Check with
`owl upstream --component <id>` and the server log (`upstream refresh incomplete`).

### "Upstream data stale"

An upstream source failed and Owl is using its last good copy. It retries every 6 hours; check the
server log for the error.

### An image is "unrecognized"

The catalog doesn't know it. Map it to a component, mark it in-house or ignore it on the cluster
page; or add it to the [catalog](catalog.md).

### A version is "unpinned"

The tag doesn't say which version runs (`latest`, `postgres:16`, digest only). Pin an exact version
in the workload.

### Advisories show "needs review"

The advisory's affected range is open-ended and no fix is listed (common with Redis). Read the
advisory and decide; it doesn't change the level.

### Drift is missing

Drift is only computed between clusters of the **same tenant** for components running in both, and is
hidden for clusters not selected in the cluster picker.

## Image scanning

### The Vulnerabilities page says scanning is off

The Scanner panel gives the reason: `OWL_SCAN=off`, `--no-upstream`, or *trivy not found* (a server binary
run outside the Owl image — set `OWL_TRIVY` to a Trivy binary).

### "Auth failed for registry.example.com/team-a"

The registry refused the login for that prefix (or wants one, for an image with no matching prefix:
`anonymous: <registry>`). Admins: **Add login** on the image (Vulnerabilities page) picks the prefix from the
image's path. For an existing login, check the deploy token hasn't expired, has `read_registry` and belongs
to the image's group, then **Replace** it in **Settings → Registries** and **Test**: the images that failed
are scanned again at once. For a login from `OWL_REGISTRY_AUTH_FILE`, fix the file and restart
the server. The image's last good result stays shown.

### Settings → Registries: Test says "can't resolve" or "can't connect"

The test runs inside the Owl server container, like Trivy. A registry reached through a VPN or an overlay
such as **OpenZiti** must resolve and route *there*, not only on the host: with a host tunneller, check that
the container's DNS reaches the tunneller's resolver (Docker's embedded DNS forwards to the host's upstream
servers, which can skip a local stub resolver) — or run the tunneller as a sidecar sharing the container's
network. "TLS … failed" means the registry's certificate isn't trusted by the server: mount your CA and set
`SSL_CERT_FILE` (Trivy gets it too).

### Test: "the login works, but … gives it no read access to …"

The registry accepted the username and password but won't let them pull that image — usually a token of
another group (a GitLab group deploy token reads only its own group and subgroups) or a project deploy token
used for a group. Add the right group's token for that prefix (**Add login** on the image), or use one that
reads both groups.

### Scan failed: "can't resolve …" / "can't connect to … from the Owl server"

The server couldn't reach that host — the registry, or (*the registry's login service*) the host it sends
logins to, e.g. GitLab's web host. Adding a login won't help: fix DNS / routing for the Owl container (see
the next entry and [registries behind a VPN or OpenZiti](configuration.md#registry-logins-for-image-scanning)),
then **Rescan now**. Test in Settings → Registries shows the same.

### Test: "… answered, but its login service on … didn't"

The registry is reachable but the host it sends logins to isn't — GitLab logs in on its web host
(`https://<gitlab>/jwt/auth`), not on the registry host. Behind a VPN or OpenZiti, expose and resolve that
host for the Owl server as well.

### Settings → Registries: "can't decrypt" or "OWL_SECRET_KEY isn't set"

The logins were saved with another `OWL_SECRET_KEY` (a backup restored on a new server, or the key changed)
or the server has none. Set the original key and restart — or **Replace** each login.

### An image is "not scannable"

It was built or imported on the node, so there's no registry digest to pull (k3d's `k3d image import`
does this too). Push it to a registry and deploy it from there to get it scanned.

### "registry host … is an IP address" / "is local or a metadata service"

Owl doesn't pull images from IP-address, `localhost` or metadata-service registries unless you configured
them (so a leaked agent token can't point the server at its own network). If it's a real registry, add it
under Settings → Registries → **In-house registries** (or `OWL_INTERNAL_REGISTRIES`, then restart), or give
it a registry login. Local, link-local and metadata addresses can't be added in the UI — they're never a
registry.

### "not found on Docker Hub — built on the host, or a private repository"

An image only Docker hosts run, with a Docker Hub-style name (`sentry-self-hosted-local`), that Docker Hub
refused to an anonymous pull. Docker Hub answers "unauthorized" for repositories that don't exist, and newer
Docker (the containerd image store) gives locally built images a digest too, so Owl can't tell on the host.
Built on the host: nothing to scan (mark the repository in-house if it's yours). A private Docker Hub
repository: **Add login**.

### "not in the registry (pulled from a mirror, deleted, or built locally)"

The registry doesn't have that digest any more (a re-pushed tag whose old digest was cleaned up), or
the nodes pull through a mirror the server can't see. Redeploy from the registry, or scan with a login
for the mirror's prefix.

### Scans wait and "Now scanning" says "waiting for the vulnerability DB"

The first start downloads ~3.5 GB from `mirror.gcr.io`. If the Scanner panel shows *DB update failed*,
the server can't reach it (proxy: `HTTPS_PROXY` is passed to Trivy) or the disk is full.

## Upgrade summaries

| You see | Meaning / fix |
|---|---|
| "Summaries are off" | The default. Settings → Claude summaries → choose a mode. |
| Manual/Automatic can't be selected | `ANTHROPIC_API_KEY` isn't set on the server (check the startup log). |
| Server won't start: "OWL_CLAUDE_MODEL … has no price" | Use one of the models listed in [Configuration](configuration.md); Owl only runs models it can price. |
| "Collecting release notes…" for long | Notes are fetched after each upstream refresh; check the log for `summaries: refresh failed`. |
| "No release notes available" | The project publishes no notes Owl can read for those versions. |
| "Release notes couldn't be fetched" | GitHub / haproxy.org / postgresql.org unreachable or rate-limited; retried on the next refresh. |
| "Larger than the input limit" | Not written automatically. **Generate anyway** (shows the maximum cost), or raise the limit. |
| "Waiting for budget" | Its worst case doesn't fit what's left of today's or this month's cap. Wait, or raise the cap. |
| "Failed today" | See the error; automatic mode retries tomorrow, or click **Try again**. |
| "Paused" | 3 failed requests in a row. Fix the cause (key, model, Anthropic status), then **Resume**. |
| "The output limit was reached" | Raise *Max output tokens* (thinking also counts as output). |

## Notifications

| You see | Meaning / fix |
|---|---|
| Server won't start: "OWL_MATTERMOST_WEBHOOK_URL: …" | The URL must be `https://…/hooks/<key>` (plain `http://` only to localhost). |
| "OWL_MATTERMOST_WEBHOOK_URL is not set" in Settings → Notifications | Set it in the server's environment and restart. |
| "Mattermost answered 400/403/404" | Wrong or deleted webhook, or incoming webhooks are disabled in Mattermost (System Console → Integrations). Not retried. |
| "Mattermost not reachable" | Network/DNS/TLS between Owl and Mattermost; retried 3 times, then dropped (alerts) or retried hourly (digest). |
| Posts show the webhook creator's name, not "Owl" | Mattermost → System Console → Integrations → *Enable integrations to override usernames*. |
| No alert although something is Critical | Alerts fire when something *becomes* Critical. What was Critical when you switched alerts on is in the next digest, not an alert. |
| No digest this week | It's sent at most 24 hours late; check the next-digest time and the last error in Settings → Notifications. |
| Messages have no links | `OWL_PUBLIC_URL` isn't set. |

## Catalog components

| You see | Meaning / fix |
|---|---|
| "… already belongs to the built-in component …" | Owl already knows that image; use it (or Map) instead of adding a component. |
| A component shows **Replaced by built-in** | A newer Owl ships it in its built-in catalog, which wins. Delete yours (move its policy first if you set one). |
| Every running tag shows **unpinned** in the preview | Tags like `latest`/`alpine` say no version. Pin versioned tags, or set a tag prefix / version pattern under Advanced. |
| "endoflife.date's newest release is … but GitHub's is …" | Probably different projects with the same name. Leave the endoflife.date product empty unless you've checked. |
| No suggestion for the GitHub repository | The image has no source label and no GitHub repository has its exact name — or it's on a private registry (no lookups there). Enter it yourself. |

## Backups

See the warnings table in [Operations → Backups](operations.md#warnings-in-settings--backups--restore).

### Restore says "not an Owl backup"

The file isn't a database written by Owl (or it's corrupted). Nothing was changed.

### Restore says the schema is newer than this binary supports

The backup comes from a newer Owl. Upgrade the server first, then restore.

### After a restore an agent gets `401`

Its token was rotated, or its cluster deleted, after the backup was taken. Revocations survive
restores by design — **Rotate token** and apply the new Secret.

## CLI

### `not signed in: run owl login`

No saved token and no `OWL_SERVER`/`OWL_TOKEN`. Create a token in Account → API tokens and run
`owl login --server https://owl.example.com`.

### `401 … invalid or revoked API token` / `this API token expired`

The token was revoked (`owl logout`, the UI, an admin) or expired, or your user was disabled. Create a
new one and `owl login` again (in CI: replace `OWL_TOKEN`).

### `403 this API token is read-only`

The token's scope is read-only, or its owner is no longer an admin. Writes need a *read & write* token
from an admin.

### `refusing plain http://`

Tokens only travel over HTTPS, except to `localhost`/`127.0.0.1`.

### macOS: "owl can't be opened because Apple cannot check it"

Downloaded with a browser, the unsigned binary is quarantined: `xattr -d com.apple.quarantine owl`.
(`No such xattr` means it isn't quarantined — nothing to do.)

### `owl users apply`: users changed since the plan was shown

Someone changed users between the plan and the apply. Nothing was changed — run it again.

### `no Owl database at owl.db`

`owl db …` works on the server's database file, so it runs on the server (`docker compose exec owl
/owl db …`). From your machine use the client commands (`owl clusters`, `owl users`).
