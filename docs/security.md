# Security

What Owl can see, what it stores and sends, and how to run it safely.

## Users and sign-in

- **Everything needs sign-in** except agent ingest (per-cluster token), `/healthz`, the agent manifest
  (`/api/v1/agent/manifest`, contains no secrets) and the sign-in endpoints themselves.
- **Invite-only.** An admin invites an email address with a role; the person opens a one-time link
  (72 hours) and sets a password, or signs in with Google. There's no self sign-up. The first admin is
  created on the server with `owl db user invite --admin`.
- **Roles**: *viewer* reads everything; *admin* can also change clusters, policies, settings, backups
  and users. Owl never lets the last active admin be demoted, disabled or deleted, and admins can't
  change or delete themselves.
- **Passwords**: 12–256 characters, hashed with argon2id (64 MiB, 3 passes; at most two hashes run at
  once so a burst of attempts can't exhaust memory). Failed sign-ins are rate-limited per IP and per
  account-from-that-IP (so nobody can lock your account by failing on purpose); IPv6 addresses count
  per /64 network. An unknown email and a wrong password get the same answer and take the same time.
  Changing or resetting a password signs the account out everywhere else and voids its open links.
- **Google sign-in** (OpenID Connect, authorization-code flow with PKCE, `state` bound to the browser
  by a short-lived cookie, `nonce`): only accounts whose email Google has verified, that match an
  invited user, and — with `OWL_GOOGLE_DOMAIN` — belong to that Workspace domain. After the first
  Google sign-in Owl remembers the account's permanent Google ID, so a later change of the account's
  email can't move it onto another user. The ID token comes straight from Google's token endpoint over
  TLS with the client secret, which OpenID Connect accepts in place of checking its signature; all its
  claims (issuer, audience, expiry, nonce, verified email, domain) are checked.
- **Password sign-in can be turned off** once Google works and an admin has signed in with Google.
  While it's off, the last active admin who signs in with Google can't be demoted, disabled or
  deleted; if the Google settings disappear from the environment, passwords come back on by
  themselves. The emergency way back in is `owl db user reset-link --email <email>` on the server (needs shell
  access to it).
- **Sessions**: a random 256-bit cookie, stored only as a SHA-256 hash. `HttpOnly`, `Secure`,
  `SameSite=Lax`, and the `__Host-` prefix (no subdomain can set or overwrite it); only on
  `http://localhost` is it a plain cookie. Sessions end after 7 days without use and after 30 days in
  any case; disabling a user ends theirs at once.
- **Links in emails** carry the secret in the URL fragment (`/invite#…`), which browsers never send to
  a server — it stays out of access logs, proxies and `Referer` headers. "Forgot password?" answers the
  same whether or not the account exists, and sends nothing for unknown, invited or disabled accounts.
- **Email** is sent only over TLS (implicit or STARTTLS — no fallback to plain); the SMTP password
  never travels unencrypted.
- **Audit log**: every admin action, plus accepted invites, password resets and changes and Google
  account links, with the user's email and client IP.
- **Restores never change who can sign in**: users, sessions, links, API tokens and the password
  sign-in setting are kept as they are; backups contain users (email, role, Google link) but **no
  password hashes**, sessions, links or API tokens.
- **Users from a file** (`owl users apply`) go through the same rules: the person applying can't
  disable or demote themselves, the last active admin stays, and every change is audited.
- **The CLI** refuses `http://` except to localhost, never accepts a token as a command-line argument
  and never follows redirects with it. The downloadable CLI is built into the server image; its
  SHA-256 checksums are shown next to the downloads (the binaries aren't code-signed).

> **Why:** Owl knows which versions — and which known vulnerabilities — run where. That's exactly what an attacker looks for, so nothing is public, nobody can sign up, and every secret Owl stores is a hash that's useless if the database or a backup leaks.

## The agent

- **Read-only**: its ClusterRole allows only `get`, `list` and `watch` on pods, nodes, deployments,
  statefulsets, daemonsets, replicasets, jobs and cronjobs (`watch` only where it follows changes), plus
  `get` on the one namespace `kube-system` (its UID identifies the cluster). **No Secrets, no ConfigMaps,
  no write verbs.** The role is defined once, in the agent manifest Owl serves (Settings → Clusters & hosts, or
  `/api/v1/agent/manifest`), and matches exactly what the agent reads.
- **Push-only**: the agent connects out to the server. The server never connects into a cluster and
  never stores kubeconfigs. Watching is still the agent reading: it follows changes to the workloads and
  nodes it already lists, and the same full snapshot is pushed after them.
- **One token, one cluster**: a cluster's token belongs to the first cluster (by `kube-system` UID) that
  pushes with it. A second cluster with the same token Secret is refused (`409`) while the first is active,
  and the cluster shows a warning; after an hour of silence (cluster rebuilt) the new one takes over;
  rotating the token resets it. Agents older than this check send no UID and aren't checked — so a token
  shared by an old agent in one cluster and a new one in another isn't caught; update all agents.
- Sends only: Kubernetes version, the `kube-system` namespace UID (the cluster's identity for the one-token
  check), node info (name, kubelet/OS/kernel/runtime version, architecture), and per workload its kind, namespace, name, replica count, container names and images, running
  image digests and pod counts. **No environment variables, no configs, no logs.**
- Runs as non-root with a read-only root filesystem, no privilege escalation, all capabilities dropped.
- Refuses an `http://` server URL unless `OWL_ALLOW_INSECURE_HTTP=true`.
- The token is read from the environment only (a flag would show in `ps`).

> **Why:** if Owl could connect into your clusters, a compromised Owl would be a way in. Pushing from a read-only agent means the server holds nothing that grants access to a cluster, and the agent can't read secrets or change anything even if its token leaks.

## The Docker host agent

- **Never touches the Docker socket.** The host's Compose file runs `socket-proxy` (pinned by digest) as the
  only container with the socket; it answers only `GET` on `/version`, `/info`, `/containers/json`,
  `/images/json` and `/events` (versioned paths, anchored), and only to the agent's container. Container
  inspect (environment variables = passwords), logs, exec and every write are refused. The proxy runs
  unprivileged (`65534:<docker group>`), read-only, all capabilities dropped, on an `internal` network.
- The agent accepts only `DOCKER_HOST=tcp://…` (the proxy) — never a `unix://` socket — and uses no Docker SDK.
- Sends only: Docker Engine version and platform, OS name and version, kernel, architecture, the engine's
  ID, and per container its name, image, image digest, state and **only** the `com.docker.compose.project` /
  `service` labels. **Never other labels** (they often hold secrets, e.g. Traefik basic-auth hashes), never
  environment variables, mounts, ports or logs; only images that containers use.
- **Apt packages** (Ubuntu hosts): the agent container gets the host's `/var/lib/dpkg` **read-only** (the
  directory — the only mount it has) and reports only the packages Owl's catalog lists (the server sends
  that list in its answer to each push): name, source package and version. Never the whole package list,
  descriptions or file lists; the server also drops anything it didn't ask for before storing, so a modified
  agent can't upload a host's full software inventory.
- **One token, one engine**: a host's token belongs to the first Docker engine that pushes with it. Pushes
  from a second engine are refused (`409`) while the first is active, and the host shows a warning — a copied
  `.env` can't make two machines' containers flip in History. After an hour of silence from the first
  engine (Docker reinstalled) the new one takes over; rotating the token resets it.
- The Compose file (`/api/v1/agent/host-compose`) is public like the agent manifest: it holds no secret
  (the token is only in `.env`), so a host can `curl` it.

> **Why:** the socket is root on the host. A read-only proxy with an exact allowlist keeps the agent's reach to "list what runs", even if the agent or its token is compromised.

## Tokens

| Token | Where it lives | Protection |
|---|---|---|
| Agent token (per cluster or host) | the cluster's `owl-agent` Secret, or the host's `.env` (0600) | Random, shown once, stored as a SHA-256 hash. Revocations are permanent, even across restores. |
| Session cookie | the browser (`HttpOnly`, not readable by scripts) | Random, stored as a SHA-256 hash. See above. |
| Personal API token (`owl_pat_…`) | your `~/.config/owl/config.yaml` (0600) or a CI variable | Random 256-bit, shown once, stored as a SHA-256 hash; never in backups and never restored. Read-only unless an admin chose read & write, and never more than its owner can do (a demoted admin's token only reads; disabling a user deletes their tokens). Reads like its owner; changes only what the CLI needs (clusters, backups, users — an allowlist, so new routes are closed to tokens by default); never gets sign-in links, passwords, sign-in settings or tokens. A password change revokes all the user's tokens. Expires after 30/90/365 days or never (owner's choice; email a week before). Revocable by its owner, any admin, or itself (`owl logout`). Writes are audited as "you (token: name)". |
| Invite / reset link | an email or a message | Random, stored as a SHA-256 hash, works once, 72 h / 1 h. |
| Google client secret, SMTP password | server environment | Never in a flag, the UI, the database or logs. |
| GitHub token | server environment | Needs **no scopes** (public data only). Sent only to `api.github.com`. |
| Anthropic API key | server environment (`ANTHROPIC_API_KEY`) | Never in a flag, the UI, the database or logs. Put it in a dedicated Console workspace with a monthly spend limit, so a leak or a bug has a hard ceiling. |
| S3 keys | server environment | Should not allow deleting (see [Operations](operations.md#with-s3-recommended)). |

## Server protections

- **HTTPS**: run Owl behind a TLS proxy (the Compose setup's Caddy does it, with HSTS). Sign-in
  doesn't work over plain HTTP except on localhost.
- **Host allowlist**: the UI and API answer only to `localhost`, the `OWL_PUBLIC_URL` host and
  `OWL_ALLOWED_HOSTS` (`421` otherwise) — defence in depth against DNS rebinding. Agent ingest and
  `/healthz` are exempt.
- **Cross-site requests are refused**: every write must come from Owl's own pages (`Sec-Fetch-Site`,
  or `Origin` matching the host; Go's `CrossOriginProtection`), so another site can't act with your
  session. Writes are also JSON-only (restore uploads accept only gzip/octet-stream/sqlite types), and
  Owl sends no CORS headers.
- **Strict Content-Security-Policy** (`default-src 'self'`, no inline scripts, no third-party origins),
  `X-Frame-Options: DENY`, `nosniff`, `no-referrer`.
- **Size limits** on every body; gzip bombs are caught (see [Configuration → Limits](configuration.md#limits)).
- **Push limit**: each cluster or host gets at most one accepted push every 30 seconds (`429` with
  `Retry-After` otherwise; refused pushes show in its status). Agents push on changes now, so the server
  limits too — a buggy agent or a leaked token can't keep it busy diffing and scanning.
- **Built-in docs** (`/api/v1/docs`) need sign-in like everything else. They're rendered when Owl is
  built, from Owl's own documentation; raw HTML in them is refused at build time, so a page can't carry
  scripts.
- **Strict validation** of names that end up in YAML or `kubectl` commands.
- **Logs never contain** headers, cookies, query strings, passwords or tokens (tested).
- **Client IPs** come from `X-Forwarded-For` only when the request arrives from `OWL_TRUSTED_PROXIES`.

## What leaves the server

| To | What |
|---|---|
| GitHub API, endoflife.date, OSV.dev | Public project names (e.g. `grafana/grafana`) — never cluster data. |
| Your S3 bucket | Backups (contain the whole database: inventory, token hashes, users without passwords, audit log with emails and IPs). Treat the bucket as sensitive. |
| Your mail server | Invite, reset and test emails: the recipient's address, who invited them, the one-time link. The weekly digest for users who opted in (same content as the Mattermost digest). |
| Your Mattermost (only with `OWL_MATTERMOST_WEBHOOK_URL`) | Digest and alerts: cluster, tenant and stage names, component names, versions, levels, reasons, recommended actions, image repositories, links into Owl. Everyone in the channel sees them. Names are escaped, so nothing in a message can format itself or @-mention people. The webhook URL is a secret and never logged. |
| Google (only with Google sign-in) | The browser is sent to Google to sign in; the server exchanges the one-time code for the account's ID token. |
| Claude API (only when summaries are set to manual or automatic) | Only public data: component name (for components added in the UI: their GitHub repository, never the name typed in Owl) and upstream repository, the two versions, upstream release notes. Never cluster names, namespaces, hosts, workloads, tenants, stages, configs or tokens (a test checks every request). |
| The registries of the running images (image scanning) | Pulls of the exact image digests the agents reported (manifest, config and layers), with the login for that prefix (Settings → Registries or `OWL_REGISTRY_AUTH_FILE`) or anonymously. **Test** in Settings → Registries: a login to that registry (`/v2/` and its token endpoint, HTTPS only). |
| `mirror.gcr.io` (image scanning) | Daily download of Trivy's public vulnerability DBs. Nothing about your images is sent: matching happens on the server, and jar hashes are not looked up on Maven Central (`--offline-scan`). |
| Public container registries (Docker Hub, ghcr.io, quay.io, registry.k8s.io, public.ecr.aws) — only when an admin opens **New component** | Anonymous requests for that one image's manifest and config, to read its source label. Never a private registry, never credentials. |
| GitHub, endoflife.date — for **New component** suggestions and preview | The repository/product names an admin typed or Owl suggested. |
| GitHub (raw files), haproxy.org, postgresql.org | Release-note fetches for summaries: public URLs built from the component and its release lines only. |

## Image scanning

- Trivy runs as a separate process with an environment built from scratch: the server's own secrets (S3
  keys, Claude API key, GitHub token, SMTP password) never reach it. Only proxy and CA settings pass through.
- The registry comes from what the agents report, so a leaked agent token could name any host. Owl never
  pulls from a registry that is an IP address, `localhost` or a cloud metadata name (`169.254.169.254`,
  `metadata.google.internal`, …) unless it's an in-house registry (`OWL_INTERNAL_REGISTRIES` or Settings → Registries — the UI refuses
  loopback, link-local and metadata addresses) or has a registry login;
  such images show as *not scannable*. Registry logins only go to the host in their own prefix (and, for
  **Test**, to the token endpoint that registry names — never an IP-address, local or metadata one).
- **What a name resolves to is checked too.** Trivy reaches the network only through a small proxy inside
  the Owl server (loopback, HTTPS `CONNECT` only). For every connection Trivy makes — the registry, the token
  endpoint the registry names, blob redirects, the vulnerability DB download — the proxy resolves the host
  once, refuses it if any address is loopback, link-local, unspecified, multicast or a cloud metadata /
  host-agent address (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `168.63.129.16`,
  `192.0.0.192`), and connects to the address it checked — so a public name pointing there (e.g. `*.nip.io`)
  or answering differently the second time (DNS rebinding) gets nowhere. The scan fails with *refused by
  Owl: …*. Private addresses and `100.64.0.0/10` (OpenZiti, Tailscale) stay allowed; hosts in
  `OWL_INTERNAL_REGISTRIES` and `OWL_REGISTRY_AUTH_FILE` are trusted as configured. **Test** connects the
  same way. The proxy sees only encrypted tunnels — never requests, credentials or images.
  One case it can't cover: Go never sends requests for `localhost` or a loopback IP through a proxy, so a
  token endpoint or redirect naming `https://localhost/…` is fetched by Trivy directly. Registries named that
  way by agents are refused anyway; inside the Owl container, loopback only has Owl's own plain-HTTP listener
  (an HTTPS request to it fails) and the scan proxy (which needs its per-start secret). Run Owl in its own
  container (the default) rather than on a host with other loopback services.
- **With your own proxy** (`HTTPS_PROXY` set on the server; `HTTP_PROXY` alone doesn't count — registries are
  HTTPS) Trivy uses that instead, and it has
  to refuse local and metadata addresses itself (the server logs a note at start). On EC2, require IMDSv2
  with a hop limit of 1 either way — the metadata service then refuses requests from containers.
- A UI registry login is bound to its **registry host**: it can be used for more prefixes on that host only
  (the host is part of the encrypted data), so nobody can point it at another server to read it back.
- Registry logins added in the UI are **write-only** (never shown or returned again, never in logs or the
  audit log) and encrypted with `OWL_SECRET_KEY` (AES-256-GCM, bound to their prefix). The database and its
  backups hold only ciphertext; keep the key separate from the backup bucket. Only admins in a browser
  session manage or list them — API tokens can't.
- It scans for vulnerabilities only — no secret scanning, so secrets inside images are never collected — and
  reads images only from registries, never from a Docker or containerd socket.
- Registry logins: read-only tokens, from a file mounted read-only; passed per scan as environment variables;
  never shown, stored, backed up or logged.
- The Trivy binary is pinned by digest in the Dockerfile (Trivy's tags were hijacked once, CVE-2026-33634);
  an upgrade is a reviewed change to that line.
- Accepting a finding is admin-only and audit-logged; API tokens can read scan results but not accept,
  rescan or cancel.

## Reporting a problem

Internal project: report security issues directly to the maintainer, not in a public channel.
Include the request id (`X-Request-ID`) if relevant.
