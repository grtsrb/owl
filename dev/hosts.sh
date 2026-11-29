#!/usr/bin/env bash
# Dev Docker hosts (milestone 16): docker:dind containers that play Docker hosts, each running the real
# deploy/host/compose.yaml (socket-proxy + owl agent --docker) next to small Compose projects shaped like
# the team's hosts — plus this machine's own Docker (OrbStack / Docker Desktop) as a host, which is also
# how Owl scans its own server image. Needs `make stack-up` first (owl-server running).
#
#   dev/hosts.sh up     # create/refresh the hosts (re-running rotates their tokens)
#   dev/hosts.sh down   # remove the dind containers and the local agent (Owl keeps the hosts: delete in the UI)
#
# hz-vpn (milestone 17) is Docker inside Ubuntu 24.04 (dev/ubuntu-host.Dockerfile): its own /var/lib/dpkg is
# real — strongSwan and OpenSSH at 24.04's original versions (Critical: regreSSHion), rclone.org's .deb (a
# vendor build). Try `docker exec owl-host-hz-vpn sh -c 'apt-get update -qq && apt-get install -y -qq
# --only-upgrade openssh-server'` and watch it turn green within a couple of minutes.
#
# The heavy images (GitLab ≈1.5 GB, Sentry) are stand-ins: busybox tagged with the real names, created but not
# started — Owl recognizes them by name and version; their scans say "not in a registry", like images built
# on a host. rclone, nginx and redis are real (small) images, so scans work for them.
set -euo pipefail
cd "$(dirname "$0")/.."

DIND=docker:29.10.1-dind
UBUNTU_HOST=owl-dev-ubuntu-host:24.04 # dev/ubuntu-host.Dockerfile
AGENT_IMAGE=${AGENT_IMAGE:-owl-agent:dev}
NET=owl-hosts
# Fixed subnet + server address: the hosts' .env files hold this URL, and `make stack-up` (which recreates
# owl-server) reconnects it at the same address — otherwise a restarted stack silently cuts the hosts off.
SUBNET=172.31.90.0/24
SERVER_IP=172.31.90.2
# name:stage — tenant DevOps (the team's infra hosts)
HOSTS="hz-sentry:live aws-sftp:live aws-sftp-staging:staging aws-gitlab:live hz-vpn:live"
LOCAL=dev-mac # this machine's Docker
TENANT=DevOps

down() {
  for entry in $HOSTS; do docker rm -f -v "owl-host-${entry%%:*}" >/dev/null 2>&1 || true; done
  if [[ -d dev/.hosts/$LOCAL ]]; then
    docker compose -p owl-agent-dev -f dev/.hosts/$LOCAL/compose.yaml -f dev/.hosts/$LOCAL/compose.dev.yaml down -v >/dev/null 2>&1 || true
  fi
  docker network rm $NET >/dev/null 2>&1 || true
  rm -rf dev/.hosts
  echo "dev hosts removed (Owl keeps them — they go stale; delete them in Settings → Clusters & hosts if you like)"
}

# token NAME STAGE: a host token (created, or rotated if the host exists).
token() {
  if docker exec owl-server /owl db cluster list | awk 'NR>1{print $1}' | grep -qx "$1"; then
    docker exec owl-server /owl db cluster rotate-token --name "$1" 2>/dev/null
  else
    docker exec owl-server /owl db cluster add --kind host --name "$1" --stage "$2" --tenant "$TENANT" 2>/dev/null
  fi
}

# agent_files DIR NAME SERVER_URL TOKEN GID: the generated compose.yaml + .env, as an operator would have them.
agent_files() {
  mkdir -p "$1"
  sed "s|image: owl-agent:dev # replace with your registry image|image: $AGENT_IMAGE|" deploy/host/compose.yaml > "$1/compose.yaml"
  (umask 077; printf 'OWL_SERVER_URL=%s\nOWL_TOKEN=%s\nOWL_ALLOW_INSECURE_HTTP=true\nDOCKER_GID=%s\n' "$3" "$4" "$5" > "$1/.env")
}

# Each host's workloads: a Compose file run inside its dind (real compose labels).
workloads() {
  case $1 in
    hz-sentry) cat <<'EOF'
name: sentry
services:
  relay: {image: "ghcr.io/getsentry/relay:26.9.0", command: [sleep, infinity]}
  snuba-api: {image: "ghcr.io/getsentry/snuba:26.9.0", command: [sleep, infinity]}
  web: {image: "sentry-self-hosted-local", command: [sleep, infinity]}
  redis: {image: "redis:7.2.4-alpine"}
  nginx: {image: "nginx:1.27.3-alpine"}
EOF
    ;;
    aws-sftp) cat <<'EOF'
name: sftp
services:
  rclone: {image: "rclone/rclone:1.68.2", command: [rcd, --rc-addr, ":5572", --rc-no-auth]}
EOF
    ;;
    aws-sftp-staging) cat <<'EOF'
name: sftp
services:
  rclone: {image: "rclone/rclone:1.69.1", command: [rcd, --rc-addr, ":5572", --rc-no-auth]}
EOF
    ;;
    aws-gitlab) cat <<'EOF'
name: gitlab
services:
  gitlab: {image: "gitlab/gitlab-ce:18.11.15-ce.0", command: [sleep, infinity]}
EOF
    ;;
  esac
}

# Stand-ins for heavy images: busybox under the real name (built locally = no registry digest).
standins() {
  case $1 in
    hz-sentry) echo "ghcr.io/getsentry/relay:26.9.0 ghcr.io/getsentry/snuba:26.9.0 sentry-self-hosted-local" ;;
    aws-gitlab) echo "gitlab/gitlab-ce:18.11.15-ce.0" ;;
  esac
}

up() {
  docker inspect owl-server >/dev/null 2>&1 || { echo "error: owl-server isn't running — make stack-up first" >&2; exit 1; }
  docker image inspect "$AGENT_IMAGE" >/dev/null 2>&1 || { echo "error: $AGENT_IMAGE not found — make image" >&2; exit 1; }
  if [[ $(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' $NET 2>/dev/null) != "$SUBNET" ]]; then
    # An older one without the fixed subnet: detach everything (the hosts are recreated below), then replace it.
    for c in $(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' $NET 2>/dev/null); do
      if [[ $c == owl-host-* ]]; then docker rm -f -v "$c" >/dev/null; else docker network disconnect -f $NET "$c" >/dev/null 2>&1 || true; fi
    done
    docker network rm $NET >/dev/null 2>&1 || true
    docker network create --subnet $SUBNET $NET >/dev/null
  fi
  docker network connect --ip $SERVER_IP $NET owl-server 2>/dev/null || true # already connected
  ip=$SERVER_IP
  agent_tar=$(mktemp -t owl-agent.XXXXXX)
  trap 'rm -f "$agent_tar"' EXIT
  docker save "$AGENT_IMAGE" -o "$agent_tar"
  docker image inspect $UBUNTU_HOST >/dev/null 2>&1 || docker build -q -t $UBUNTU_HOST -f dev/ubuntu-host.Dockerfile dev >/dev/null

  for entry in $HOSTS; do
    name=${entry%%:*} stage=${entry#*:} c=owl-host-${entry%%:*}
    if [[ -z $(docker ps -q -f name="^$c\$") ]]; then
      docker rm -f -v "$c" >/dev/null 2>&1 || true
      if [[ $name == hz-vpn ]]; then
        docker run -d --privileged --name "$c" --hostname "$name" --network $NET $UBUNTU_HOST >/dev/null
      else
        docker run -d --privileged --name "$c" --hostname "$name" --network $NET -e DOCKER_TLS_CERTDIR= "$DIND" dockerd >/dev/null
      fi
    fi
    until docker exec "$c" docker info >/dev/null 2>&1; do sleep 1; done
    docker exec -i "$c" docker load -q < "$agent_tar" >/dev/null
    for img in $(standins "$name"); do
      docker exec "$c" sh -c "docker image inspect $img >/dev/null 2>&1 || { mkdir -p /b && echo 'FROM busybox:1.37' > /b/Dockerfile && docker build -q -t $img /b >/dev/null; }"
    done
    if [[ -n $(workloads "$name") ]]; then
      docker exec "$c" mkdir -p /srv/workloads
      workloads "$name" | docker exec -i "$c" sh -c 'cat > /srv/workloads/compose.yaml'
      docker exec -w /srv/workloads "$c" docker compose up -d --quiet-pull >/dev/null 2>&1
    fi
    # GitLab is too big to run here: created, not started (a stopped host service — listed, scored).
    [[ $name != aws-gitlab ]] || docker exec -w /srv/workloads "$c" docker compose stop >/dev/null 2>&1
    # A container without Compose (its own workload).
    [[ $name != aws-gitlab ]] || docker exec "$c" sh -c 'docker inspect status-page >/dev/null 2>&1 || docker run -d -q --name status-page nginx:1.27.3-alpine >/dev/null'

    tok=$(token "$name" "$stage")
    gid=$(docker exec "$c" stat -c %g /var/run/docker.sock)
    agent_files "dev/.hosts/$name" "$name" "http://$ip:8080" "$tok" "$gid"
    docker exec "$c" mkdir -p /opt/owl-agent
    docker cp "dev/.hosts/$name/compose.yaml" "$c:/opt/owl-agent/compose.yaml" >/dev/null
    docker cp "dev/.hosts/$name/.env" "$c:/opt/owl-agent/.env" >/dev/null
    docker exec -w /opt/owl-agent "$c" docker compose up -d --force-recreate >/dev/null 2>&1
    echo "host: $name ($stage) -> http://$ip:8080"
  done

  # This machine's Docker: the same Compose file, plus an override that lets the agent reach owl-server on
  # owl-net (a real host reaches Owl's public URL instead).
  tok=$(token "$LOCAL" staging)
  gid=$(docker run --rm -v /var/run/docker.sock:/s:ro alpine:3.20 stat -c %g /s)
  agent_files "dev/.hosts/$LOCAL" "$LOCAL" "http://owl-server:8080" "$tok" "$gid"
  cat > dev/.hosts/$LOCAL/compose.dev.yaml <<'EOF'
services:
  owl-agent: {networks: [docker-api, owl, owl-net]}
networks:
  owl-net: {external: true}
EOF
  docker compose -p owl-agent-dev -f dev/.hosts/$LOCAL/compose.yaml -f dev/.hosts/$LOCAL/compose.dev.yaml up -d --force-recreate >/dev/null 2>&1
  echo "host: $LOCAL (this machine's Docker) -> http://owl-server:8080"
  echo "first reports within ~30s; then try: docker exec owl-host-aws-sftp sh -c 'cd /srv/workloads && sed -i s/1.68.2/1.69.1/ compose.yaml && docker compose up -d'"
}

case ${1:-} in
  up) up ;;
  down) down ;;
  *) echo "usage: dev/hosts.sh up|down" >&2; exit 2 ;;
esac
