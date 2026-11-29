# A dev Docker host running Ubuntu 24.04 (milestone 17): Docker inside Ubuntu, so the host's own
# /var/lib/dpkg is real and its OS is Ubuntu. Packages come from the release pocket (24.04's original
# versions: OpenSSH before the regreSSHion fix, strongSwan before its security updates) plus rclone.org's
# own .deb (a vendor build); the normal sources are restored afterwards, so `apt upgrade` works as a demo.
FROM ubuntu:24.04
ARG RCLONE=1.68.2
RUN cp /etc/apt/sources.list.d/ubuntu.sources /tmp/ubuntu.sources \
 && sed -i 's/^Suites: .*/Suites: noble/' /etc/apt/sources.list.d/ubuntu.sources \
 && apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      docker.io docker-compose-v2 iptables ca-certificates curl \
      strongswan strongswan-swanctl charon-systemd openssh-server \
 && curl -fsSLo /tmp/rclone.deb "https://downloads.rclone.org/v${RCLONE}/rclone-v${RCLONE}-linux-$(dpkg --print-architecture).deb" \
 && dpkg -i /tmp/rclone.deb && rm /tmp/rclone.deb \
 && mv /tmp/ubuntu.sources /etc/apt/sources.list.d/ubuntu.sources \
 && rm -rf /var/lib/apt/lists/*
VOLUME /var/lib/docker
# cgroup v2 nesting, as docker:dind's entrypoint does it: move our processes out of the root cgroup and
# enable the controllers for children — otherwise runc can't start containers ("invalid state").
RUN printf '%s\n' '#!/bin/sh' \
      'if [ -f /sys/fs/cgroup/cgroup.controllers ]; then' \
      '  mkdir -p /sys/fs/cgroup/init' \
      '  xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs || :' \
      "  sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control" \
      'fi' \
      'exec dockerd "$@"' > /usr/local/bin/host-entrypoint && chmod +x /usr/local/bin/host-entrypoint
ENTRYPOINT ["/usr/local/bin/host-entrypoint"]
CMD []
