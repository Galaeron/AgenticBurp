# The unsafe agent's bash and browser container (harness/unsafe_agent/shell.py).
# Built locally by the owner, never pulled by the harness; building it downloads
# Debian packages:
#
#   docker build -t harness/agent-shell:1 -f docker/agent-shell.Dockerfile docker
#
# The harness runs it per command with every tool-container hardening flag, a
# read-only root, uid 1000, tmpfs /home/runner and /tmp, nothing from the host
# mounted, on an internal network whose only way out is the egress proxy in
# agent-shell mode (pinned target host and port, plain http, writes held for the
# operator). chromium runs with --no-sandbox: the container is the sandbox, and
# its own sandbox needs capabilities the container drops.
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash curl ca-certificates chromium python3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --home-dir /home/runner runner
ENV HOME=/home/runner
USER 1000:1000
WORKDIR /home/runner
ENTRYPOINT []
CMD ["bash"]
