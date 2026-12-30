# testssl.sh 3.2.4 (commit 97763a411c52).
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs
# it by image ID, behind the egress proxy (harness/outside_tools); it is off as shipped.
#
#   docker build -t harness/testssl:3.2.4 -f tools/testssl.Dockerfile tools
#
FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN apt-get update && apt-get install -y --no-install-recommends bash openssl bsdextrautils procps dnsutils unzip \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:a94c207ad3e3344fd34cb173540a09c5149e574b1d83bdd5c4a1b9edeecf0dc3 \
    https://proxy.golang.org/github.com/testssl/testssl.sh/@v/v3.2.4+incompatible.zip /testssl.zip
RUN unzip -q /testssl.zip -d /source && mv /source/github.com/testssl/testssl.sh@* /opt/testssl \
    && chmod -R a+rX /opt/testssl && chmod a+x /opt/testssl/testssl.sh /opt/testssl/bin/* \
    && rm -rf /source /testssl.zip
# The report goes to a file in the container's memory and then to the output, by itself.
RUN printf '%s\n' '#!/bin/sh' \
    'bash /opt/testssl/testssl.sh --jsonfile /tmp/report.json "$@" >&2' \
    'test -f /tmp/report.json && cat /tmp/report.json' > /usr/local/bin/tool \
    && chmod 755 /usr/local/bin/tool && useradd -m -u 1000 runner
USER runner
ENTRYPOINT ["tool"]
