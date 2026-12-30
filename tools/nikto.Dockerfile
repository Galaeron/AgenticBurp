# Nikto 2.5.0, at commit 464da66f79f1.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs
# it by image ID, behind the egress proxy (harness/outside_tools); it is off as shipped.
#
#   docker build -t harness/nikto:2.5.0 -f tools/nikto.Dockerfile tools
#
FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 AS rows
RUN apt-get update && apt-get install -y --no-install-recommends python3 unzip \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:6cef4b9f5f7911ed1b6d3229bdd8a570f265355cd9c000ec17af81d899394e33 \
    https://proxy.golang.org/github.com/sullo/nikto/@v/v0.0.0-20260201013725-464da66f79f1.zip /nikto.zip
COPY payload_rules.py nikto_tests.py /
# Its list keeps only the rows that read (nikto_tests.py).
RUN unzip -q /nikto.zip -d /source && mv /source/github.com/sullo/nikto@*/program /opt/nikto \
    && python3 /nikto_tests.py /opt/nikto/databases/db_tests > /db_tests \
    && mv /db_tests /opt/nikto/databases/db_tests && chmod -R a+rX /opt/nikto

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN apt-get update && apt-get install -y --no-install-recommends perl libjson-perl libxml-writer-perl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rows /opt/nikto /opt/nikto
# The report goes to a file in the container's memory and then to the output, by itself.
RUN printf '%s\n' '#!/bin/sh' \
    'cd /opt/nikto && perl nikto.pl "$@" -Format json -output /tmp/report.json >&2' \
    'test -f /tmp/report.json && cat /tmp/report.json' > /usr/local/bin/tool \
    && chmod 755 /usr/local/bin/tool && useradd -m -u 1000 runner
USER runner
ENTRYPOINT ["tool"]
