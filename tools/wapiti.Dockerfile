# Wapiti 3.3.8.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs
# it by image ID, behind the egress proxy (harness/outside_tools); it is off as shipped.
#
#   docker build -t harness/wapiti:3.3.8 -f tools/wapiti.Dockerfile tools
#
# The base image is not pinned by digest yet, as in sqlmap.Dockerfile: resolve it on a Docker
# host (docker buildx imagetools inspect python:3.12-slim) and write it here.
FROM python:3.12-slim
RUN pip install --no-cache-dir wapiti3==3.3.8
# The report goes to a file in the container's memory and then to the output, by itself.
RUN printf '%s\n' '#!/bin/sh' \
    'wapiti "$@" -f json -o /tmp/report.json >&2' \
    'test -f /tmp/report.json && cat /tmp/report.json' > /usr/local/bin/tool \
    && chmod 755 /usr/local/bin/tool && useradd -m -u 1000 runner
USER runner
ENTRYPOINT ["tool"]
