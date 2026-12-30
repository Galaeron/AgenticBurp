# garak 0.18.0.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs
# it by image ID, behind the egress proxy (harness/outside_tools); it is off as shipped.
#
#   docker build -t harness/garak:0.18.0 -f tools/garak.Dockerfile tools
#
# The base image is not pinned by digest yet, as in sqlmap.Dockerfile: resolve it on a Docker
# host (docker buildx imagetools inspect python:3.12-slim) and write it here.
FROM python:3.12-slim
RUN pip install --no-cache-dir garak==0.18.0
# Ten questions a probe, one answer each: harness/outside_tools/garak.py counts on it.
RUN printf '%s\n' 'run:' '  generations: 1' '  soft_probe_prompt_cap: 10' > /opt/garak.yaml
# Nothing is fetched at run time. Its HTTP client reads the proxy from the environment. Of the
# report only the lines that count the results go to the output.
ENV HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1
RUN printf '%s\n' '#!/bin/sh' \
    'if [ "$1" = --proxy ]; then export HTTP_PROXY="$2" http_proxy="$2"; shift 2; fi' \
    'garak --config /opt/garak.yaml --report_prefix /tmp/garak "$@" >&2' \
    'test -f /tmp/garak.report.jsonl && grep "\"entry_type\": \"eval\"" /tmp/garak.report.jsonl' > /usr/local/bin/tool \
    && chmod 755 /usr/local/bin/tool && useradd -m -u 1000 runner
USER runner
ENTRYPOINT ["tool"]
