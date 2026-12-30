# Commix 4.2, at commit 806ab17ef4c0.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs
# it by image ID, behind the egress proxy (harness/outside_tools); it is off as shipped.
#
#   docker build -t harness/commix:4.2 -f tools/commix.Dockerfile tools
#
FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN apt-get update && apt-get install -y --no-install-recommends python3 unzip \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:10ea860c0541529cb6f59ae5ee68cf0ae09d7060965595b16c7d413f44b89064 \
    https://proxy.golang.org/github.com/commixproject/commix/@v/v0.0.0-20261014032956-806ab17ef4c0.zip /commix.zip
RUN unzip -q /commix.zip -d /source && mv /source/github.com/commixproject/commix@* /opt/commix \
    && chmod -R a+rX /opt/commix && rm -rf /source /commix.zip
ENV PYTHONDONTWRITEBYTECODE=1
RUN useradd -m -u 1000 runner
USER runner
ENTRYPOINT ["python3", "/opt/commix/commix.py"]
