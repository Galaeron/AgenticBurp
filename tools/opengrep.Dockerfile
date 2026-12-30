# Opengrep 1.12.1 with opengrep-rules (commit f1d2b562).
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs it by image ID, without any
# network and with the source mounted read-only (harness/source_tools); it is off as shipped.
#
#   docker build -t harness/opengrep:1.12.1 -f tools/opengrep.Dockerfile tools
#
FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:f18f3c7012070dec9ac612e1d6715a3d9d34e966e8c5f67c190c5f6ac8d63963 --chmod=755 \
    https://github.com/opengrep/opengrep/releases/download/v1.12.1/opengrep_manylinux_x86 /usr/local/bin/opengrep
# The rules stay in the image. Only rule files of the languages below, without the rules' own test files.
RUN git clone -q https://github.com/opengrep/opengrep-rules /all && git -C /all checkout -q f1d2b562b414783763fd02a6ed2736eaed622efa \
    && mkdir /rules && for l in python javascript typescript java php ruby csharp go html; do cp -r "/all/$l" /rules/; done \
    && find /rules -type f ! -name '*.yaml' -delete && find /rules -name '*.test.yaml' -delete && rm -rf /all && chmod -R a+rX /rules
RUN useradd -m -u 1000 runner
USER runner
WORKDIR /home/runner
ENTRYPOINT ["opengrep"]
