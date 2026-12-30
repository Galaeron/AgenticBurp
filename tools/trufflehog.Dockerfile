# TruffleHog 3.90.8.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs it by image ID, without any
# network and with the source mounted read-only (harness/source_tools); it is off as shipped.
#
#   docker build -t harness/trufflehog:3.90.8 -f tools/trufflehog.Dockerfile tools
#
FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
ADD --checksum=sha256:aa2258dc4e76d93518730331e69ca01a638c365ab862a828c566e025f6c8150c \
    https://github.com/trufflesecurity/trufflehog/releases/download/v3.90.8/trufflehog_3.90.8_linux_amd64.tar.gz /trufflehog.tar.gz
RUN tar -xzf /trufflehog.tar.gz -C /usr/local/bin trufflehog && chmod 755 /usr/local/bin/trufflehog && rm /trufflehog.tar.gz
RUN useradd -m -u 1000 runner
USER runner
WORKDIR /home/runner
ENTRYPOINT ["trufflehog"]
