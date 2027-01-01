# Gitleaks 8.28.0.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs it by image ID, without any
# network and with the source mounted read-only (harness/source_tools); it is off as shipped.
#
#   docker build -t harness/gitleaks:8.28.0 -f tools/gitleaks.Dockerfile tools
#
FROM golang:1.22-bookworm@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253 AS build
ENV GOTOOLCHAIN=auto
RUN go install github.com/zricethezav/gitleaks/v8@v8.28.0 \
    && cp /go/pkg/mod/github.com/zricethezav/gitleaks/v8@v8.28.0/config/gitleaks.toml /gitleaks.toml

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
COPY --from=build /go/bin/gitleaks /usr/local/bin/gitleaks
# Its own rules, named on the command line, so that a .gitleaks.toml in the source sets nothing.
COPY --from=build --chmod=644 /gitleaks.toml /etc/gitleaks.toml
RUN useradd -m -u 1000 runner
USER runner
WORKDIR /home/runner
ENTRYPOINT ["gitleaks"]
