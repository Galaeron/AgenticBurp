# Dalfox 2.13.2.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs
# it by image ID, behind the egress proxy (harness/outside_tools); it is off as shipped.
#
#   docker build -t harness/dalfox:2.13.2 -f tools/dalfox.Dockerfile tools
#
FROM golang:1.22-bookworm@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253 AS build
ENV GOTOOLCHAIN=auto
RUN go install github.com/hahwul/dalfox/v2@v2.13.2

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /go/bin/dalfox /usr/local/bin/dalfox
RUN useradd -m -u 1000 runner
USER runner
ENTRYPOINT ["dalfox"]
