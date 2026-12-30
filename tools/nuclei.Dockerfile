# Nuclei 3.11.1 with the read-only http templates of nuclei-templates 10.5.0.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs
# it by image ID, behind the egress proxy (harness/outside_tools); it is off as shipped.
#
#   docker build -t harness/nuclei:3.11.1 -f tools/nuclei.Dockerfile tools
#
# The Go module proxy serves both, checked by the checksum database and by the hash below. The
# go command fetches the newer toolchain Nuclei asks for the same way.
FROM golang:1.22-bookworm@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253 AS build
ENV GOTOOLCHAIN=auto
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 AS templates
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-yaml unzip \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:20c505f99c1794f5125ef7fdd003633cbc965f8a597db52244bfc1d648d3edfa \
    https://proxy.golang.org/github.com/projectdiscovery/nuclei-templates/@v/v10.5.0+incompatible.zip /templates.zip
COPY nuclei_templates.py /nuclei_templates.py
RUN unzip -q /templates.zip -d /source \
    && python3 /nuclei_templates.py /source/github.com/projectdiscovery/* /templates

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=templates /templates /templates
RUN useradd -m -u 1000 runner
USER runner
ENTRYPOINT ["nuclei"]
