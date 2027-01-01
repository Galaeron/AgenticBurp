# Trivy 0.77.0 for the folder of the source: no network, a database that is only read.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs it by image ID, without any
# network and with the source mounted read-only (harness/source_tools); it is off as shipped.
#
#   docker build -t harness/trivy-source:0.77.0 -f tools/trivy-source.Dockerfile tools
#
# Its database is not in the image: the operator fetches it into a folder (docs/USER_MANUAL.md), which is mounted read-only.
FROM golang:1.22-bookworm@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253 AS build
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
RUN git clone -q https://github.com/aquasecurity/trivy /src && git -C /src checkout -q 4443afacf0ed5869ea54462418ba06d9aaecdc0d
WORKDIR /src
# Trivy opens its database for writing, which a read-only mount refuses. The one change: it opens it for reading.
RUN go mod vendor \
    && sed -i 's/Timeout: defaultDBOpenTimeout,/Timeout: defaultDBOpenTimeout, ReadOnly: true,/' vendor/github.com/aquasecurity/trivy-db/pkg/db/db.go \
    && grep -q 'ReadOnly: true' vendor/github.com/aquasecurity/trivy-db/pkg/db/db.go \
    && go build -mod=vendor -o /go/bin/trivy ./cmd/trivy

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
COPY --from=build /go/bin/trivy /usr/local/bin/trivy
# Named on the command line, so that files of the source set nothing.
RUN touch /etc/trivyignore /etc/trivy.yaml
RUN useradd -m -u 1000 runner
USER runner
WORKDIR /home/runner
ENTRYPOINT ["trivy"]
