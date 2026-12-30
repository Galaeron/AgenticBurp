# Trivy 0.77.0 for the setting audits of Kubernetes (harness/setting_audits/trivy.py).
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs it
# by image ID, behind the egress proxy, against its own relay; it is off as shipped.
#
#   docker build -t harness/trivy:0.77.0 -f tools/trivy.Dockerfile tools
#
FROM golang:1.22-bookworm@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253 AS build
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
RUN go install github.com/aquasecurity/trivy/cmd/trivy@v0.77.0

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
COPY --from=build /go/bin/trivy /usr/local/bin/trivy
COPY audit_entry.py /audit_entry.py
RUN useradd -m -u 1000 runner
ENV AUDIT_COMMAND=trivy AUDIT_REPORT=/tmp/out/report.json PYTHONDONTWRITEBYTECODE=1
USER runner
ENTRYPOINT ["python", "/audit_entry.py"]
