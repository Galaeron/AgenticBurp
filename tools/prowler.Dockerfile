# Prowler 5.55.0 for the setting audits (harness/setting_audits/prowler.py).
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs it
# by image ID, behind the egress proxy, with a pinned list of checks; it is off as shipped.
#
#   docker build -t harness/prowler:5.55.0 -f tools/prowler.Dockerfile tools
#
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN pip install --no-cache-dir prowler==5.55.0
COPY audit_entry.py /audit_entry.py
RUN useradd -m -u 1000 runner
ENV AUDIT_COMMAND=prowler AUDIT_REPORT=/tmp/out/report.ocsf.json PYTHONDONTWRITEBYTECODE=1
USER runner
ENTRYPOINT ["python", "/audit_entry.py"]
