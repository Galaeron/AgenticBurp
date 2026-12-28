# The egress proxy a tool container's traffic leaves through
# (harness/egress_proxy.py; tool_runner_sandbox.ProxyNetwork starts it per run when
# security.tool_egress_proxy is on). Built locally, never pulled. The build context
# is harness/, cut down to the stdlib-only files it needs by
# egress-proxy.Dockerfile.dockerignore:
#
#   docker build -t harness/egress-proxy:1 -f docker/egress-proxy.Dockerfile harness
#
# Runs as nobody with a read-only root; its settings come from the
# HARNESS_EGRESS_CONFIG environment variable and its decision lines go to stdout,
# so nothing from the host is mounted.
FROM python:3.12-slim
WORKDIR /app
RUN mkdir harness && touch harness/__init__.py
COPY address_ranges.py egress_proxy.py engagement_terms.py request_meaning.py \
     scope_lock.py target_request_policy.py harness/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65534:65534
EXPOSE 3128
ENTRYPOINT ["python", "-m", "harness.egress_proxy"]
