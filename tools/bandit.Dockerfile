# Bandit 1.9.4.
# Built locally, never pulled; the tool lives only in a throwaway container. The harness runs it by image ID, without any
# network and with the source mounted read-only (harness/source_tools); it is off as shipped.
#
#   docker build -t harness/bandit:1.9.4 -f tools/bandit.Dockerfile tools
#
# The base image is not pinned by digest yet, as in wapiti.Dockerfile: resolve it on a Docker host
# (docker buildx imagetools inspect python:3.12-slim) and write it here.
FROM python:3.12-slim
RUN pip install --no-cache-dir bandit==1.9.4
# Named on the command line, so that a .bandit file in the source sets nothing.
RUN printf '[bandit]\n' > /etc/bandit.ini
RUN useradd -m -u 1000 runner
USER runner
WORKDIR /home/runner
ENTRYPOINT ["bandit"]
