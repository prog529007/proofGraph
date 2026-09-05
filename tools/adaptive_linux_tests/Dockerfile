FROM python:3.14.7-bookworm

# Native compiler/namespace regression environment only. A container without
# a running systemd manager is not a live adaptive-worker VM qualification.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends bubblewrap libseccomp2 \
    && apt-get clean

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/workspace/src
WORKDIR /workspace
