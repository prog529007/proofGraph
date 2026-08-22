FROM --platform=linux/amd64 ubuntu:26.04@sha256:889d056d5c6c0bfb55789ff3710681d68e50713cb562d2196dc07110599c7a6f

ARG DEBIAN_FRONTEND=noninteractive
ARG PYTHON_DIGEST=b8d8288faefdd300201f43fcf00f6f539a27218eeed3a3dff5ab10b9c4c99700
ARG LEAN_DIGEST=e8baaa71855a616dc351028f3ad2200051b0671f423a1696a100e809302d5550

RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        ca-certificates=20260601~26.04.1 \
        elan=4.1.2-3.1ubuntu1 \
        python3=3.14.3-0ubuntu2 \
        python3.14=3.14.4-1ubuntu0.1 \
    && printf '%s  %s\n' "${PYTHON_DIGEST}" /usr/bin/python3.14 \
        | sha256sum --check --strict \
    && elan toolchain install leanprover/lean4:v4.32.2 \
    && printf '%s  %s\n' "${LEAN_DIGEST}" \
        /root/.elan/toolchains/leanprover--lean4---v4.32.2/bin/lean \
        | sha256sum --check --strict \
    && rm -rf /var/lib/apt/lists/*

ENV ELAN_HOME=/root/.elan
ENV PATH=/root/.elan/toolchains/leanprover--lean4---v4.32.2/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONPATH=src

WORKDIR /workspace
CMD ["/bin/sh"]
