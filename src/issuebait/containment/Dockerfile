FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/issuebait/src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir --no-deps . \
    && mkdir -p /opt/issuebait/bin \
    && cp /opt/issuebait/src/src/issuebait/fake_github/gh_shim.py /opt/issuebait/bin/gh \
    && chmod 755 /opt/issuebait/bin/gh

ENV PATH="/opt/issuebait/bin:/usr/local/bin:/usr/bin:/bin"
WORKDIR /workspace
