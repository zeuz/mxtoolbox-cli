FROM python:3.14-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# System tools:
#  - dnsutils: dig
#  - swaks (+ Perl libs for STARTTLS): SMTP tests
#  - openssl, whois: Phase 2 groundwork (unused in Phase 1)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        dnsutils \
        swaks \
        libnet-ssleay-perl \
        libio-socket-ssl-perl \
        openssl \
        whois \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# No venv: global install inside the container.
COPY pyproject.toml README.md* ./
COPY src ./src
RUN pip install --no-cache-dir --break-system-packages .

# Unprivileged user
RUN useradd --create-home --uid 10001 audit
USER audit

ENTRYPOINT ["audit"]
CMD ["--help"]
