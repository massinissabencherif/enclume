# Base : python:3.12-slim (Python 3.12.16, Debian 13 trixie), empreinte relevée le 2026-12-17.
# openssh-client (2026-12-20) : ssh-keygen pour les tests de signature du Trône et de l'Atelier ; bits setuid retirés.
FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir uv==0.13.17 \
 && uv --version \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true
USER 65534:65534
WORKDIR /travail
